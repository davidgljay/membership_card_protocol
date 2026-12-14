/**
 * POST /accounts/{card_hash}/recovery (wallet.md §7.4; Processes 2a, 2b, 2c).
 * Framework-agnostic: the plaintext route and the OHTTP router call it.
 *
 * No session (the holder may have lost every device). The body names the
 * backup registration, the recovering device's WebAuthn credential, and the
 * proof that the caller holds that backup factor:
 *
 *   { backup_id, webauthn_credential_id, webauthn_public_key, challenge,
 *     assertion        // synced_passkey, yubikey
 *     | paper_proof }  // paper
 *
 * `challenge` comes from `POST /accounts/{card_hash}/security-challenge` with
 * `{ kind: 'recovery', target_id: backup_id, webauthn_credential_id }`, so a
 * proof is bound to this card, this backup and this recovering device, and is
 * single use (`src/auth/recovery-proof.ts`).
 *
 * H1 (review 2, approved 2026-12-13): the credential is recorded on the
 * window, and the `service_secret` rotation that spends the recovery must keep
 * exactly that device (`PUT /accounts/{card_hash}/keyring`, wallet.md §7.3).
 *
 * Review 3 (spec-change-1.10-review3.md, approved by David as drafted,
 * 2026-12-13):
 *  - Part 1: without a valid proof of the backup factor the answer is 401 and
 *    no window is opened. A thief holding the primary card key and a session
 *    can no longer start a "recovery" of the holder's backup and rotate.
 *  - Part 2: only calls with a valid proof count toward the 3-a-day limit
 *    (review 4, part 3: counted per backup, and a same-device retry that
 *    gets its running window back uses no slot).
 *    Failed calls (no or bad proof, unknown account or backup) are counted
 *    separately per card: past `RECOVERY_PROOF_FAILURES_PER_CARD` in an hour
 *    a failure is answered 429 instead of 401/404. A valid proof is always
 *    checked in full first and is never refused by that count.
 *  - Part 3: one open window per backup. A repeat from the SAME device (the
 *    same credential AND public key) while the window runs answers 200 with
 *    that window and sends nothing. Otherwise, a valid proof REPLACES every
 *    pending window of the backup (a running one bound to another device, or
 *    one past its 72 hours and never released): they are cancelled, a new
 *    72-hour window bound to this device opens, and every channel is told
 *    (`recovery_replaced`, then the usual `recovery_initiated`). Only someone
 *    holding the backup factor can do this.
 */

import type { Pool } from 'pg';
import { findAccountByCardHash } from '../../server/db/accounts.js';
import { findBackupRegistrationById, type BackupRegistrationRow } from '../../server/db/backups.js';
import { findActiveRecoveryWindow, createRecoveryWindow, cancelPendingRecoveriesOfBackup, type RecoveryWindowRow } from '../../server/db/recovery.js';
import { findDeviceByCredentialId } from '../../server/db/devices.js';
import type { NotificationJobRow } from '../../server/db/notification-jobs.js';
import { enqueueRecoveryNotifications, dispatchRecoveryNotifications } from '../../server/utils/notification-fanout.js';
import { enqueueHolderChannelNotifications, dispatchHolderNotifications } from '../../server/utils/security-notifications.js';
import { createKvStore } from '../../server/utils/kv-store.js';
import { checkSlidingWindow } from '../../server/utils/rate-limit.js';
import { auditLog } from '../../server/utils/audit-log.js';
import { verifyRecoveryProof } from '../auth/recovery-proof.js';
import { kvKeys } from '../kv.js';
import { fail, isBase64url, isSafeString, UUID_RE, type Fail } from './outcome.js';

/** Recovery initiations with a valid backup-factor proof, per backup of a card per 24 hours (review 4, part 3). */
export const RECOVERY_RATE_LIMIT = 3;
export const RECOVERY_RATE_WINDOW_SECONDS = 24 * 60 * 60;
/** Failed recovery initiations per card per hour before a failure is answered 429 (review 3, part 2). */
export const RECOVERY_PROOF_FAILURES_PER_CARD = 20;
export const RECOVERY_PROOF_FAILURE_WINDOW_SECONDS = 60 * 60;

/** Error-message prefixes a client can branch on (the SDK maps them to error codes). */
export const RECOVERY_ERROR = {
  /** 401: no proof, a bad proof, or a spent or foreign challenge. */
  proofRejected: 'backup_proof_rejected',
  /** 409: the recovering credential belongs to another account, a removed device, or has another key. */
  credentialConflict: 'recovering_credential_conflict',
} as const;

export interface InitiateRecoveryBody {
  backup_id?: unknown;
  webauthn_credential_id?: unknown;
  webauthn_public_key?: unknown;
  /** A `kind: 'recovery'` security challenge for this backup and credential. */
  challenge?: unknown;
  /** synced_passkey / yubikey: a WebAuthn assertion by the backup's own credential over `challenge`. */
  assertion?: unknown;
  /** paper: HMAC-SHA3-256 under the registered verifier (wallet_backup_and_recovery.md §Byte Formats, Paper recovery proof). */
  paper_proof?: unknown;
}

export type RecoveryInitiateOutcome =
  | {
      ok: true;
      recovery_id: string;
      expires_at: string;
      notified_channels?: string[];
      /** Review 3: the pending windows of this backup that this initiation cancelled and replaced. */
      replaced_recovery_ids?: string[];
    }
  | Fail<400 | 401 | 404 | 409 | 429>;

export async function handleRecoveryInitiate(params: {
  pool: Pool;
  cardHash: string | undefined;
  body: InitiateRecoveryBody | undefined;
}): Promise<RecoveryInitiateOutcome> {
  const { pool, cardHash, body } = params;
  if (!isSafeString(cardHash)) return fail(400, 'card_hash is required.');
  const backupId = body?.backup_id;
  if (!isSafeString(backupId)) return fail(400, 'backup_id is required.');
  const credentialId = body?.webauthn_credential_id;
  const publicKey = body?.webauthn_public_key;
  if (!isBase64url(credentialId, 1024) || !isBase64url(publicKey, 4096)) {
    return fail(400, 'webauthn_credential_id and webauthn_public_key of the recovering device are required (base64url).');
  }

  // Part 2: a failure is counted per card and, past the limit, answered 429.
  // Nothing here touches the daily limit, so no stranger can use it up.
  const failed = async <C extends 401 | 404>(statusCode: C, statusMessage: string): Promise<Fail<C | 429>> => {
    const counted = await checkSlidingWindow(
      createKvStore(),
      kvKeys.recoveryProofFailureRate(cardHash),
      RECOVERY_PROOF_FAILURES_PER_CARD,
      RECOVERY_PROOF_FAILURE_WINDOW_SECONDS
    );
    if (!counted.allowed) return fail(429, 'Too many failed recovery attempts for this card.', counted.retryAfterSeconds);
    return fail(statusCode, statusMessage);
  };

  const account = await findAccountByCardHash(pool, cardHash);
  if (!account) return failed(404, 'No account found for this card_hash.');
  const backup = UUID_RE.test(backupId) ? await findBackupRegistrationById(pool, backupId) : null;
  if (!backup || backup.holder_id !== account.id) return failed(404, 'No backup registration found.');

  // Part 1: the caller must hold the backup factor.
  const proof = await verifyRecoveryProof({
    pool,
    cardHash,
    backup,
    credentialId,
    challenge: body?.challenge,
    assertion: body?.assertion,
    paperProof: body?.paper_proof,
  });
  if (!proof.ok) {
    auditLog('warn', 'recovery_proof_rejected', { card_hash: cardHash, backup_id: backup.id });
    return failed(401, `${RECOVERY_ERROR.proofRejected}: ${proof.statusMessage}`);
  }

  // Review 4 (part 3): a same-device retry of the running window is answered
  // with that window before the limit is looked at, so it never uses a slot.
  // (`openOrReplaceWindow` re-checks it under the backup's row lock.)
  const running = await findActiveRecoveryWindow(pool, backup.id);
  if (running && running.recovering_credential_id === credentialId && running.recovering_public_key === publicKey) {
    return { ok: true, recovery_id: running.id, expires_at: running.expires_at.toISOString() };
  }

  // Part 2: only a call that proved the backup factor counts toward the day's
  // limit. Review 4 (part 3): the limit counts per backup, so whoever holds one
  // factor (a found paper sheet, say) cannot block recovery through the others.
  const rate = await checkSlidingWindow(
    createKvStore(),
    kvKeys.recoveryInitiationRate(cardHash, backup.id),
    RECOVERY_RATE_LIMIT,
    RECOVERY_RATE_WINDOW_SECONDS
  );
  if (!rate.allowed) return fail(429, 'Too Many Requests', rate.retryAfterSeconds);

  // A credential the rotation could never keep is refused now, not 72 hours later.
  const known = await findDeviceByCredentialId(pool, credentialId);
  if (known && (known.holder_id !== account.id || known.status === 'removed' || known.webauthn_public_key !== publicKey)) {
    return fail(
      409,
      `${RECOVERY_ERROR.credentialConflict}: that credential cannot be the recovering device: it belongs to another account, was removed, or has another key.`
    );
  }

  const opened = await openOrReplaceWindow(pool, backup, { credentialId, publicKey });
  if (opened.kind === 'missing') return failed(404, 'No backup registration found.');
  if (opened.kind === 'same') {
    return { ok: true, recovery_id: opened.recovery.id, expires_at: opened.recovery.expires_at.toISOString() };
  }

  const { recovery, replaced, notices, initiatedNotices } = opened;
  // Every notice (replacement and initiation) committed with the new window
  // (review 4, L2: an outbox, so a crash after COMMIT never leaves a window
  // nobody was told about); this is their inline attempt.
  await dispatchHolderNotifications(pool, notices);
  const notifiedChannels = await dispatchRecoveryNotifications(pool, initiatedNotices);
  auditLog('info', 'recovery_initiated', {
    card_hash: cardHash,
    recovery_id: recovery.id,
    ...(replaced.length > 0 ? { replaced_recovery_ids: replaced.map((r) => r.id).join(',') } : {}),
  });
  return {
    ok: true,
    recovery_id: recovery.id,
    expires_at: recovery.expires_at.toISOString(),
    notified_channels: notifiedChannels,
    ...(replaced.length > 0 ? { replaced_recovery_ids: replaced.map((r) => r.id) } : {}),
  };
}

type Opened =
  | { kind: 'missing' }
  | { kind: 'same'; recovery: RecoveryWindowRow }
  | {
      kind: 'new';
      recovery: RecoveryWindowRow;
      replaced: RecoveryWindowRow[];
      /** `recovery_replaced` notices, if any window was replaced. */
      notices: NotificationJobRow[];
      /** `recovery_initiated` jobs of the new window. */
      initiatedNotices: NotificationJobRow[];
    };

/**
 * In one transaction, under a lock on the backup's row (so two initiations of
 * one backup run one after the other): answers a same-device repeat with its
 * running window, or cancels every pending window of the backup, opens the new
 * one, and enqueues the `recovery_replaced` notices if any window was
 * replaced, then the new window's `recovery_initiated` notices (L2, review 4:
 * all in the same transaction, dispatched by the caller after COMMIT).
 */
async function openOrReplaceWindow(
  pool: Pool,
  backup: BackupRegistrationRow,
  device: { credentialId: string; publicKey: string }
): Promise<Opened> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const locked = await client.query('SELECT id FROM backup_registrations WHERE id = $1 AND removed_at IS NULL FOR UPDATE', [backup.id]);
    if (locked.rowCount !== 1) {
      await client.query('ROLLBACK');
      return { kind: 'missing' };
    }
    const active = await findActiveRecoveryWindow(client, backup.id);
    if (active && active.recovering_credential_id === device.credentialId && active.recovering_public_key === device.publicKey) {
      await client.query('COMMIT');
      return { kind: 'same', recovery: active };
    }
    const replaced = await cancelPendingRecoveriesOfBackup(client, backup.id);
    const recovery = await createRecoveryWindow(client, backup.id, device);
    let notices: NotificationJobRow[] = [];
    if (replaced.length > 0) {
      // The newest replaced window is the one the holder most likely knows of.
      const latest = replaced.reduce((a, b) => (a.initiated_at > b.initiated_at ? a : b));
      notices = await enqueueHolderChannelNotifications(client, backup.holder_id, 'recovery_replaced', { recovery_id: latest.id });
    }
    const initiatedNotices = await enqueueRecoveryNotifications(client, recovery, backup, 'recovery_initiated');
    await client.query('COMMIT');
    return { kind: 'new', recovery, replaced, notices, initiatedNotices };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}
