/**
 * Request-orchestration logic for POST /accounts/{card_hash}/backups
 * (implementation-plan.md §Step 3.1). Factored out of
 * server/routes/accounts/[card_hash]/backups/index.post.ts so the OHTTP
 * gateway (server/routes/ohttp/gateway.post.ts) can call the exact same
 * logic the plaintext route calls — same convention as
 * accounts-challenge.ts / keyring-challenge.ts.
 *
 * `setupWallet` always registers a synced-passkey backup as part of the
 * same continuous account-setup flow (see wallet-sdk's setupWallet.ts),
 * over the same oblivious transport as account creation and keyring
 * install — reachable through the gateway for the same IP-hiding reason
 * those are.
 *
 * Session-token auth (`requireSessionTokenRaw`'s H3-`event`-based header
 * read) doesn't apply directly here — there's no H3 event inside the
 * gateway dispatcher — so this takes the raw bearer token string instead;
 * the gateway extracts it from `OhttpEnvelope.headers.authorization`.
 */

import type { Pool } from 'pg';
import { randomUUID } from 'node:crypto';
import { createBackupRegistration, type BackupType, type NotificationChannels, type CancelCredential } from '../../server/db/backups.js';
import { createSecurityAction } from '../../server/db/security-actions.js';
import { requireDeviceSession } from '../auth/device-session.js';
import { verifySignedAction, signedBodyPayload } from '../auth/signed-action.js';
import { executeDueActions } from '../security/execute.js';
import { notifyHolderChannels } from '../../server/utils/security-notifications.js';
import { isBase64url, isSafeString } from './outcome.js';
import { ed25519 } from '@noble/curves/ed25519';
import { auditLog } from '../../server/utils/audit-log.js';

export interface CreateBackupBody {
  type?: BackupType;
  wrapped_blob?: string;
  keyring_id?: string;
  notification_channels?: NotificationChannels;
  cancellation_pubkey?: string;
  /** v0.5: the backup factor's WebAuthn credential for cancelling and reversing device adds. Optional: a backup without one cannot cancel or reverse. */
  cancel_credential?: { webauthn_credential_id?: unknown; webauthn_public_key?: unknown };
  /**
   * Paper backups only: since review 4 (part 5), the Ed25519 public key of the
   * keypair derived from the paper secret on the holder's device (base64url,
   * 32 bytes). The service verifies a recovery initiation's signature with it;
   * it never sees the paper secret, and holds nothing that can make a proof.
   */
  paper_verifier?: unknown;
  /**
   * Review 4 (part 4): optional, the `backup_id` the client chose (a
   * lowercase UUID), so it can be written into the synced passkey's user
   * handle and onto the paper sheet before the backup is registered. `409` if
   * it is taken. Without it the service picks one.
   */
  backup_id?: unknown;
  /** After first setup: a keyring challenge and the primary card key's `backup-add` signature over the rest of this body. */
  challenge?: string;
  signature?: string;
}

export type CreateBackupOutcome =
  | { ok: true; backup_id: string; status: 'active' }
  | { ok: true; backup_id: string; status: 'pending'; security_action_id: string; execute_at: string }
  | { ok: false; statusCode: 400 | 401 | 403 | 404 | 409; statusMessage: string };

/** What a `backup_add` security action holds until it executes (the registration, all opaque to this service). */
export interface PendingBackupRegistration {
  type: BackupType;
  wrapped_blob: string;
  keyring_id: string;
  notification_channels: NotificationChannels;
  cancellation_pubkey: string;
  cancel_credential: CancelCredential | null;
  /** Paper only. Absent from actions queued before review 3 (none can be paper). */
  paper_verifier?: string | null;
}

const TYPE_LABEL: Record<BackupType, string> = { synced_passkey: 'synced passkey', yubikey: 'YubiKey', paper: 'paper' };

/** A paper verifier is a 32-byte Ed25519 public key, base64url (43 characters, unpadded). */
const PAPER_VERIFIER_RE = /^[A-Za-z0-9_-]{43}$/;
/** A client-chosen backup_id: a canonical lowercase UUID. */
const BACKUP_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** True when `v` is the base64url of a valid Ed25519 public key that is not of small order (review 4, part 5). */
function isEd25519PublicKey(v: string): boolean {
  try {
    return !ed25519.ExtendedPoint.fromHex(Buffer.from(v, 'base64url').toString('hex')).isSmallOrder();
  } catch {
    return false;
  }
}

/** A chosen backup_id that is already a registration or a pending backup add. */
async function backupIdTaken(pool: Pool, id: string): Promise<boolean> {
  const { rows } = await pool.query(
    `SELECT 1 FROM backup_registrations WHERE id = $1
     UNION ALL
     SELECT 1 FROM pending_security_actions WHERE kind = 'backup_add' AND ref = $2 AND status <> 'cancelled'
     LIMIT 1`,
    [id, id]
  );
  return rows.length > 0;
}

/**
 * POST /accounts/{card_hash}/backups (wallet.md §7.4; Process 1 steps 13-14).
 *
 * Step 1.10 security change (approved 2026-12-13): a device session alone
 * could register a backup factor at once and silently, and that factor could
 * then cancel the holder's YubiKey recovery, restore a device the holder
 * removed, and receive the holder's alerts. Now:
 *  - **initial setup** (the session `POST /accounts` issued, before the
 *    account ever had a second device): immediate, as before;
 *  - **otherwise**: a delayed security action. The primary card key signs the
 *    body (signed action `backup-add`: payload = the body minus `challenge`
 *    and `signature`), the registration waits 72 hours in a `backup_add`
 *    action, the existing channels are told, and any active device or backup
 *    factor can cancel it (`POST /security-actions/{id}/cancel`). Until it
 *    executes the backup does not exist: it cannot cancel, restore or reverse
 *    anything and receives no alerts. Its `backup_id` is fixed now.
 */
export async function handleCreateBackup(params: {
  pool: Pool;
  cardHash: string | undefined;
  authorizationHeader: string | undefined;
  body: CreateBackupBody | undefined;
}): Promise<CreateBackupOutcome> {
  const { pool, cardHash, authorizationHeader, body } = params;
  if (!isSafeString(cardHash)) {
    return { ok: false, statusCode: 400, statusMessage: 'card_hash is required.' };
  }

  const session = await requireDeviceSession({ pool, authorizationHeader, cardHash });
  if (!session.ok) return session;
  const account = session.account;

  const {
    type,
    wrapped_blob: wrappedBlob,
    keyring_id: keyringId,
    notification_channels: notificationChannels,
    cancellation_pubkey: cancellationPubkey,
    cancel_credential: rawCancelCredential,
  } = body ?? {};

  if (!type || (type !== 'synced_passkey' && type !== 'yubikey' && type !== 'paper')) {
    return { ok: false, statusCode: 400, statusMessage: "type must be 'synced_passkey', 'yubikey' or 'paper'." };
  }
  // Review 3: a recovery proves the backup factor. A paper backup proves it
  // with a MAC under its registered verifier; it has no WebAuthn credential.
  let paperVerifier: string | null = null;
  if (type === 'paper') {
    const v = body?.paper_verifier;
    if (typeof v !== 'string' || !PAPER_VERIFIER_RE.test(v) || Buffer.from(v, 'base64url').length !== 32 || !isEd25519PublicKey(v)) {
      return { ok: false, statusCode: 400, statusMessage: 'A paper backup needs paper_verifier: an Ed25519 public key (32 bytes, base64url).' };
    }
    if (rawCancelCredential !== undefined && rawCancelCredential !== null) {
      return { ok: false, statusCode: 400, statusMessage: 'A paper backup has no cancel_credential.' };
    }
    paperVerifier = v;
  } else if (body?.paper_verifier !== undefined) {
    return { ok: false, statusCode: 400, statusMessage: 'paper_verifier is only accepted for a paper backup.' };
  }
  const chosenId = body?.backup_id;
  if (chosenId !== undefined && (typeof chosenId !== 'string' || !BACKUP_ID_RE.test(chosenId))) {
    return { ok: false, statusCode: 400, statusMessage: 'backup_id, if given, must be a lowercase UUID.' };
  }
  if (
    !isSafeString(wrappedBlob, 8192) ||
    !isSafeString(keyringId, 512) ||
    !notificationChannels ||
    typeof notificationChannels !== 'object' ||
    !isSafeString(cancellationPubkey, 8192)
  ) {
    return {
      ok: false,
      statusCode: 400,
      statusMessage: 'wrapped_blob, keyring_id, notification_channels, and cancellation_pubkey are all required.',
    };
  }
  const hasChannel =
    !!notificationChannels.email ||
    !!notificationChannels.sms ||
    !!notificationChannels.webhook ||
    !!notificationChannels.secondary_contact;
  if (!hasChannel) {
    return { ok: false, statusCode: 400, statusMessage: 'At least one notification channel is required.' };
  }

  let cancelCredential: CancelCredential | null = null;
  if (rawCancelCredential !== undefined && rawCancelCredential !== null) {
    const { webauthn_credential_id: id, webauthn_public_key: key } = rawCancelCredential;
    if (!isBase64url(id, 1024) || !isBase64url(key, 4096)) {
      return {
        ok: false,
        statusCode: 400,
        statusMessage: 'cancel_credential needs base64url webauthn_credential_id and webauthn_public_key.',
      };
    }
    cancelCredential = { webauthn_credential_id: id, webauthn_public_key: key };
  }
  // Review 3: a synced passkey or YubiKey backup starts a recovery only with an
  // assertion by its own credential. One registered without a credential could
  // never recover the wallet, so it is refused rather than stored as a trap.
  if (type !== 'paper' && !cancelCredential) {
    return {
      ok: false,
      statusCode: 400,
      statusMessage: 'A synced_passkey or yubikey backup needs cancel_credential: its own WebAuthn credential, which proves it when starting a recovery.',
    };
  }

  const registration: PendingBackupRegistration = {
    type,
    wrapped_blob: wrappedBlob,
    keyring_id: keyringId,
    notification_channels: notificationChannels,
    cancellation_pubkey: cancellationPubkey,
    cancel_credential: cancelCredential,
    ...(paperVerifier ? { paper_verifier: paperVerifier } : {}),
  };

  const idTaken = () => ({ ok: false as const, statusCode: 409 as const, statusMessage: 'That backup_id is already taken; choose another.' });
  if (chosenId !== undefined && (await backupIdTaken(pool, chosenId))) return idTaken();

  // ---- initial setup: immediate
  if (session.setup && (await deviceCountEver(pool, account.id)) === 1) {
    let backup;
    try {
      backup = await createBackupRegistration(pool, {
        holderId: account.id,
        type,
        wrappedBlob,
        keyringId,
        notificationChannels,
        cancellationPubkey,
        cancelCredential,
        paperVerifier,
        ...(chosenId !== undefined ? { id: chosenId } : {}),
      });
    } catch (err) {
      if (err instanceof Error && 'code' in err && err.code === '23505') return idTaken();
      throw err;
    }
    auditLog('info', 'backup_registration_created', { card_hash: cardHash, type, backup_id: backup.id });
    return { ok: true, backup_id: backup.id, status: 'active' };
  }

  // ---- after first setup: a 72-hour delayed security action
  const verified = await verifySignedAction({
    pool,
    cardHash,
    primaryPubkey: account.primary_pubkey,
    purpose: 'backup-add',
    challenge: body?.challenge,
    signature: body?.signature,
    payload: signedBodyPayload(body),
  });
  if (!verified.ok) return verified;

  await executeDueActions(pool, account.id);
  const backupId = chosenId ?? randomUUID();
  const action = await createSecurityAction(pool, {
    holderId: account.id,
    kind: 'backup_add',
    ref: backupId,
    payload: { backup: registration },
  });
  // The channels as they stand now: the new factor's own channels are not told
  // until it exists.
  await notifyHolderChannels(pool, account.id, 'security_action_pending', {
    action_summary: `Add a ${TYPE_LABEL[type]} backup factor`,
    releases_at: action.execute_at.toISOString(),
    security_action_id: action.id,
  });
  auditLog('info', 'security_action_created', { card_hash: cardHash, kind: 'backup_add' });
  return {
    ok: true,
    backup_id: backupId,
    status: 'pending',
    security_action_id: action.id,
    execute_at: action.execute_at.toISOString(),
  };
}

/** Every device the account ever had, removed ones included: "before any second device exists". */
async function deviceCountEver(pool: Pool, holderId: string): Promise<number> {
  const { rows } = await pool.query<{ n: string }>('SELECT count(*) AS n FROM holder_devices WHERE holder_id = $1', [holderId]);
  return Number(rows[0]?.n ?? 0);
}
