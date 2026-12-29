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

import type { Pool, PoolClient } from 'pg';
import type { Queryable } from '../../server/db/transfers.js';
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
   * it is taken. Without it the service picks one. Review 5: the same body
   * sent again (a retry after a lost response) gets the original success.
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
  /**
   * Review 5 (L2): set by migration 1772402200000 on a paper add queued before
   * review 4 (part 5), whose verifier is a MAC key: it registers flagged.
   */
  needs_reregistration?: boolean;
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

/** A chosen backup_id that is already a registration or a live (not cancelled) backup add. */
async function backupIdTaken(db: Queryable, id: string): Promise<boolean> {
  const { rows } = await db.query(
    `SELECT 1 FROM backup_registrations WHERE id = $1::uuid
     UNION ALL
     SELECT 1 FROM pending_security_actions WHERE kind = 'backup_add' AND ref = $2 AND status <> 'cancelled'
     LIMIT 1`,
    [id, id]
  );
  return rows.length > 0;
}

const idTaken = () => ({ ok: false as const, statusCode: 409 as const, statusMessage: 'That backup_id is already taken; choose another.' });

/** Review 7: the `409` for a cancel_credential already on this account. Message prefix `cancel_credential_taken`. */
export const CANCEL_CREDENTIAL_TAKEN_MESSAGE =
  'cancel_credential_taken: this webauthn_credential_id is already the cancel_credential of a live backup registration, or of a pending backup_add, of this account; each backup needs its own credential.';
const credentialTaken = () => ({ ok: false as const, statusCode: 409 as const, statusMessage: CANCEL_CREDENTIAL_TAKEN_MESSAGE });

/**
 * The partial unique indexes of migration 1772402300000 (review 7): one live
 * registration, and one pending `backup_add`, per (account, cancel credential).
 */
export const CANCEL_CREDENTIAL_INDEXES: ReadonlySet<string> = new Set([
  'backup_registrations_cancel_credential_key',
  'pending_security_actions_backup_add_cancel_credential_key',
]);

/** Postgres unique_violation. */
function isUniqueViolation(err: unknown): boolean {
  return err instanceof Error && 'code' in err && err.code === '23505';
}

/** The 409 a unique violation answers: a cancel credential's index, or the backup_id's. */
function uniqueViolationAnswer(err: unknown): CreateBackupOutcome {
  const constraint = err instanceof Error && 'constraint' in err && typeof err.constraint === 'string' ? err.constraint : '';
  return CANCEL_CREDENTIAL_INDEXES.has(constraint) ? credentialTaken() : idTaken();
}

/**
 * Review 7 (approved by David, 2026-12-14): true when `credentialId` is
 * already the cancel_credential of a live backup registration of this
 * account, or of its pending `backup_add`. Each backup factor has its own
 * credential, so an assertion names exactly one backup (and the executor
 * refuses a `backup_add` whose credential became live meanwhile).
 */
export async function cancelCredentialTaken(db: Queryable, holderId: string, credentialId: string): Promise<boolean> {
  const { rows } = await db.query(
    `SELECT 1 FROM backup_registrations
     WHERE holder_id = $1 AND removed_at IS NULL AND cancel_credential ->> 'webauthn_credential_id' = $2
     UNION ALL
     SELECT 1 FROM pending_security_actions
     WHERE holder_id = $1 AND kind = 'backup_add' AND status = 'pending'
       AND payload -> 'backup' -> 'cancel_credential' ->> 'webauthn_credential_id' = $2
     LIMIT 1`,
    [holderId, credentialId]
  );
  return rows.length > 0;
}

/**
 * What a chosen backup_id already answers, or null when it is free.
 *
 * Review 5 (L1): a request whose response was lost is sent again with the
 * same body. If the id is this account's live registration, or its pending
 * `backup_add`, with an identical registration, the retry gets the original
 * success, not `409` for its own id. Anything else holding the id is `409`.
 */
async function chosenIdAnswer(db: Queryable, holderId: string, id: string, reg: PendingBackupRegistration): Promise<CreateBackupOutcome | null> {
  const { rows: same } = await db.query(
    `SELECT 1 FROM backup_registrations
     WHERE id = $1::uuid AND holder_id = $2 AND removed_at IS NULL
       AND type = $3 AND wrapped_blob = $4 AND keyring_id = $5 AND notification_channels = $6::jsonb
       AND cancellation_pubkey = $7 AND cancel_credential IS NOT DISTINCT FROM $8::jsonb AND paper_verifier IS NOT DISTINCT FROM $9`,
    [
      id,
      holderId,
      reg.type,
      reg.wrapped_blob,
      reg.keyring_id,
      JSON.stringify(reg.notification_channels),
      reg.cancellation_pubkey,
      reg.cancel_credential ? JSON.stringify(reg.cancel_credential) : null,
      reg.paper_verifier ?? null,
    ]
  );
  if (same.length > 0) return { ok: true, backup_id: id, status: 'active' };
  const { rows: queued } = await db.query<{ id: string; execute_at: Date }>(
    `SELECT id, execute_at FROM pending_security_actions
     WHERE kind = 'backup_add' AND ref = $1 AND holder_id = $2 AND status = 'pending' AND payload -> 'backup' = $3::jsonb`,
    [id, holderId, JSON.stringify(reg)]
  );
  const action = queued[0];
  if (action) return { ok: true, backup_id: id, status: 'pending', security_action_id: action.id, execute_at: action.execute_at.toISOString() };
  return (await backupIdTaken(db, id)) ? idTaken() : null;
}

/**
 * Runs `fn` in a transaction holding a lock on the chosen backup_id, if any
 * (review 5, M1), and on the account's cancel credential, if any (review 7),
 * so a check (`chosenIdAnswer`, `cancelCredentialTaken`) and the insert that
 * follows it cannot interleave with another request's for the same id or
 * credential. The locks are taken in a fixed order. The unique keys
 * (backup_registrations' primary key, the partial unique indexes on a live
 * `backup_add`'s ref and on each account's cancel credentials) back them up;
 * their 23505 becomes `409` at the caller.
 */
async function withRegistrationLocks<T>(
  pool: Pool,
  keys: { backupId?: string | undefined; holderId: string; credentialId?: string | undefined },
  fn: (db: PoolClient) => Promise<T>
): Promise<T> {
  const lockKeys = [
    ...(keys.backupId !== undefined ? [`backup_id:${keys.backupId}`] : []),
    ...(keys.credentialId !== undefined ? [`cancel_credential:${keys.holderId}:${keys.credentialId}`] : []),
  ].sort();
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    for (const key of lockKeys) await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [key]);
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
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
 *
 * Review 7 (approved by David, 2026-12-14): a `cancel_credential` whose
 * `webauthn_credential_id` is already on a live backup registration of this
 * account, or on its pending `backup_add`, is `409` (prefix
 * `cancel_credential_taken`), on both paths. An identical retry under a
 * chosen backup_id still gets its original success first.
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

  // A quick answer before any signature is checked: a retry gets its
  // original success, a taken id 409. Checked again under the id's lock below.
  if (chosenId !== undefined) {
    const answer = await chosenIdAnswer(pool, account.id, chosenId, registration);
    if (answer) return answer;
  }
  // Review 7: likewise a cancel credential this account already has.
  const credentialId = cancelCredential?.webauthn_credential_id;
  if (credentialId !== undefined && (await cancelCredentialTaken(pool, account.id, credentialId))) return credentialTaken();
  /** Under the locks: a retry's original answer, a taken id or credential, or null to go ahead. */
  const recheck = async (db: Queryable): Promise<CreateBackupOutcome | null> => {
    if (chosenId !== undefined) {
      const answer = await chosenIdAnswer(db, account.id, chosenId, registration);
      if (answer) return answer;
    }
    if (credentialId !== undefined && (await cancelCredentialTaken(db, account.id, credentialId))) return credentialTaken();
    return null;
  };
  const locks = { backupId: chosenId, holderId: account.id, credentialId };

  // ---- initial setup: immediate
  if (session.setup && (await deviceCountEver(pool, account.id)) === 1) {
    const create = async (db: Queryable): Promise<CreateBackupOutcome> => {
      const backup = await createBackupRegistration(db, {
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
      auditLog('info', 'backup_registration_created', { card_hash: cardHash, type, backup_id: backup.id });
      return { ok: true, backup_id: backup.id, status: 'active' };
    };
    try {
      return await withRegistrationLocks(pool, locks, async (db) => (await recheck(db)) ?? create(db));
    } catch (err) {
      if (isUniqueViolation(err)) return uniqueViolationAnswer(err);
      throw err;
    }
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
  const queue = (db: Queryable) =>
    createSecurityAction(db, {
      holderId: account.id,
      kind: 'backup_add',
      ref: backupId,
      payload: { backup: registration },
    });
  let action;
  try {
    const queued = await withRegistrationLocks(pool, locks, async (db) => {
      const answer = await recheck(db);
      return answer ? { answer } : { action: await queue(db) };
    });
    if ('answer' in queued) return queued.answer;
    action = queued.action;
  } catch (err) {
    if (isUniqueViolation(err)) return uniqueViolationAnswer(err);
    throw err;
  }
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
