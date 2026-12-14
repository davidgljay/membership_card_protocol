/**
 * Transfer window, transfer mailbox and device registration (wallet.md §7.12;
 * wallet_backup_and_recovery.md v0.5 Process 4). Framework-agnostic: the H3
 * route files and the OHTTP dispatcher both call these.
 *
 * The service holds only ciphertext and MAC'd blobs here: `target_entry` and
 * `mailbox_blob` are never parsed. Delays are server-side: no request field
 * can choose, shorten or extend `releases_at`.
 */

import type { Pool } from 'pg';
import { findAccountByCardHash } from '../../server/db/accounts.js';
import {
  createTransferSession,
  findTransferSession,
  authorizeTransferSession,
  putMailboxBlob,
  readMailbox,
  completeTransferSession,
  createTransferWindow,
  consumeTransferWindow,
  setSecurityActionOnTransfer,
  type TransferSessionRow,
} from '../../server/db/transfers.js';
import { createSecurityAction, SECURITY_ACTION_DELAY_HOURS } from '../../server/db/security-actions.js';
import { findDeviceByCredentialId, insertDevice } from '../../server/db/devices.js';
import { holderHasPendingRecovery, consumeRecoveryForDeviceAdd, findRecoveryWindowById } from '../../server/db/recovery.js';
import { findBackupRegistrationById } from '../../server/db/backups.js';
import { requireDeviceSession, FRESH_SESSION_MS } from '../auth/device-session.js';
import { verifySignedAction, parseTimestamp, withinSkew } from '../auth/signed-action.js';
import { verifyMailboxReadProof, MAILBOX_READ_KEY_BYTES } from '../auth/mailbox-read-proof.js';
import { issueSessionToken } from '../auth/session-token.js';
import { loadConfig } from '../config.js';
import { hashIp } from '../crypto.js';
import { kvKeys } from '../kv.js';
import { createKvStore } from '../../server/utils/kv-store.js';
import { checkSlidingWindow } from '../../server/utils/rate-limit.js';
import { notifyHolderChannels } from '../../server/utils/security-notifications.js';
import { auditLog } from '../../server/utils/audit-log.js';
import { expireTransferSessions } from '../../server/db/transfers.js';
import { fail, isBase64url, cleanDescription, isSafeString, isStorableJson, isTransferId, BASE64URL, UUID_RE, type Fail } from './outcome.js';

export const TRANSFER_WINDOW_MAX_MS = 15 * 60 * 1000;
export const REVERSAL_WINDOW_DAYS = 7;
const MAX_TARGET_ENTRY_BYTES = 8 * 1024;
const MAX_MAILBOX_BLOB_BYTES = 64 * 1024;
const TRANSFER_CREATE_LIMIT = 5;
const TRANSFER_CREATE_WINDOW_SECONDS = 60 * 60;
/** Failed mailbox read proofs: per hashed client IP and per transfer, per hour (wallet.md §7.12). */
export const MAILBOX_READ_FAILURES_PER_IP = 20;
export const MAILBOX_READ_FAILURES_PER_TRANSFER = 20;
const MAILBOX_READ_FAILURE_WINDOW_SECONDS = 60 * 60;

function isStr(v: unknown): v is string {
  return isSafeString(v, 512);
}

// ----------------------------------------------------- POST transfer-window

export type TransferWindowOutcome =
  | { ok: true; transfer_window_id: string; expires_at: string }
  | Fail<400 | 401 | 403 | 404>;

export async function handleTransferWindowOpen(params: {
  pool: Pool;
  cardHash: string | undefined;
  authorizationHeader: string | undefined;
  body:
    | {
        challenge?: string;
        signature?: string;
        transfer_window?: { card_hash?: unknown; opened_at?: unknown; expires_at?: unknown };
      }
    | undefined;
}): Promise<TransferWindowOutcome> {
  const { pool, cardHash, authorizationHeader, body } = params;
  if (!isSafeString(cardHash)) return fail(400, 'card_hash is required.');
  // The card-use check is a fresh passkey login on an active device.
  const session = await requireDeviceSession({ pool, authorizationHeader, cardHash, maxAgeMs: FRESH_SESSION_MS });
  if (!session.ok) return session;

  const tw = body?.transfer_window;
  if (!tw || tw.card_hash !== cardHash) return fail(400, 'transfer_window.card_hash must match the path.');
  const openedAt = parseTimestamp(tw.opened_at);
  const expiresAt = parseTimestamp(tw.expires_at);
  const now = Date.now();
  if (!withinSkew(openedAt, now)) return fail(400, 'transfer_window.opened_at is not close to the current time.');
  if (!Number.isFinite(expiresAt) || expiresAt <= now || expiresAt <= openedAt) {
    return fail(400, 'transfer_window.expires_at must be in the future and after opened_at.');
  }
  if (expiresAt - now > TRANSFER_WINDOW_MAX_MS || expiresAt - openedAt > TRANSFER_WINDOW_MAX_MS) {
    return fail(400, 'A transfer window lasts at most 15 minutes.');
  }

  const verified = await verifySignedAction({
    pool,
    cardHash,
    primaryPubkey: session.account.primary_pubkey,
    purpose: 'transfer-window',
    challenge: body?.challenge,
    signature: body?.signature,
    payload: tw,
  });
  if (!verified.ok) return verified;

  const row = await createTransferWindow(pool, session.account.id, new Date(expiresAt));
  await notifyHolderChannels(pool, session.account.id, 'transfer_window_opened', { until: row.expires_at.toISOString() });
  auditLog('info', 'transfer_window_opened', { card_hash: cardHash });
  return { ok: true, transfer_window_id: row.id, expires_at: row.expires_at.toISOString() };
}

// ----------------------------------------------------------- POST /transfer

export type TransferCreateOutcome = { ok: true; transfer_id: string; expires_at: string } | Fail<400 | 413 | 429>;

export async function handleTransferCreate(params: {
  pool: Pool;
  ip: string;
  body: { target_entry?: unknown } | undefined;
}): Promise<TransferCreateOutcome> {
  const { pool, ip, body } = params;
  const rate = await checkSlidingWindow(
    createKvStore(),
    kvKeys.transferCreateRate(hashIp(ip)),
    TRANSFER_CREATE_LIMIT,
    TRANSFER_CREATE_WINDOW_SECONDS
  );
  if (!rate.allowed) return fail(429, 'Too Many Requests', rate.retryAfterSeconds);

  const entry = body?.target_entry;
  if (entry === undefined || entry === null || (typeof entry !== 'string' && typeof entry !== 'object')) {
    return fail(400, 'target_entry is required.');
  }
  // Opaque to the service, but it is stored as jsonb: NUL and lone surrogates cannot be.
  if (!isStorableJson(entry)) return fail(400, 'target_entry holds characters that cannot be stored.');
  if (Buffer.byteLength(JSON.stringify(entry)) > MAX_TARGET_ENTRY_BYTES) {
    return fail(413, `target_entry exceeds ${MAX_TARGET_ENTRY_BYTES} bytes.`);
  }
  const row = await createTransferSession(pool, entry);
  return { ok: true, transfer_id: row.transfer_id, expires_at: row.expires_at.toISOString() };
}

// ------------------------------------------------- GET /transfer/{id}/target

export type TransferTargetOutcome =
  | { ok: true; target_entry: unknown; status: string; expires_at: string }
  | Fail<400 | 404 | 410>;

function terminalFor(row: TransferSessionRow): Fail<410> | null {
  if (row.status === 'cancelled') return fail(410, 'This transfer was cancelled.');
  if (row.status === 'expired' || (row.status === 'open' && row.expires_at.getTime() <= Date.now())) {
    return fail(410, 'This transfer has expired.');
  }
  return null;
}

export async function handleTransferTargetGet(params: {
  pool: Pool;
  transferId: string | undefined;
}): Promise<TransferTargetOutcome> {
  if (!isTransferId(params.transferId)) return fail(400, 'transfer_id is malformed.');
  const row = await findTransferSession(params.pool, params.transferId);
  if (!row) return fail(404, 'No such transfer.');
  const gone = terminalFor(row);
  if (gone) return gone;
  return { ok: true, target_entry: row.target_entry, status: row.status, expires_at: row.expires_at.toISOString() };
}

// ------------------------------------------------ POST /accounts/{c}/transfer

export type TransferAuthorizeOutcome =
  | { ok: true; releases_at: string; security_action_id?: string }
  | Fail<400 | 401 | 403 | 404 | 409 | 410>;

export async function handleTransferAuthorize(params: {
  pool: Pool;
  cardHash: string | undefined;
  authorizationHeader: string | undefined;
  body:
    | {
        challenge?: string;
        signature?: string;
        authorization?: Record<string, unknown>;
        /** Shown in notifications only. Not signed, not trusted for anything else. */
        target_description?: unknown;
      }
    | undefined;
}): Promise<TransferAuthorizeOutcome> {
  const { pool, cardHash, authorizationHeader, body } = params;
  if (!isSafeString(cardHash)) return fail(400, 'card_hash is required.');
  const session = await requireDeviceSession({ pool, authorizationHeader, cardHash, maxAgeMs: FRESH_SESSION_MS });
  if (!session.ok) return session;

  const auth = body?.authorization;
  if (!auth || typeof auth !== 'object' || Array.isArray(auth)) return fail(400, 'authorization is required.');
  // The signed struct is stored verbatim (jsonb): refuse what Postgres cannot hold.
  if (!isStorableJson(auth)) return fail(400, 'authorization holds characters that cannot be stored.');
  const transferId = auth['transfer_id'];
  const targetCredentialId = auth['target_webauthn_credential_id'];
  const windowId = auth['transfer_window_id'];
  if (
    auth['card_hash'] !== cardHash ||
    !isTransferId(transferId) ||
    !isStr(auth['target_kem_pk_hash']) ||
    !isStr(targetCredentialId) ||
    (windowId !== undefined && !isStr(windowId))
  ) {
    return fail(400, 'authorization is missing or has malformed fields.');
  }
  if (!withinSkew(parseTimestamp(auth['authorized_at']))) {
    return fail(400, 'authorization.authorized_at is not close to the current time.');
  }
  const description = cleanDescription(body?.target_description);
  if (description === null) return fail(400, 'target_description must be a string of at most 80 characters.');

  if (await holderHasPendingRecovery(pool, session.account.id)) {
    return fail(409, 'A recovery is pending for this account: cancel or approve it first.');
  }
  await expireTransferSessions(pool);
  const transfer = await findTransferSession(pool, transferId);
  if (!transfer) return fail(404, 'No such transfer.');
  const gone = terminalFor(transfer);
  if (gone) return gone;
  if (transfer.status !== 'open') return fail(409, 'This transfer was already authorized.');
  if (await findDeviceByCredentialId(pool, targetCredentialId)) {
    return fail(409, 'That credential is already registered as a device.');
  }

  const verified = await verifySignedAction({
    pool,
    cardHash,
    primaryPubkey: session.account.primary_pubkey,
    purpose: 'device-add',
    challenge: body?.challenge,
    signature: body?.signature,
    payload: auth,
  });
  if (!verified.ok) return verified;

  // Window consumption and authorization are one transaction: a lost race on
  // either leaves the window unconsumed.
  const client = await pool.connect();
  let authorized: TransferSessionRow | null = null;
  let actionId: string | null = null;
  try {
    await client.query('BEGIN');
    const immediate = windowId !== undefined && (await consumeTransferWindow(client, windowId as string, session.account.id, transferId));
    authorized = await authorizeTransferSession(client, transferId, {
      cardHash,
      authorization: auth,
      targetCredentialId,
      targetDescription: description || null,
      releasesAtSql: immediate ? 'now' : 'delayed',
      delayHours: SECURITY_ACTION_DELAY_HOURS,
      securityActionId: null,
    });
    if (!authorized) {
      await client.query('ROLLBACK');
    } else {
      if (!immediate) {
        const action = await createSecurityAction(client, { holderId: session.account.id, kind: 'device_add', ref: transferId });
        actionId = action.id;
        await setSecurityActionOnTransfer(client, transferId, action.id);
      }
      await client.query('COMMIT');
    }
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
  if (!authorized) return fail(409, 'This transfer is no longer open.');

  await notifyHolderChannels(pool, session.account.id, 'device_add_authorized', {
    ...(description ? { device_description: description } : {}),
    releases_at: authorized.releases_at!.toISOString(),
    ...(actionId ? { security_action_id: actionId } : {}),
  });
  auditLog('info', 'device_add_authorized', { card_hash: cardHash, immediate: actionId === null });
  return {
    ok: true,
    releases_at: authorized.releases_at!.toISOString(),
    ...(actionId ? { security_action_id: actionId } : {}),
  };
}

// ------------------------------------------------- PUT /transfer/{id}/payload

export type MailboxPutOutcome = { ok: true } | Fail<400 | 401 | 403 | 404 | 409 | 410 | 413>;

export async function handleTransferPayloadPut(params: {
  pool: Pool;
  transferId: string | undefined;
  authorizationHeader: string | undefined;
  body: { mailbox_blob?: unknown; mailbox_read_key?: unknown } | undefined;
}): Promise<MailboxPutOutcome> {
  const { pool, transferId, authorizationHeader, body } = params;
  if (!isTransferId(transferId)) return fail(400, 'transfer_id is malformed.');
  const transfer = await findTransferSession(pool, transferId);
  if (!transfer) return fail(404, 'No such transfer.');
  if (!transfer.card_hash) return fail(409, 'This transfer has not been authorized.');
  const session = await requireDeviceSession({ pool, authorizationHeader, cardHash: transfer.card_hash });
  if (!session.ok) return session;

  const gone = terminalFor(transfer);
  if (gone) return gone;
  if (transfer.status !== 'authorized') return fail(409, 'This transfer is not awaiting a payload.');

  const blob = body?.mailbox_blob;
  if (typeof blob !== 'string' || blob.length === 0 || !BASE64URL.test(blob) || blob.length % 4 === 1) {
    return fail(400, 'mailbox_blob must be base64url.');
  }
  if (Math.ceil((blob.length * 3) / 4) > MAX_MAILBOX_BLOB_BYTES) {
    return fail(413, `mailbox_blob exceeds ${MAX_MAILBOX_BLOB_BYTES} bytes.`);
  }
  // The verifier for every later read (HKDF of transfer_secret, never the secret itself).
  const readKey = body?.mailbox_read_key;
  if (typeof readKey !== 'string' || !BASE64URL.test(readKey) || Buffer.from(readKey, 'base64url').length !== MAILBOX_READ_KEY_BYTES) {
    return fail(400, `mailbox_read_key must be ${MAILBOX_READ_KEY_BYTES} bytes, base64url.`);
  }
  if (await putMailboxBlob(pool, transferId, blob, readKey)) return { ok: true };
  // Same blob and key again (a retried upload): fine. Anything else: refuse.
  const current = await findTransferSession(pool, transferId);
  if (current?.mailbox_blob === blob && current.mailbox_read_key === readKey) return { ok: true };
  return fail(current && terminalFor(current) ? 410 : 409, 'The mailbox already holds a payload.');
}

// ------------------------------------------------- GET /transfer/{id}/payload

export type MailboxGetOutcome = { ok: true; mailbox_blob: string } | Fail<400 | 401 | 404 | 410 | 425 | 429>;

/**
 * Every read carries a proof of knowing `transfer_secret` (`Authorization:
 * TransferRead ...`, `src/auth/mailbox-read-proof.ts`), checked against the
 * verifier key the source uploaded with the blob. A read never deletes the
 * blob: it stays until the target registers (`POST /accounts/{c}/devices`), or
 * the transfer expires or is cancelled. So someone who only knows
 * `transfer_id` can neither read the ciphertext nor burn the hand-off, and a
 * target whose response was lost reads it again.
 *
 * Failed proofs are counted per hashed client IP and per transfer; past
 * either limit a failed proof is answered 429 instead of 401. A valid proof is
 * never refused by these counters, so they cannot be used to deny the holder.
 */
export async function handleTransferPayloadGet(params: {
  pool: Pool;
  transferId: string | undefined;
  authorizationHeader?: string | undefined;
  ip?: string;
}): Promise<MailboxGetOutcome> {
  const { pool, transferId } = params;
  if (!isTransferId(transferId)) return fail(400, 'transfer_id is malformed.');
  await expireTransferSessions(pool);
  const row = await findTransferSession(pool, transferId);
  if (!row) return fail(404, 'No such transfer.');
  const gone = terminalFor(row);
  if (gone) return gone;
  if (row.status === 'completed') return fail(410, 'The device was registered: the mailbox was deleted.');
  if (row.status === 'open') return fail(425, 'Not authorized yet.', 5);
  // Nothing to protect yet (and no verifier to check against).
  if (!row.mailbox_blob || !row.mailbox_read_key) return fail(425, 'The source has not uploaded the payload yet.', 5);

  const proof = verifyMailboxReadProof({
    authorizationHeader: params.authorizationHeader,
    transferId,
    readKeyB64: row.mailbox_read_key,
  });
  if (!proof.ok) {
    const kv = createKvStore();
    const [perIp, perTransfer] = await Promise.all([
      checkSlidingWindow(kv, kvKeys.mailboxReadFailureIpRate(hashIp(params.ip ?? 'unknown')), MAILBOX_READ_FAILURES_PER_IP, MAILBOX_READ_FAILURE_WINDOW_SECONDS),
      checkSlidingWindow(kv, kvKeys.mailboxReadFailureTransferRate(transferId), MAILBOX_READ_FAILURES_PER_TRANSFER, MAILBOX_READ_FAILURE_WINDOW_SECONDS),
    ]);
    auditLog('warn', 'transfer_mailbox_read_proof_failed', { reason: proof.reason });
    if (!perIp.allowed || !perTransfer.allowed) {
      return fail(429, 'Too many failed mailbox read proofs.', Math.max(perIp.allowed ? 0 : perIp.retryAfterSeconds, perTransfer.allowed ? 0 : perTransfer.retryAfterSeconds));
    }
    if (proof.reason === 'stale') {
      // The proof's issued_at is the reader's clock: say what ours is, so a
      // reader whose clock is off can tell that apart from a wrong secret.
      return { ...fail(401, 'The mailbox read proof is too old or from the future.'), extra: { server_time: proof.now } };
    }
    return fail(401, 'A valid mailbox read proof is required.');
  }

  const wait = row.releases_at ? Math.ceil((row.releases_at.getTime() - Date.now()) / 1000) : 0;
  if (wait > 0) return fail(425, 'Too early: the add has not been released yet.', wait);
  const blob = await readMailbox(pool, transferId);
  if (!blob) return fail(410, 'The transfer was cancelled or has ended.');
  return { ok: true, mailbox_blob: blob };
}

// --------------------------------------------- POST /accounts/{c}/devices

export type DeviceRegisterOutcome =
  | { ok: true; device_id: string; session_token: string; expires_at: string }
  | Fail<400 | 401 | 403 | 404 | 409 | 410>;

export interface DeviceRegisterBody {
  challenge?: string;
  signature?: string;
  transfer_id?: unknown;
  /** Review 4 (part 1): instead of `transfer_id`, an early-approved recovery this device started. */
  recovery_id?: unknown;
  webauthn_credential_id?: unknown;
  webauthn_public_key?: unknown;
  device_wrapper?: unknown;
  description?: unknown;
}

/**
 * Two ways in, chosen by the body:
 *  - `transfer_id` (Process 4 step 11): the target of a released transfer
 *    registers with its wrapper.
 *  - `recovery_id` (review 4, part 1; Process 2d): the device that started a
 *    recovery approved early registers as an added device. See
 *    `handleRecoveryDeviceRegister`.
 */
export async function handleDeviceRegister(params: {
  pool: Pool;
  cardHash: string | undefined;
  body: DeviceRegisterBody | undefined;
}): Promise<DeviceRegisterOutcome> {
  const { pool, cardHash, body } = params;
  if (!isSafeString(cardHash)) return fail(400, 'card_hash is required.');
  if (body?.recovery_id !== undefined) {
    if (body.transfer_id !== undefined) return fail(400, 'Give transfer_id or recovery_id, not both.');
    return handleRecoveryDeviceRegister({ pool, cardHash, body });
  }
  const transferId = body?.transfer_id;
  const credentialId = body?.webauthn_credential_id;
  const publicKey = body?.webauthn_public_key;
  const wrapper = body?.device_wrapper;
  const description = cleanDescription(body?.description);
  if (!isTransferId(transferId) || !isBase64url(credentialId, 1024) || !isBase64url(publicKey, 4096) || !isBase64url(wrapper, 8192)) {
    return fail(400, 'transfer_id, webauthn_credential_id, webauthn_public_key and device_wrapper are required (base64url).');
  }
  if (description === null) return fail(400, 'description must be a string of at most 80 characters.');

  const account = await findAccountByCardHash(pool, cardHash);
  if (!account) return fail(404, 'No account found for this card_hash.');

  const transfer = await findTransferSession(pool, transferId);
  if (!transfer || transfer.card_hash !== cardHash) return fail(404, 'No such transfer for this account.');
  const gone = terminalFor(transfer);
  if (gone) return gone;
  if (transfer.status === 'completed') return fail(409, 'This transfer already registered a device.');
  if (transfer.status !== 'released') return fail(409, 'The add has not been released yet.');
  if (transfer.target_webauthn_credential_id !== credentialId) {
    return fail(403, 'The credential does not match the one the source authorized.');
  }

  const verified = await verifySignedAction({
    pool,
    cardHash,
    primaryPubkey: account.primary_pubkey,
    purpose: 'device-register',
    challenge: body?.challenge,
    signature: body?.signature,
    payload: {
      card_hash: cardHash,
      transfer_id: transferId,
      webauthn_credential_id: credentialId,
      webauthn_public_key: publicKey,
      device_wrapper: wrapper,
      description: body?.description ?? '',
    },
  });
  if (!verified.ok) return verified;

  const client = await pool.connect();
  let deviceId: string;
  try {
    await client.query('BEGIN');
    if (!(await completeTransferSession(client, transferId))) {
      await client.query('ROLLBACK');
      return fail(409, 'This transfer already registered a device.');
    }
    const device = await insertDevice(client, {
      holderId: account.id,
      credentialId,
      publicKey,
      deviceWrapper: wrapper,
      description: description || transfer.target_description || '',
      addedViaTransferId: transferId,
    });
    deviceId = device.id;
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    if (err instanceof Error && 'code' in err && err.code === '23505') {
      return fail(409, 'That credential is already registered as a device.');
    }
    throw err;
  } finally {
    client.release();
  }

  const { token, payload } = issueSessionToken(cardHash, loadConfig().SESSION_TOKEN_SECRET, deviceId);
  await notifyHolderChannels(pool, account.id, 'device_added', {
    ...(description || transfer.target_description ? { device_description: description || transfer.target_description! } : {}),
    until: new Date(Date.now() + REVERSAL_WINDOW_DAYS * 24 * 3600 * 1000).toISOString(),
  });
  auditLog('info', 'device_added', { card_hash: cardHash });
  return { ok: true, device_id: deviceId, session_token: token, expires_at: new Date(payload.expires_at).toISOString() };
}


/**
 * Review 4, part 1 (spec-change-1.10-review4.md, approved by David as
 * drafted, 2026-12-14): spending a recovery approved early (Process 2d).
 *
 * Approval needs the primary card key and an open transfer window, the same
 * as an immediate device add, so it grants exactly that: the recovering
 * device is added. `service_secret` is not rotated, no other device is
 * removed, no pending security action is cancelled and no session is voided.
 * Only a recovery whose 72 hours ran without approval can authorize that
 * rotation (`PUT /accounts/{card_hash}/keyring`, which refuses this one).
 *
 * Body `{ recovery_id, webauthn_credential_id, webauthn_public_key,
 * description?, challenge, signature }`, a signed action of purpose
 * `recovery-device-register` over `{ card_hash, recovery_id,
 * webauthn_credential_id, webauthn_public_key, description }`. The credential
 * and key must be the ones the recovery recorded at initiation (H1). The
 * device is added active with no wrapper yet: it has no `service_secret` to
 * make one. It answers with a session for that device, with which it fetches
 * `service_secret` (`GET /accounts/{card_hash}/service-secret`) and installs
 * its own wrapper (`PUT /accounts/{card_hash}/keyring`,
 * `rotate_service_secret: false`, the current keyring unchanged). The
 * recovery is spent (once) in the same transaction as the insert, and every
 * channel is told, as for any device add, with the 7-day reversal.
 */
async function handleRecoveryDeviceRegister(params: {
  pool: Pool;
  cardHash: string;
  body: DeviceRegisterBody;
}): Promise<DeviceRegisterOutcome> {
  const { pool, cardHash, body } = params;
  const recoveryId = body.recovery_id;
  const credentialId = body.webauthn_credential_id;
  const publicKey = body.webauthn_public_key;
  const description = cleanDescription(body.description);
  if (typeof recoveryId !== 'string' || !UUID_RE.test(recoveryId) || !isBase64url(credentialId, 1024) || !isBase64url(publicKey, 4096)) {
    return fail(400, 'recovery_id, webauthn_credential_id and webauthn_public_key are required.');
  }
  if (body.device_wrapper !== undefined) {
    return fail(400, 'A device added by a recovery installs its wrapper afterwards, from its own session (PUT keyring, rotate_service_secret: false).');
  }
  if (description === null) return fail(400, 'description must be a string of at most 80 characters.');

  const account = await findAccountByCardHash(pool, cardHash);
  if (!account) return fail(404, 'No account found for this card_hash.');
  const recovery = await findRecoveryWindowById(pool, recoveryId);
  const backup = recovery ? await findBackupRegistrationById(pool, recovery.backup_reg_id) : null;
  if (!recovery || !backup || backup.holder_id !== account.id) return fail(404, 'No recovery window found.');
  if (recovery.status === 'cancelled') return fail(410, 'Recovery was cancelled.');
  if (!recovery.approved_at) {
    return fail(403, 'This recovery was not approved early; once its 72 hours pass it completes with the service_secret rotation (PUT keyring).');
  }
  if (recovery.rotation_used_at) return fail(409, 'This recovery was already used.');
  if (recovery.recovering_credential_id !== credentialId || recovery.recovering_public_key !== publicKey) {
    return fail(403, 'This recovery was started by another device: only the device that started it can complete it.');
  }

  const verified = await verifySignedAction({
    pool,
    cardHash,
    primaryPubkey: account.primary_pubkey,
    purpose: 'recovery-device-register',
    challenge: body.challenge,
    signature: body.signature,
    payload: {
      card_hash: cardHash,
      recovery_id: recoveryId,
      webauthn_credential_id: credentialId,
      webauthn_public_key: publicKey,
      description: body.description ?? '',
    },
  });
  if (!verified.ok) return verified;

  const client = await pool.connect();
  let deviceId: string;
  try {
    await client.query('BEGIN');
    if (!(await consumeRecoveryForDeviceAdd(client, recoveryId, account.id, { credentialId, publicKey }))) {
      await client.query('ROLLBACK');
      return fail(409, 'This recovery was already used, or can no longer add a device.');
    }
    const device = await insertDevice(client, {
      holderId: account.id,
      credentialId,
      publicKey,
      deviceWrapper: null,
      description: description || 'Recovered device',
      addedViaTransferId: null,
      addedViaRecoveryId: recoveryId,
    });
    deviceId = device.id;
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    if (err instanceof Error && 'code' in err && err.code === '23505') {
      return fail(409, 'That credential is already registered as a device.');
    }
    throw err;
  } finally {
    client.release();
  }

  const { token, payload } = issueSessionToken(cardHash, loadConfig().SESSION_TOKEN_SECRET, deviceId);
  await notifyHolderChannels(pool, account.id, 'device_added', {
    device_description: description || 'Recovered device',
    until: new Date(Date.now() + REVERSAL_WINDOW_DAYS * 24 * 3600 * 1000).toISOString(),
  });
  auditLog('info', 'device_added_by_recovery', { card_hash: cardHash, recovery_id: recoveryId });
  return { ok: true, device_id: deviceId, session_token: token, expires_at: new Date(payload.expires_at).toISOString() };
}
