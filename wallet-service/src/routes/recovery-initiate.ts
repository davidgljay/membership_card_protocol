/**
 * POST /accounts/{card_hash}/recovery (wallet.md §7.4; Processes 2a/2b).
 * Framework-agnostic: the plaintext route and the OHTTP router call it.
 *
 * No session (the holder may have lost every device). The body names the
 * backup registration and the recovering device's WebAuthn credential:
 * `{ backup_id, webauthn_credential_id, webauthn_public_key }`.
 *
 * H1 (review 2, approved 2026-12-13): the credential is recorded on the
 * window, and the `service_secret` rotation that spends the recovery must keep
 * exactly that device (`PUT /accounts/{card_hash}/keyring`, wallet.md §7.3),
 * or it is refused with 403. A thief who holds the primary card key and learns
 * a released `recovery_id` (it is the cancellation code in every
 * notification) can no longer spend it on his own device.
 *
 * One window per backup at a time. A repeat from the SAME device (the same
 * credential AND the same public key) while the window is active answers 200
 * with that window (a client retrying after a lost response); from another
 * device, 409 with the window's id. A request naming the recorded credential
 * with another key is another device: it gets the 409, never the window.
 */

import type { Pool } from 'pg';
import { findAccountByCardHash } from '../../server/db/accounts.js';
import { findBackupRegistrationById } from '../../server/db/backups.js';
import { findActiveRecoveryWindow, createRecoveryWindow } from '../../server/db/recovery.js';
import { findDeviceByCredentialId } from '../../server/db/devices.js';
import { fanOutRecoveryNotifications } from '../../server/utils/notification-fanout.js';
import { createKvStore } from '../../server/utils/kv-store.js';
import { checkSlidingWindow } from '../../server/utils/rate-limit.js';
import { auditLog } from '../../server/utils/audit-log.js';
import { kvKeys } from '../kv.js';
import { fail, isBase64url, isSafeString, UUID_RE, type Fail } from './outcome.js';

export const RECOVERY_RATE_LIMIT = 3;
export const RECOVERY_RATE_WINDOW_SECONDS = 24 * 60 * 60;

export interface InitiateRecoveryBody {
  backup_id?: unknown;
  webauthn_credential_id?: unknown;
  webauthn_public_key?: unknown;
}

export type RecoveryInitiateOutcome =
  | { ok: true; recovery_id: string; expires_at: string; notified_channels?: string[] }
  /** A 409 carries the pending window as `extra: { recovery_id, expires_at }`. */
  | Fail<400 | 404 | 409 | 429>;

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

  const rate = await checkSlidingWindow(createKvStore(), kvKeys.recoveryInitiationRate(cardHash), RECOVERY_RATE_LIMIT, RECOVERY_RATE_WINDOW_SECONDS);
  if (!rate.allowed) return fail(429, 'Too Many Requests', rate.retryAfterSeconds);

  const account = await findAccountByCardHash(pool, cardHash);
  if (!account) return fail(404, 'No account found for this card_hash.');
  const backup = UUID_RE.test(backupId) ? await findBackupRegistrationById(pool, backupId) : null;
  if (!backup || backup.holder_id !== account.id) return fail(404, 'No backup registration found.');

  // A credential the rotation could never keep is refused now, not 72 hours later.
  const known = await findDeviceByCredentialId(pool, credentialId);
  if (known && (known.holder_id !== account.id || known.status === 'removed' || known.webauthn_public_key !== publicKey)) {
    return fail(409, 'That credential cannot be the recovering device: it belongs to another account, was removed, or has another key.');
  }

  const active = await findActiveRecoveryWindow(pool, backup.id);
  if (active) {
    if (active.recovering_credential_id === credentialId && active.recovering_public_key === publicKey) {
      return { ok: true, recovery_id: active.id, expires_at: active.expires_at.toISOString() };
    }
    return {
      ...fail(409, 'A recovery of this backup is already pending.'),
      extra: { recovery_id: active.id, expires_at: active.expires_at.toISOString() },
    };
  }

  const recovery = await createRecoveryWindow(pool, backup.id, { credentialId, publicKey });
  const notifiedChannels = await fanOutRecoveryNotifications(pool, recovery, backup, 'recovery_initiated');
  auditLog('info', 'recovery_initiated', { card_hash: cardHash, recovery_id: recovery.id });
  return {
    ok: true,
    recovery_id: recovery.id,
    expires_at: recovery.expires_at.toISOString(),
    notified_channels: notifiedChannels,
  };
}
