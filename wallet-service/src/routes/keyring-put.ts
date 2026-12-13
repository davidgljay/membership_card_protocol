/**
 * Request-orchestration logic for PUT /accounts/{card_hash}/keyring
 * (wallet.md §7.3; wallet_backup_and_recovery.md Processes 1, 3 and the v0.4
 * migration). Framework-agnostic: the plaintext route
 * (server/routes/accounts/[card_hash]/keyring.put.ts) and the OHTTP gateway
 * (src/ohttp-router.ts) call this same function.
 *
 * Authorization (step 1.10 security change, approved 2026-12-13):
 *  - The WHOLE request body is a signed action, purpose `keyring-update`
 *    (`signed-action.ts`): the primary card key signs
 *    canonicalize({ purpose, challenge, payload }) with payload = the body
 *    minus `challenge` and `signature`. No field can be added, dropped or
 *    swapped after signing.
 *  - `rotate_service_secret: true` (the default) needs `recovery_id`: a
 *    recovery of THIS account that was released, or approved early (Process
 *    2d). Each recovery authorizes one rotation. A rotation therefore never
 *    happens on the primary card key alone, so a thief holding one unlocked
 *    device cannot use it to drop every other device.
 *  - `rotate_service_secret: false` with a `device` object is accepted only
 *    from that device's own session (Authorization: Bearer, bound to the same
 *    credential): no device can overwrite another device's wrapper.
 *  - A removed device is never revived: a rotation naming a removed
 *    credential is refused.
 *  - Every rotation notifies every channel.
 *  - The body names the keyring it replaces (`expected_keyring_id`, covered
 *    by the signature). It is compared with the account's current
 *    `keyring_id` inside the update's transaction, under a row lock on the
 *    account: a stale update (a resumed flow, a cache behind another device,
 *    the loser of two concurrent PUTs) is refused with 409 `stale_keyring`
 *    and changes nothing.
 *
 * A rotation that registers a `device` also returns a session token for that
 * device (the rotation voided every earlier session), which the client uses
 * for the finalizing `rotate_service_secret: false` PUT.
 */

import type { Pool } from 'pg';
import { findAccountByCardHash, updateServiceSecretAndKeyring, updateKeyringOnly } from '../../server/db/accounts.js';
import { insertKeyringBlob } from '../../server/db/keyrings.js';
import { consumeRecoveryForRotation } from '../../server/db/recovery.js';
import { verifySignedAction, signedBodyPayload } from '../auth/signed-action.js';
import { requireDeviceSession } from '../auth/device-session.js';
import { invalidateSessionsForCard, issueSessionToken } from '../auth/session-token.js';
import { keccak256OfBase64Url } from '../crypto.js';
import { loadConfig } from '../config.js';
import { getSecretsService } from '../../server/utils/secrets.js';
import { createKvStore } from '../../server/utils/kv-store.js';
import { replicateKeyringBlob, replicateKeyringDelete } from '../../server/utils/federation-self.js';
import { notifyHolderChannels } from '../../server/utils/security-notifications.js';
import { auditLog } from '../../server/utils/audit-log.js';
import {
  findDeviceByCredentialId,
  insertDevice,
  setDeviceWrapper,
  clearAllWrappers,
  removeAllDevicesExcept,
  type HolderDeviceRow,
} from '../../server/db/devices.js';
import { cancelPendingDeviceAdds } from '../../server/db/security-actions.js';
import { isBase64url, cleanDescription, isSafeString, UUID_RE } from './outcome.js';

interface ValidDevice {
  credentialId: string;
  publicKey: string | null;
  deviceWrapper: string;
  description: string;
}

function validateDevice(
  d: KeyringDeviceBody
): { ok: true; device: ValidDevice } | { ok: false; statusCode: 400; statusMessage: string } {
  const bad = (statusMessage: string) => ({ ok: false as const, statusCode: 400 as const, statusMessage });
  if (!d || typeof d !== 'object') return bad('device must be an object.');
  if (!isBase64url(d.webauthn_credential_id, 1024)) return bad('device.webauthn_credential_id must be base64url.');
  if (!isBase64url(d.device_wrapper, 8192)) return bad('device.device_wrapper must be base64url.');
  if (d.webauthn_public_key !== undefined && !isBase64url(d.webauthn_public_key, 4096)) {
    return bad('device.webauthn_public_key must be base64url.');
  }
  const description = cleanDescription(d.description);
  if (description === null) return bad('device.description is too long.');
  return {
    ok: true,
    device: {
      credentialId: d.webauthn_credential_id,
      publicKey: d.webauthn_public_key ?? null,
      deviceWrapper: d.device_wrapper,
      description,
    },
  };
}

/**
 * The calling device's own wrapper (v0.5 §Keyring Key and Device Wrappers). The
 * wrapper is opaque ciphertext. `webauthn_public_key` is needed only when the
 * credential is not yet registered (recovery re-registration, Process 3).
 */
export interface KeyringDeviceBody {
  webauthn_credential_id?: unknown;
  webauthn_public_key?: unknown;
  device_wrapper?: unknown;
  description?: unknown;
}

export interface KeyringUpdateBody {
  challenge?: string;
  signature?: string;
  new_encrypted_keyring_blob?: string;
  rotate_service_secret?: boolean;
  /** Required with `rotate_service_secret: true`: a released or approved recovery of this account, unused. */
  recovery_id?: string;
  /** Required: the account's current `keyring_id`, the keyring this update replaces. */
  expected_keyring_id?: string;
  device?: KeyringDeviceBody;
}

const SERVICE_SECRET_BYTES = 32;
/** A Buffer over the same memory (no copy), so zeroing `bytes` zeroes it too. */
const bufferView = (bytes: Uint8Array): Buffer => Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
/** Prefix of the 409 message for a stale `expected_keyring_id` (clients match on it). */
export const STALE_KEYRING = 'stale_keyring';
const staleKeyring = () => ({
  ok: false as const,
  statusCode: 409 as const,
  statusMessage: `${STALE_KEYRING}: expected_keyring_id is not the current keyring_id; another update replaced it.`,
});

/** Locks the account row for the rest of the transaction and returns its current keyring_id. */
async function lockCurrentKeyringId(client: Pick<Pool, 'query'>, holderId: string): Promise<string | null> {
  const { rows } = await client.query<{ keyring_id: string }>('SELECT keyring_id FROM holder_accounts WHERE id = $1 FOR UPDATE', [holderId]);
  return rows[0]?.keyring_id ?? null;
}

export type KeyringUpdateOutcome =
  | {
      ok: true;
      service_secret: string;
      keyring_id: string;
      /** A rotation that registered `device`: a session for that device (every earlier session was voided). */
      session_token?: string;
      expires_at?: string;
    }
  | { ok: false; statusCode: 400 | 401 | 403 | 404 | 409; statusMessage: string };

export async function handleKeyringUpdate(params: {
  pool: Pool;
  cardHash: string | undefined;
  /** `Bearer <session>`: required (and must be that device's own) when `rotate_service_secret` is false and a `device` is given. */
  authorizationHeader?: string | undefined;
  body: KeyringUpdateBody | undefined;
}): Promise<KeyringUpdateOutcome> {
  const { pool, cardHash, authorizationHeader, body } = params;
  if (!isSafeString(cardHash)) {
    return { ok: false, statusCode: 400, statusMessage: 'card_hash is required.' };
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { ok: false, statusCode: 400, statusMessage: 'A JSON body is required.' };
  }

  const {
    challenge,
    signature,
    new_encrypted_keyring_blob: newEncryptedKeyringBlob,
    recovery_id: recoveryId,
    expected_keyring_id: expectedKeyringId,
  } = body;
  if (!isSafeString(challenge, 512) || !isSafeString(signature, 8192) || !isBase64url(newEncryptedKeyringBlob, 1 << 20)) {
    return {
      ok: false,
      statusCode: 400,
      statusMessage: 'challenge, signature, and new_encrypted_keyring_blob are all required.',
    };
  }
  if (!isSafeString(expectedKeyringId, 128)) {
    return {
      ok: false,
      statusCode: 400,
      statusMessage: 'expected_keyring_id is required: the current keyring_id this update replaces.',
    };
  }
  if (body.rotate_service_secret !== undefined && typeof body.rotate_service_secret !== 'boolean') {
    return { ok: false, statusCode: 400, statusMessage: 'rotate_service_secret must be a boolean.' };
  }
  const rotateServiceSecret = body.rotate_service_secret ?? true;
  if (rotateServiceSecret && (typeof recoveryId !== 'string' || !UUID_RE.test(recoveryId))) {
    return {
      ok: false,
      statusCode: 400,
      statusMessage: 'A service_secret rotation needs recovery_id: a released or approved recovery of this account.',
    };
  }
  if (!rotateServiceSecret && recoveryId !== undefined) {
    return { ok: false, statusCode: 400, statusMessage: 'recovery_id is only accepted with rotate_service_secret: true.' };
  }

  let devicePlan: ValidDevice | null = null;
  if (body.device !== undefined) {
    const checked = validateDevice(body.device);
    if (!checked.ok) return checked;
    devicePlan = checked.device;
  }

  const account = await findAccountByCardHash(pool, cardHash);
  if (!account) {
    return { ok: false, statusCode: 404, statusMessage: 'No account found for this card_hash.' };
  }

  // A device installs its own wrapper only, from its own session.
  let sessionDevice: HolderDeviceRow | null = null;
  if (!rotateServiceSecret && devicePlan) {
    const session = await requireDeviceSession({ pool, authorizationHeader, cardHash });
    if (!session.ok) return session;
    if (session.device.webauthn_credential_id !== devicePlan.credentialId) {
      return { ok: false, statusCode: 403, statusMessage: "A device's wrapper can only be installed from that device's own session." };
    }
    sessionDevice = session.device;
  }

  const verified = await verifySignedAction({
    pool,
    cardHash,
    primaryPubkey: account.primary_pubkey,
    purpose: 'keyring-update',
    challenge,
    signature,
    payload: signedBodyPayload(body),
  });
  if (!verified.ok) return verified;

  // Staleness first: a body written against an older keyring is refused as
  // stale before anything about its device is looked at, so a client resuming
  // an update that another device's later change overtook (for instance a
  // recovery that also removed this device) learns it is stale, not merely
  // that its device is gone. Checked again under the row lock below.
  if (account.keyring_id !== expectedKeyringId) return staleKeyring();

  // Resolve the device before writing, so a refusal leaves the keyring untouched.
  let deviceTarget: HolderDeviceRow | null = null;
  if (devicePlan) {
    const existing = sessionDevice ?? (await findDeviceByCredentialId(pool, devicePlan.credentialId));
    if (existing && existing.holder_id !== account.id) {
      return { ok: false, statusCode: 409, statusMessage: 'That credential belongs to another account.' };
    }
    if (rotateServiceSecret) {
      if (existing?.status === 'removed') {
        return { ok: false, statusCode: 409, statusMessage: 'That device was removed; a removed device is never revived.' };
      }
      if (!existing && !devicePlan.publicKey) {
        return { ok: false, statusCode: 400, statusMessage: 'device.webauthn_public_key is required to register a new device.' };
      }
    }
    deviceTarget = existing;
  }

  const newKeyringId = keccak256OfBase64Url(newEncryptedKeyringBlob);
  const previousKeyringId = expectedKeyringId;
  const secretsService = getSecretsService();

  let responseServiceSecretPlain: Uint8Array | undefined;
  let keptDeviceId: string | null = null;
  try {
    if (rotateServiceSecret) {
      const serviceSecretPlain = crypto.getRandomValues(new Uint8Array(SERVICE_SECRET_BYTES));
      responseServiceSecretPlain = serviceSecretPlain;
      let ciphertext: string, dekEnc: string;
      try {
        // A view, not a copy: the one buffer is zeroed in the finally below.
        ({ ciphertext, dekEnc } = await secretsService.encryptSecret(bufferView(serviceSecretPlain)));
      } catch (err) {
        auditLog('error', 'secrets_backend_failure', { operation: 'encryptSecret', card_hash: cardHash, error: String(err) });
        throw err;
      }

      // The recovery is spent in the same transaction as the rotation: a
      // rotation that fails leaves it unspent, and two concurrent rotations
      // naming it cannot both happen.
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        if ((await lockCurrentKeyringId(client, account.id)) !== expectedKeyringId) {
          await client.query('ROLLBACK');
          return staleKeyring();
        }
        const recovery = await consumeRecoveryForRotation(client, recoveryId!, account.id);
        if (!recovery) {
          await client.query('ROLLBACK');
          return {
            ok: false,
            statusCode: 403,
            statusMessage: 'recovery_id does not name a released or approved recovery of this account that has not been used.',
          };
        }
        await insertKeyringBlob(client, newKeyringId, cardHash, newEncryptedKeyringBlob);
        await updateServiceSecretAndKeyring(client, cardHash, {
          keyringId: newKeyringId,
          serviceSecretEnc: ciphertext,
          serviceSecretDekEnc: dekEnc,
        });
        // A rotation voids every old wrapper (they were made under the old
        // service_secret) and every pending add's hand-off. With a `device` the
        // account is left with exactly that device (Process 3 step 10); without
        // one, the wrappers are cleared and the credentials kept so a device can
        // install a fresh wrapper.
        await cancelPendingDeviceAdds(client, account.id, cardHash);
        if (devicePlan) {
          const keep =
            deviceTarget ??
            (await insertDevice(client, {
              holderId: account.id,
              credentialId: devicePlan.credentialId,
              publicKey: devicePlan.publicKey!,
              deviceWrapper: null,
              description: devicePlan.description,
              addedViaTransferId: null,
            }));
          await removeAllDevicesExcept(client, account.id, keep.id);
          const kept = await client.query(
            `UPDATE holder_devices SET status = 'active', suspended_until = NULL, suspended_by_device_id = NULL, device_wrapper = $2
             WHERE id = $1 AND status <> 'removed'`,
            [keep.id, devicePlan.deviceWrapper]
          );
          if ((kept.rowCount ?? 0) !== 1) {
            await client.query('ROLLBACK');
            return { ok: false, statusCode: 409, statusMessage: 'That device was removed; a removed device is never revived.' };
          }
          // The kept device's own removal (if it was suspended) and every other
          // device's pending removal are moot now.
          await client.query(
            `UPDATE pending_security_actions SET status = 'cancelled', cancelled_by = 'service_secret_rotation', cancelled_at = now()
             WHERE holder_id = $1 AND kind = 'device_removal_final' AND status = 'pending'`,
            [account.id]
          );
          keptDeviceId = keep.id;
        } else {
          await clearAllWrappers(client, account.id);
        }
        await client.query('COMMIT');
      } catch (err) {
        await client.query('ROLLBACK').catch(() => {});
        throw err;
      } finally {
        client.release();
      }
      auditLog('info', 'service_secret_created', { card_hash: cardHash });
    } else {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        if ((await lockCurrentKeyringId(client, account.id)) !== expectedKeyringId) {
          await client.query('ROLLBACK');
          return staleKeyring();
        }
        await insertKeyringBlob(client, newKeyringId, cardHash, newEncryptedKeyringBlob);
        await updateKeyringOnly(client, cardHash, newKeyringId);
        if (devicePlan && deviceTarget) await setDeviceWrapper(client, deviceTarget.id, devicePlan.deviceWrapper);
        await client.query('COMMIT');
      } catch (err) {
        await client.query('ROLLBACK').catch(() => {});
        throw err;
      } finally {
        client.release();
      }
      let plaintext: Buffer;
      try {
        plaintext = await secretsService.decryptSecret(account.service_secret_enc, account.service_secret_dek_enc);
      } catch (err) {
        auditLog('error', 'secrets_backend_failure', { operation: 'decryptSecret', card_hash: cardHash, error: String(err) });
        throw err;
      }
      responseServiceSecretPlain = new Uint8Array(plaintext);
      plaintext.fill(0);
    }

    // Replicate the new blob and instruct peers to delete superseded versions
    // (Step 4.1a). Best-effort; does not block or fail rotation.
    //
    // H3 (resumability): a rotation (`rotate_service_secret: true`, the
    // provisional PUT of a recovery re-registration) does NOT delete the keyring
    // it replaced. It records it, and the finalizing PUT (`false`) deletes it
    // together with the provisional one. A client that stops between the two
    // PUTs can then still start over from its released backup, whose
    // decryption_key opens only that older keyring. A second rotation before
    // finalization (a recovery resumed under a new recovery_id) deletes the
    // previous provisional blob at once: only the first, pre-rotation keyring
    // is kept back.
    const toDelete = await planKeyringDeletes(pool, cardHash, {
      rotate: rotateServiceSecret,
      previousKeyringId,
      newKeyringId,
    });
    await Promise.all([
      replicateKeyringBlob(newKeyringId, cardHash, newEncryptedKeyringBlob),
      ...toDelete.map((id) => replicateKeyringDelete(id)),
    ]);

    // Only invalidate outstanding sessions on a genuine secret rotation
    // (recovery re-registration) — not on a `rotate_service_secret: false`
    // finalize call, which by construction happens moments after the very
    // call (`POST /accounts`, or recovery's provisional `PUT`) that issued
    // the session/secret this call is finalizing.
    let session: { session_token: string; expires_at: string } | null = null;
    if (rotateServiceSecret) {
      const kv = createKvStore();
      await invalidateSessionsForCard(cardHash, kv);
      if (keptDeviceId) {
        // Issued after the cutoff above, so it survives it.
        const issued = issueSessionToken(cardHash, loadConfig().SESSION_TOKEN_SECRET, keptDeviceId);
        session = { session_token: issued.token, expires_at: new Date(issued.payload.expires_at).toISOString() };
      }
      await notifyHolderChannels(pool, account.id, 'service_secret_rotated', {
        ...(devicePlan ? { device_description: devicePlan.description } : {}),
      });
    }

    auditLog('info', 'keyring_rotated', { card_hash: cardHash });

    return {
      ok: true,
      service_secret: bufferView(responseServiceSecretPlain).toString('base64url'),
      keyring_id: newKeyringId,
      ...(session ?? {}),
    };
  } finally {
    responseServiceSecretPlain?.fill(0);
  }
}

/**
 * Which superseded keyrings peers are told to delete after this PUT (see the
 * H3 note in `handleKeyringUpdate`), updating `holder_accounts.superseded_keyring_id`.
 */
export async function planKeyringDeletes(
  pool: Pool,
  cardHash: string,
  p: { rotate: boolean; previousKeyringId: string | null; newKeyringId: string }
): Promise<string[]> {
  const { rows } = await pool.query<{ held: string | null }>(
    'SELECT superseded_keyring_id AS held FROM holder_accounts WHERE card_hash = $1',
    [cardHash]
  );
  const held = rows[0]?.held ?? null;
  const out = new Set<string>();
  if (p.rotate) {
    if (held === null) {
      if (p.previousKeyringId && p.previousKeyringId !== p.newKeyringId) {
        await pool.query('UPDATE holder_accounts SET superseded_keyring_id = $2 WHERE card_hash = $1', [cardHash, p.previousKeyringId]);
      }
    } else if (p.previousKeyringId && p.previousKeyringId !== held) {
      out.add(p.previousKeyringId); // an earlier provisional blob of the same, unfinished rotation
    }
  } else {
    if (p.previousKeyringId) out.add(p.previousKeyringId);
    if (held) {
      out.add(held);
      await pool.query('UPDATE holder_accounts SET superseded_keyring_id = NULL WHERE card_hash = $1', [cardHash]);
    }
  }
  out.delete(p.newKeyringId);
  return [...out];
}
