/**
 * Request-orchestration logic for PUT /accounts/{card_hash}/keyring
 * (implementation-plan.md §Step 2.4). See that route file
 * (server/routes/accounts/[card_hash]/keyring.put.ts) for the full
 * `rotate_service_secret` design rationale — this module is a factored-out
 * copy of the same logic, callable identically from the plaintext route and
 * the OHTTP gateway (server/routes/ohttp/gateway.post.ts), same convention
 * as accounts-challenge.ts / accounts-create.ts. Reachable through the
 * gateway for the same reason keyring-challenge.ts is: it's the call
 * `setupWallet`/`recoverWallet` make immediately after account creation,
 * over the same oblivious transport.
 */

import type { Pool } from 'pg';
import { findAccountByCardHash, updateServiceSecretAndKeyring, updateKeyringOnly } from '../../server/db/accounts.js';
import { insertKeyringBlob } from '../../server/db/keyrings.js';
import { consumeChallenge } from '../../server/db/challenges.js';
import { verifyPrimaryCardSignature } from '../auth/primary-card-signature.js';
import { invalidateSessionsForCard } from '../auth/session-token.js';
import { keccak256OfBase64Url } from '../crypto.js';
import { getSecretsService } from '../../server/utils/secrets.js';
import { createKvStore } from '../../server/utils/kv-store.js';
import { replicateKeyringBlob, replicateKeyringDelete } from '../../server/utils/federation-self.js';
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
import { isBase64url, cleanDescription } from './outcome.js';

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
  device?: KeyringDeviceBody;
}

const SERVICE_SECRET_BYTES = 32;

export type KeyringUpdateOutcome =
  | { ok: true; service_secret: string; keyring_id: string }
  | { ok: false; statusCode: 400 | 401 | 404 | 409; statusMessage: string };

export async function handleKeyringUpdate(params: {
  pool: Pool;
  cardHash: string | undefined;
  body: KeyringUpdateBody | undefined;
}): Promise<KeyringUpdateOutcome> {
  const { pool, cardHash, body } = params;
  if (!cardHash) {
    return { ok: false, statusCode: 400, statusMessage: 'card_hash is required.' };
  }

  const {
    challenge,
    signature,
    new_encrypted_keyring_blob: newEncryptedKeyringBlob,
    rotate_service_secret: rotateServiceSecret = true,
  } = body ?? {};
  if (!challenge || !signature || !newEncryptedKeyringBlob) {
    return {
      ok: false,
      statusCode: 400,
      statusMessage: 'challenge, signature, and new_encrypted_keyring_blob are all required.',
    };
  }

  let devicePlan: ValidDevice | null = null;
  if (body?.device !== undefined) {
    const checked = validateDevice(body.device);
    if (!checked.ok) return checked;
    devicePlan = checked.device;
  }

  const account = await findAccountByCardHash(pool, cardHash);
  if (!account) {
    return { ok: false, statusCode: 404, statusMessage: 'No account found for this card_hash.' };
  }

  const consumed = await consumeChallenge(pool, 'keyring_rotation', cardHash, challenge);
  if (!consumed) {
    return { ok: false, statusCode: 401, statusMessage: 'Invalid or expired challenge.' };
  }

  const challengeBytes = new Uint8Array(Buffer.from(challenge, 'base64url'));
  const validSignature = verifyPrimaryCardSignature(challengeBytes, signature, account.primary_pubkey);
  if (!validSignature) {
    return { ok: false, statusCode: 401, statusMessage: 'Invalid primary card key signature.' };
  }

  // Resolve the device first, so a refusal leaves the keyring untouched.
  let deviceTarget: HolderDeviceRow | null = null;
  if (devicePlan) {
    const existing = await findDeviceByCredentialId(pool, devicePlan.credentialId);
    if (existing && existing.holder_id !== account.id) {
      return { ok: false, statusCode: 409, statusMessage: 'That credential belongs to another account.' };
    }
    if (!rotateServiceSecret) {
      // Install a wrapper for an already registered, active device (bootstrap step 2; v0.4 migration).
      if (!existing || existing.status !== 'active') {
        return { ok: false, statusCode: 404, statusMessage: 'No active device with that credential on this account.' };
      }
    } else if (!existing && !devicePlan.publicKey) {
      return { ok: false, statusCode: 400, statusMessage: 'device.webauthn_public_key is required to register a new device.' };
    }
    deviceTarget = existing;
  }

  const newKeyringId = keccak256OfBase64Url(newEncryptedKeyringBlob);
  const previousKeyringId = account.keyring_id;
  const secretsService = getSecretsService();

  let responseServiceSecretPlain: Uint8Array;

  if (rotateServiceSecret) {
    const serviceSecretPlain = crypto.getRandomValues(new Uint8Array(SERVICE_SECRET_BYTES));
    let ciphertext: string, dekEnc: string;
    try {
      ({ ciphertext, dekEnc } = await secretsService.encryptSecret(Buffer.from(serviceSecretPlain)));
    } catch (err) {
      auditLog('error', 'secrets_backend_failure', { operation: 'encryptSecret', card_hash: cardHash, error: String(err) });
      throw err;
    }

    await insertKeyringBlob(pool, newKeyringId, cardHash, newEncryptedKeyringBlob);
    await updateServiceSecretAndKeyring(pool, cardHash, {
      keyringId: newKeyringId,
      serviceSecretEnc: ciphertext,
      serviceSecretDekEnc: dekEnc,
    });
    auditLog('info', 'service_secret_created', { card_hash: cardHash });
    responseServiceSecretPlain = serviceSecretPlain;
  } else {
    await insertKeyringBlob(pool, newKeyringId, cardHash, newEncryptedKeyringBlob);
    await updateKeyringOnly(pool, cardHash, newKeyringId);
    let plaintext: Buffer;
    try {
      plaintext = await secretsService.decryptSecret(account.service_secret_enc, account.service_secret_dek_enc);
    } catch (err) {
      auditLog('error', 'secrets_backend_failure', { operation: 'decryptSecret', card_hash: cardHash, error: String(err) });
      throw err;
    }
    responseServiceSecretPlain = new Uint8Array(plaintext);
  }

  // Device wrappers. A rotation voids every old wrapper (they were made under the
  // old service_secret): with a `device` the account is left with exactly that
  // device (Process 3 step 10); without one, the wrappers are cleared and the
  // credentials kept so a device can install a fresh wrapper.
  if (rotateServiceSecret) {
    await cancelPendingDeviceAdds(pool, account.id, cardHash);
    if (devicePlan) {
      const keep =
        deviceTarget ??
        (await insertDevice(pool, {
          holderId: account.id,
          credentialId: devicePlan.credentialId,
          publicKey: devicePlan.publicKey!,
          deviceWrapper: null,
          description: devicePlan.description,
          addedViaTransferId: null,
        }));
      await removeAllDevicesExcept(pool, account.id, keep.id);
      await pool.query(
        `UPDATE holder_devices SET status = 'active', removed_at = NULL, suspended_until = NULL,
           suspended_by_device_id = NULL, device_wrapper = $2 WHERE id = $1`,
        [keep.id, devicePlan.deviceWrapper]
      );
    } else {
      await clearAllWrappers(pool, account.id);
    }
  } else if (devicePlan && deviceTarget) {
    await setDeviceWrapper(pool, deviceTarget.id, devicePlan.deviceWrapper);
  }

  // Replicate the new blob and instruct peers to delete superseded versions
  // (Step 4.1a). Best-effort; does not block or fail rotation.
  //
  // H3 (resumability): a rotation (`rotate_service_secret: true`, the
  // provisional PUT of a recovery re-registration) does NOT delete the keyring
  // it replaced. It records it, and the finalizing PUT (`false`) deletes it
  // together with the provisional one. A client that stops between the two
  // PUTs can then still start over from its released backup, whose
  // decryption_key opens only that older keyring. A provisional PUT repeated
  // before finalization (a resumed recovery) deletes the previous provisional
  // blob at once: only the first, pre-rotation keyring is kept back.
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
  // the session/secret this call is finalizing; invalidating it here would
  // make `setupWallet`'s returned `sessionToken` useless immediately.
  if (rotateServiceSecret) {
    const kv = createKvStore();
    await invalidateSessionsForCard(cardHash, kv);
  }

  auditLog('info', 'keyring_rotated', { card_hash: cardHash });

  return {
    ok: true,
    service_secret: Buffer.from(responseServiceSecretPlain).toString('base64url'),
    keyring_id: newKeyringId,
  };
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
