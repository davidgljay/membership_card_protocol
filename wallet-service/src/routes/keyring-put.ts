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
 *    recovery of THIS account that was released after its full 72 hours.
 *    Each recovery authorizes one rotation. A rotation therefore never
 *    happens on the primary card key alone, so a thief holding one unlocked
 *    device cannot use it to drop every other device.
 *  - Review 4 (part 1, approved by David as drafted, 2026-12-14): a recovery
 *    approved early (Process 2d) never authorizes a rotation (`403`, prefix
 *    `recovery_approved_early`). It only adds its recovering device, the
 *    same as an immediate device add (`POST /accounts/{card_hash}/devices`
 *    with `recovery_id`, src/routes/transfer.ts). Before, a thief holding one
 *    unlocked phone, with the synced passkey that lives on it, could start a
 *    recovery, approve it at once from the same phone and evict every other
 *    device.
 *  - `rotate_service_secret: false` with a `device` object is accepted only
 *    from that device's own session (Authorization: Bearer, bound to the same
 *    credential): no device can overwrite another device's wrapper.
 *  - A removed device is never revived: a rotation naming a removed
 *    credential is refused.
 *  - Every rotation notifies every channel. The notices are enqueued in
 *    notification_jobs inside the update's own transaction (an outbox): they
 *    commit with it, and are sent after COMMIT, inline or by the retry sweep,
 *    so a crash between the two cannot lose them.
 *
 * Review 2 (spec-change-1.10-review2.md, approved by David 2026-12-13):
 *  - H1: the recovery records the credential of the device that started it
 *    (`POST /accounts/{card_hash}/recovery`). A rotation's `device` must be
 *    that credential (and key), or 403: a thief who learns a released
 *    `recovery_id` (the cancellation code every notification carries) cannot
 *    spend the holder's recovery on his own device.
 *  - H2: a rotation must name its `device` (400 without), keeps only that
 *    device, removes every other one, and cancels EVERY pending security
 *    action (device adds and removals, backup adds and removals,
 *    notification-channel changes).
 *  - H4: a keyring-only PUT (`rotate_service_secret: false`, no `device`)
 *    needs a session of an active device of this card and notifies every
 *    channel. It keeps every device's wrapper (`decryption_key` is unchanged,
 *    so they still open). The service never tells peers to delete a keyring
 *    that a live backup registration still references.
 *
 * Review 3 (spec-change-1.10-review3.md, part 4, approved by David as
 * drafted, 2026-12-13): a rotation also cancels every other pending recovery
 * window of the account, in its own transaction, and notifies every channel
 * of each (`recovery_cancelled`).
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
import { consumeRecoveryForRotation, cancelOtherPendingRecoveriesOfHolder } from '../../server/db/recovery.js';
import { verifySignedAction, signedBodyPayload } from '../auth/signed-action.js';
import { requireDeviceSession } from '../auth/device-session.js';
import { invalidateSessionsForCard, issueSessionToken } from '../auth/session-token.js';
import { keccak256OfBase64Url } from '../crypto.js';
import { loadConfig } from '../config.js';
import { getSecretsService } from '../../server/utils/secrets.js';
import { createKvStore } from '../../server/utils/kv-store.js';
import { replicateKeyringBlob, replicateKeyringDelete } from '../../server/utils/federation-self.js';
import { enqueueHolderChannelNotifications, dispatchHolderNotifications } from '../../server/utils/security-notifications.js';
import type { NotificationJobRow } from '../../server/db/notification-jobs.js';
import { auditLog } from '../../server/utils/audit-log.js';
import {
  findDeviceByCredentialId,
  insertDevice,
  setDeviceWrapper,
  removeAllDevicesExcept,
  type HolderDeviceRow,
} from '../../server/db/devices.js';
import { cancelAllPendingSecurityActions } from '../../server/db/security-actions.js';
import { findRecoveryWindowById } from '../../server/db/recovery.js';
import { findBackupRegistrationById, findBackupRegistrationIncludingRemoved } from '../../server/db/backups.js';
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
  /** Required with `rotate_service_secret: true`: a released or approved recovery of this account, unused, started by `device`. */
  recovery_id?: string;
  /** Required: the account's current `keyring_id`, the keyring this update replaces. */
  expected_keyring_id?: string;
  device?: KeyringDeviceBody;
}

const SERVICE_SECRET_BYTES = 32;
/** A Buffer over the same memory (no copy), so zeroing `bytes` zeroes it too. */
const bufferView = (bytes: Uint8Array): Buffer => Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
/** Prefix of the 403 message for a rotation naming a recovery approved early (review 4, part 1; clients match on it). */
export const RECOVERY_APPROVED_EARLY = 'recovery_approved_early';
/** Message prefix: the recovery's backup was removed (review 6, L1), so the recovery can no longer be spent. */
export const RECOVERY_BACKUP_REMOVED = 'recovery_backup_removed';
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
  /**
   * `Bearer <session>`: required whenever `rotate_service_secret` is false.
   * With a `device` it must be that device's own session; without one (a
   * keyring-only PUT) any active device of this card.
   */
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
  // H2: a rotation names the one device it keeps; every other device is removed.
  if (rotateServiceSecret && body.device === undefined) {
    return {
      ok: false,
      statusCode: 400,
      statusMessage: 'A service_secret rotation must name the device it keeps (device), the one that started the recovery.',
    };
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

  // Without a rotation, a session is always required: a device installs its
  // own wrapper only, from its own session; a keyring-only PUT (H4) comes
  // from a session of any active device of this card.
  let sessionDevice: HolderDeviceRow | null = null;
  let keyringOnlyBy: HolderDeviceRow | null = null;
  if (!rotateServiceSecret) {
    const session = await requireDeviceSession({ pool, authorizationHeader, cardHash });
    if (!session.ok) return session;
    if (devicePlan) {
      if (session.device.webauthn_credential_id !== devicePlan.credentialId) {
        return { ok: false, statusCode: 403, statusMessage: "A device's wrapper can only be installed from that device's own session." };
      }
      sessionDevice = session.device;
    } else {
      keyringOnlyBy = session.device;
    }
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
    }
    deviceTarget = existing;
  }

  // H1: the recovery must have been started by the device this rotation keeps.
  // Checked here for a precise answer, and again atomically when the recovery
  // is spent (`consumeRecoveryForRotation` matches the credential).
  let recoveringPublicKey: string | null = null;
  if (rotateServiceSecret) {
    const recovery = await findRecoveryWindowById(pool, recoveryId!);
    const backup = recovery ? await findBackupRegistrationById(pool, recovery.backup_reg_id) : null;
    // Review 6 (L1): a recovery whose backup was removed is refused outright.
    // `findBackupRegistrationById` skips removed backups, so without this the
    // checks below were skipped and only the spend's own conditions stood in
    // the way. `consumeRecoveryForRotation` also requires a live backup.
    if (recovery && !backup) {
      const removed = await findBackupRegistrationIncludingRemoved(pool, recovery.backup_reg_id);
      if (removed && removed.holder_id === account.id && removed.removed_at) {
        return {
          ok: false,
          statusCode: 403,
          statusMessage: `${RECOVERY_BACKUP_REMOVED}: the backup this recovery was started with has been removed, so the recovery can no longer complete.`,
        };
      }
    }
    if (recovery && backup && backup.holder_id === account.id) {
      // Review 4 (part 1): a recovery approved early (Process 2d) adds its
      // device (POST /accounts/{card_hash}/devices with recovery_id); only a
      // recovery whose 72 hours ran without approval can evict. Refused before
      // anything changes; `consumeRecoveryForRotation` enforces it atomically.
      if (recovery.approved_at) {
        return {
          ok: false,
          statusCode: 403,
          statusMessage: `${RECOVERY_APPROVED_EARLY}: this recovery was approved early from an existing device, so it adds its device and cannot rotate service_secret. Register the device with POST /accounts/{card_hash}/devices and recovery_id.`,
        };
      }
      const startedBy = recovery.recovering_credential_id;
      const startedWithKey = recovery.recovering_public_key;
      const keyOk =
        startedWithKey !== null &&
        (devicePlan!.publicKey === null || devicePlan!.publicKey === startedWithKey) &&
        (deviceTarget === null || deviceTarget.webauthn_public_key === startedWithKey);
      if (startedBy === null || startedBy !== devicePlan!.credentialId || !keyOk) {
        return {
          ok: false,
          statusCode: 403,
          statusMessage: 'This recovery was started by another device: only the device that started it can complete it.',
        };
      }
      recoveringPublicKey = startedWithKey;
    }
    // A recovery of another account, or none: refused below as not qualifying.
  }

  const newKeyringId = keccak256OfBase64Url(newEncryptedKeyringBlob);
  const previousKeyringId = expectedKeyringId;
  const secretsService = getSecretsService();

  let responseServiceSecretPlain: Uint8Array | undefined;
  let keptDeviceId: string | null = null;
  let cancelledActions = 0;
  // The outbox rows enqueued in the update's transaction, sent after COMMIT.
  let notices: NotificationJobRow[] = [];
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
        const recovery = await consumeRecoveryForRotation(client, recoveryId!, account.id, devicePlan!.credentialId);
        if (!recovery) {
          await client.query('ROLLBACK');
          return {
            ok: false,
            statusCode: 403,
            statusMessage:
              'recovery_id does not name a recovery of this account that was released after its full 72 hours without approval and has not been used.',
          };
        }
        await insertKeyringBlob(client, newKeyringId, cardHash, newEncryptedKeyringBlob);
        await updateServiceSecretAndKeyring(client, cardHash, {
          keyringId: newKeyringId,
          serviceSecretEnc: ciphertext,
          serviceSecretDekEnc: dekEnc,
        });
        // A rotation voids every old wrapper (they were made under the old
        // service_secret) and every pending add's hand-off, and (H2) every
        // other pending security action: nothing a thief queued survives the
        // holder's recovery. The account is left with exactly the recovering
        // device (Process 3 step 10); every other device is removed.
        cancelledActions = (await cancelAllPendingSecurityActions(client, account.id, cardHash)).length;
        const keep =
          deviceTarget ??
          (await insertDevice(client, {
            holderId: account.id,
            credentialId: devicePlan!.credentialId,
            publicKey: recoveringPublicKey!,
            deviceWrapper: null,
            description: devicePlan!.description,
            addedViaTransferId: null,
          }));
        await removeAllDevicesExcept(client, account.id, keep.id);
        const kept = await client.query(
          `UPDATE holder_devices SET status = 'active', suspended_until = NULL, suspended_by_device_id = NULL, device_wrapper = $2
           WHERE id = $1 AND status <> 'removed'`,
          [keep.id, devicePlan!.deviceWrapper]
        );
        if ((kept.rowCount ?? 0) !== 1) {
          await client.query('ROLLBACK');
          return { ok: false, statusCode: 409, statusMessage: 'That device was removed; a removed device is never revived.' };
        }
        keptDeviceId = keep.id;
        notices = await enqueueHolderChannelNotifications(client, account.id, 'service_secret_rotated', {
          ...(devicePlan ? { device_description: devicePlan.description } : {}),
        });
        // Review 3 (part 4), review 4 (M1): the rotation closes every other
        // open recovery window of the account (running, approved early, past
        // its 72 hours and never released, or released and not yet spent), and
        // each closed window is announced on every channel. Before, one could
        // stay open after the holder recovered.
        const closedRecoveries = await cancelOtherPendingRecoveriesOfHolder(client, account.id, recovery.id);
        for (const closed of closedRecoveries) {
          notices.push(...(await enqueueHolderChannelNotifications(client, account.id, 'recovery_cancelled', { recovery_id: closed.id })));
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
        // H4: replacing only the keyring is visible on every channel.
        if (keyringOnlyBy) {
          notices = await enqueueHolderChannelNotifications(client, account.id, 'keyring_replaced', {
            device_description: keyringOnlyBy.description,
          });
        }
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

    // The inline attempt for the notices committed above. Failures stay
    // pending for the retry sweep, and so does every notice if the process
    // dies before this line.
    await dispatchHolderNotifications(pool, notices);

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
      auditLog('info', 'security_actions_cancelled_by_rotation', { card_hash: cardHash, count: cancelledActions });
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
  // H4: never delete a keyring a live backup registration (or a pending
  // backup add, about to become one) still unwraps to: its holder could no
  // longer recover with it.
  if (out.size > 0) {
    const { rows: refs } = await pool.query<{ keyring_id: string }>(
      `SELECT b.keyring_id FROM backup_registrations b JOIN holder_accounts a ON a.id = b.holder_id
       WHERE a.card_hash = $1 AND b.removed_at IS NULL
       UNION
       SELECT s.payload->'backup'->>'keyring_id' FROM pending_security_actions s JOIN holder_accounts a ON a.id = s.holder_id
       WHERE a.card_hash = $1 AND s.kind = 'backup_add' AND s.status = 'pending'`,
      [cardHash]
    );
    for (const r of refs) if (r.keyring_id) out.delete(r.keyring_id);
  }
  return [...out];
}
