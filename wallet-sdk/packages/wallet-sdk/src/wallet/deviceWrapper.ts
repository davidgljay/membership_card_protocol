import { gcm } from '@noble/ciphers/aes.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { randomBytes } from '@noble/hashes/utils.js';

/**
 * Keyring key and device wrappers (`wallet_backup_and_recovery.md` v0.5
 * §Keyring Key and Device Wrappers):
 *
 * ```
 * decryption_key    = random 256 bits
 * device_wrap_key_i = KDF(device_passkey_output_i, service_secret)
 * device_wrapper_i  = AES-256-GCM.Encrypt(device_wrap_key_i, decryption_key)
 * ```
 *
 * KDF is the same two-secret HKDF-SHA3-256 shape as `kdf.ts`'s
 * `deriveDecryptionKey` (ikm = passkey output, salt = service_secret), but with
 * its own `info` label. Judgment call (the spec names the inputs, not the
 * label): under v0.4 `deriveDecryptionKey(passkey_output, service_secret)` WAS
 * the keyring key, and v0.4 backups wrap exactly that value. Reusing the label
 * would make an old v0.4 backup unwrap to this device's v0.5 wrap key, i.e. turn
 * any surviving v0.4 backup plus the service's stored wrapper into today's
 * `decryption_key`. A distinct label keeps the migrated v0.4 key unrelated to
 * anything a v0.5 account still uses.
 *
 * The wrapper's byte format is `wrapDecryptionKey`'s (`nonce || ciphertext`),
 * the same self-contained blob every other AES-GCM wrap in this package uses,
 * with associated data binding it to its place:
 *
 * ```
 * aad = UTF-8(card_hash) || credential_id      (the credential's raw id bytes)
 * ```
 *
 * so a wrapper cannot be moved to another account or another device record and
 * still open (L5). `card_hash` is the fixed-length `0x` + 64 hex form, so the
 * concatenation is unambiguous. Nothing outside development stored a wrapper
 * without AAD, so there is no migration path for one.
 *
 * Module-internal: `generateKeyringKey`, `deriveDeviceWrapKey` and
 * `unwrapDeviceWrapper` are deliberately not exported from the package (M6).
 */

const DEVICE_WRAP_KEY_INFO = new TextEncoder().encode('card-protocol-device-wrap-key-v1');
export const KEYRING_KEY_LENGTH = 32;
const GCM_NONCE_LENGTH = 12;

/** Where a wrapper belongs: it only opens for this account and this device credential. */
export interface DeviceWrapperBinding {
  cardHash: string;
  credentialId: Uint8Array;
}

function wrapperAad(b: DeviceWrapperBinding): Uint8Array {
  if (typeof b?.cardHash !== 'string' || b.cardHash.length === 0 || !(b.credentialId instanceof Uint8Array) || b.credentialId.length === 0) {
    throw new Error('device wrapper: cardHash and credentialId are required (they are the AES-GCM associated data).');
  }
  const card = new TextEncoder().encode(b.cardHash);
  const out = new Uint8Array(card.length + b.credentialId.length);
  out.set(card, 0);
  out.set(b.credentialId, card.length);
  return out;
}

/** A fresh random `decryption_key` (Process 1 step 4, Process 3 step 10, v0.4 migration). */
export function generateKeyringKey(): Uint8Array {
  return randomBytes(KEYRING_KEY_LENGTH);
}

export function deriveDeviceWrapKey(devicePasskeyOutput: Uint8Array, serviceSecret: Uint8Array): Uint8Array {
  return hkdf(sha3_256, devicePasskeyOutput, serviceSecret, DEVICE_WRAP_KEY_INFO, 32);
}

/** `device_wrapper` for this device. Clears the derived wrap key before returning. */
export function wrapForDevice(
  decryptionKey: Uint8Array,
  devicePasskeyOutput: Uint8Array,
  serviceSecret: Uint8Array,
  binding: DeviceWrapperBinding
): Uint8Array {
  const aad = wrapperAad(binding);
  const wrapKey = deriveDeviceWrapKey(devicePasskeyOutput, serviceSecret);
  try {
    const nonce = randomBytes(GCM_NONCE_LENGTH);
    const ciphertext = gcm(wrapKey, nonce, aad).encrypt(decryptionKey);
    const blob = new Uint8Array(nonce.length + ciphertext.length);
    blob.set(nonce, 0);
    blob.set(ciphertext, nonce.length);
    return blob;
  } finally {
    wrapKey.fill(0);
  }
}

/**
 * Unwraps `decryption_key` from this device's wrapper. Throws (GCM
 * authentication failure) if the wrapper was not made under this passkey
 * output, this `service_secret`, this card and this credential, or was altered.
 *
 * Named `unwrapDeviceWrapper`, not the `unwrapDecryptionKey` `wallet_sdk.md
 * §5.8` proposes, because `unwrapDecryptionKey(blob, wrappingKey)` is already
 * this package's exported backup-unwrap function.
 */
export function unwrapDeviceWrapper(
  devicePasskeyOutput: Uint8Array,
  serviceSecret: Uint8Array,
  deviceWrapper: Uint8Array,
  binding: DeviceWrapperBinding
): Uint8Array {
  const aad = wrapperAad(binding);
  const wrapKey = deriveDeviceWrapKey(devicePasskeyOutput, serviceSecret);
  try {
    if (deviceWrapper.length !== GCM_NONCE_LENGTH + KEYRING_KEY_LENGTH + 16) throw new Error('unwrapDeviceWrapper: wrapper has the wrong length.');
    const key = gcm(wrapKey, deviceWrapper.slice(0, GCM_NONCE_LENGTH), aad).decrypt(deviceWrapper.slice(GCM_NONCE_LENGTH));
    if (key.length !== KEYRING_KEY_LENGTH) throw new Error('unwrapDeviceWrapper: unwrapped key has the wrong length.');
    return key;
  } finally {
    wrapKey.fill(0);
  }
}
