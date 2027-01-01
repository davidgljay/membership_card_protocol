import { gcm } from '@noble/ciphers/aes.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { decodeDidCardKeys, encodeDidCardKeys, migrateLegacyEntrySecrets, checkEntryMatchesCardKeys, type DidCardKeys } from './cardKeys.js';
import { base64UrlToBytes, bytesToBase64Url, keccak256, mlDsa44GetPublicKey } from '@membership-card-protocol/app-sdk';

/**
 * The append-only encrypted keyring blob (`wallet_backup_and_recovery.md
 * §Process 1` Step 5, `ARCHITECTURE.md` ADR-009): "the blob contains the
 * account private key, keyed by card address" and "is encrypted with
 * `decryption_key` (AES-GCM)".
 *
 * Step 2.1 only ever initializes a keyring containing the single account
 * key entry; later steps (additional cards accepted via offers) append further entries — this module only
 * covers the shape needed for initial setup.
 */
export interface KeyringEntry {
  /**
   * What the entry is: the slot's `wallet_id` for the account key, otherwise the card id (`cardIdFromScid`, lowercase hex, no 0x
   * prefix). The keyring is opaque to the wallet service, so the two kinds sit in one list without the service learning which is which.
   */
  cardAddress: string;
  /** Raw ML-DSA-44 private key bytes for this entry. For a card of the private card format: the card's signing key. */
  privateKey: Uint8Array;
  /**
   * A card of the private card format has more than one key: see {@link DidCardKeys} (signing, update, next, receiving, content; recovery keys are
   * kept off the keyring). `privateKey` is then the card's signing key. Absent for the account key.
   */
  card?: DidCardKeys;
}

interface SerializedKeyring {
  entries: Array<{ cardAddress: string; privateKey: string; card?: unknown; secrets?: unknown }>;
}

import { padToBucket } from './padBlob.js';

const GCM_NONCE_LENGTH = 12;

/**
 * Serialize a keyring's entries to canonical JSON and AES-GCM-encrypt it
 * under `decryptionKey`. The nonce is generated fresh and prepended to the
 * ciphertext (`nonce || ciphertext`) so a single opaque blob can be stored
 * and later decrypted without a side channel for the nonce — the same
 * self-contained-blob shape App SDK's `hpke.ts` response envelope uses.
 */
export function encryptKeyring(entries: KeyringEntry[], decryptionKey: Uint8Array): Uint8Array {
  const serialized: SerializedKeyring = {
    entries: entries.map((entry) => {
      checkEntryMatchesCardKeys(entry);
      return {
        cardAddress: entry.cardAddress,
        privateKey: bytesToBase64(entry.privateKey),
        ...(entry.card ? { card: encodeDidCardKeys(entry.card) } : {}),
      };
    }),
  };
  const plaintext = padToBucket(new TextEncoder().encode(JSON.stringify(serialized)));
  const nonce = randomBytes(GCM_NONCE_LENGTH);
  const ciphertext = gcm(decryptionKey, nonce).encrypt(plaintext);

  const blob = new Uint8Array(nonce.length + ciphertext.length);
  blob.set(nonce, 0);
  blob.set(ciphertext, nonce.length);
  return blob;
}

/**
 * Decrypt a blob produced by {@link encryptKeyring}.
 */
export function decryptKeyring(encryptedBlob: Uint8Array, decryptionKey: Uint8Array): KeyringEntry[] {
  const nonce = encryptedBlob.slice(0, GCM_NONCE_LENGTH);
  const ciphertext = encryptedBlob.slice(GCM_NONCE_LENGTH);
  const plaintext = gcm(decryptionKey, nonce).decrypt(ciphertext);
  const parsed = JSON.parse(new TextDecoder().decode(plaintext)) as SerializedKeyring;
  return parsed.entries.map((entry) => {
    // `secrets` is the opaque field an earlier version wrote for a card accepted from an open offer: migrated to the typed form, never dropped unread.
    const card = entry.card !== undefined ? decodeDidCardKeys(entry.card) : entry.secrets !== undefined ? migrateLegacyEntrySecrets(entry.secrets) : undefined;
    const out: KeyringEntry = { cardAddress: entry.cardAddress, privateKey: base64ToBytes(entry.privateKey), ...(card ? { card } : {}) };
    checkEntryMatchesCardKeys(out);
    return out;
  });
}

/**
 * `keyring_id = keccak256(encrypted_blob)` (`wallet_backup_and_recovery.md
 * §Process 1` Step 5, `§Keyring Storage and Replication`).
 */
export function computeKeyringId(encryptedBlob: Uint8Array): string {
  return keccak256(encryptedBlob);
}

// Plain base64 (not base64url) is fine here — this is an internal
// serialization detail of the keyring's own plaintext JSON, never
// transmitted or parsed by any other party or spec-defined wire format.
// No Node `Buffer`: this runs in browsers and under Hermes too. The output
// is padded standard base64, byte-for-byte what `Buffer` produced, so
// keyrings written by earlier versions still decode.
function bytesToBase64(bytes: Uint8Array): string {
  const url = bytesToBase64Url(bytes).replace(/-/g, '+').replace(/_/g, '/');
  return url + '='.repeat((4 - (url.length % 4)) % 4);
}

function base64ToBytes(value: string): Uint8Array {
  return base64UrlToBytes(value);
}

/**
 * The account key of a keyring: the entry named by the slot's `wallet_id` (wallet.md 0.3 section 5,
 * `account_pubkey`). It is a separate ML-DSA-44 key that signs account calls (keyring updates, device
 * and backup actions) and is not a card key: no card id is ever equal to a `wallet_id`. `wallet_id` is
 * random, so nothing here checks a hash of the public key against it.
 */
export function accountKeyOf(entries: KeyringEntry[], walletId: string): { secretKey: Uint8Array; publicKey: Uint8Array } | undefined {
  const entry = entries.find((e) => e.cardAddress === walletId);
  if (!entry) return undefined;
  return { secretKey: entry.privateKey, publicKey: mlDsa44GetPublicKey(entry.privateKey) };
}

/** A card key of the keyring other than the account key, as public facts. */
export interface RecoveredCardKey {
  /** The card id, as the keyring records it. */
  cardAddress: string;
  /** The card's ML-DSA-44 public key (its `recipient_pubkey`). Public. */
  publicKey: Uint8Array;
}

/** The card keys of a keyring (every entry except the account key), as public facts. */
export function cardKeysOf(entries: KeyringEntry[], walletId: string): RecoveredCardKey[] {
  return entries
    .filter((e) => e.cardAddress !== walletId)
    .map((e) => ({ cardAddress: e.cardAddress, publicKey: mlDsa44GetPublicKey(e.privateKey) }));
}
