import { base64UrlToBytes, bytesToBase64Url } from '@membership-card-protocol/app-sdk';

/**
 * Guards for the few places where the primary card key signs bytes it did not
 * build itself. Without them the primary key is a signing oracle: a service
 * (or whoever crafted a QR code or notification) chooses bytes that some
 * OTHER verifier accepts as a primary-key-signed message (a signed action, a
 * card update, an approval) and gets the holder's signature over them.
 *
 * Everywhere else the SDK signs a structured, purpose-labelled message
 * (`signAction`'s `{ purpose, challenge, payload }`), which needs no guard.
 */

/** A recovery id as the wallet service mints it: a canonical, lowercase UUID. */
const CANONICAL_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export function isCanonicalRecoveryId(id: unknown): id is string {
  return typeof id === 'string' && CANONICAL_UUID.test(id);
}

/**
 * Recovery cancellation signs the recovery id's own UTF-8 bytes (the service's
 * format). Only ever 36 bytes of `[0-9a-f-]`, so no such signature can double
 * as any structured message. Throws before anything is unlocked or signed.
 */
export function assertCanonicalRecoveryId(id: unknown, fn: string): asserts id is string {
  if (!isCanonicalRecoveryId(id)) {
    throw new Error(`${fn}: recoveryId must be a canonical lowercase UUID (as the wallet service issues it); refusing to sign anything else.`);
  }
}

/** Every challenge the wallet service issues (`auth_challenges`) is exactly 32 random bytes. */
export const SERVICE_CHALLENGE_BYTES = 32;

/**
 * Decodes a service-issued challenge that the primary key will sign raw
 * (account creation, keyring PUT). Refuses anything that is not the canonical
 * base64url of exactly 32 bytes: a crafted "challenge" (say, the canonical
 * bytes of a signed action) can then never be signed.
 */
export function serviceChallengeBytes(challenge: unknown, fn: string): Uint8Array {
  if (typeof challenge !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(challenge)) {
    throw new Error(`${fn}: the service's challenge is not 32 bytes of base64url; refusing to sign it.`);
  }
  const bytes = base64UrlToBytes(challenge);
  if (bytes.length !== SERVICE_CHALLENGE_BYTES || bytesToBase64Url(bytes) !== challenge) {
    throw new Error(`${fn}: the service's challenge is not 32 bytes of base64url; refusing to sign it.`);
  }
  return bytes;
}
