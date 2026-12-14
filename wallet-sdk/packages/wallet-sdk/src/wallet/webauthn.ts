import { bytesToBase64Url } from '@membership-card-protocol/app-sdk';
import type { PasskeyProvider } from '@membership-card-protocol/app-sdk';

/**
 * WebAuthn wire helpers for the wallet service (`wallet.md §7.2`, `§7.12`).
 *
 * `PasskeyProvider` (app-sdk) returns raw ceremony bytes. The wallet service
 * needs two derived shapes:
 *
 *  - the credential's **COSE public key**, stored at registration and used to
 *    verify every later assertion (passkey login, backup-factor cancel). Before
 *    v0.5 `setupWallet` sent the whole `attestationObject` in its place; the
 *    service stored it opaquely and nothing verified against it. Multi-device
 *    unlock logs in with the passkey, so the stored key must now be the real
 *    COSE key: {@link coseKeyFromAttestationObject}.
 *  - an `AuthenticationResponseJSON` for an assertion: {@link assertionToJson}.
 *
 * The CBOR reader below handles only the definite-length subset WebAuthn
 * authenticators emit. It refuses anything else rather than guessing, because a
 * wrongly extracted key would register a device that can never log in again.
 */

/** `AuthenticationResponseJSON` as the wallet service (and @simplewebauthn/server) reads it. */
export interface AssertionJson {
  id: string;
  rawId: string;
  type: 'public-key';
  response: {
    clientDataJSON: string;
    authenticatorData: string;
    signature: string;
  };
  clientExtensionResults: Record<string, never>;
}

type Assertion = Awaited<ReturnType<PasskeyProvider['assert']>>;

/**
 * Review 4 (part 4): options a `PasskeyProvider.register` may take beyond the
 * challenge. `userHandle` is the WebAuthn `user.id` to create the credential
 * with (at most 64 bytes); `setupWallet` passes the recovery user handle
 * (`recoveryUserHandle`) for the synced passkey. app-sdk's interface takes
 * only the challenge, so a provider that predates this ignores the option
 * (JavaScript drops the extra argument) and the passkey keeps a random handle:
 * hosts need a provider that honours it, and that returns the assertion's
 * `userHandle`, for a new device to find the account from the passkey.
 */
export interface PasskeyRegisterOptions {
  userHandle?: Uint8Array;
}

/** A `PasskeyProvider` whose `register` may take {@link PasskeyRegisterOptions}. */
export type PasskeyProviderWithRegisterOptions = PasskeyProvider & {
  register(challenge: Uint8Array, options?: PasskeyRegisterOptions): ReturnType<PasskeyProvider['register']>;
};

export function assertionToJson(assertion: Assertion): AssertionJson {
  const id = bytesToBase64Url(assertion.credentialId);
  return {
    id,
    rawId: id,
    type: 'public-key',
    response: {
      clientDataJSON: bytesToBase64Url(assertion.clientDataJSON),
      authenticatorData: bytesToBase64Url(assertion.authenticatorData),
      signature: bytesToBase64Url(assertion.signature),
    },
    clientExtensionResults: {},
  };
}

// ─── Minimal CBOR (RFC 8949) reader ─────────────────────────────────────────

const MAX_DEPTH = 8;

class CborError extends Error {}

interface Cursor {
  bytes: Uint8Array;
  pos: number;
}

function readLength(c: Cursor, info: number): number {
  if (info < 24) return info;
  const need = info === 24 ? 1 : info === 25 ? 2 : info === 26 ? 4 : info === 27 ? 8 : -1;
  if (need < 0) throw new CborError('indefinite or reserved length');
  if (c.pos + need > c.bytes.length) throw new CborError('truncated');
  let n = 0;
  for (let i = 0; i < need; i++) n = n * 256 + c.bytes[c.pos + i]!;
  c.pos += need;
  if (!Number.isSafeInteger(n)) throw new CborError('length too large');
  return n;
}

/** Decodes one item. Maps become `Map` (keys may be ints or strings); byte strings stay `Uint8Array`. */
function readItem(c: Cursor, depth: number): unknown {
  if (depth > MAX_DEPTH) throw new CborError('nesting too deep');
  if (c.pos >= c.bytes.length) throw new CborError('truncated');
  const head = c.bytes[c.pos++]!;
  const major = head >> 5;
  const info = head & 0x1f;
  switch (major) {
    case 0:
      return readLength(c, info);
    case 1:
      return -1 - readLength(c, info);
    case 2:
    case 3: {
      const len = readLength(c, info);
      if (c.pos + len > c.bytes.length) throw new CborError('truncated');
      const slice = c.bytes.slice(c.pos, c.pos + len);
      c.pos += len;
      return major === 2 ? slice : new TextDecoder('utf-8', { fatal: true }).decode(slice);
    }
    case 4: {
      const len = readLength(c, info);
      const out: unknown[] = [];
      for (let i = 0; i < len; i++) out.push(readItem(c, depth + 1));
      return out;
    }
    case 5: {
      const len = readLength(c, info);
      const out = new Map<unknown, unknown>();
      for (let i = 0; i < len; i++) {
        const k = readItem(c, depth + 1);
        if (typeof k !== 'number' && typeof k !== 'string') throw new CborError('unsupported map key');
        if (out.has(k)) throw new CborError('duplicate map key');
        out.set(k, readItem(c, depth + 1));
      }
      return out;
    }
    case 7:
      if (info === 20) return false;
      if (info === 21) return true;
      if (info === 22) return null;
      throw new CborError('unsupported simple value');
    default:
      throw new CborError('unsupported major type');
  }
}

function decodeOne(bytes: Uint8Array, start = 0): { value: unknown; end: number } {
  const c: Cursor = { bytes, pos: start };
  const value = readItem(c, 0);
  return { value, end: c.pos };
}

// ─── attestationObject → COSE public key ────────────────────────────────────

const FLAG_UP = 0x01;
const FLAG_AT = 0x40;

/**
 * Extracts the credential's COSE public key (the exact CBOR bytes) from a
 * WebAuthn `attestationObject`, checking that the attested credential ID is
 * `expectedCredentialId`. Throws on anything malformed.
 */
export function coseKeyFromAttestationObject(attestationObject: Uint8Array, expectedCredentialId: Uint8Array): Uint8Array {
  try {
    const { value, end } = decodeOne(attestationObject);
    if (end !== attestationObject.length) throw new CborError('trailing bytes after attestationObject');
    if (!(value instanceof Map)) throw new CborError('attestationObject is not a map');
    const authData = value.get('authData');
    if (!(authData instanceof Uint8Array)) throw new CborError('attestationObject has no authData');
    if (authData.length < 37 + 18) throw new CborError('authData too short for attested credential data');
    const flags = authData[32]!;
    if ((flags & FLAG_AT) === 0) throw new CborError('authData has no attested credential data');
    if ((flags & FLAG_UP) === 0) throw new CborError('authData lacks user presence');
    let pos = 37 + 16; // rpIdHash(32) flags(1) signCount(4) aaguid(16)
    const credLen = (authData[pos]! << 8) | authData[pos + 1]!;
    pos += 2;
    if (credLen === 0 || pos + credLen > authData.length) throw new CborError('bad credential id length');
    const credId = authData.slice(pos, pos + credLen);
    pos += credLen;
    if (!bytesEqual(credId, expectedCredentialId)) throw new CborError('attested credential id does not match');
    const key = decodeOne(authData, pos);
    if (!(key.value instanceof Map) || !key.value.has(1) || !key.value.has(3)) {
      throw new CborError('credential public key is not a COSE key');
    }
    return authData.slice(pos, key.end);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    throw new Error(`coseKeyFromAttestationObject: ${reason}`);
  }
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}
