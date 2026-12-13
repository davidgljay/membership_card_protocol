import { canonicalize } from '../crypto/canonicalize.js';
import { mlDsa44Verify } from '../crypto/mldsa.js';
import { bytesToBase64Url, base64UrlToBytes } from '../util/base64url.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { gcm } from '@noble/ciphers/aes.js';
import type { CardMessageEnvelope, EnvelopeSigner, MessagePayload } from './envelope.js';

/**
 * `HolderDetailsAttachment` (`protocol-objects.md §36`, `holder_details.md`):
 * holder-supplied, self-asserted details that ride beside an envelope's
 * signed payload. It is bound to one envelope by `message_id` and by its own
 * signature, made with the same sub-card key that signed the payload, so it
 * can be stripped but not altered or moved to another message. On any check
 * failure the attachment is discarded; the message itself stays valid.
 */

export interface HolderDetailsPhoto {
  /** HTTPS URL of the encrypted image blob on the holder's wallet service. */
  url: string;
  /** base64url AES-256-GCM key for this photo version (32 bytes). */
  key: string;
  /** base64url SHA-256 of the plaintext image (32 bytes). */
  sha256: string;
  type: 'image/jpeg' | 'image/webp';
}

export type HolderDetailsFields = {
  display_name?: string;
  photo?: HolderDetailsPhoto;
  pronouns?: string;
  unit?: string;
  phone?: string;
  email?: string;
  note?: string;
} & { [custom: `x-${string}`]: string | number | boolean };

export interface HolderDetailsAttachment {
  message_id: string;
  fields: HolderDetailsFields;
  shared_at: string;
  public_key: string;
  signature: string;
}

/** An envelope that may carry the attachment as a sibling of `payload`. */
export type EnvelopeWithDetails = CardMessageEnvelope & { holder_details?: HolderDetailsAttachment };

/**
 * Message types that MUST NOT carry details (`messaging_protocol.md` Common
 * Envelope; `holder_details.md §5`). Prefix entries end with `.` or `_`.
 */
const NO_DETAILS_EXACT = new Set([
  'reaction', 'read_receipt', 'delete', 'error', 'card_update_notification',
  'auth_request', 'auth_confirmation', 'notary_output',
]);
const NO_DETAILS_PREFIXES = ['api.', 'mcp.', 'subcard_sibling_'];

/** Whether a message of this type may carry a `holder_details` attachment. */
export function detailsAllowedFor(type: string): boolean {
  return !NO_DETAILS_EXACT.has(type) && !NO_DETAILS_PREFIXES.some((p) => type.startsWith(p));
}

/**
 * The attachment's `message_id`: the message ID (keccak256 of the canonical
 * payload) as base64url, per `protocol-objects.md §36`. (The SDK's
 * `messageId()` gives the same hash as hex.)
 */
export function detailsMessageId(payload: MessagePayload): string {
  return bytesToBase64Url(keccak_256(canonicalize(payload)));
}

const TEXT_LIMITS: Record<string, RegExp> = {
  display_name: /^[\s\S]{1,100}$/,
  pronouns: /^[\s\S]{1,40}$/,
  unit: /^[\s\S]{1,40}$/,
  note: /^[\s\S]{0,500}$/,
};
const E164 = /^\+[1-9]\d{1,14}$/;
// Deliberately loose: one @, no whitespace, a dot in the domain.
const EMAIL = /^[^\s@]{1,64}@[^\s@]+\.[^\s@]+$/;
const MAX_CUSTOM_STRING = 500;

function isB64Len(s: unknown, len: number): boolean {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]+$/.test(s)) return false;
  try {
    return base64UrlToBytes(s).length === len;
  } catch {
    return false;
  }
}

function isHttpsUrl(s: unknown): boolean {
  if (typeof s !== 'string') return false;
  try {
    return new URL(s).protocol === 'https:';
  } catch {
    return false;
  }
}

/**
 * Validates `fields` against the standard field types
 * (`holder_details.md §1`). Returns a problem, or null when valid. Any name
 * that isn't a standard field must be `x-`-prefixed; custom values must be
 * scalars (the requesting policy's declared type is checked by whoever made
 * the request, not here).
 */
export function holderDetailsFieldsProblem(fields: unknown): string | null {
  if (!fields || typeof fields !== 'object' || Array.isArray(fields)) return 'fields must be an object';
  const entries = Object.entries(fields as Record<string, unknown>);
  if (entries.length === 0) return 'fields must not be empty';
  for (const [name, value] of entries) {
    if (name in TEXT_LIMITS) {
      if (typeof value !== 'string' || !TEXT_LIMITS[name]!.test(value)) return `${name} is not valid text`;
    } else if (name === 'phone') {
      if (typeof value !== 'string' || !E164.test(value)) return 'phone must be E.164';
    } else if (name === 'email') {
      if (typeof value !== 'string' || !EMAIL.test(value)) return 'email is not an email address';
    } else if (name === 'photo') {
      const p = value as Partial<HolderDetailsPhoto> | null;
      if (!p || typeof p !== 'object' || Array.isArray(p)) return 'photo must be an object';
      if (Object.keys(p).some((k) => !['url', 'key', 'sha256', 'type'].includes(k))) return 'photo has unknown fields';
      if (!isHttpsUrl(p.url)) return 'photo.url must be https';
      if (!isB64Len(p.key, 32)) return 'photo.key must be a 256-bit key';
      if (!isB64Len(p.sha256, 32)) return 'photo.sha256 must be a SHA-256 digest';
      if (p.type !== 'image/jpeg' && p.type !== 'image/webp') return 'photo.type must be image/jpeg or image/webp';
    } else if (/^x-[a-z0-9][a-z0-9-]{0,62}$/.test(name)) {
      const ok = typeof value === 'boolean' || (typeof value === 'number' && Number.isFinite(value)) || (typeof value === 'string' && value.length <= MAX_CUSTOM_STRING);
      if (!ok) return `${name} must be a short scalar value`;
    } else {
      return `unknown field ${name} (custom fields must start with x-)`;
    }
  }
  return null;
}

export interface SignHolderDetailsOptions {
  /** The payload of the envelope this accompanies. */
  payload: MessagePayload;
  fields: HolderDetailsFields;
  /** The sub-card key that signed (or will sign) the payload. */
  signer: EnvelopeSigner;
  /** Defaults to now. */
  sharedAt?: string;
}

/**
 * Builds and signs an attachment for one envelope. Throws if the message type
 * may not carry details or the fields are invalid. With no fields, returns
 * null: an attachment with no fields is omitted (`protocol-objects.md §36`).
 */
export async function signHolderDetails(options: SignHolderDetailsOptions): Promise<HolderDetailsAttachment | null> {
  if (!detailsAllowedFor(options.payload.type)) {
    throw new Error(`signHolderDetails: "${options.payload.type}" messages must not carry holder details`);
  }
  if (Object.keys(options.fields).length === 0) return null;
  const problem = holderDetailsFieldsProblem(options.fields);
  if (problem) throw new Error(`signHolderDetails: ${problem}`);
  const body = {
    message_id: detailsMessageId(options.payload),
    fields: options.fields,
    shared_at: options.sharedAt ?? new Date().toISOString(),
    public_key: bytesToBase64Url(options.signer.publicKey),
  };
  const signature = await options.signer.sign(canonicalize(body));
  return { ...body, signature: bytesToBase64Url(signature) };
}

/** Attaches (or replaces) `holder_details` on an envelope, after checking the signer signed the envelope. */
export function attachHolderDetails<E extends CardMessageEnvelope>(envelope: E, attachment: HolderDetailsAttachment | null): E & { holder_details?: HolderDetailsAttachment } {
  const { holder_details: _old, ...rest } = envelope as E & { holder_details?: HolderDetailsAttachment };
  if (!attachment) return rest as E;
  if (!envelope.signatures.some((s) => s.public_key === attachment.public_key)) {
    throw new Error('attachHolderDetails: the attachment must be signed by one of the envelope signers');
  }
  return { ...(rest as E), holder_details: attachment };
}

export type HolderDetailsCheck =
  | { ok: true; fields: HolderDetailsFields; sharedAt: string; signerPublicKey: string }
  | { ok: false; reason: string };

/**
 * Recipient-side checks (`protocol-objects.md §36` Verifier usage), to run
 * AFTER the envelope itself has verified:
 * the message type may carry details, `message_id` names this payload,
 * `public_key` is one of the envelope's signers, `signature` verifies, and
 * the fields are valid. On failure, discard the attachment and keep the
 * message. Fields are holder-provided: never present them as issuer-attested.
 * Photos still need fetching, decrypting and checking against `sha256`.
 */
export function verifyHolderDetails(envelope: EnvelopeWithDetails): HolderDetailsCheck {
  const a = envelope.holder_details as Partial<HolderDetailsAttachment> | undefined;
  if (!a) return { ok: false, reason: 'no attachment' };
  if (!detailsAllowedFor(envelope.payload.type)) return { ok: false, reason: `"${envelope.payload.type}" messages must not carry holder details` };
  if (typeof a !== 'object' || Array.isArray(a)) return { ok: false, reason: 'malformed attachment' };
  const keys = Object.keys(a);
  if (keys.some((k) => !['message_id', 'fields', 'shared_at', 'public_key', 'signature'].includes(k))) return { ok: false, reason: 'attachment has unknown fields' };
  if (typeof a.message_id !== 'string' || typeof a.shared_at !== 'string' || typeof a.public_key !== 'string' || typeof a.signature !== 'string') {
    return { ok: false, reason: 'attachment is missing a required field' };
  }
  if (Number.isNaN(Date.parse(a.shared_at))) return { ok: false, reason: 'shared_at is not a timestamp' };
  if (a.message_id !== detailsMessageId(envelope.payload)) return { ok: false, reason: 'message_id does not match this envelope' };
  if (!envelope.signatures.some((s) => s.public_key === a.public_key)) return { ok: false, reason: 'not signed by an envelope signer' };
  let sigOk = false;
  try {
    const { signature, ...body } = a as HolderDetailsAttachment;
    sigOk = mlDsa44Verify(base64UrlToBytes(a.public_key), canonicalize(body), base64UrlToBytes(signature));
  } catch {
    sigOk = false;
  }
  if (!sigOk) return { ok: false, reason: 'signature does not verify' };
  const problem = holderDetailsFieldsProblem(a.fields);
  if (problem) return { ok: false, reason: problem };
  return { ok: true, fields: a.fields as HolderDetailsFields, sharedAt: a.shared_at, signerPublicKey: a.public_key };
}

/**
 * Removes any `holder_details` from an envelope: for a `ForwardPackage`'s
 * `original_envelope` (`holder_details.md` — forwarding never extends the
 * sender's choice), or when a check fails.
 */
export function stripHolderDetails<E extends EnvelopeWithDetails>(envelope: E): Omit<E, 'holder_details'> {
  const { holder_details: _drop, ...rest } = envelope;
  return rest;
}

/**
 * Recipient side of a photo reference (`holder_details.md §1`): decrypts the
 * fetched blob (`nonce(12) || AES-256-GCM ciphertext`) with `photo.key`, and
 * checks the plaintext against `photo.sha256`. Returns null on any failure
 * (wrong key, swapped or truncated blob, hash mismatch): a failed photo is
 * simply not shown, and never invalidates the attachment's other fields.
 */
export function decryptHolderPhoto(ciphertext: Uint8Array, photo: HolderDetailsPhoto): Uint8Array | null {
  try {
    if (ciphertext.length < 12 + 16) return null;
    const plain = gcm(base64UrlToBytes(photo.key), ciphertext.slice(0, 12)).decrypt(ciphertext.slice(12));
    const expected = base64UrlToBytes(photo.sha256);
    const actual = sha256(plain);
    if (expected.length !== actual.length || !expected.every((b, i) => b === actual[i])) return null;
    return plain;
  } catch {
    return null;
  }
}

/**
 * The structured result for an attachment (`card_protocol_spec.md §7`,
 * `holder_details.md §9`). `self_asserted` is always true: show these as
 * "said by the holder", never as issuer-attested card fields.
 */
export interface HolderDetailsResult {
  present: boolean;
  verified: boolean;
  self_asserted: true;
  fields: HolderDetailsFields | Record<string, never>;
  /** Why an attachment was discarded (absent when verified or not present). */
  reason?: string;
  /** Present when verified. */
  shared_at?: string;
  signer_public_key?: string;
}

/**
 * Receive-side entry point, to run AFTER the envelope itself verified. Checks
 * any attachment and returns the envelope with the attachment kept only if it
 * verified (a bad attachment is discarded; it never invalidates the message).
 */
export function processHolderDetails<E extends EnvelopeWithDetails>(envelope: E): { envelope: E | Omit<E, 'holder_details'>; result: HolderDetailsResult } {
  if (envelope.holder_details === undefined) {
    return { envelope, result: { present: false, verified: false, self_asserted: true, fields: {} } };
  }
  const check = verifyHolderDetails(envelope);
  if (!check.ok) {
    return {
      envelope: stripHolderDetails(envelope),
      result: { present: true, verified: false, self_asserted: true, fields: {}, reason: check.reason },
    };
  }
  return {
    envelope,
    result: {
      present: true,
      verified: true,
      self_asserted: true,
      fields: check.fields,
      shared_at: check.sharedAt,
      signer_public_key: check.signerPublicKey,
    },
  };
}

/** A `ForwardPackage` (`protocol-objects.md §5.1`). */
export interface ForwardPackageLike<O = EnvelopeWithDetails, F = EnvelopeWithDetails> {
  original_envelope: O;
  forward_envelope: F;
}

/**
 * Forwarding never extends the original sender's choice of who sees their
 * details (`holder_details.md §10`): drops `original_envelope.holder_details`.
 * Use it when building a package and again on receipt, whatever the package
 * contained. `forward_envelope`'s own attachment (the forwarder's) is kept.
 */
export function sanitizeForwardPackage<P extends ForwardPackageLike>(pkg: P): P {
  return { ...pkg, original_envelope: stripHolderDetails(pkg.original_envelope) as P['original_envelope'] };
}
