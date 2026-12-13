/**
 * Holder details attachment check (card_protocol_spec.md §7 step 9;
 * protocol-objects.md §36; holder_details.md §9). Runs after an envelope's own
 * signatures are checked. A bad attachment is discarded and reported as
 * `verified: false`; it never invalidates the message. Details are
 * self-asserted: `self_asserted` is always true.
 *
 * Kept in step with app-sdk's `messaging/holderDetails.ts` (the two packages
 * cannot import each other: app-sdk depends on this one).
 */

import { keccak_256 } from "@noble/hashes/sha3.js";
import { canonicalize } from "./canonicalize.js";
import { mlDsa44Verify, base64UrlToBytes, bytesToBase64Url } from "./crypto.js";

export interface HolderDetailsResult {
  present: boolean;
  verified: boolean;
  self_asserted: true;
  fields: Record<string, unknown>;
  /** Why an attachment was discarded. Absent when verified or not present. */
  reason?: string;
  /** base64url ML-DSA-44 key that signed the attachment (when verified). */
  signer_public_key?: string;
}

interface EnvelopeLike {
  payload: Record<string, unknown>;
  signatures: Array<{ public_key: string }>;
  holder_details?: unknown;
}

const NO_DETAILS_EXACT = new Set([
  "reaction", "read_receipt", "delete", "error", "card_update_notification",
  "auth_request", "auth_confirmation", "notary_output",
]);
const NO_DETAILS_PREFIXES = ["api.", "mcp.", "subcard_sibling_"];

/** Message types that MUST NOT carry details (messaging_protocol.md Common Envelope). */
export function detailsAllowedFor(type: unknown): boolean {
  if (typeof type !== "string") return false;
  return !NO_DETAILS_EXACT.has(type) && !NO_DETAILS_PREFIXES.some((p) => type.startsWith(p));
}

const TEXT_LIMITS: Record<string, RegExp> = {
  display_name: /^[\s\S]{1,100}$/,
  pronouns: /^[\s\S]{1,40}$/,
  unit: /^[\s\S]{1,40}$/,
  note: /^[\s\S]{0,500}$/,
};
const E164 = /^\+[1-9]\d{1,14}$/;
const EMAIL = /^[^\s@]{1,64}@[^\s@]+\.[^\s@]+$/;
const MAX_CUSTOM_STRING = 500;

function isB64Len(s: unknown, len: number): boolean {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]+$/.test(s)) return false;
  try {
    return base64UrlToBytes(s).length === len;
  } catch {
    return false;
  }
}

function isHttpsUrl(s: unknown): boolean {
  if (typeof s !== "string") return false;
  try {
    return new URL(s).protocol === "https:";
  } catch {
    return false;
  }
}

/** A problem with `fields` per holder_details.md §1, or null. */
export function holderDetailsFieldsProblem(fields: unknown): string | null {
  if (!fields || typeof fields !== "object" || Array.isArray(fields)) return "fields must be an object";
  const entries = Object.entries(fields as Record<string, unknown>);
  if (entries.length === 0) return "fields must not be empty";
  for (const [name, value] of entries) {
    if (name in TEXT_LIMITS) {
      if (typeof value !== "string" || !TEXT_LIMITS[name]!.test(value)) return `${name} is not valid text`;
    } else if (name === "phone") {
      if (typeof value !== "string" || !E164.test(value)) return "phone must be E.164";
    } else if (name === "email") {
      if (typeof value !== "string" || !EMAIL.test(value)) return "email is not an email address";
    } else if (name === "photo") {
      const p = value as Record<string, unknown> | null;
      if (!p || typeof p !== "object" || Array.isArray(p)) return "photo must be an object";
      if (Object.keys(p).some((k) => !["url", "key", "sha256", "type"].includes(k))) return "photo has unknown fields";
      if (!isHttpsUrl(p["url"])) return "photo.url must be https";
      if (!isB64Len(p["key"], 32)) return "photo.key must be a 256-bit key";
      if (!isB64Len(p["sha256"], 32)) return "photo.sha256 must be a SHA-256 digest";
      if (p["type"] !== "image/jpeg" && p["type"] !== "image/webp") return "photo.type must be image/jpeg or image/webp";
    } else if (/^x-[a-z0-9][a-z0-9-]{0,62}$/.test(name)) {
      const ok = typeof value === "boolean" || (typeof value === "number" && Number.isFinite(value)) || (typeof value === "string" && value.length <= MAX_CUSTOM_STRING);
      if (!ok) return `${name} must be a short scalar value`;
    } else {
      return `unknown field ${name} (custom fields must start with x-)`;
    }
  }
  return null;
}

const ABSENT: HolderDetailsResult = { present: false, verified: false, self_asserted: true, fields: {} };
const discarded = (reason: string): HolderDetailsResult => ({ present: true, verified: false, self_asserted: true, fields: {}, reason });

/** `message_id`: keccak256 of the canonical payload, base64url (protocol-objects.md §36). */
export function holderDetailsMessageId(payload: unknown): string {
  return bytesToBase64Url(keccak_256(canonicalize(payload)));
}

/**
 * Checks `envelope.holder_details` against the envelope it arrived with:
 * the type may carry details, `message_id` names this payload, `public_key`
 * is one of the envelope's signers, `signature` verifies over the canonical
 * JSON of the attachment minus `signature`, and the fields are valid.
 * The caller must already have verified the envelope's own signatures.
 */
export function checkHolderDetails(envelope: EnvelopeLike): HolderDetailsResult {
  const a = envelope.holder_details;
  if (a === undefined) return ABSENT;
  if (!detailsAllowedFor(envelope.payload?.["type"])) return discarded("this message type must not carry holder details");
  if (!a || typeof a !== "object" || Array.isArray(a)) return discarded("malformed attachment");
  const att = a as Record<string, unknown>;
  if (Object.keys(att).some((k) => !["message_id", "fields", "shared_at", "public_key", "signature"].includes(k))) {
    return discarded("attachment has unknown fields");
  }
  if (typeof att["message_id"] !== "string" || typeof att["shared_at"] !== "string" || typeof att["public_key"] !== "string" || typeof att["signature"] !== "string") {
    return discarded("attachment is missing a required field");
  }
  if (Number.isNaN(Date.parse(att["shared_at"]))) return discarded("shared_at is not a timestamp");
  if (att["message_id"] !== holderDetailsMessageId(envelope.payload)) return discarded("message_id does not match this envelope");
  if (!Array.isArray(envelope.signatures) || !envelope.signatures.some((s) => s.public_key === att["public_key"])) {
    return discarded("not signed by an envelope signer");
  }
  let sigOk = false;
  try {
    const { signature, ...body } = att;
    sigOk = mlDsa44Verify(base64UrlToBytes(att["public_key"]), canonicalize(body), base64UrlToBytes(signature as string));
  } catch {
    sigOk = false;
  }
  if (!sigOk) return discarded("signature does not verify");
  const problem = holderDetailsFieldsProblem(att["fields"]);
  if (problem) return discarded(problem);
  return {
    present: true,
    verified: true,
    self_asserted: true,
    fields: att["fields"] as Record<string, unknown>,
    signer_public_key: att["public_key"],
  };
}

/**
 * The per-signature entry (card_protocol_spec.md §7 "Structured result per
 * signature"). A verified attachment belongs to the signer whose key signed
 * it; other signers' entries show none. A discarded attachment is reported on
 * every entry so the failure is never invisible. An attachment on an envelope
 * whose own signature failed is never reported verified.
 */
export function holderDetailsForSignature(
  attachment: HolderDetailsResult,
  signature: { public_key: string },
  signatureValid: boolean | null
): HolderDetailsResult {
  if (!attachment.present) return attachment;
  if (!attachment.verified) return attachment;
  if (signatureValid !== true) return discarded("the envelope signature did not verify");
  return attachment.signer_public_key === signature.public_key ? attachment : ABSENT;
}

/** The envelope without its details attachment: what its envelope_id and signatures cover. */
export function withoutHolderDetails<E extends { holder_details?: unknown }>(envelope: E): Omit<E, "holder_details"> {
  const { holder_details: _drop, ...rest } = envelope;
  return rest;
}

/** For an envelope rejected before signature checks: any attachment is simply not trusted. */
export function holderDetailsForRejectedEnvelope(envelope: { holder_details?: unknown }): HolderDetailsResult {
  return envelope.holder_details === undefined ? ABSENT : discarded("the envelope was rejected");
}
