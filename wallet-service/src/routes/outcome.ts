/** Shared shape for the framework-agnostic route handlers (see accounts-challenge.ts for why). */
export type Fail<C extends number = number> = {
  ok: false;
  statusCode: C;
  statusMessage: string;
  retryAfterSeconds?: number;
  /** Extra fields for the error body, beside `error` (for instance `server_time`). */
  extra?: Record<string, unknown>;
};

export function fail<C extends number>(statusCode: C, statusMessage: string, retryAfterSeconds?: number): Fail<C> {
  return retryAfterSeconds === undefined
    ? { ok: false, statusCode, statusMessage }
    : { ok: false, statusCode, statusMessage, retryAfterSeconds };
}

export const BASE64URL = /^[A-Za-z0-9_-]+$/;
export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isBase64url(v: unknown, maxChars: number): v is string {
  return typeof v === 'string' && v.length > 0 && v.length <= maxChars && BASE64URL.test(v) && v.length % 4 !== 1;
}

// ------------------------------------------------------------ input checks
//
// One small validator for every value that reaches Postgres from an
// unauthenticated or attacker-shaped request. Postgres refuses NUL in `text`
// and `jsonb`, and lone UTF-16 surrogates in `jsonb`; both used to surface as
// exceptions (HTTP 500). Handlers call these first and answer 400 instead.

/** NUL, or a UTF-16 surrogate that is not half of a valid pair. */
const UNSTORABLE = /\u0000|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/** A non-empty string of at most `maxChars` that Postgres can store and compare. */
export function isSafeString(v: unknown, maxChars = 512): v is string {
  return typeof v === 'string' && v.length > 0 && v.length <= maxChars && !UNSTORABLE.test(v);
}

/** True when every string (keys included) inside `v` is storable, within a nesting depth. Non-JSON values are refused. */
export function isStorableJson(v: unknown, depth = 0): boolean {
  if (depth > 32) return false;
  if (v === null || typeof v === 'boolean') return true;
  if (typeof v === 'number') return Number.isFinite(v);
  if (typeof v === 'string') return !UNSTORABLE.test(v);
  if (Array.isArray(v)) return v.every((x) => isStorableJson(x, depth + 1));
  if (typeof v === 'object') {
    return Object.entries(v as Record<string, unknown>).every(([k, x]) => !UNSTORABLE.test(k) && isStorableJson(x, depth + 1));
  }
  return false;
}

/** `transfer_id` as the service mints it: 16 random bytes, base64url (22 chars). Anything else is not a transfer. */
export function isTransferId(v: unknown): v is string {
  return isBase64url(v, 64);
}

// ------------------------------------------------------------ descriptions

export const MAX_DESCRIPTION_CHARS = 80;

/**
 * Control characters (C0, DEL, C1), line and paragraph separators, bidi
 * embedding/override/isolate marks, zero-width and BOM characters, and lone
 * surrogates. A device description is attacker-chosen text that is shown in
 * security notices people act on: none of these may reach a notice.
 */
const DESCRIPTION_STRIP = /[\u0000-\u001F\u007F-\u009F\u2028\u2029\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

/** Neutralises a description for display: strips the characters above (CR/LF become a space), collapses whitespace, caps the length. */
export function sanitizeDescription(v: string, maxChars = MAX_DESCRIPTION_CHARS): string {
  const flat = v.replace(DESCRIPTION_STRIP, ' ').replace(/\s+/g, ' ').trim();
  const chars = Array.from(flat);
  return chars.length <= maxChars ? flat : chars.slice(0, maxChars).join('').trim();
}

/**
 * A client-supplied description: '' when absent, null (refuse with 400) when it
 * is not a string or is longer than 80 characters once sanitised. What is
 * returned is the sanitised form, which is what gets stored.
 */
export function cleanDescription(v: unknown): string | null {
  if (v === undefined || v === null) return '';
  if (typeof v !== 'string') return null;
  const t = sanitizeDescription(v, Number.POSITIVE_INFINITY);
  return t.length <= MAX_DESCRIPTION_CHARS ? t : null;
}
