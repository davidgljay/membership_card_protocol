/** Shared shape for the framework-agnostic route handlers (see accounts-challenge.ts for why). */
export type Fail<C extends number = number> = {
  ok: false;
  statusCode: C;
  statusMessage: string;
  retryAfterSeconds?: number;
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

export function cleanDescription(v: unknown): string | null {
  if (v === undefined || v === null) return '';
  if (typeof v !== 'string') return null;
  const t = v.trim();
  return t.length <= 80 ? t : null;
}
