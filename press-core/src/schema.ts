// SPDX-License-Identifier: Apache-2.0
// Tiny strict schema validator for the objects of PCF 4.8: exact member sets (unknown and missing
// members refused), one date format, lowercase hex, strict unpadded base64url.
import { FormatError, unb64u } from './bytes.js';
import { type Json, parseCanonical } from './jcs.js';

export type S =
  | { t: 'str'; max?: number | undefined } | { t: 'int'; min?: number | undefined; max?: number | undefined } | { t: 'bool' }
  | { t: 'hex'; n: number } | { t: 'date' } | { t: 'b64u'; n?: number | undefined }
  | { t: 'null' } | { t: 'lit'; v: string | number | boolean | null } | { t: 'enum'; v: (string | number)[] }
  | { t: 'nullable'; s: S } | { t: 'arr'; s: S; max?: number | undefined } | { t: 'obj'; f: Record<string, S> }
  | { t: 'any' } | { t: 'oneOf'; s: S[] } | { t: 'opt'; s: S } | { t: 're'; re: RegExp; max: number } | { t: 'zeros' };

export const str = (max?: number): S => ({ t: 'str', max });
export const int = (min?: number, max?: number): S => ({ t: 'int', min, max });
export const bool: S = { t: 'bool' };
export const hex32: S = { t: 'hex', n: 32 };
export const hexN = (n: number): S => ({ t: 'hex', n });
export const date: S = { t: 'date' };
export const b64u = (n?: number): S => ({ t: 'b64u', n });
export const lit = (v: string | number | boolean | null): S => ({ t: 'lit', v });
export const oneOfLit = (...v: (string | number)[]): S => ({ t: 'enum', v });
export const nullable = (s: S): S => ({ t: 'nullable', s });
export const arr = (s: S, max?: number): S => ({ t: 'arr', s, max });
export const obj = (f: Record<string, S>): S => ({ t: 'obj', f });
export const any: S = { t: 'any' };
/** A reference text (identifier, versionId, multihash): a pattern and a length cap, never free text. */
export const re = (r: RegExp, max = 128): S => ({ t: 're', re: r, max });
/** Padding: base64url of zero bytes, i.e. only 'A' characters (any length; PCF 4.8, SPEC-QUESTIONS Q-pad). */
export const zeros: S = { t: 'zeros' };
export const opt = (s: S): S => ({ t: 'opt', s });
export const oneOf = (...s: S[]): S => ({ t: 'oneOf', s });

export const DATE_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
export function isDate(s: unknown): s is string {
  if (typeof s !== 'string' || !DATE_RE.test(s)) return false;
  const t = Date.parse(s);
  return Number.isFinite(t) && new Date(t).toISOString().replace('.000Z', 'Z') === s;
}

export function validate(s: S, v: unknown, path = '$'): void {
  const bad = (code: string, m = ''): never => { throw new FormatError(code, `${path} ${m}`.trim()); };
  switch (s.t) {
    case 'any': return;
    case 're': if (typeof v !== 'string' || v.length > s.max || !s.re.test(v)) bad('BAD_REFERENCE', 'reference text'); return;
    case 'zeros': if (typeof v !== 'string' || !/^A*$/.test(v)) bad('BAD_PADDING'); return;
    case 'str': if (typeof v !== 'string' || (s.max !== undefined && v.length > s.max)) bad('BAD_TYPE', 'string'); return;
    case 'int':
      if (typeof v !== 'number' || !Number.isSafeInteger(v) || (s.min !== undefined && v < s.min) || (s.max !== undefined && v > s.max)) bad('BAD_TYPE', 'integer');
      return;
    case 'bool': if (typeof v !== 'boolean') bad('BAD_TYPE', 'boolean'); return;
    case 'null': if (v !== null) bad('BAD_TYPE', 'null'); return;
    case 'lit': if (v !== s.v) bad('BAD_VALUE', `expected ${String(s.v)}`); return;
    case 'enum': if (!s.v.includes(v as string | number)) bad('BAD_VALUE', 'enum'); return;
    case 'hex': if (typeof v !== 'string' || !new RegExp(`^[0-9a-f]{${s.n * 2}}$`).test(v)) bad('BAD_HEX', `hex${s.n}`); return;
    case 'date': if (!isDate(v)) bad('BAD_DATE'); return;
    case 'b64u': {
      if (typeof v !== 'string') bad('BAD_TYPE', 'string');
      const b = unb64u(v as string);
      if (s.n !== undefined && b.length !== s.n) bad('BAD_LENGTH', `${s.n} bytes`);
      return;
    }
    case 'nullable': if (v === null) return; validate(s.s, v, path); return;
    case 'opt': validate(s.s, v, path); return;
    case 'arr':
      if (!Array.isArray(v) || (s.max !== undefined && v.length > s.max)) bad('BAD_TYPE', 'array');
      (v as unknown[]).forEach((x, i) => validate(s.s, x, `${path}[${i}]`));
      return;
    case 'oneOf': {
      for (const alt of s.s) { try { validate(alt, v, path); return; } catch { /* next */ } }
      bad('BAD_VALUE', 'no alternative matched'); return;
    }
    case 'obj': {
      if (v === null || typeof v !== 'object' || Array.isArray(v)) bad('BAD_TYPE', 'object');
      const o = v as Record<string, unknown>;
      for (const k of Object.keys(o)) if (!(k in s.f)) throw new FormatError('UNKNOWN_FIELD', `${path}.${k}`);
      for (const [k, sub] of Object.entries(s.f)) {
        if (!(k in o)) { if (sub.t === 'opt') continue; throw new FormatError('MISSING_FIELD', `${path}.${k}`); }
        validate(sub, o[k], `${path}.${k}`);
      }
      return;
    }
  }
}

/** Parse bytes as received (strict UTF-8, no duplicate keys, canonical form) and validate against a schema. */
export function parseObject<T>(schema: S, bytes: Uint8Array): T {
  const v: Json = parseCanonical(bytes);
  validate(schema, v);
  return v as unknown as T;
}
