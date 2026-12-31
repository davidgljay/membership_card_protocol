// SPDX-License-Identifier: Apache-2.0
// RFC 8785 canonical JSON (the subset the format uses: strings, safe integers, booleans, null,
// arrays, objects) and the strict "checked as received" parser of PCF 4.0.
import { FormatError, fromUtf8, utf8 } from './bytes.js';

export type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

function checkString(s: string): void {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) throw new FormatError('BAD_STRING', 'lone surrogate');
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) throw new FormatError('BAD_STRING', 'lone surrogate');
  }
}

export function canonicalize(v: unknown): string {
  if (v === null) return 'null';
  switch (typeof v) {
    case 'boolean': return v ? 'true' : 'false';
    case 'string': checkString(v); return JSON.stringify(v);
    case 'number':
      if (!Number.isSafeInteger(v)) throw new FormatError('BAD_NUMBER', 'only safe integers are allowed');
      return Object.is(v, -0) ? '0' : String(v);
    case 'object': {
      if (Array.isArray(v)) return '[' + v.map(canonicalize).join(',') + ']';
      const o = v as Record<string, unknown>;
      const keys = Object.keys(o).filter((k) => o[k] !== undefined).sort(); // UTF-16 code unit order, as RFC 8785
      return '{' + keys.map((k) => { checkString(k); return JSON.stringify(k) + ':' + canonicalize(o[k]); }).join(',') + '}';
    }
    default: throw new FormatError('BAD_VALUE', typeof v);
  }
}
export const canonBytes = (v: unknown): Uint8Array => utf8(canonicalize(v));

/** Strict JSON parser: rejects duplicate keys, floats, exponents, leading zeros, trailing data. */
export function parseStrict(text: string): Json {
  let i = 0;
  const err = (m: string): never => { throw new FormatError('BAD_JSON', `${m} at ${i}`); };
  const ws = () => { while (text[i] === ' ' || text[i] === '\n' || text[i] === '\r' || text[i] === '\t') i++; };
  function str(): string {
    if (text[i] !== '"') err('expected string');
    let j = i + 1;
    while (j < text.length) {
      const c = text.charCodeAt(j);
      if (c === 0x22) break;
      if (c < 0x20) err('control character');
      if (c === 0x5c) j++;
      j++;
    }
    if (text[j] !== '"') err('unterminated string');
    const raw = text.slice(i, j + 1);
    let s: string;
    try { s = JSON.parse(raw) as string; } catch { return err('bad escape'); }
    i = j + 1; checkString(s); return s;
  }
  function val(): Json {
    ws();
    const c = text[i];
    if (c === '{') {
      i++; const o: { [k: string]: Json } = {}; ws();
      if (text[i] === '}') { i++; return o; }
      for (;;) {
        ws(); const k = str();
        if (Object.prototype.hasOwnProperty.call(o, k)) throw new FormatError('DUPLICATE_KEY', k);
        ws(); if (text[i] !== ':') err('expected :'); i++;
        Object.defineProperty(o, k, { value: val(), enumerable: true, writable: true, configurable: true });
        ws();
        if (text[i] === ',') { i++; continue; }
        if (text[i] === '}') { i++; return o; }
        err('expected , or }');
      }
    }
    if (c === '[') {
      i++; const a: Json[] = []; ws();
      if (text[i] === ']') { i++; return a; }
      for (;;) {
        a.push(val()); ws();
        if (text[i] === ',') { i++; continue; }
        if (text[i] === ']') { i++; return a; }
        err('expected , or ]');
      }
    }
    if (c === '"') return str();
    if (text.startsWith('true', i)) { i += 4; return true; }
    if (text.startsWith('false', i)) { i += 5; return false; }
    if (text.startsWith('null', i)) { i += 4; return null; }
    const m = /^-?(0|[1-9][0-9]*)/.exec(text.slice(i, i + 20));
    if (!m) return err('unexpected token');
    const after = text[i + m[0].length];
    if (after === '.' || after === 'e' || after === 'E') throw new FormatError('BAD_NUMBER', 'float or exponent');
    const n = Number(m[0]);
    if (!Number.isSafeInteger(n) || m[0] === '-0') throw new FormatError('BAD_NUMBER', m[0]);
    i += m[0].length; return n;
  }
  const out = val(); ws();
  if (i !== text.length) err('trailing data');
  return out;
}

/** Parse bytes as received: strict UTF-8, strict JSON, and the bytes must equal the RFC 8785 form of what they parse to. */
export function parseCanonical(bytes: Uint8Array): Json {
  const text = fromUtf8(bytes);
  const v = parseStrict(text);
  if (canonicalize(v) !== text) throw new FormatError('NOT_CANONICAL');
  return v;
}
