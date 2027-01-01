// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from 'vitest';
import { utf8, unb64u, unhex, b64u } from '../src/bytes.js';
import { canonicalize, parseCanonical, parseStrict } from '../src/jcs.js';
import { parseObject, obj, str, int, hex32, date, b64u as sb64u } from '../src/schema.js';

const code = (f: () => unknown) => { try { f(); } catch (e) { return (e as { code?: string }).code; } return 'NO_ERROR'; };

describe('test 95: strict parsing', () => {
  it('RFC 8785 ordering and number form', () => {
    expect(canonicalize({ b: 1, a: [true, null, 'x'], é: 2 })).toBe('{"a":[true,null,"x"],"b":1,"é":2}');
    expect(canonicalize({ n: -0 })).toBe('{"n":0}');
  });
  it('rejects duplicate keys', () => { expect(code(() => parseStrict('{"a":1,"a":2}'))).toBe('DUPLICATE_KEY'); });
  it('rejects floats, exponents and leading zeros', () => {
    expect(code(() => parseStrict('{"a":1.5}'))).toBe('BAD_NUMBER');
    expect(code(() => parseStrict('{"a":1e3}'))).toBe('BAD_NUMBER');
    expect(code(() => parseStrict('{"a":01}'))).toBeDefined();
    expect(code(() => parseStrict('{"a":01}'))).not.toBe('NO_ERROR');
  });
  it('rejects non-canonical form (whitespace, key order, escapes)', () => {
    expect(code(() => parseCanonical(utf8('{"a":1, "b":2}')))).toBe('NOT_CANONICAL');
    expect(code(() => parseCanonical(utf8('{"b":1,"a":2}')))).toBe('NOT_CANONICAL');
    expect(code(() => parseCanonical(utf8('{"a":"\\u0041"}')))).toBe('NOT_CANONICAL');
    expect(parseCanonical(utf8('{"a":1,"b":[]}'))).toEqual({ a: 1, b: [] });
  });
  it('rejects bad UTF-8 and a BOM', () => {
    expect(code(() => parseCanonical(new Uint8Array([0x7b, 0xff, 0x7d])))).toBe('BAD_UTF8');
    expect(code(() => parseCanonical(new Uint8Array([0xef, 0xbb, 0xbf, 0x7b, 0x7d])))).toBeDefined();
    expect(code(() => parseCanonical(new Uint8Array([0xef, 0xbb, 0xbf, 0x7b, 0x7d])))).not.toBe('NO_ERROR');
  });
  it('rejects lone surrogates', () => { expect(code(() => canonicalize('\ud800'))).toBe('BAD_STRING'); });
  it('rejects bad hex (upper case, odd length, non-hex)', () => {
    expect(code(() => unhex('AB'))).toBe('BAD_HEX');
    expect(code(() => unhex('abc'))).toBe('BAD_HEX');
    expect(code(() => unhex('zz'))).toBe('BAD_HEX');
    expect(unhex('00ff')).toEqual(new Uint8Array([0, 255]));
  });
  it('base64url: unpadded, strict alphabet, zero trailing bits (R4-L4)', () => {
    expect(b64u(new Uint8Array([1, 2, 3, 4]))).toBe('AQIDBA');
    expect(unb64u('AQIDBA')).toEqual(new Uint8Array([1, 2, 3, 4]));
    expect(code(() => unb64u('AQIDBA=='))).toBe('BAD_BASE64URL');
    expect(code(() => unb64u('AQ+/'))).toBe('BAD_BASE64URL');
    expect(code(() => unb64u('AQIDBB'))).toBe('BAD_BASE64URL_BITS'); // BB: non-zero trailing bits
    expect(code(() => unb64u('A'))).toBe('BAD_BASE64URL');
  });
  const S = obj({ v: int(1, 1), id: hex32, at: date, k: sb64u(4) });
  const good = { v: 1, id: '00'.repeat(32), at: '2026-12-31T00:00:00Z', k: 'AQIDBA' };
  it('schema: unknown field, missing field, bad date forms', () => {
    expect(parseObject(S, utf8(canonicalize(good)))).toEqual(good);
    expect(code(() => parseObject(S, utf8(canonicalize({ ...good, x: 1 }))))).toBe('UNKNOWN_FIELD');
    const { k: _k, ...nok } = good; void _k;
    expect(code(() => parseObject(S, utf8(canonicalize(nok))))).toBe('MISSING_FIELD');
    for (const d of ['2026-12-31T00:00:00.000Z', '2026-12-31T00:00:00+00:00', '2026-12-31', '2026-02-30T00:00:00Z', '2026-12-31t00:00:00z'])
      expect(code(() => parseObject(S, utf8(canonicalize({ ...good, at: d }))))).toBe('BAD_DATE');
    expect(code(() => parseObject(S, utf8(canonicalize({ ...good, id: 'AB'.repeat(32) }))))).toBe('BAD_HEX');
  });
  void str;
});
