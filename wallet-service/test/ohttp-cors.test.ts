/**
 * CORS on GET /ohttp/key-config only (wallet.md §7.9, approved by David
 * 2026-12-15). The real-HTTP check (headers on the wire, other routes
 * without CORS) is in test/integration/bundled-server-smoke.test.ts.
 */
import { describe, it, expect, afterEach } from 'vitest';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { keyConfigCorsHeaders, keyConfigPreflight, parseOhttpCorsOrigins } from '../src/ohttp-cors.js';
import { loadConfig, resetConfigCache } from '../src/config.js';

const A = 'https://my.membershipcard.io';
const B = 'https://my-dev.membershipcard.io';
const list = [A, B];

describe('GET /ohttp/key-config CORS headers', () => {
  it('reflects an allowlisted origin exactly; Vary: Origin always; never credentials or *', () => {
    expect(keyConfigCorsHeaders(A, list)).toEqual({ Vary: 'Origin', 'Access-Control-Allow-Origin': A });
    expect(keyConfigCorsHeaders(B, list)).toEqual({ Vary: 'Origin', 'Access-Control-Allow-Origin': B });
    for (const o of ['https://evil.example', `${A}.evil.example`, 'http://my.membershipcard.io', 'null', undefined]) {
      expect(keyConfigCorsHeaders(o, list)).toEqual({ Vary: 'Origin' });
    }
    expect(keyConfigCorsHeaders(A, [])).toEqual({ Vary: 'Origin' });
  });

  it('preflight: 204 with GET only for an allowlisted origin, else 403 with no CORS headers', () => {
    const ok = keyConfigPreflight(A, 'GET', list);
    expect(ok.status).toBe(204);
    expect(ok.headers).toEqual({
      Vary: 'Origin',
      'Access-Control-Allow-Origin': A,
      'Access-Control-Allow-Methods': 'GET',
      'Access-Control-Max-Age': '600',
    });
    expect(Object.keys(ok.headers)).not.toContain('Access-Control-Allow-Credentials');
    for (const [o, m] of [['https://evil.example', 'GET'], [undefined, 'GET'], [A, 'POST'], [A, 'PUT']] as const) {
      const r = keyConfigPreflight(o, m, list);
      expect(r.status).toBe(403);
      expect(r.headers).toEqual({ Vary: 'Origin' });
    }
    expect(keyConfigPreflight(A, 'GET', []).status).toBe(403);
  });

  it('parses the allowlist strictly', () => {
    expect(parseOhttpCorsOrigins(undefined)).toEqual([]);
    expect(parseOhttpCorsOrigins('')).toEqual([]);
    expect(parseOhttpCorsOrigins(` ${A} , ${B},${A}`)).toEqual([A, B]);
    for (const bad of ['*', 'null', `${A}/`, `${A}/path`, 'my.membershipcard.io']) {
      expect(() => parseOhttpCorsOrigins(bad)).toThrow();
    }
  });
});

describe('config: OHTTP_CORS_ORIGINS', () => {
  const saved = process.env['OHTTP_CORS_ORIGINS'];
  afterEach(() => {
    if (saved === undefined) delete process.env['OHTTP_CORS_ORIGINS'];
    else process.env['OHTTP_CORS_ORIGINS'] = saved;
    resetConfigCache();
  });

  it('is loaded like the other variables (empty by default)', () => {
    if (!process.env['DATABASE_URL']) return; // loadConfig needs the full test env (source /tmp/wsenv.sh)
    delete process.env['OHTTP_CORS_ORIGINS'];
    resetConfigCache();
    expect(loadConfig().OHTTP_CORS_ORIGINS).toEqual([]);
    process.env['OHTTP_CORS_ORIGINS'] = `${A},${B}`;
    resetConfigCache();
    expect(loadConfig().OHTTP_CORS_ORIGINS).toEqual([A, B]);
  });
});

describe('no other route sends CORS headers', () => {
  it('only the key-config handlers reference CORS', () => {
    const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../server');
    const offenders: string[] = [];
    const walk = (dir: string) => {
      for (const name of readdirSync(dir)) {
        const p = path.join(dir, name);
        if (statSync(p).isDirectory()) walk(p);
        else if (/\.ts$/.test(name) && /Access-Control-|ohttp-cors|\.options\.ts$/i.test(readFileSync(p, 'utf8') + name)) {
          offenders.push(path.relative(root, p));
        }
      }
    };
    walk(root);
    expect(offenders.sort()).toEqual(['routes/ohttp/key-config.get.ts', 'routes/ohttp/key-config.options.ts']);
  });
});
