// Regression test for the @noble/hashes double-resolution bug: Nitro's
// node-server build previously flattened two coexisting copies of
// @noble/hashes (pulled in at 2.0.1 by @noble/post-quantum and at 1.8.0 by
// viem's dependency chain) into a single `.output/server/node_modules`
// copy that satisfied only one consumer's import style, causing every
// route that touched both dependency chains in the same bundled chunk
// (e.g. POST /accounts/challenge, which uses viem/ox's keccak256 and
// touches @noble/post-quantum's ml_dsa44 via shared auth code) to crash at
// import time with ERR_PACKAGE_PATH_NOT_EXPORTED.
//
// `vitest run` never catches this because vitest resolves each package
// from its own isolated node_modules copy (source resolution), never
// through Nitro's rollup bundler. This test is the only thing in the
// suite that actually runs `.output/server/index.mjs` — the real
// bundled artifact — over real HTTP, so it would have caught this bug.
//
// Requires `npm run build:node` to have been run first, and a reachable
// Postgres at DATABASE_URL (same as the rest of the suite) plus the other
// env vars documented in .env.example. Skips itself with a clear message
// if the build output is missing, rather than failing confusingly.

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { AeadId, CipherSuite, KdfId, KemId } from 'hpke-js';
import { gcm } from '@noble/ciphers/aes.js';
import { startNodeServerHarness, type NodeServerHarness } from './node-server-harness.js';

const SUITE = new CipherSuite({ kem: KemId.DhkemX25519HkdfSha256, kdf: KdfId.HkdfSha256, aead: AeadId.Aes256Gcm });

/** Seals an envelope as the SDK does and returns the opened answer from POST /ohttp/gateway. */
async function throughGateway(baseUrl: string, envelope: unknown): Promise<{ status: number; headers?: Record<string, string>; body?: string }> {
  const kc = (await (await fetch(`${baseUrl}/ohttp/key-config`)).json()) as { publicKey: string };
  const pk = await SUITE.kem.deserializePublicKey(new Uint8Array(Buffer.from(kc.publicKey, 'base64url')).buffer);
  const sender = await SUITE.createSenderContext({ recipientPublicKey: pk });
  const ct = new Uint8Array(await sender.seal(new TextEncoder().encode(JSON.stringify(envelope))));
  const key = new Uint8Array(await sender.export(new TextEncoder().encode('card-protocol-ohttp-response-v1'), 32));
  const res = await fetch(`${baseUrl}/ohttp/gateway`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ enc: Buffer.from(sender.enc).toString('base64url'), ciphertext: Buffer.from(ct).toString('base64url') }),
  });
  const sealed = (await res.json()) as { nonce: string; ciphertext: string };
  const plain = gcm(key, new Uint8Array(Buffer.from(sealed.nonce, 'base64url'))).decrypt(new Uint8Array(Buffer.from(sealed.ciphertext, 'base64url')));
  return JSON.parse(new TextDecoder().decode(plain));
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const outputEntry = path.resolve(__dirname, '../../.output-node-server/server/index.mjs');
const hasBuildOutput = existsSync(outputEntry);

describe.runIf(hasBuildOutput)('bundled node-server smoke test', () => {
  let harness: NodeServerHarness;

  beforeAll(async () => {
    harness = await startNodeServerHarness({ env: { OHTTP_CORS_ORIGINS: 'https://my.membershipcard.io' } });
  }, 20_000);

  afterAll(async () => {
    await harness?.teardown();
  });

  it('POST /accounts/challenge does not crash with ERR_PACKAGE_PATH_NOT_EXPORTED', async () => {
    const res = await fetch(`${harness.baseUrl}/accounts/challenge`, { method: 'POST' });
    const body = await res.text();

    expect(body).not.toContain('ERR_PACKAGE_PATH_NOT_EXPORTED');
    expect(res.status).toBeLessThan(500);

    const parsed = JSON.parse(body);
    expect(typeof parsed.challenge).toBe('string');
    expect(typeof parsed.expires_at).toBe('string');
  });

  it('GET /ohttp/key-config has CORS for an allowlisted origin only; no other route has CORS (wallet.md §7.9)', async () => {
    const allowed = await fetch(`${harness.baseUrl}/ohttp/key-config`, { headers: { origin: 'https://my.membershipcard.io' } });
    expect(allowed.status).toBe(200);
    expect(allowed.headers.get('access-control-allow-origin')).toBe('https://my.membershipcard.io');
    expect(allowed.headers.get('access-control-allow-credentials')).toBeNull();
    expect(allowed.headers.get('vary')).toContain('Origin');
    expect(typeof (await allowed.json()).publicKey).toBe('string');

    const other = await fetch(`${harness.baseUrl}/ohttp/key-config`, { headers: { origin: 'https://evil.example' } });
    expect(other.status).toBe(200);
    expect(other.headers.get('access-control-allow-origin')).toBeNull();

    const pre = await fetch(`${harness.baseUrl}/ohttp/key-config`, {
      method: 'OPTIONS',
      headers: { origin: 'https://my.membershipcard.io', 'access-control-request-method': 'GET' },
    });
    expect(pre.status).toBe(204);
    expect(pre.headers.get('access-control-allow-methods')).toBe('GET');
    expect(pre.headers.get('access-control-max-age')).toBe('600');

    const badPre = await fetch(`${harness.baseUrl}/ohttp/key-config`, {
      method: 'OPTIONS',
      headers: { origin: 'https://evil.example', 'access-control-request-method': 'GET' },
    });
    expect(badPre.status).toBe(403);
    expect(badPre.headers.get('access-control-allow-origin')).toBeNull();

    for (const [method, route] of [['POST', '/accounts/challenge'], ['POST', '/ohttp/gateway'], ['GET', '/health']] as const) {
      const r = await fetch(`${harness.baseUrl}${route}`, { method, headers: { origin: 'https://my.membershipcard.io' } });
      expect(r.headers.get('access-control-allow-origin'), route).toBeNull();
    }
  });

  it('/fetch has no plaintext route: 404 for every method (wallet.md §7.9, gateway-only)', async () => {
    for (const method of ['GET', 'POST', 'PUT']) {
      const r = await fetch(`${harness.baseUrl}/fetch?url=${encodeURIComponent('https://example.com/')}`, {
        method,
        ...(method === 'GET' ? {} : { body: JSON.stringify({ url: 'https://example.com/' }), headers: { 'content-type': 'application/json' } }),
      });
      expect(r.status, method).toBe(404);
    }
  });

  it('GET /fetch through the real gateway: sealed request, sealed refusal', async () => {
    const enc = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
    const dec = (b?: string) => JSON.parse(Buffer.from(b ?? '', 'base64url').toString('utf8'));
    let r = await throughGateway(harness.baseUrl, { method: 'GET', path: '/fetch', headers: {}, body: enc({ url: 'https://127.0.0.1/r' }) });
    expect([r.status, dec(r.body)]).toEqual([400, { error: 'FETCH_REFUSED_URL' }]);
    r = await throughGateway(harness.baseUrl, { method: 'GET', path: '/fetch', headers: {}, body: enc({ url: 'http://login.example.org/r' }) });
    expect([r.status, dec(r.body)]).toEqual([400, { error: 'FETCH_REFUSED_SCHEME' }]);
  });

  it('refuses to start with FETCH_ALLOW_PRIVATE_FOR_TESTS=1 outside NODE_ENV=test or an explicit insecure dev run', async () => {
    const child = spawn(process.execPath, [outputEntry], {
      env: { ...process.env, NODE_ENV: 'production', WALLET_SERVICE_INSECURE_DEV: '', FETCH_ALLOW_PRIVATE_FOR_TESTS: '1', PORT: String(30000 + Math.floor(Math.random() * 5000)), HOST: '127.0.0.1' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stderr = '';
    child.stderr?.on('data', (c) => (stderr += c.toString()));
    const code = await new Promise<number | null>((resolve) => {
      const t = setTimeout(() => {
        child.kill();
        resolve(null);
      }, 8000);
      child.on('exit', (c) => {
        clearTimeout(t);
        resolve(c);
      });
    });
    expect(code).toBe(1);
    expect(stderr).toContain('FETCH_ALLOW_PRIVATE_FOR_TESTS=1 is refused');
  });

  it('GET /health does not crash with ERR_PACKAGE_PATH_NOT_EXPORTED', async () => {
    const res = await fetch(`${harness.baseUrl}/health`);
    const body = await res.text();

    expect(body).not.toContain('ERR_PACKAGE_PATH_NOT_EXPORTED');
    expect(res.status).toBeLessThan(500);
  });
});

if (!hasBuildOutput) {
  describe('bundled node-server smoke test', () => {
    it.skip(`skipped: run "npm run build:node" first (missing ${outputEntry})`, () => {});
  });
}
