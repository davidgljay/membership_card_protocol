import { describe, it, expect } from 'vitest';
import { mintPrivateCard, privateCardTrust, registerPrivateApps } from '../src/mintPrivateCard.js';

const b64u = (b: Uint8Array) => Buffer.from(b).toString('base64url');
const bytes = (...n: number[]) => new Uint8Array(n);

/** the answer of the stack's `POST /test/mint` (env/press-service/server.ts) */
const answer = () => ({
  scid: 'QmScid', card: 'ab'.repeat(32), publicKey: b64u(bytes(1, 2)), secretKey: b64u(bytes(3, 4)),
  keyRef: '1-QmKeyRef', version: 0, blob: 'cd'.repeat(32), header: b64u(bytes(5)), key: b64u(bytes(6, 7)), kemPublicKey: b64u(bytes(8)), recoveryReceivingKey: b64u(bytes(9)), epoch: 0,
  policy: { scid: 'QmPolicy', version: 0 },
  root: { scid: 'QmRoot', card: 'ef'.repeat(32), keyRef: '1-QmRootKey', version: 0, blob: '12'.repeat(32), key: b64u(bytes(10)), publicKey: b64u(bytes(11)), secretKey: b64u(bytes(12)), kemPublicKey: b64u(bytes(13)), recoveryReceivingKey: b64u(bytes(14)) },
  policyCard: { scid: 'QmPolicy', version: 0, blob: '34'.repeat(32), key: b64u(bytes(15)) },
  keyRecipients: [{ card: 'ef'.repeat(32), kemPublicKey: b64u(bytes(13)) }],
});
const fetchOf = (body: unknown, status = 200, seen: { url: string; method?: string; body?: string }[] = []) => (async (url: string, init?: RequestInit) => {
  seen.push({ url, ...(init?.method ? { method: init.method } : {}), ...(typeof init?.body === 'string' ? { body: init.body } : {}) });
  return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status });
}) as unknown as typeof fetch;

describe('mintPrivateCard (no stack: the request and the answer it reads)', () => {
  it('posts to /test/mint of the given press-service and decodes the card key and what a bundle needs (version, blob, content key, key reference, the root issuer and the policy card)', async () => {
    const seen: { url: string; method?: string }[] = [];
    const c = await mintPrivateCard({ pressServiceUrl: 'http://press.test/', fetch: fetchOf(answer(), 200, seen) });
    expect(seen).toEqual([{ url: 'http://press.test/test/mint', method: 'POST' }]);
    expect(c).toMatchObject({
      scid: 'QmScid', address: 'ab'.repeat(32), publicKey: bytes(1, 2), secretKey: bytes(3, 4), keyRef: '1-QmKeyRef', version: 0, blob: 'cd'.repeat(32), header: b64u(bytes(5)), key: b64u(bytes(6, 7)),
      kemPublicKey: bytes(8), recoveryReceivingKey: bytes(9), epoch: 0, policy: { scid: 'QmPolicy', version: 0 },
      policyCard: { scid: 'QmPolicy', version: 0, blob: '34'.repeat(32), key: b64u(bytes(15)) },
      keyRecipients: [{ card: 'ef'.repeat(32), kemPublicKey: bytes(13) }],
    });
    expect(c.root).toEqual({ scid: 'QmRoot', card: 'ef'.repeat(32), keyRef: '1-QmRootKey', version: 0, blob: '12'.repeat(32), key: b64u(bytes(10)), publicKey: bytes(11), secretKey: bytes(12), kemPublicKey: bytes(13), recoveryReceivingKey: bytes(14) });
  });
  it('refuses an error answer and a malformed one (including an old-shaped one without the bundle fields), never returning a half card', async () => {
    await expect(mintPrivateCard({ pressServiceUrl: 'http://x', fetch: fetchOf('nope', 500) })).rejects.toThrow(/500/);
    await expect(mintPrivateCard({ pressServiceUrl: 'http://x', fetch: fetchOf({ scid: 'x' }) })).rejects.toThrow(/unexpected/);
    const old = { scid: 'QmScid', card: 'ab'.repeat(32), publicKey: b64u(bytes(1, 2)), secretKey: b64u(bytes(3, 4)) };
    await expect(mintPrivateCard({ pressServiceUrl: 'http://x', fetch: fetchOf(old) })).rejects.toThrow(/unexpected/);
    const noRoot = { ...answer(), root: undefined };
    await expect(mintPrivateCard({ pressServiceUrl: 'http://x', fetch: fetchOf(noRoot) })).rejects.toThrow(/unexpected/);
  });
});

describe('privateCardTrust and registerPrivateApps', () => {
  it('reads the pinned press keys from /test/trust, and refuses a malformed answer', async () => {
    const t = await privateCardTrust({ pressServiceUrl: 'http://press.test', fetch: fetchOf({ net: 'n', id: 'p', cert: b64u(bytes(1)), attest: b64u(bytes(2)) }) });
    expect(t).toEqual({ net: 'n', id: 'p', cert: bytes(1), attest: bytes(2) });
    await expect(privateCardTrust({ pressServiceUrl: 'http://press.test', fetch: fetchOf({ net: 'n' }) })).rejects.toThrow(/unexpected/);
  });
  it('posts the apps to /test/app-list, and an error answer throws', async () => {
    const seen: { url: string; method?: string; body?: string }[] = [];
    await registerPrivateApps([{ scid: 'QmApp', key: 'k', branch: 'wallet' }], { pressServiceUrl: 'http://press.test', fetch: fetchOf({ ok: true }, 200, seen) });
    expect(seen[0]).toMatchObject({ url: 'http://press.test/test/app-list', method: 'POST' });
    expect(JSON.parse(seen[0]!.body!)).toEqual({ apps: [{ scid: 'QmApp', key: 'k', branch: 'wallet' }] });
    await expect(registerPrivateApps([], { pressServiceUrl: 'http://press.test', fetch: fetchOf('no', 404) })).rejects.toThrow(/404/);
  });
});
