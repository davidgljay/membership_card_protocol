import { describe, it, expect } from 'vitest';
import { mintPrivateCard } from '../src/mintPrivateCard.js';

const b64u = (b: Uint8Array) => Buffer.from(b).toString('base64url');

describe('mintPrivateCard (no stack: the request and the answer it reads)', () => {
  it('posts to /test/mint of the given press-service and decodes the card key', async () => {
    const seen: { url: string; method?: string }[] = [];
    const f = (async (url: string, init?: RequestInit) => {
      seen.push({ url, ...(init?.method ? { method: init.method } : {}) });
      return new Response(JSON.stringify({ scid: 'QmScid', card: 'ab'.repeat(32), publicKey: b64u(new Uint8Array([1, 2])), secretKey: b64u(new Uint8Array([3, 4])) }));
    }) as unknown as typeof fetch;
    const c = await mintPrivateCard({ pressServiceUrl: 'http://press.test/', fetch: f });
    expect(seen).toEqual([{ url: 'http://press.test/test/mint', method: 'POST' }]);
    expect(c).toEqual({ scid: 'QmScid', address: 'ab'.repeat(32), publicKey: new Uint8Array([1, 2]), secretKey: new Uint8Array([3, 4]) });
  });
  it('refuses an error answer and a malformed one, never returning a half card', async () => {
    const bad = (async () => new Response('nope', { status: 500 })) as unknown as typeof fetch;
    await expect(mintPrivateCard({ pressServiceUrl: 'http://x', fetch: bad })).rejects.toThrow(/500/);
    const odd = (async () => new Response(JSON.stringify({ scid: 'x' }))) as unknown as typeof fetch;
    await expect(mintPrivateCard({ pressServiceUrl: 'http://x', fetch: odd })).rejects.toThrow(/unexpected/);
  });
});
