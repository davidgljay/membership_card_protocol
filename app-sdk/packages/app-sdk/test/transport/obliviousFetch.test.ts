import { describe, it, expect, vi } from 'vitest';
import { hpkeGenerateKeyConfig, hpkeOpen } from '../../src/crypto/hpke.js';
import { bytesToBase64Url, base64UrlToBytes } from '../../src/util/base64url.js';
import { HpkeObliviousProtocolTransport } from '../../src/transport/ObliviousProtocolTransport.js';
import { obliviousFetch, obliviousFetchJson, ObliviousFetchError } from '../../src/transport/obliviousFetch.js';
import type { ObliviousProtocolTransport } from '../../src/providers/ObliviousProtocolTransport.js';

// oblivious_transport.md §Oblivious Fetch / wallet.md §7.9 GET /fetch (2026-12-15).

const RELAY = 'https://relay.example.com';
const WS = 'https://wallet.example.com';
const TARGET = 'ws-target';
const SITE_URL = 'https://login.site.example/r/cap-123';

const utf8 = (s: string) => new TextEncoder().encode(s);

/** A minimal Response (Node's own Response class needs Buffer, which one test removes). */
const jsonResponse = (v: unknown) => ({ ok: true, status: 200, json: async () => v }) as unknown as Response;

/** A relay + gateway stand-in: opens the sealed envelope and lets `answer` reply. */
async function fakeNetwork(
  answer: (envelope: { method: string; path: string; headers: Record<string, string>; body?: string }) => { status: number; body: unknown },
  pinMode?: 'use' | 'verify'
) {
  const { config, secretKey } = await hpkeGenerateKeyConfig();
  const seen: string[] = [];
  const envelopes: { method: string; path: string; headers: Record<string, string>; body?: string }[] = [];
  const fetchStub = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    seen.push(url);
    if (url === `${WS}/ohttp/key-config`) {
      return jsonResponse({ kemId: config.kemId, kdfId: config.kdfId, aeadId: config.aeadId, publicKey: bytesToBase64Url(config.publicKey), targetId: TARGET });
    }
    if (url === `${RELAY}/ohttp/${TARGET}`) {
      const parsed = JSON.parse(init!.body as string) as { enc: string; ciphertext: string };
      const { plaintext, sealResponse } = await hpkeOpen(secretKey, { enc: base64UrlToBytes(parsed.enc), ciphertext: base64UrlToBytes(parsed.ciphertext) });
      const envelope = JSON.parse(new TextDecoder().decode(plaintext));
      envelopes.push(envelope);
      const a = answer(envelope);
      const sealed = await sealResponse(utf8(JSON.stringify({ status: a.status, headers: {}, body: bytesToBase64Url(utf8(JSON.stringify(a.body))) })));
      return jsonResponse({ nonce: bytesToBase64Url(sealed.nonce), ciphertext: bytesToBase64Url(sealed.ciphertext) });
    }
    throw new Error(`unexpected direct fetch to ${url}`);
  });
  const pinnedKeyConfigs = pinMode
    ? { [WS]: { kemId: config.kemId, kdfId: config.kdfId, aeadId: config.aeadId, publicKey: bytesToBase64Url(config.publicKey), targetId: TARGET, mode: pinMode } }
    : undefined;
  const transport = new HpkeObliviousProtocolTransport({ relayBaseUrl: RELAY, walletServiceBaseUrl: WS, fetch: fetchStub as unknown as typeof fetch, ...(pinnedKeyConfigs ? { pinnedKeyConfigs } : {}) });
  return { transport, seen, envelopes };
}

describe('obliviousFetch', () => {
  it('seals { method: GET, path: /fetch, body: { url } } to the wallet service and never contacts the site', async () => {
    const siteBody = utf8(JSON.stringify({ version: '2' }));
    const net = await fakeNetwork(() => ({ status: 200, body: { status: 200, content_type: 'application/json', body: bytesToBase64Url(siteBody) } }));
    const r = await net.transport.obliviousFetch(SITE_URL);
    expect(r).toEqual({ status: 200, contentType: 'application/json', body: siteBody });
    expect(obliviousFetchJson(r)).toEqual({ version: '2' });
    expect(net.envelopes).toHaveLength(1);
    const env = net.envelopes[0]!;
    expect(env.method).toBe('GET');
    expect(env.path).toBe('/fetch');
    expect(env.headers).toEqual({});
    expect(JSON.parse(new TextDecoder().decode(base64UrlToBytes(env.body!)))).toEqual({ url: SITE_URL });
    // Only the key config (from the wallet service) and the relay were contacted; the site URL appears nowhere.
    expect(net.seen.every((u) => u === `${WS}/ohttp/key-config` || u === `${RELAY}/ohttp/${TARGET}`)).toBe(true);
    expect(net.seen.some((u) => u.includes('login.site.example'))).toBe(false);
  });

  it('the standalone helper works with any transport (built on request())', async () => {
    const request = vi.fn(async () => ({ status: 200, headers: {}, body: utf8(JSON.stringify({ status: 200, content_type: 'application/ld+json', body: bytesToBase64Url(utf8('{}')) })) }));
    const t: ObliviousProtocolTransport = { request };
    const r = await obliviousFetch(t, SITE_URL);
    expect(r.contentType).toBe('application/ld+json');
    expect(request).toHaveBeenCalledWith({ kind: 'wallet_service' }, { method: 'GET', path: '/fetch', body: utf8(JSON.stringify({ url: SITE_URL })) });
  });

  it.each([
    [403, { error: 'FETCH_REFUSED_ADDRESS' }, 'FETCH_REFUSED_ADDRESS', undefined],
    [429, { error: 'FETCH_RATE_LIMITED' }, 'FETCH_RATE_LIMITED', undefined],
    [502, { error: 'FETCH_UPSTREAM_STATUS', upstream_status: 410 }, 'FETCH_UPSTREAM_STATUS', 410],
    [503, { error: 'FETCH_UNAVAILABLE' }, 'FETCH_UNAVAILABLE', undefined],
    [404, { error: 'Not reachable through the OHTTP gateway: GET /fetch' }, 'Not reachable through the OHTTP gateway: GET /fetch', undefined],
  ])('a gateway %i throws ObliviousFetchError with the code', async (status, body, code, upstream) => {
    const net = await fakeNetwork(() => ({ status, body }));
    const err = await net.transport.obliviousFetch(SITE_URL).catch((e) => e);
    expect(err).toBeInstanceOf(ObliviousFetchError);
    expect(err).toMatchObject({ code, status, upstreamStatus: upstream });
  });

  it('a malformed gateway answer is FETCH_GATEWAY_ERROR', async () => {
    const net = await fakeNetwork(() => ({ status: 200, body: { status: 200 } }));
    await expect(net.transport.obliviousFetch(SITE_URL)).rejects.toMatchObject({ code: 'FETCH_GATEWAY_ERROR' });
  });

  it('bypass (tests only) fetches the site directly, with no credentials, and never the gateway', async () => {
    const f = vi.fn(async () => new Response('{"a":1}', { status: 200, headers: { 'content-type': 'application/json' } }));
    const transport: ObliviousProtocolTransport = { request: vi.fn() };
    const r = await obliviousFetch(transport, SITE_URL, { bypass: true, fetch: f as unknown as typeof fetch });
    expect(obliviousFetchJson(r)).toEqual({ a: 1 });
    expect(f).toHaveBeenCalledWith(SITE_URL, { method: 'GET', credentials: 'omit', headers: { accept: 'application/json' } });
    expect(transport.request).not.toHaveBeenCalled();
    const f404 = vi.fn(async () => new Response('', { status: 404 }));
    await expect(obliviousFetch(transport, SITE_URL, { bypass: true, fetch: f404 as unknown as typeof fetch })).rejects.toMatchObject({ code: 'FETCH_UPSTREAM_STATUS', upstreamStatus: 404 });
  });

  it('runs without touching Buffer (browsers, Hermes)', async () => {
    const net = await fakeNetwork(() => ({ status: 200, body: { status: 200, content_type: 'application/json', body: bytesToBase64Url(utf8('{"ok":true}')) } }));
    // Deleting the global would also break Vitest's own worker IPC, which decodes
    // messages with Buffer while this test awaits real WebCrypto work. Instead,
    // Buffer throws whenever it is reached from the SDK's own source.
    const NodeBuffer = globalThis.Buffer;
    const SDK_SRC = /[\\/]app-sdk[\\/]packages[\\/]app-sdk[\\/](src|dist)[\\/]/;
    const touched: string[] = [];
    const guard = (): void => {
      const stack = new Error().stack ?? '';
      if (SDK_SRC.test(stack)) {
        touched.push(stack);
        throw new ReferenceError('Buffer is not defined');
      }
    };
    globalThis.Buffer = new Proxy(NodeBuffer, {
      get(target, prop, receiver) { guard(); return Reflect.get(target, prop, receiver); },
      apply(target, thisArg, args) { guard(); return Reflect.apply(target as unknown as (...a: unknown[]) => unknown, thisArg, args); },
      construct(target, args, newTarget) { guard(); return Reflect.construct(target as unknown as new (...a: unknown[]) => object, args, newTarget); },
    });
    try {
      const r = await net.transport.obliviousFetch(SITE_URL);
      expect(obliviousFetchJson(r)).toEqual({ ok: true });
    } finally {
      globalThis.Buffer = NodeBuffer;
    }
    expect(touched).toEqual([]);
  });

  // M3 (security review, 2026-12-15): unpinned, the key config is fetched from the device, which the gateway operator sees.
  it('warns once per transport when the wallet service key config is not pinned in use mode', async () => {
    const ok = () => ({ status: 200, body: { status: 200, content_type: 'application/json', body: bytesToBase64Url(utf8('{}')) } });
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      const unpinned = await fakeNetwork(ok);
      await unpinned.transport.obliviousFetch(SITE_URL);
      await unpinned.transport.obliviousFetch(SITE_URL);
      expect(warn).toHaveBeenCalledTimes(1);
      expect(String(warn.mock.calls[0]![0])).toMatch(/not pinned/);
      expect(String(warn.mock.calls[0]![0])).not.toContain('login.site.example');
      expect(unpinned.transport.keyConfigPinned({ kind: 'wallet_service' })).toBe(false);

      warn.mockClear();
      const verify = await fakeNetwork(ok, 'verify');
      await verify.transport.obliviousFetch(SITE_URL);
      expect(warn).toHaveBeenCalledTimes(1);

      warn.mockClear();
      const pinned = await fakeNetwork(ok, 'use');
      await pinned.transport.obliviousFetch(SITE_URL);
      expect(warn).not.toHaveBeenCalled();
      expect(pinned.transport.keyConfigPinned({ kind: 'wallet_service' })).toBe(true);
      // Pinned in use mode: the device never fetched the key config.
      expect(pinned.seen).not.toContain(`${WS}/ohttp/key-config`);

      // A transport that can't tell is not warned about; bypass never warns.
      warn.mockClear();
      const custom: ObliviousProtocolTransport = { request: vi.fn(async () => ({ status: 200, headers: {}, body: utf8(JSON.stringify({ status: 200, content_type: 'application/json', body: '' })) })) };
      await obliviousFetch(custom, SITE_URL);
      await obliviousFetch(unpinned.transport, SITE_URL, { bypass: true, fetch: (async () => new Response('{}', { status: 200 })) as unknown as typeof fetch });
      expect(warn).not.toHaveBeenCalled();
    } finally {
      warn.mockRestore();
    }
  });
});
