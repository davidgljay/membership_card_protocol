import { describe, it, expect, vi } from 'vitest';
import { hpkeGenerateKeyConfig, hpkeOpen } from '../../src/crypto/hpke.js';
import { bytesToBase64Url, base64UrlToBytes } from '../../src/util/base64url.js';
import { HpkeObliviousProtocolTransport, PinnedKeyConfigMismatchError } from '../../src/transport/ObliviousProtocolTransport.js';

const RELAY_BASE_URL = 'https://relay.example.com';
const WALLET_SERVICE_BASE_URL = 'https://wallet.example.com';
const WALLET_SERVICE_TARGET_ID = 'wallet-service-target';

describe('HpkeObliviousProtocolTransport', () => {
  it('fetches the destination key config, then routes the sealed request through the relay (never directly to the destination)', async () => {
    const { config, secretKey } = await hpkeGenerateKeyConfig();
    let keyConfigRequested = false;

    const fetchStub = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === `${WALLET_SERVICE_BASE_URL}/ohttp/key-config`) {
        keyConfigRequested = true;
        return new Response(
          JSON.stringify({
            kemId: config.kemId,
            kdfId: config.kdfId,
            aeadId: config.aeadId,
            publicKey: bytesToBase64Url(config.publicKey),
            targetId: WALLET_SERVICE_TARGET_ID,
          }),
          { status: 200 }
        );
      }
      if (url === `${RELAY_BASE_URL}/ohttp/${WALLET_SERVICE_TARGET_ID}`) {
        const parsed = JSON.parse(init!.body as string) as { enc: string; ciphertext: string };
        const { plaintext, sealResponse } = await hpkeOpen(secretKey, {
          enc: base64UrlToBytes(parsed.enc),
          ciphertext: base64UrlToBytes(parsed.ciphertext),
        });
        const envelope = JSON.parse(new TextDecoder().decode(plaintext)) as { path: string };
        expect(envelope.path).toBe('/accounts');
        const response = await sealResponse(
          new TextEncoder().encode(JSON.stringify({ status: 201, headers: {}, body: undefined }))
        );
        return new Response(
          JSON.stringify({
            nonce: bytesToBase64Url(response.nonce),
            ciphertext: bytesToBase64Url(response.ciphertext),
          }),
          { status: 200 }
        );
      }
      throw new Error(`unexpected fetch to ${url} — device must never call the destination directly`);
    });

    const transport = new HpkeObliviousProtocolTransport({
      relayBaseUrl: RELAY_BASE_URL,
      walletServiceBaseUrl: WALLET_SERVICE_BASE_URL,
      fetch: fetchStub as unknown as typeof fetch,
    });

    const result = await transport.request({ kind: 'wallet_service' }, { method: 'POST', path: '/accounts' });

    expect(keyConfigRequested).toBe(true);
    expect(result.status).toBe(201);
    // Every fetch call target was either the destination's key-config
    // endpoint or the relay — never the destination's actual API path.
    for (const call of fetchStub.mock.calls) {
      const url = String(call[0]);
      expect(url === `${WALLET_SERVICE_BASE_URL}/ohttp/key-config` || url.startsWith(RELAY_BASE_URL)).toBe(
        true
      );
    }
  });

  it('a full round trip against a press destination completes correctly, including a request body', async () => {
    const { config, secretKey } = await hpkeGenerateKeyConfig();
    const pressBaseUrl = 'https://press.example.com';
    const targetId = 'press-target-1';

    const fetchStub = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === `${pressBaseUrl}/ohttp/key-config`) {
        return new Response(
          JSON.stringify({
            kemId: config.kemId,
            kdfId: config.kdfId,
            aeadId: config.aeadId,
            publicKey: bytesToBase64Url(config.publicKey),
            targetId,
          }),
          { status: 200 }
        );
      }
      if (url === `${RELAY_BASE_URL}/ohttp/${targetId}`) {
        const parsed = JSON.parse(init!.body as string) as { enc: string; ciphertext: string };
        const { plaintext, sealResponse } = await hpkeOpen(secretKey, {
          enc: base64UrlToBytes(parsed.enc),
          ciphertext: base64UrlToBytes(parsed.ciphertext),
        });
        const envelope = JSON.parse(new TextDecoder().decode(plaintext)) as {
          path: string;
          body?: string;
        };
        expect(envelope.path).toBe('/open-offer/claim');
        expect(envelope.body).toBe(bytesToBase64Url(new TextEncoder().encode('claim-payload')));
        const response = await sealResponse(
          new TextEncoder().encode(
            JSON.stringify({
              status: 200,
              headers: {},
              body: bytesToBase64Url(new TextEncoder().encode('claim-accepted')),
            })
          )
        );
        return new Response(
          JSON.stringify({
            nonce: bytesToBase64Url(response.nonce),
            ciphertext: bytesToBase64Url(response.ciphertext),
          }),
          { status: 200 }
        );
      }
      throw new Error(`unexpected fetch to ${url}`);
    });

    const transport = new HpkeObliviousProtocolTransport({
      relayBaseUrl: RELAY_BASE_URL,
      walletServiceBaseUrl: WALLET_SERVICE_BASE_URL,
      fetch: fetchStub as unknown as typeof fetch,
    });

    const result = await transport.request(
      { kind: 'press', baseUrl: pressBaseUrl },
      { method: 'POST', path: '/open-offer/claim', body: new TextEncoder().encode('claim-payload') }
    );

    expect(result.status).toBe(200);
    expect(new TextDecoder().decode(result.body)).toBe('claim-accepted');
  });

  it('the relay never sees the plaintext path or body', async () => {
    const { config, secretKey } = await hpkeGenerateKeyConfig();

    let capturedRelayBody: string | undefined;
    const fetchStub = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === `${WALLET_SERVICE_BASE_URL}/ohttp/key-config`) {
        return new Response(
          JSON.stringify({
            kemId: config.kemId,
            kdfId: config.kdfId,
            aeadId: config.aeadId,
            publicKey: bytesToBase64Url(config.publicKey),
            targetId: WALLET_SERVICE_TARGET_ID,
          }),
          { status: 200 }
        );
      }
      capturedRelayBody = init!.body as string;
      const parsed = JSON.parse(capturedRelayBody) as { enc: string; ciphertext: string };
      const { sealResponse } = await hpkeOpen(secretKey, {
        enc: base64UrlToBytes(parsed.enc),
        ciphertext: base64UrlToBytes(parsed.ciphertext),
      });
      const response = await sealResponse(
        new TextEncoder().encode(JSON.stringify({ status: 200, headers: {} }))
      );
      return new Response(
        JSON.stringify({
          nonce: bytesToBase64Url(response.nonce),
          ciphertext: bytesToBase64Url(response.ciphertext),
        }),
        { status: 200 }
      );
    });

    const transport = new HpkeObliviousProtocolTransport({
      relayBaseUrl: RELAY_BASE_URL,
      walletServiceBaseUrl: WALLET_SERVICE_BASE_URL,
      fetch: fetchStub as unknown as typeof fetch,
    });

    await transport.request(
      { kind: 'wallet_service' },
      { method: 'POST', path: '/keyrings/super-secret-id' }
    );

    expect(capturedRelayBody).toBeDefined();
    expect(capturedRelayBody).not.toContain('/keyrings/super-secret-id');
    expect(capturedRelayBody).not.toContain('super-secret-id');
  });

  it('bypass mode calls the destination directly and skips the relay entirely', async () => {
    const fetchStub = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      expect(url).toBe(`${WALLET_SERVICE_BASE_URL}/health`);
      return new Response('ok', { status: 200 });
    });

    const transport = new HpkeObliviousProtocolTransport({
      relayBaseUrl: RELAY_BASE_URL,
      walletServiceBaseUrl: WALLET_SERVICE_BASE_URL,
      fetch: fetchStub as unknown as typeof fetch,
    });

    const result = await transport.request(
      { kind: 'wallet_service' },
      { method: 'GET', path: '/health', bypass: true }
    );

    expect(fetchStub).toHaveBeenCalledTimes(1);
    expect(result.status).toBe(200);
    expect(new TextDecoder().decode(result.body)).toBe('ok');
  });

  it('caches the key config across requests within the TTL (only one key-config fetch for two requests)', async () => {
    const { config, secretKey } = await hpkeGenerateKeyConfig();
    let keyConfigFetches = 0;

    const fetchStub = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === `${WALLET_SERVICE_BASE_URL}/ohttp/key-config`) {
        keyConfigFetches++;
        return new Response(
          JSON.stringify({
            kemId: config.kemId,
            kdfId: config.kdfId,
            aeadId: config.aeadId,
            publicKey: bytesToBase64Url(config.publicKey),
            targetId: WALLET_SERVICE_TARGET_ID,
          }),
          { status: 200 }
        );
      }
      const parsed = JSON.parse(init!.body as string) as { enc: string; ciphertext: string };
      const { sealResponse } = await hpkeOpen(secretKey, {
        enc: base64UrlToBytes(parsed.enc),
        ciphertext: base64UrlToBytes(parsed.ciphertext),
      });
      const response = await sealResponse(
        new TextEncoder().encode(JSON.stringify({ status: 200, headers: {} }))
      );
      return new Response(
        JSON.stringify({
          nonce: bytesToBase64Url(response.nonce),
          ciphertext: bytesToBase64Url(response.ciphertext),
        }),
        { status: 200 }
      );
    });

    const transport = new HpkeObliviousProtocolTransport({
      relayBaseUrl: RELAY_BASE_URL,
      walletServiceBaseUrl: WALLET_SERVICE_BASE_URL,
      fetch: fetchStub as unknown as typeof fetch,
    });

    await transport.request({ kind: 'wallet_service' }, { method: 'GET', path: '/a' });
    await transport.request({ kind: 'wallet_service' }, { method: 'GET', path: '/b' });

    expect(keyConfigFetches).toBe(1);
  });
});

// ─── Pinned key configs and the browser path (oblivious_transport.md, 2026-12-15) ───

interface Destination {
  baseUrl: string;
  targetId: string;
  config: Awaited<ReturnType<typeof hpkeGenerateKeyConfig>>['config'];
  secretKey: Uint8Array;
}

async function makeDestination(baseUrl: string, targetId: string): Promise<Destination> {
  const { config, secretKey } = await hpkeGenerateKeyConfig();
  return { baseUrl, targetId, config, secretKey };
}

function published(d: Destination) {
  return {
    kemId: d.config.kemId,
    kdfId: d.config.kdfId,
    aeadId: d.config.aeadId,
    publicKey: bytesToBase64Url(d.config.publicKey),
    targetId: d.targetId,
  };
}

/** A fake network: each destination serves its key config; the relay opens with the matching secret key. */
function fakeNetwork(destinations: Destination[], served: Map<string, ReturnType<typeof published>> = new Map()) {
  const relayBodies: string[] = [];
  const relayHeaders: Array<Record<string, string>> = [];
  const fetchStub = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    for (const d of destinations) {
      if (url === `${d.baseUrl}/ohttp/key-config`) {
        return new Response(JSON.stringify(served.get(d.baseUrl) ?? published(d)), { status: 200 });
      }
    }
    for (const d of destinations) {
      if (url === `${RELAY_BASE_URL}/ohttp/${d.targetId}`) {
        relayBodies.push(init!.body as string);
        relayHeaders.push(init!.headers as Record<string, string>);
        const parsed = JSON.parse(init!.body as string) as { enc: string; ciphertext: string };
        const { plaintext, sealResponse } = await hpkeOpen(d.secretKey, {
          enc: base64UrlToBytes(parsed.enc),
          ciphertext: base64UrlToBytes(parsed.ciphertext),
        });
        const envelope = JSON.parse(new TextDecoder().decode(plaintext)) as { path: string };
        const response = await sealResponse(
          new TextEncoder().encode(
            JSON.stringify({ status: 200, headers: {}, body: bytesToBase64Url(new TextEncoder().encode(envelope.path)) })
          )
        );
        return new Response(
          JSON.stringify({ nonce: bytesToBase64Url(response.nonce), ciphertext: bytesToBase64Url(response.ciphertext) }),
          { status: 200 }
        );
      }
    }
    throw new Error(`unexpected fetch to ${url}`);
  });
  const urls = () => fetchStub.mock.calls.map((c) => String(c[0]));
  return { fetchStub, relayBodies, relayHeaders, urls };
}

describe('HpkeObliviousProtocolTransport: pinned key configs', () => {
  it("mode 'use' (the default): the pinned config is used and key-config is never fetched", async () => {
    const ws = await makeDestination(WALLET_SERVICE_BASE_URL, WALLET_SERVICE_TARGET_ID);
    const net = fakeNetwork([ws]);
    const transport = new HpkeObliviousProtocolTransport({
      relayBaseUrl: RELAY_BASE_URL,
      walletServiceBaseUrl: WALLET_SERVICE_BASE_URL,
      fetch: net.fetchStub as unknown as typeof fetch,
      pinnedKeyConfigs: { [`${WALLET_SERVICE_BASE_URL}/`]: published(ws) }, // trailing slash ignored
    });

    for (const path of ['/a', '/b', '/c']) {
      const r = await transport.request({ kind: 'wallet_service' }, { method: 'GET', path });
      expect(new TextDecoder().decode(r.body)).toBe(path);
    }
    expect(net.urls()).toEqual(Array(3).fill(`${RELAY_BASE_URL}/ohttp/${WALLET_SERVICE_TARGET_ID}`));
  });

  it('a pinned key wins over whatever the destination would serve (a swapped key is never used)', async () => {
    const ws = await makeDestination(WALLET_SERVICE_BASE_URL, WALLET_SERVICE_TARGET_ID);
    const attacker = await makeDestination(WALLET_SERVICE_BASE_URL, WALLET_SERVICE_TARGET_ID);
    const net = fakeNetwork([ws], new Map([[WALLET_SERVICE_BASE_URL, published(attacker)]]));
    const transport = new HpkeObliviousProtocolTransport({
      relayBaseUrl: RELAY_BASE_URL,
      walletServiceBaseUrl: WALLET_SERVICE_BASE_URL,
      fetch: net.fetchStub as unknown as typeof fetch,
      pinnedKeyConfigs: { [WALLET_SERVICE_BASE_URL]: published(ws) },
    });
    const r = await transport.request({ kind: 'wallet_service' }, { method: 'GET', path: '/x' });
    expect(r.status).toBe(200); // opened with the real key: sealed to the pinned one
  });

  it('unpinned destinations are unchanged: fetched from the destination itself and cached', async () => {
    const ws = await makeDestination(WALLET_SERVICE_BASE_URL, WALLET_SERVICE_TARGET_ID);
    const press = await makeDestination('https://press.example.com', 'press-target-1');
    const net = fakeNetwork([ws, press]);
    const transport = new HpkeObliviousProtocolTransport({
      relayBaseUrl: RELAY_BASE_URL,
      walletServiceBaseUrl: WALLET_SERVICE_BASE_URL,
      fetch: net.fetchStub as unknown as typeof fetch,
      pinnedKeyConfigs: { [WALLET_SERVICE_BASE_URL]: published(ws) },
    });
    await transport.request({ kind: 'press', baseUrl: press.baseUrl }, { method: 'POST', path: '/p1' });
    await transport.request({ kind: 'press', baseUrl: press.baseUrl }, { method: 'POST', path: '/p2' });
    await transport.request({ kind: 'wallet_service' }, { method: 'GET', path: '/w' });
    expect(net.urls()).toEqual([
      'https://press.example.com/ohttp/key-config',
      `${RELAY_BASE_URL}/ohttp/press-target-1`,
      `${RELAY_BASE_URL}/ohttp/press-target-1`,
      `${RELAY_BASE_URL}/ohttp/${WALLET_SERVICE_TARGET_ID}`,
    ]);
  });

  it("mode 'verify': fetches from the destination and proceeds when it equals the pin", async () => {
    const ws = await makeDestination(WALLET_SERVICE_BASE_URL, WALLET_SERVICE_TARGET_ID);
    const net = fakeNetwork([ws]);
    const transport = new HpkeObliviousProtocolTransport({
      relayBaseUrl: RELAY_BASE_URL,
      walletServiceBaseUrl: WALLET_SERVICE_BASE_URL,
      fetch: net.fetchStub as unknown as typeof fetch,
      pinnedKeyConfigs: { [WALLET_SERVICE_BASE_URL]: { ...published(ws), mode: 'verify' } },
    });
    await transport.request({ kind: 'wallet_service' }, { method: 'GET', path: '/a' });
    await transport.request({ kind: 'wallet_service' }, { method: 'GET', path: '/b' });
    expect(net.urls()).toEqual([
      `${WALLET_SERVICE_BASE_URL}/ohttp/key-config`,
      `${RELAY_BASE_URL}/ohttp/${WALLET_SERVICE_TARGET_ID}`,
      `${RELAY_BASE_URL}/ohttp/${WALLET_SERVICE_TARGET_ID}`,
    ]);
  });

  it("mode 'verify': a served key (or target id or suite) that differs from the pin is refused before anything is sent", async () => {
    const ws = await makeDestination(WALLET_SERVICE_BASE_URL, WALLET_SERVICE_TARGET_ID);
    const rotated = await makeDestination(WALLET_SERVICE_BASE_URL, WALLET_SERVICE_TARGET_ID);
    const cases: Array<[ReturnType<typeof published>, string]> = [
      [published(rotated), 'publicKey'],
      [{ ...published(ws), targetId: 'other-target' }, 'targetId'],
      [{ ...published(ws), kemId: 0x0010 }, 'kemId'],
    ];
    for (const [served, field] of cases) {
      const net = fakeNetwork([ws], new Map([[WALLET_SERVICE_BASE_URL, served]]));
      const transport = new HpkeObliviousProtocolTransport({
        relayBaseUrl: RELAY_BASE_URL,
        walletServiceBaseUrl: WALLET_SERVICE_BASE_URL,
        fetch: net.fetchStub as unknown as typeof fetch,
        pinnedKeyConfigs: { [WALLET_SERVICE_BASE_URL]: { ...published(ws), mode: 'verify' } },
      });
      const attempt = transport.request({ kind: 'wallet_service' }, { method: 'POST', path: '/accounts', body: new Uint8Array([1]) });
      await expect(attempt).rejects.toBeInstanceOf(PinnedKeyConfigMismatchError);
      await expect(
        transport.request({ kind: 'wallet_service' }, { method: 'POST', path: '/accounts' })
      ).rejects.toThrow(new RegExp(`does not match the pinned one \\(${field} differs\\)`));
      expect(net.relayBodies).toHaveLength(0);
      expect(net.urls().every((u) => u === `${WALLET_SERVICE_BASE_URL}/ohttp/key-config`)).toBe(true);
    }
  });

  it('rejects a malformed pin at construction', () => {
    const base = { relayBaseUrl: RELAY_BASE_URL, walletServiceBaseUrl: WALLET_SERVICE_BASE_URL };
    const pin = { kemId: 0x20, kdfId: 1, aeadId: 2, publicKey: 'AAAA', targetId: 't' };
    expect(() => new HpkeObliviousProtocolTransport({ ...base, pinnedKeyConfigs: { x: { ...pin, targetId: '' } } })).toThrow();
    expect(() => new HpkeObliviousProtocolTransport({ ...base, pinnedKeyConfigs: { x: { ...pin, publicKey: '' } } })).toThrow();
    expect(() =>
      new HpkeObliviousProtocolTransport({ ...base, pinnedKeyConfigs: { x: { ...pin, mode: 'trust' as never } } })
    ).toThrow();
  });
});

describe('HpkeObliviousProtocolTransport: browser path', () => {
  it('key-config is fetched directly from the destination, never through the relay', async () => {
    const ws = await makeDestination(WALLET_SERVICE_BASE_URL, WALLET_SERVICE_TARGET_ID);
    const press = await makeDestination('https://press.example.com', 'press-target-1');
    const net = fakeNetwork([ws, press]);
    const transport = new HpkeObliviousProtocolTransport({
      relayBaseUrl: RELAY_BASE_URL,
      walletServiceBaseUrl: WALLET_SERVICE_BASE_URL,
      fetch: net.fetchStub as unknown as typeof fetch,
    });
    await transport.request({ kind: 'wallet_service' }, { method: 'GET', path: '/a' });
    await transport.request({ kind: 'press', baseUrl: press.baseUrl }, { method: 'GET', path: '/b' });
    const keyConfigUrls = net.urls().filter((u) => u.endsWith('/ohttp/key-config'));
    expect(keyConfigUrls).toEqual([`${WALLET_SERVICE_BASE_URL}/ohttp/key-config`, 'https://press.example.com/ohttp/key-config']);
    expect(net.urls().filter((u) => u.startsWith(RELAY_BASE_URL)).every((u) => /\/ohttp\/[^/]+$/.test(u) && !u.includes('key-config'))).toBe(true);
    // Key-config fetches are plain GETs: no body, no credentials option, nothing that could carry state.
    for (const call of net.fetchStub.mock.calls.filter((c) => String(c[0]).endsWith('/key-config'))) {
      expect(call[1]).toBeUndefined();
    }
  });

  it('uses the global fetch when none is injected, and POSTs the custom content type to the relay', async () => {
    const ws = await makeDestination(WALLET_SERVICE_BASE_URL, WALLET_SERVICE_TARGET_ID);
    const net = fakeNetwork([ws]);
    vi.stubGlobal('fetch', net.fetchStub);
    try {
      const transport = new HpkeObliviousProtocolTransport({
        relayBaseUrl: RELAY_BASE_URL,
        walletServiceBaseUrl: WALLET_SERVICE_BASE_URL,
        pinnedKeyConfigs: { [WALLET_SERVICE_BASE_URL]: published(ws) },
      });
      await transport.request({ kind: 'wallet_service' }, { method: 'GET', path: '/a' });
    } finally {
      vi.unstubAllGlobals();
    }
    expect(net.fetchStub).toHaveBeenCalledTimes(1);
    expect(net.relayHeaders[0]).toEqual({ 'content-type': 'application/x-card-protocol-ohttp+hpke' });
  });

  it("the largest legitimate request (a 1 MiB holder-details PUT) fits under the relay's default 2.5 MiB body cap", async () => {
    // relay/src/utils/ohttp_guard.ts DEFAULT_OHTTP_MAX_BODY_BYTES; wallet-service MAX_DETAILS_CIPHERTEXT_BYTES.
    const RELAY_DEFAULT_MAX_BODY_BYTES = 2.5 * 1024 * 1024;
    const MAX_DETAILS_CIPHERTEXT_BYTES = 1024 * 1024;
    const ws = await makeDestination(WALLET_SERVICE_BASE_URL, WALLET_SERVICE_TARGET_ID);
    const net = fakeNetwork([ws]);
    const transport = new HpkeObliviousProtocolTransport({
      relayBaseUrl: RELAY_BASE_URL,
      walletServiceBaseUrl: WALLET_SERVICE_BASE_URL,
      fetch: net.fetchStub as unknown as typeof fetch,
      pinnedKeyConfigs: { [WALLET_SERVICE_BASE_URL]: published(ws) },
    });
    const blob = bytesToBase64Url(new Uint8Array(MAX_DETAILS_CIPHERTEXT_BYTES).fill(0xab));
    const body = new TextEncoder().encode(JSON.stringify({ encrypted_details_blob: blob }));
    await transport.request(
      { kind: 'wallet_service' },
      {
        method: 'PUT',
        path: `/accounts/0x${'ab'.repeat(32)}/details`,
        headers: { authorization: `Bearer ${'t'.repeat(512)}`, 'content-type': 'application/json' },
        body,
      }
    );
    const relayBytes = new TextEncoder().encode(net.relayBodies[0]!).length;
    expect(relayBytes).toBeGreaterThan(2_400_000); // ~2.49 MB: the cap is "just above" this
    expect(relayBytes).toBeLessThan(RELAY_DEFAULT_MAX_BODY_BYTES);
  });
});
