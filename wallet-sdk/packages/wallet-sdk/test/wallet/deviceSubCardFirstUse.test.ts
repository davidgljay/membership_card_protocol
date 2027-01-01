import { describe, it, expect, vi } from 'vitest';
import { mlDsa44GenerateKeypair, mlDsa44Sign, mlDsa44Verify, routeIdFromPubkey, cardIdFromScid } from '@membership-card-protocol/app-sdk';
import type { SecureKeyProvider, ObliviousProtocolTransport } from '@membership-card-protocol/app-sdk';
import { ensureDeviceSubCard, listDeviceSubCards, type DeviceSubCardBuilder } from '../../src/wallet/deviceSubCard.js';
import { removeDevice } from '../../src/wallet/devices.js';
import { makeStorage, makeSecureKeyProvider } from '../helpers/walletFixtures.js';

const CARD_A = cardIdFromScid('QmCardAScid00001');
const CARD_B = cardIdFromScid('QmCardBScid00001');

function harness(result: { registered: boolean; code?: string; certificate?: unknown } = { registered: true, certificate: { ok: 1 } }) {
  const storage = makeStorage();
  const secureKeyProvider: SecureKeyProvider = makeSecureKeyProvider();
  const requests: unknown[] = [];
  const builderInputs: Array<{ cardId: string; subPublicKey: Uint8Array }> = [];
  const build: DeviceSubCardBuilder = vi.fn(async (input) => {
    builderInputs.push({ cardId: input.cardId, subPublicKey: input.subPublicKey });
    // The sub-card proves control of its own key through the callback, as press-core's builder would with a raw key.
    const popSignature = await input.signAsSub(new TextEncoder().encode('pop'));
    return { v: 1, kind: 'subcard-register', card: input.cardId, sub: Array.from(input.subPublicKey.slice(0, 4)), pop: Array.from(popSignature.slice(0, 4)), capabilities: input.capabilities };
  });
  const registerSubCard = vi.fn(async (request: unknown) => {
    requests.push(request);
    return result;
  });
  const base = { storageProvider: storage, secureKeyProvider, build, registerSubCard, capabilities: ['auth_response'] };
  return { storage, secureKeyProvider, requests, builderInputs, build, registerSubCard, base };
}

describe('device sub-card on first use of a card (wallet.md 0.3 section 4.1, section 7.7)', () => {
  it('registers one sub-card for (this device, this card) through the press registrar, and only once', async () => {
    const h = harness();
    const first = await ensureDeviceSubCard({ ...h.base, cardId: CARD_A });
    expect(first.status).toBe('registered');
    expect(h.registerSubCard).toHaveBeenCalledTimes(1);
    expect(first.cardId).toBe(CARD_A);
    expect(first.routeId).toBe(routeIdFromPubkey(first.subCardPublicKey));
    // The key is held by the SecureKeyProvider and proved itself through it.
    expect(await h.secureKeyProvider.getPublicKey(first.subCardKeyId)).toEqual(first.subCardPublicKey);
    expect(h.builderInputs).toEqual([{ cardId: CARD_A, subPublicKey: first.subCardPublicKey }]);

    const again = await ensureDeviceSubCard({ ...h.base, cardId: CARD_A });
    expect(again.status).toBe('existing');
    expect(again.routeId).toBe(first.routeId);
    expect(h.registerSubCard).toHaveBeenCalledTimes(1);
    expect(h.build).toHaveBeenCalledTimes(1);
  });

  it('a second card gets its own key and route id; nothing joins the two', async () => {
    const h = harness();
    const a = await ensureDeviceSubCard({ ...h.base, cardId: CARD_A });
    const b = await ensureDeviceSubCard({ ...h.base, cardId: CARD_B });
    expect(b.status).toBe('registered');
    expect(b.subCardKeyId).not.toBe(a.subCardKeyId);
    expect(b.routeId).not.toBe(a.routeId);
    expect(b.subCardPublicKey).not.toEqual(a.subCardPublicKey);
    expect((await listDeviceSubCards(h.storage)).map((r) => r.cardId).sort()).toEqual([CARD_A, CARD_B].sort());
    // Every registration request names one card.
    for (const r of h.requests) expect(JSON.stringify(r)).not.toContain(r === h.requests[0] ? CARD_B : CARD_A);
  });

  it('takes no wallet_id and no slot session: nothing of the slot reaches the builder, the registrar or storage', async () => {
    const h = harness();
    const walletId = 'ab'.repeat(32);
    await ensureDeviceSubCard({ ...h.base, cardId: CARD_A });
    const seen = JSON.stringify([h.requests, [...h.storage.store.keys()], [...h.storage.store.values()].map((v) => new TextDecoder().decode(v))]);
    expect(seen).not.toContain(walletId);
    expect(seen).not.toMatch(/session|wallet_id|walletId|Bearer/);
    expect(Object.keys(h.base).some((k) => /wallet|session|transport/i.test(k))).toBe(false);
  });

  it('a refused registration keeps the same device key and is retried with it, never a second key', async () => {
    const h = harness({ registered: false, code: 'PRESS_UNREACHABLE' });
    const refused = await ensureDeviceSubCard({ ...h.base, cardId: CARD_A });
    expect(refused).toMatchObject({ status: 'refused', code: 'PRESS_UNREACHABLE', cardId: CARD_A });
    expect(h.secureKeyProvider.generateKey).toHaveBeenCalledTimes(1);
    // A refused sub-card is not recorded as registered.
    expect((await listDeviceSubCards(h.storage)).filter((r) => r.state === 'registered')).toEqual([]);

    h.registerSubCard.mockResolvedValueOnce({ registered: true });
    const retried = await ensureDeviceSubCard({ ...h.base, cardId: CARD_A });
    expect(retried.status).toBe('registered');
    expect(h.secureKeyProvider.generateKey).toHaveBeenCalledTimes(1);
    expect(retried.subCardKeyId).toBe(refused.subCardKeyId);
    expect(retried.subCardPublicKey).toEqual(refused.subCardPublicKey);
  });

  it('two calls at once for one card register once', async () => {
    const h = harness();
    const [x, y] = await Promise.all([ensureDeviceSubCard({ ...h.base, cardId: CARD_A }), ensureDeviceSubCard({ ...h.base, cardId: CARD_A })]);
    expect(h.registerSubCard).toHaveBeenCalledTimes(1);
    expect(x.routeId).toBe(y.routeId);
  });

  it('refuses a card id that is not a card id (64 lowercase hex): a wallet_id-shaped or key-derived value is the caller mixing things up', async () => {
    const h = harness();
    await expect(ensureDeviceSubCard({ ...h.base, cardId: 'not-a-card-id' })).rejects.toThrow(/card id/);
    expect(h.registerSubCard).not.toHaveBeenCalled();
  });
});

describe('retiring this device deregisters each per-card sub-card on its own, with no slot session', () => {
  it('sends one DELETE per (device, card) to /cards/{card}/subcards/{route}, signed by that sub-card, carrying neither wallet_id nor an Authorization header', async () => {
    const h = harness();
    const a = await ensureDeviceSubCard({ ...h.base, cardId: CARD_A });
    const b = await ensureDeviceSubCard({ ...h.base, cardId: CARD_B });
    const { deregisterDeviceSubCards } = await import('../../src/wallet/deviceSubCard.js');
    const calls: Array<{ path: string; method: string; headers?: Record<string, string> | undefined; body: string }> = [];
    const transport: ObliviousProtocolTransport = {
      request: async (_d, o) => {
        calls.push({ path: o.path, method: o.method, headers: o.headers, body: new TextDecoder().decode(o.body ?? new Uint8Array()) });
        return { status: 204, headers: {}, body: new Uint8Array() };
      },
    };
    const out = await deregisterDeviceSubCards({ transport, storageProvider: h.storage, secureKeyProvider: h.secureKeyProvider });
    expect(out.map((o) => [o.cardId, o.deregistered]).sort()).toEqual([[CARD_A, true], [CARD_B, true]].sort());
    expect(calls.map((c) => [c.method, c.path]).sort()).toEqual(
      [['DELETE', `/cards/${CARD_A}/subcards/${a.routeId}`], ['DELETE', `/cards/${CARD_B}/subcards/${b.routeId}`]].sort()
    );
    for (const c of calls) {
      expect(c.headers?.['authorization']).toBeUndefined();
      expect(c.body).not.toMatch(/wallet_id|session/);
    }
    // Each envelope is signed by that card's own device sub-card key.
    const envA = JSON.parse(calls.find((c) => c.path.includes(CARD_A))!.body) as { payload: Record<string, string>; signature: string };
    expect(envA.payload['card_hash']).toBe(CARD_A);
    const { canonicalize, base64UrlToBytes } = await import('@membership-card-protocol/app-sdk');
    expect(mlDsa44Verify(a.subCardPublicKey, canonicalize(envA.payload), base64UrlToBytes(envA.signature))).toBe(true);
    void mlDsa44GenerateKeypair; void mlDsa44Sign; void removeDevice;
  });
});
