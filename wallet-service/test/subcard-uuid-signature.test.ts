import { describe, it, expect, vi } from 'vitest';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import {
  verifyUuidRegistrationEnvelope,
  resolveSubcardPubkey,
  type UuidRegistrationEnvelope,
  type UuidRegistrationPayload,
} from '../src/auth/subcard-uuid-signature.js';
import { canonicalize } from '../src/canonicalize.js';
import type { WalletServiceConfig } from '../src/config.js';
import { resetPressReaders, setPressReaders } from '../src/press/readers.js';
import { routeIdFromPubkey, subcardDocHash, subcardObj } from '../src/press/ids.js';
import { makeRegistry, subcardKeys } from './helpers/subcard-fixtures.js';

// No chain RPC, no IPFS gateway, no registry contract: the service reads the sub-card entry through RegistryReader.subHead only.
const CONFIG = {} as unknown as WalletServiceConfig;

function buildPayload(sc: ReturnType<typeof subcardKeys>, overrides: Partial<UuidRegistrationPayload> = {}): UuidRegistrationPayload {
  return {
    card_hash: '0x' + 'aa'.repeat(32),
    subcard_hash: sc.subcardHash,
    subcard_document: sc.document,
    uuids: [crypto.randomUUID()],
    timestamp: new Date().toISOString(),
    nonce: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url'),
    ...overrides,
  };
}

function sign(payload: UuidRegistrationPayload, secretKey: Uint8Array): string {
  return Buffer.from(ml_dsa44.sign(canonicalize(payload), secretKey)).toString('base64url');
}

describe('identifiers (press-core vectors)', () => {
  // Generated with press-core: pk = bytes (i mod 251) for 1312 bytes, holder scid QmHolderScid, a fixed document.
  const pk = new Uint8Array(1312).map((_, i) => i % 251);
  it('route id and registry object id match press-core', () => {
    expect(routeIdFromPubkey(pk)).toBe('f7a66d8db1a22ec1dc10120dbed644c3c581d56ca67059a19f45ac2394bf9c8b');
    expect(subcardObj('QmHolderScid', pk)).toBe('a68f60a4412c56fe406afeaf8066c36d7b8a60bb764c1d5d7b2144348f9082d2');
  });
  it('document hash matches press-core for a fixed document', () => {
    const doc = { v: 2, net: 'test', purpose: 'device', holder: { scid: 'QmHolderScid', key_ref: '0-abc', epoch: 3 }, app: { scid: 'QmAppScid', key_ref: '0-def' }, sub: { pubkey: 'AAECAw' }, capabilities: ['a', 'b'], limitations: [], issued_at: '2026-12-31T00:00:00Z', attestation_level: 'T1', nonce: 'AAAAAAAAAAAAAAAAAAAAAA', sub_signature: 'x', app_signature: 'y', holder_signature: 'z' };
    expect(subcardDocHash(doc)).toBe('1e4c3e20ac4ef3dd5a4aa29ef7dc69449c2975e1cc14f91d9f0e515e993bc9f6');
  });
});

describe('resolveSubcardPubkey', () => {
  it('resolves the registered public key from the document and the registry entry', async () => {
    const sc = subcardKeys();
    const registry = makeRegistry(sc);
    const result = await resolveSubcardPubkey(CONFIG, sc.subcardHash, sc.document, registry);
    expect(result).toEqual({ ok: true, pubkeyB64: sc.pubkeyB64, state: 'active' });
    expect(registry.calls).toEqual([sc.obj]);
  });

  it('resolves a registry-deregistered sub-card just like an active one: resolution does not gate on the entry state', async () => {
    // `deregistered` is the registry's permanent state (one of the three deregistration orders). It is not a proxy for the wallet
    // service's own UUID-pool bookkeeping, so a valid signature from such a sub-card must still resolve; the state is returned.
    const sc = subcardKeys();
    const result = await resolveSubcardPubkey(CONFIG, sc.subcardHash, sc.document, makeRegistry(sc, { state: 'deregistered' }));
    expect(result).toEqual({ ok: true, pubkeyB64: sc.pubkeyB64, state: 'deregistered' });
  });

  it('answers with codes: not registered, document does not match the entry, route mismatch, malformed, registry failure', async () => {
    const sc = subcardKeys();
    expect(await resolveSubcardPubkey(CONFIG, sc.subcardHash, sc.document, makeRegistry(sc, { missing: true }))).toMatchObject({ ok: false, code: 'SUBCARD_NOT_REGISTERED' });
    expect(await resolveSubcardPubkey(CONFIG, sc.subcardHash, sc.document, makeRegistry(sc, { docHash: 'ee'.repeat(32) }))).toMatchObject({ ok: false, code: 'SUBCARD_DOC_MISMATCH' });
    expect(await resolveSubcardPubkey(CONFIG, '0x' + 'cc'.repeat(32), sc.document, makeRegistry(sc))).toMatchObject({ ok: false, code: 'SUBCARD_ROUTE_MISMATCH' });
    expect(await resolveSubcardPubkey(CONFIG, sc.subcardHash, { sub: {} }, makeRegistry(sc))).toMatchObject({ ok: false, code: 'SUBCARD_DOC_MALFORMED' });
    expect(await resolveSubcardPubkey(CONFIG, sc.subcardHash, undefined, makeRegistry(sc))).toMatchObject({ ok: false, code: 'SUBCARD_DOC_MALFORMED' });
    expect(await resolveSubcardPubkey(CONFIG, sc.subcardHash, sc.document, makeRegistry(sc, { fails: true }))).toMatchObject({ ok: false, code: 'REGISTRY_UNAVAILABLE' });
  });

  it('a document the registry did not register cannot stand in for one it did (tampered key, same route claimed)', async () => {
    const sc = subcardKeys();
    const attacker = subcardKeys();
    // The attacker presents its own document and key but claims the victim's route id: the route id of its key differs.
    const r = await resolveSubcardPubkey(CONFIG, sc.subcardHash, attacker.document, makeRegistry(sc));
    expect(r).toMatchObject({ ok: false, code: 'SUBCARD_ROUTE_MISMATCH' });
  });

  it('with no readers wired the answer is the code PRESS_NOT_CONFIGURED, never a silent allow', async () => {
    resetPressReaders();
    const sc = subcardKeys();
    expect(await resolveSubcardPubkey(CONFIG, sc.subcardHash, sc.document)).toMatchObject({ ok: false, code: 'PRESS_NOT_CONFIGURED' });
  });

  it('uses the process-wide readers when none are passed', async () => {
    const sc = subcardKeys();
    const registry = makeRegistry(sc);
    const never = async (): Promise<never> => { throw new Error('unused'); };
    setPressReaders({ registry: { status: never, entry: never, entries: never, subHead: registry.subHead, appList: never }, blobs: { getBlob: never, getDidLog: never }, keys: { keyFor: async () => null } });
    try {
      expect(await resolveSubcardPubkey(CONFIG, sc.subcardHash, sc.document)).toMatchObject({ ok: true });
    } finally {
      resetPressReaders();
    }
  });
});

describe('verifyUuidRegistrationEnvelope', () => {
  it('accepts a validly signed envelope', async () => {
    const sc = subcardKeys();
    const payload = buildPayload(sc);
    const envelope: UuidRegistrationEnvelope = { payload, signature: sign(payload, sc.secretKey) };
    expect((await verifyUuidRegistrationEnvelope(CONFIG, envelope, makeRegistry(sc))).ok).toBe(true);
  });

  it('accepts a validly signed envelope for a sub-card whose registry entry is deregistered', async () => {
    // Full-pipeline version of the resolve test: UUID registration eligibility depends only on proving key control.
    const sc = subcardKeys();
    const payload = buildPayload(sc);
    const envelope: UuidRegistrationEnvelope = { payload, signature: sign(payload, sc.secretKey) };
    expect((await verifyUuidRegistrationEnvelope(CONFIG, envelope, makeRegistry(sc, { state: 'deregistered' }))).ok).toBe(true);
  });

  it('rejects when the route id of the document key does not match subcard_hash', async () => {
    const sc = subcardKeys();
    const wrong = subcardKeys();
    const payload = buildPayload(sc, { subcard_document: wrong.document });
    const envelope: UuidRegistrationEnvelope = { payload, signature: sign(payload, wrong.secretKey) };
    const result = await verifyUuidRegistrationEnvelope(CONFIG, envelope, makeRegistry(sc));
    expect(result).toMatchObject({ ok: false, code: 'SUBCARD_ROUTE_MISMATCH' });
  });

  it("rejects a signature made with a different sub-card's key (wrong signer)", async () => {
    const sc = subcardKeys();
    const attacker = subcardKeys();
    const payload = buildPayload(sc);
    const envelope: UuidRegistrationEnvelope = { payload, signature: sign(payload, attacker.secretKey) };
    const result = await verifyUuidRegistrationEnvelope(CONFIG, envelope, makeRegistry(sc));
    expect(result).toMatchObject({ ok: false, code: 'SIGNATURE_INVALID' });
  });

  it('rejects a tampered payload (signature no longer matches)', async () => {
    const sc = subcardKeys();
    const payload = buildPayload(sc);
    const signature = sign(payload, sc.secretKey);
    const envelope: UuidRegistrationEnvelope = { payload: { ...payload, uuids: [crypto.randomUUID(), crypto.randomUUID()] }, signature };
    expect((await verifyUuidRegistrationEnvelope(CONFIG, envelope, makeRegistry(sc))).ok).toBe(false);
  });

  it('rejects a missing/empty signature', async () => {
    const sc = subcardKeys();
    const envelope: UuidRegistrationEnvelope = { payload: buildPayload(sc), signature: '' };
    expect((await verifyUuidRegistrationEnvelope(CONFIG, envelope, makeRegistry(sc))).ok).toBe(false);
  });

  it('opens no network connection of its own: a stub that fails every call leaves the check passing (row 273)', async () => {
    const stub = vi.fn(async () => { throw new Error('network call attempted'); });
    vi.stubGlobal('fetch', stub);
    try {
      const sc = subcardKeys();
      const payload = buildPayload(sc);
      const envelope: UuidRegistrationEnvelope = { payload, signature: sign(payload, sc.secretKey) };
      expect((await verifyUuidRegistrationEnvelope(CONFIG, envelope, makeRegistry(sc))).ok).toBe(true);
      expect(stub).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
