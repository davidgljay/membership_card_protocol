import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { Pool } from 'pg';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { handleUuidRegistration, type RawUuidRegistrationBody } from '../src/routes/subcard-uuid-registration.js';
import { canonicalize } from '../src/canonicalize.js';
import type { UuidRegistrationPayload } from '../src/auth/subcard-uuid-signature.js';
import type { WalletServiceConfig } from '../src/config.js';
import type { SubcardRegistry } from '../src/auth/subcard-uuid-signature.js';
import { makeRegistry, subcardKeys, type TestSubcard } from './helpers/subcard-fixtures.js';

const DATABASE_URL =
  process.env['DATABASE_URL'] ?? 'postgres://wallet_service:wallet_service@localhost:5433/wallet_service';

const CONFIG = {
  RELAY_BASE_URL: 'http://relay.example.test',
} as unknown as WalletServiceConfig;

function makeRegistryClient(sc: TestSubcard, overrides: { state?: 'active' | 'deregistered' } = {}): SubcardRegistry {
  return makeRegistry(sc, overrides);
}

function buildPayload(cardHash: string, sc: TestSubcard, overrides: Partial<UuidRegistrationPayload> = {}) {
  return {
    card_hash: cardHash,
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

function envelopeFor(
  payload: UuidRegistrationPayload,
  secretKey: Uint8Array,
  signatureOverride?: string
): RawUuidRegistrationBody {
  return {
    payload,
    signature: signatureOverride ?? sign(payload, secretKey),
  };
}

describe('handleUuidRegistration (notification_relay.md v0.8 §POST .../uuids)', () => {
  let pool: Pool;

  beforeAll(() => {
    pool = new Pool({ connectionString: DATABASE_URL });
  });

  afterAll(async () => {
    await pool.end();
  });

  it('accepts a validly signed request and registers the UUIDs', async () => {
    const sc = subcardKeys();
    const cardHash = '0xtest-' + crypto.randomUUID();
    const registryClient = makeRegistryClient(sc);
    const payload = buildPayload(cardHash, sc);
    const rawBody = envelopeFor(payload, sc.secretKey);

    const outcome = await handleUuidRegistration({
      pool,
      config: CONFIG,
      cardHashParam: cardHash,
      subcardHashParam: sc.subcardHash,
      rawBody,
      registry: registryClient,
    });

    expect(outcome.ok).toBe(true);
    if (outcome.ok) {
      expect(outcome.registeredCount).toBe(1);
    }

    const { rows } = await pool.query('SELECT uuid FROM uuid_pools WHERE card_hash = $1', [cardHash]);
    expect(rows).toHaveLength(1);
    expect(rows[0].uuid).toBe(payload.uuids[0]);

    vi.unstubAllGlobals();
  });

  it('accepts a validly signed request for a subcard that is inactive (deregistered) on-chain', async () => {
    // Correction to ea7ce3b1: registration eligibility must not depend on
    // SubCardEntry.active. A deregistered subcard (on-chain revocation,
    // subcard_creation_policy.md's 8xx/9xx flow) is a different concept
    // from wallet-service-local deregistration (DELETE .../subcards/{hash})
    // and must still be able to register UUIDs given a valid signature --
    // see resolveSubcardPubkey's doc comment in
    // src/auth/subcard-uuid-signature.ts.
    const sc = subcardKeys();
    const cardHash = '0xtest-' + crypto.randomUUID();
    const registryClient = makeRegistryClient(sc, { state: 'deregistered' });
    const payload = buildPayload(cardHash, sc);
    const rawBody = envelopeFor(payload, sc.secretKey);

    const outcome = await handleUuidRegistration({
      pool,
      config: CONFIG,
      cardHashParam: cardHash,
      subcardHashParam: sc.subcardHash,
      rawBody,
      registry: registryClient,
    });

    expect(outcome.ok).toBe(true);
    if (outcome.ok) {
      expect(outcome.registeredCount).toBe(1);
    }

    const { rows } = await pool.query('SELECT uuid FROM uuid_pools WHERE card_hash = $1', [cardHash]);
    expect(rows).toHaveLength(1);
    vi.unstubAllGlobals();
  });

  it('rejects a request with no signature field at all (old bare-array shape)', async () => {
    const sc = subcardKeys();
    const cardHash = '0xtest-' + crypto.randomUUID();
    const registryClient = makeRegistryClient(sc);

    // The pre-v0.8 shape: bare { uuids: [...] }.
    const outcome = await handleUuidRegistration({
      pool,
      config: CONFIG,
      cardHashParam: cardHash,
      subcardHashParam: sc.subcardHash,
      rawBody: { uuids: [crypto.randomUUID()] } as unknown as RawUuidRegistrationBody,
      registry: registryClient,
    });

    expect(outcome.ok).toBe(false);
    if (!outcome.ok) {
      expect(outcome.statusCode).toBe(400);
    }

    const { rows } = await pool.query('SELECT uuid FROM uuid_pools WHERE card_hash = $1', [cardHash]);
    expect(rows).toHaveLength(0);
    vi.unstubAllGlobals();
  });

  it("rejects a signature made with a different sub-card's key", async () => {
    const sc = subcardKeys();
    const attacker = subcardKeys();
    const cardHash = '0xtest-' + crypto.randomUUID();
    const registryClient = makeRegistryClient(sc); // registry correctly resolves sc's own key
    const payload = buildPayload(cardHash, sc);
    const rawBody = envelopeFor(payload, attacker.secretKey); // signed by someone else

    const outcome = await handleUuidRegistration({
      pool,
      config: CONFIG,
      cardHashParam: cardHash,
      subcardHashParam: sc.subcardHash,
      rawBody,
      registry: registryClient,
    });

    expect(outcome.ok).toBe(false);
    if (!outcome.ok) {
      expect(outcome.statusCode).toBe(401);
    }

    const { rows } = await pool.query('SELECT uuid FROM uuid_pools WHERE card_hash = $1', [cardHash]);
    expect(rows).toHaveLength(0);
    vi.unstubAllGlobals();
  });

  it('rejects a tampered payload (signature no longer matches)', async () => {
    const sc = subcardKeys();
    const cardHash = '0xtest-' + crypto.randomUUID();
    const registryClient = makeRegistryClient(sc);
    const payload = buildPayload(cardHash, sc);
    const signature = sign(payload, sc.secretKey);
    const tampered = { ...payload, uuids: [crypto.randomUUID(), crypto.randomUUID()] };

    const outcome = await handleUuidRegistration({
      pool,
      config: CONFIG,
      cardHashParam: cardHash,
      subcardHashParam: sc.subcardHash,
      rawBody: { payload: tampered, signature },
      registry: registryClient,
    });

    expect(outcome.ok).toBe(false);
    if (!outcome.ok) {
      expect(outcome.statusCode).toBe(401);
    }
    vi.unstubAllGlobals();
  });

  it('rejects an expired timestamp', async () => {
    const sc = subcardKeys();
    const cardHash = '0xtest-' + crypto.randomUUID();
    const registryClient = makeRegistryClient(sc);
    const staleTimestamp = new Date(Date.now() - 60 * 60 * 1000).toISOString(); // 1 hour ago
    const payload = buildPayload(cardHash, sc, { timestamp: staleTimestamp });
    const rawBody = envelopeFor(payload, sc.secretKey);

    const outcome = await handleUuidRegistration({
      pool,
      config: CONFIG,
      cardHashParam: cardHash,
      subcardHashParam: sc.subcardHash,
      rawBody,
      registry: registryClient,
    });

    expect(outcome.ok).toBe(false);
    if (!outcome.ok) {
      expect(outcome.statusCode).toBe(401);
      expect(outcome.statusMessage).toMatch(/timestamp/);
    }
    vi.unstubAllGlobals();
  });

  it('rejects a replayed nonce for the same sub-card on a second, otherwise-valid request', async () => {
    const sc = subcardKeys();
    const cardHash = '0xtest-' + crypto.randomUUID();

    // First request: valid, should succeed.
    const registryClient1 = makeRegistryClient(sc);
    const payload = buildPayload(cardHash, sc);
    const rawBody = envelopeFor(payload, sc.secretKey);
    const first = await handleUuidRegistration({
      pool,
      config: CONFIG,
      cardHashParam: cardHash,
      subcardHashParam: sc.subcardHash,
      rawBody,
      registry: registryClient1,
    });
    expect(first.ok).toBe(true);
    vi.unstubAllGlobals();

    // Second request: identical payload/signature/nonce replayed verbatim.
    const registryClient2 = makeRegistryClient(sc);
    const second = await handleUuidRegistration({
      pool,
      config: CONFIG,
      cardHashParam: cardHash,
      subcardHashParam: sc.subcardHash,
      rawBody,
      registry: registryClient2,
    });

    expect(second.ok).toBe(false);
    if (!second.ok) {
      expect(second.statusCode).toBe(401);
      expect(second.statusMessage).toMatch(/nonce/);
    }
    vi.unstubAllGlobals();
  });

  it('rejects when payload.card_hash does not match the route path', async () => {
    const sc = subcardKeys();
    const cardHash = '0xtest-' + crypto.randomUUID();
    const otherCardHash = '0xtest-' + crypto.randomUUID();
    const registryClient = makeRegistryClient(sc);
    const payload = buildPayload(otherCardHash, sc); // signed for a different card_hash
    const rawBody = envelopeFor(payload, sc.secretKey);

    const outcome = await handleUuidRegistration({
      pool,
      config: CONFIG,
      cardHashParam: cardHash, // route path says cardHash
      subcardHashParam: sc.subcardHash,
      rawBody,
      registry: registryClient,
    });

    expect(outcome.ok).toBe(false);
    if (!outcome.ok) {
      expect(outcome.statusCode).toBe(403);
      expect(outcome.statusMessage).toMatch(/card_hash/);
    }
    vi.unstubAllGlobals();
  });

  it('rejects when payload.subcard_hash does not match the route path (a signed envelope for one subcard replayed against another URL)', async () => {
    const sc = subcardKeys();
    const otherSc = subcardKeys();
    const cardHash = '0xtest-' + crypto.randomUUID();
    const registryClient = makeRegistryClient(sc);
    const payload = buildPayload(cardHash, sc); // signed for sc's subcard_hash
    const rawBody = envelopeFor(payload, sc.secretKey);

    const outcome = await handleUuidRegistration({
      pool,
      config: CONFIG,
      cardHashParam: cardHash,
      subcardHashParam: otherSc.subcardHash, // but posted against a different subcard's URL
      rawBody,
      registry: registryClient,
    });

    expect(outcome.ok).toBe(false);
    if (!outcome.ok) {
      expect(outcome.statusCode).toBe(403);
      expect(outcome.statusMessage).toMatch(/subcard_hash/);
    }
    vi.unstubAllGlobals();
  });

  it('rejects when card_hash or subcard_hash route params are missing', async () => {
    const sc = subcardKeys();
    const registryClient = makeRegistryClient(sc);
    const payload = buildPayload('0xsomething', sc);
    const rawBody = envelopeFor(payload, sc.secretKey);

    const outcome = await handleUuidRegistration({
      pool,
      config: CONFIG,
      cardHashParam: undefined,
      subcardHashParam: sc.subcardHash,
      rawBody,
      registry: registryClient,
    });

    expect(outcome.ok).toBe(false);
    if (!outcome.ok) {
      expect(outcome.statusCode).toBe(400);
    }
    vi.unstubAllGlobals();
  });
});
