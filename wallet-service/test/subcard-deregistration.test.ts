import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { Pool } from 'pg';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import {
  handleSubcardDeregistration,
  type RawSubcardDeregistrationBody,
} from '../src/routes/subcard-deregistration.js';
import { handleUuidRegistration, type RawUuidRegistrationBody } from '../src/routes/subcard-uuid-registration.js';
import { canonicalize } from '../src/canonicalize.js';
import type { SubcardDeregistrationPayload } from '../src/auth/subcard-deregistration-signature.js';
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

function buildRegistrationPayload(
  cardHash: string,
  sc: TestSubcard,
  overrides: Partial<UuidRegistrationPayload> = {}
): UuidRegistrationPayload {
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

function buildDeregistrationPayload(
  cardHash: string,
  sc: TestSubcard,
  overrides: Partial<SubcardDeregistrationPayload> = {}
): SubcardDeregistrationPayload {
  return {
    card_hash: cardHash,
    subcard_hash: sc.subcardHash,
    subcard_document: sc.document,
    timestamp: new Date().toISOString(),
    nonce: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url'),
    ...overrides,
  };
}

function sign(payload: unknown, secretKey: Uint8Array): string {
  return Buffer.from(ml_dsa44.sign(canonicalize(payload), secretKey)).toString('base64url');
}

function deregEnvelopeFor(
  payload: SubcardDeregistrationPayload,
  secretKey: Uint8Array,
  signatureOverride?: string
): RawSubcardDeregistrationBody {
  return {
    payload,
    signature: signatureOverride ?? sign(payload, secretKey),
  };
}

describe('handleSubcardDeregistration (notification_relay.md v0.9 §Multi-Device Support "Deregistration")', () => {
  let pool: Pool;

  beforeAll(() => {
    pool = new Pool({ connectionString: DATABASE_URL });
  });

  afterAll(async () => {
    await pool.end();
  });

  /** Registers a subcard's UUIDs first so it has history to deregister (subcardHasAnyHistory). */
  async function registerFirst(
    cardHash: string,
    sc: TestSubcard,
    registryClient: SubcardRegistry
  ): Promise<void> {
    const payload = buildRegistrationPayload(cardHash, sc);
    const rawBody: RawUuidRegistrationBody = { payload, signature: sign(payload, sc.secretKey) };
    const outcome = await handleUuidRegistration({
      pool,
      config: CONFIG,
      cardHashParam: cardHash,
      subcardHashParam: sc.subcardHash,
      rawBody,
      registry: registryClient,
    });
    expect(outcome.ok).toBe(true);
    vi.unstubAllGlobals();
  }

  it('accepts a validly signed deregistration request and consumes the UUID pool', async () => {
    const sc = subcardKeys();
    const cardHash = '0xtest-' + crypto.randomUUID();
    await registerFirst(cardHash, sc, makeRegistryClient(sc));

    const registryClient = makeRegistryClient(sc);
    const payload = buildDeregistrationPayload(cardHash, sc);
    const rawBody = deregEnvelopeFor(payload, sc.secretKey);

    const outcome = await handleSubcardDeregistration({
      pool,
      config: CONFIG,
      cardHashParam: cardHash,
      subcardHashParam: sc.subcardHash,
      rawBody,
      registry: registryClient,
    });

    expect(outcome.ok).toBe(true);

    const { rows } = await pool.query('SELECT consumed FROM uuid_pools WHERE card_hash = $1', [cardHash]);
    expect(rows.length).toBeGreaterThan(0);
    expect(rows.every((r) => r.consumed === true)).toBe(true);
    vi.unstubAllGlobals();
  });

  it('accepts a validly signed deregistration for a subcard that is inactive (deregistered) on-chain', async () => {
    // Proves the correction-1 fix applies to deregistration too: eligibility
    // depends only on a valid signature, never on SubCardEntry.active.
    const sc = subcardKeys();
    const cardHash = '0xtest-' + crypto.randomUUID();
    await registerFirst(cardHash, sc, makeRegistryClient(sc));

    const registryClient = makeRegistryClient(sc, { state: 'deregistered' });
    const payload = buildDeregistrationPayload(cardHash, sc);
    const rawBody = deregEnvelopeFor(payload, sc.secretKey);

    const outcome = await handleSubcardDeregistration({
      pool,
      config: CONFIG,
      cardHashParam: cardHash,
      subcardHashParam: sc.subcardHash,
      rawBody,
      registry: registryClient,
    });

    expect(outcome.ok).toBe(true);
    vi.unstubAllGlobals();
  });

  it('rejects a request with a missing signature', async () => {
    const sc = subcardKeys();
    const cardHash = '0xtest-' + crypto.randomUUID();
    await registerFirst(cardHash, sc, makeRegistryClient(sc));

    const registryClient = makeRegistryClient(sc);
    const payload = buildDeregistrationPayload(cardHash, sc);

    const outcome = await handleSubcardDeregistration({
      pool,
      config: CONFIG,
      cardHashParam: cardHash,
      subcardHashParam: sc.subcardHash,
      rawBody: { payload, signature: '' },
      registry: registryClient,
    });

    expect(outcome.ok).toBe(false);
    if (!outcome.ok) {
      expect(outcome.statusCode).toBe(400);
    }

    const { rows } = await pool.query('SELECT consumed FROM uuid_pools WHERE card_hash = $1', [cardHash]);
    expect(rows.every((r) => r.consumed === false)).toBe(true);
    vi.unstubAllGlobals();
  });

  it("rejects a signature made with a different sub-card's key", async () => {
    const sc = subcardKeys();
    const attacker = subcardKeys();
    const cardHash = '0xtest-' + crypto.randomUUID();
    await registerFirst(cardHash, sc, makeRegistryClient(sc));

    const registryClient = makeRegistryClient(sc); // registry correctly resolves sc's own key
    const payload = buildDeregistrationPayload(cardHash, sc);
    const rawBody = deregEnvelopeFor(payload, attacker.secretKey); // signed by someone else

    const outcome = await handleSubcardDeregistration({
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

    const { rows } = await pool.query('SELECT consumed FROM uuid_pools WHERE card_hash = $1', [cardHash]);
    expect(rows.every((r) => r.consumed === false)).toBe(true);
    vi.unstubAllGlobals();
  });

  it('rejects a tampered payload (signature no longer matches)', async () => {
    const sc = subcardKeys();
    const cardHash = '0xtest-' + crypto.randomUUID();
    await registerFirst(cardHash, sc, makeRegistryClient(sc));

    const registryClient = makeRegistryClient(sc);
    const payload = buildDeregistrationPayload(cardHash, sc);
    const signature = sign(payload, sc.secretKey);
    const tampered = { ...payload, nonce: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url') };

    const outcome = await handleSubcardDeregistration({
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
    await registerFirst(cardHash, sc, makeRegistryClient(sc));

    const registryClient = makeRegistryClient(sc);
    const staleTimestamp = new Date(Date.now() - 60 * 60 * 1000).toISOString(); // 1 hour ago
    const payload = buildDeregistrationPayload(cardHash, sc, { timestamp: staleTimestamp });
    const rawBody = deregEnvelopeFor(payload, sc.secretKey);

    const outcome = await handleSubcardDeregistration({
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

  it('rejects a replayed nonce for the same sub-card on a second, otherwise-valid deregistration request', async () => {
    const sc = subcardKeys();
    const cardHash = '0xtest-' + crypto.randomUUID();
    await registerFirst(cardHash, sc, makeRegistryClient(sc));

    const registryClient1 = makeRegistryClient(sc);
    const payload = buildDeregistrationPayload(cardHash, sc);
    const rawBody = deregEnvelopeFor(payload, sc.secretKey);
    const first = await handleSubcardDeregistration({
      pool,
      config: CONFIG,
      cardHashParam: cardHash,
      subcardHashParam: sc.subcardHash,
      rawBody,
      registry: registryClient1,
    });
    expect(first.ok).toBe(true);
    vi.unstubAllGlobals();

    const registryClient2 = makeRegistryClient(sc);
    const second = await handleSubcardDeregistration({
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
    await registerFirst(cardHash, sc, makeRegistryClient(sc));

    const registryClient = makeRegistryClient(sc);
    const payload = buildDeregistrationPayload(otherCardHash, sc); // signed for a different card_hash
    const rawBody = deregEnvelopeFor(payload, sc.secretKey);

    const outcome = await handleSubcardDeregistration({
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

  it('rejects when payload.subcard_hash does not match the route path', async () => {
    const sc = subcardKeys();
    const otherSc = subcardKeys();
    const cardHash = '0xtest-' + crypto.randomUUID();
    await registerFirst(cardHash, sc, makeRegistryClient(sc));

    const registryClient = makeRegistryClient(sc);
    const payload = buildDeregistrationPayload(cardHash, sc); // signed for sc's subcard_hash
    const rawBody = deregEnvelopeFor(payload, sc.secretKey);

    const outcome = await handleSubcardDeregistration({
      pool,
      config: CONFIG,
      cardHashParam: cardHash,
      subcardHashParam: otherSc.subcardHash, // but issued against a different subcard's URL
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

  it('returns 404 for a subcard that was never registered, even with a validly signed envelope', async () => {
    const sc = subcardKeys();
    const cardHash = '0xtest-' + crypto.randomUUID();
    // Deliberately do NOT call registerFirst -- this subcard has no history.

    const registryClient = makeRegistryClient(sc);
    const payload = buildDeregistrationPayload(cardHash, sc);
    const rawBody = deregEnvelopeFor(payload, sc.secretKey);

    const outcome = await handleSubcardDeregistration({
      pool,
      config: CONFIG,
      cardHashParam: cardHash,
      subcardHashParam: sc.subcardHash,
      rawBody,
      registry: registryClient,
    });

    expect(outcome.ok).toBe(false);
    if (!outcome.ok) {
      expect(outcome.statusCode).toBe(404);
    }
    vi.unstubAllGlobals();
  });

  it('rejects when card_hash or subcard_hash route params are missing', async () => {
    const sc = subcardKeys();
    const registryClient = makeRegistryClient(sc);
    const payload = buildDeregistrationPayload('0xsomething', sc);
    const rawBody = deregEnvelopeFor(payload, sc.secretKey);

    const outcome = await handleSubcardDeregistration({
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

  it('a subcard can re-register UUIDs after being deregistered (deregistration does not affect deliverability)', async () => {
    // Explicit end-to-end proof of the spec claim: wallet-service-local
    // deregistration does not brick the subcard. It can register again
    // and is fully functional.
    const sc = subcardKeys();
    const cardHash = '0xtest-' + crypto.randomUUID();
    await registerFirst(cardHash, sc, makeRegistryClient(sc));

    const deregRegistryClient = makeRegistryClient(sc);
    const deregPayload = buildDeregistrationPayload(cardHash, sc);
    const deregOutcome = await handleSubcardDeregistration({
      pool,
      config: CONFIG,
      cardHashParam: cardHash,
      subcardHashParam: sc.subcardHash,
      rawBody: deregEnvelopeFor(deregPayload, sc.secretKey),
      registry: deregRegistryClient,
    });
    expect(deregOutcome.ok).toBe(true);
    vi.unstubAllGlobals();

    const reRegistryClient = makeRegistryClient(sc);
    const reRegPayload = buildRegistrationPayload(cardHash, sc);
    const reRegOutcome = await handleUuidRegistration({
      pool,
      config: CONFIG,
      cardHashParam: cardHash,
      subcardHashParam: sc.subcardHash,
      rawBody: { payload: reRegPayload, signature: sign(reRegPayload, sc.secretKey) },
      registry: reRegistryClient,
    });

    expect(reRegOutcome.ok).toBe(true);
    if (reRegOutcome.ok) {
      expect(reRegOutcome.registeredCount).toBe(1);
    }

    const { rows } = await pool.query('SELECT uuid, consumed FROM uuid_pools WHERE card_hash = $1 AND uuid = $2', [
      cardHash,
      reRegPayload.uuids[0],
    ]);
    expect(rows).toHaveLength(1);
    expect(rows[0].consumed).toBe(false);
    vi.unstubAllGlobals();
  });
});
