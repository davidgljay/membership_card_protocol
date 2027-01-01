import { describe, it, expect } from 'vitest';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { keccak_256 } from '@noble/hashes/sha3';
import {
  buildRegistrationAnnouncement,
  verifyAnnouncementEnvelope,
  shouldAcceptAnnouncement,
  type CardBindingAnnouncementPayload,
  type AnnouncementEnvelope,
  envelopeToRow,
  rowToEnvelope,
} from '../src/federation/binding.js';
import { canonicalize } from '../src/canonicalize.js';
import { cardIdFromScid } from '../src/press/ids.js';
import type { RoutingTableRow } from '../server/db/routing.js';

function walletServiceKeys() {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const keys = ml_dsa44.keygen(seed);
  const id = '0x' + Buffer.from(keccak_256(keys.publicKey)).toString('hex');
  return { ...keys, id };
}

// M1: the DID log is served only against the DID (scid), so the resolver gives a key only when it is handed the card's scid.
function resolverFor(c: { cardHash: string; scid: string; publicKey: Uint8Array }) {
  return {
    async signingKey(card: string, _keyRef?: string, auth?: { scid: string }) {
      return card === c.cardHash.replace(/^0x/, '') && auth?.scid === c.scid ? c.publicKey : null;
    },
  };
}

function cardholderKeys() {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const keys = ml_dsa44.keygen(seed);
  const scid = 'Scid' + Buffer.from(crypto.getRandomValues(new Uint8Array(8))).toString('hex');
  return { ...keys, scid, cardHash: cardIdFromScid(scid) };
}

describe('buildRegistrationAnnouncement / verifyAnnouncementEnvelope', () => {
  it('builds a self-consistent, independently verifiable registration announcement', async () => {
    const ws = walletServiceKeys();
    const envelope = buildRegistrationAnnouncement('0xcardhash', ws.id, 'https://ws.example.com', ws.secretKey);

    expect(envelope.payload.type).toBe('card_registration');
    const result = await verifyAnnouncementEnvelope(envelope);
    expect(result.ok).toBe(true);
  });

  it('rejects a registration with no wallet_service signature', async () => {
    const ws = walletServiceKeys();
    const envelope = buildRegistrationAnnouncement('0xcardhash', ws.id, 'https://ws.example.com', ws.secretKey);
    const tampered: AnnouncementEnvelope = { ...envelope, signatures: [] };
    const result = await verifyAnnouncementEnvelope(tampered);
    expect(result.ok).toBe(false);
  });

  it('rejects when the wallet_service public key does not hash to the claimed wallet_service_id', async () => {
    const ws = walletServiceKeys();
    const otherWs = walletServiceKeys();
    const envelope = buildRegistrationAnnouncement('0xcardhash', ws.id, 'https://ws.example.com', ws.secretKey);
    // swap in a different (validly-signing) key whose hash doesn't match payload.wallet_service_id
    const forged: AnnouncementEnvelope = {
      ...envelope,
      signatures: [
        {
          public_key: Buffer.from(otherWs.publicKey).toString('base64url'),
          role: 'wallet_service',
          signature: Buffer.from(ml_dsa44.sign(canonicalize(envelope.payload), otherWs.secretKey)).toString(
            'base64url'
          ),
        },
      ],
    };
    const result = await verifyAnnouncementEnvelope(forged);
    expect(result.ok).toBe(false);
  });

  it('rejects a tampered payload (signature no longer matches)', async () => {
    const ws = walletServiceKeys();
    const envelope = buildRegistrationAnnouncement('0xcardhash', ws.id, 'https://ws.example.com', ws.secretKey);
    const tampered: AnnouncementEnvelope = {
      ...envelope,
      payload: { ...envelope.payload, endpoint: 'https://attacker.example.com' },
    };
    const result = await verifyAnnouncementEnvelope(tampered);
    expect(result.ok).toBe(false);
  });

  it('requires a cardholder signature for card_migration, matching the DID-log signing key', async () => {
    const ws = walletServiceKeys();
    const cardholder = cardholderKeys();

    const payload: CardBindingAnnouncementPayload = {
      type: 'card_migration',
      card_hash: cardholder.cardHash,
      scid: cardholder.scid,
      wallet_service_id: ws.id,
      endpoint: 'https://ws.example.com',
      timestamp: new Date().toISOString(),
      nonce: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url'),
    };
    const message = canonicalize(payload);
    const wsSig = ml_dsa44.sign(message, ws.secretKey);

    // missing cardholder signature
    const missingCardholder: AnnouncementEnvelope = {
      payload,
      signatures: [
        { public_key: Buffer.from(ws.publicKey).toString('base64url'), role: 'wallet_service', signature: Buffer.from(wsSig).toString('base64url') },
      ],
    };
    expect((await verifyAnnouncementEnvelope(missingCardholder, resolverFor(cardholder))).ok).toBe(false);

    // valid cardholder signature present
    const cardholderSig = ml_dsa44.sign(message, cardholder.secretKey);
    const complete: AnnouncementEnvelope = {
      payload,
      signatures: [
        { public_key: Buffer.from(ws.publicKey).toString('base64url'), role: 'wallet_service', signature: Buffer.from(wsSig).toString('base64url') },
        { public_key: Buffer.from(cardholder.publicKey).toString('base64url'), role: 'cardholder', signature: Buffer.from(cardholderSig).toString('base64url') },
      ],
    };
    expect((await verifyAnnouncementEnvelope(complete, resolverFor(cardholder))).ok).toBe(true);
    const noKeys = await verifyAnnouncementEnvelope(complete);
    expect(noKeys.ok).toBe(false);
    expect((noKeys as { code?: string }).code).toBe('PRESS_NOT_CONFIGURED');
  });

  it('fails closed on a card_migration with no scid, or one that does not hash to card_hash (M1)', async () => {
    const ws = walletServiceKeys();
    const cardholder = cardholderKeys();
    const other = cardholderKeys();
    const build = (scid: string | undefined) => {
      const payload: CardBindingAnnouncementPayload = {
        type: 'card_migration', card_hash: cardholder.cardHash, ...(scid ? { scid } : {}), wallet_service_id: ws.id,
        endpoint: 'https://ws.example.com', timestamp: new Date().toISOString(),
        nonce: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url'),
      };
      const m = canonicalize(payload);
      return {
        payload,
        signatures: [
          { public_key: Buffer.from(ws.publicKey).toString('base64url'), role: 'wallet_service' as const, signature: Buffer.from(ml_dsa44.sign(m, ws.secretKey)).toString('base64url') },
          { public_key: Buffer.from(cardholder.publicKey).toString('base64url'), role: 'cardholder' as const, signature: Buffer.from(ml_dsa44.sign(m, cardholder.secretKey)).toString('base64url') },
        ],
      } as AnnouncementEnvelope;
    };
    expect((await verifyAnnouncementEnvelope(build(cardholder.scid), resolverFor(cardholder))).ok).toBe(true);
    expect((await verifyAnnouncementEnvelope(build(undefined), resolverFor(cardholder))).ok).toBe(false);
    expect((await verifyAnnouncementEnvelope(build(other.scid), resolverFor(cardholder))).ok).toBe(false);
  });

  it('rejects a card_migration where the cardholder pubkey does not match the DID-log key', async () => {
    const ws = walletServiceKeys();
    const cardholder = cardholderKeys();
    const wrongCardholder = cardholderKeys();

    const payload: CardBindingAnnouncementPayload = {
      type: 'card_migration',
      card_hash: cardholder.cardHash,
      scid: cardholder.scid,
      wallet_service_id: ws.id,
      endpoint: 'https://ws.example.com',
      timestamp: new Date().toISOString(),
      nonce: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url'),
    };
    const message = canonicalize(payload);
    const envelope: AnnouncementEnvelope = {
      payload,
      signatures: [
        { public_key: Buffer.from(ws.publicKey).toString('base64url'), role: 'wallet_service', signature: Buffer.from(ml_dsa44.sign(message, ws.secretKey)).toString('base64url') },
        { public_key: Buffer.from(wrongCardholder.publicKey).toString('base64url'), role: 'cardholder', signature: Buffer.from(ml_dsa44.sign(message, wrongCardholder.secretKey)).toString('base64url') },
      ],
    };
    expect((await verifyAnnouncementEnvelope(envelope, resolverFor(cardholder))).ok).toBe(false);
  });
});

function row(overrides: Partial<RoutingTableRow> = {}): RoutingTableRow {
  return {
    card_hash: '0xcardhash',
    wallet_service_id: '0xws1',
    endpoint: 'https://ws1.example.com',
    type: 'card_registration',
    announced_at: new Date('2026-01-01T00:00:00Z'),
    nonce: 'nonce-1',
    signatures: [],
    ...overrides,
  };
}

function payload(overrides: Partial<CardBindingAnnouncementPayload> = {}): CardBindingAnnouncementPayload {
  return {
    type: 'card_registration',
    card_hash: '0xcardhash',
    wallet_service_id: '0xws2',
    endpoint: 'https://ws2.example.com',
    timestamp: '2026-01-02T00:00:00Z',
    nonce: 'nonce-2',
    ...overrides,
  };
}

describe('shouldAcceptAnnouncement (message_routing.md §Binding Conflict Resolution)', () => {
  it('accepts when there is no existing entry', () => {
    expect(shouldAcceptAnnouncement(null, payload())).toBe(true);
  });

  it('migration always supersedes registration, regardless of timestamp', () => {
    const existing = row({ type: 'card_registration', announced_at: new Date('2026-06-01T00:00:00Z') });
    const incoming = payload({ type: 'card_migration', timestamp: '2026-01-01T00:00:00Z' }); // earlier timestamp
    expect(shouldAcceptAnnouncement(existing, incoming)).toBe(true);
  });

  it('registration never supersedes an existing migration, regardless of timestamp', () => {
    const existing = row({ type: 'card_migration', announced_at: new Date('2026-01-01T00:00:00Z') });
    const incoming = payload({ type: 'card_registration', timestamp: '2026-06-01T00:00:00Z' }); // later timestamp
    expect(shouldAcceptAnnouncement(existing, incoming)).toBe(false);
  });

  it('between two registrations, the later timestamp wins', () => {
    const existing = row({ type: 'card_registration', announced_at: new Date('2026-01-01T00:00:00Z') });
    const later = payload({ type: 'card_registration', timestamp: '2026-06-01T00:00:00Z' });
    const earlier = payload({ type: 'card_registration', timestamp: '2025-01-01T00:00:00Z' });
    expect(shouldAcceptAnnouncement(existing, later)).toBe(true);
    expect(shouldAcceptAnnouncement(existing, earlier)).toBe(false);
  });

  it('between two migrations, the later timestamp wins', () => {
    const existing = row({ type: 'card_migration', announced_at: new Date('2026-01-01T00:00:00Z') });
    const later = payload({ type: 'card_migration', timestamp: '2026-06-01T00:00:00Z' });
    const earlier = payload({ type: 'card_migration', timestamp: '2025-01-01T00:00:00Z' });
    expect(shouldAcceptAnnouncement(existing, later)).toBe(true);
    expect(shouldAcceptAnnouncement(existing, earlier)).toBe(false);
  });

  it('out-of-order delivery still converges correctly (applying earlier-timestamped announcement after a later one is a no-op)', () => {
    const existing = row({ type: 'card_registration', announced_at: new Date('2026-06-01T00:00:00Z') });
    // a stale announcement arriving late should not displace the newer one
    const stale = payload({ type: 'card_registration', timestamp: '2026-01-01T00:00:00Z' });
    expect(shouldAcceptAnnouncement(existing, stale)).toBe(false);
  });

  it('N2: a migration stored in the routing table and served by GET /bindings still verifies at the peer (scid kept)', async () => {
    const ws = walletServiceKeys();
    const cardholder = cardholderKeys();
    const payload: CardBindingAnnouncementPayload = {
      type: 'card_migration', card_hash: cardholder.cardHash, scid: cardholder.scid, wallet_service_id: ws.id, endpoint: 'https://ws.example.com',
      timestamp: new Date().toISOString(), nonce: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url'),
    };
    const message = canonicalize(payload);
    const env: AnnouncementEnvelope = {
      payload,
      signatures: [
        { public_key: Buffer.from(ws.publicKey).toString('base64url'), role: 'wallet_service', signature: Buffer.from(ml_dsa44.sign(message, ws.secretKey)).toString('base64url') },
        { public_key: Buffer.from(cardholder.publicKey).toString('base64url'), role: 'cardholder', signature: Buffer.from(ml_dsa44.sign(message, cardholder.secretKey)).toString('base64url') },
      ],
    };
    expect((await verifyAnnouncementEnvelope(env, resolverFor(cardholder))).ok).toBe(true);
    // the row as the announce route stores it, through a JSON round trip of the database, then served again
    const stored = JSON.parse(JSON.stringify(envelopeToRow(env))) as RoutingTableRow; stored.announced_at = new Date(stored.announced_at);
    const served = rowToEnvelope(stored);
    expect(served.payload.scid).toBe(cardholder.scid);
    expect((await verifyAnnouncementEnvelope(served, resolverFor(cardholder))).ok).toBe(true);
    // a registration has no scid and stays without one
    expect('scid' in rowToEnvelope(envelopeToRow({ ...env, payload: { type: 'card_registration', card_hash: payload.card_hash, wallet_service_id: payload.wallet_service_id, endpoint: payload.endpoint, timestamp: payload.timestamp, nonce: payload.nonce } })).payload).toBe(false);
  });
});
