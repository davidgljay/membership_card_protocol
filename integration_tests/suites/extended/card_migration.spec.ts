/**
 * `specs/process_specs/card_migration.md` end-to-end — Phase 5 Wave 3.
 *
 * Tests the card migration flow, covering:
 *   § Prerequisites: cardholder authentication and nonce challenge
 *   § Protocol Steps: announcement construction, dual signing, and broadcast
 *   § Peer Verification: signature validation, nonce replay detection,
 *     conflict resolution (card_migration supersedes card_registration)
 *   § Routing Table Updates: migration announcements update routing
 *
 * **Environment note:** This stack runs a single wallet-service instance, so
 * cross-wallet-service broadcast (§4) and old-wallet-service behavior (§6)
 * are not literally testable. Tests instead exercise self-routing: one wallet
 * service verifying and applying its own migration announcement, confirming
 * the local verification/nonce/conflict-resolution logic works correctly.
 * True cross-service broadcast would require a second wallet-service instance
 * and peer-list configuration, out of scope for this environment.
 *
 * Real flows tested:
 *   - Dual-signed card_migration announcement construction
 *   - Announcement verification (wallet_service + cardholder signatures)
 *   - Nonce replay detection (24-hour rolling cache)
 *   - Conflict resolution (card_migration beats card_registration)
 *   - Routing table updates after successful migration
 *   - 410 Gone with redirect hint when sending to a migrated card
 *
 * **Step 6.2 (N2) resolution note:** a card_migration is only accepted when the announcement carries a signed
 * `scid` that hashes to `card_hash` and a card key resolver (card-verifier, reading the card's DID log from a
 * press-service) is wired into the wallet service. This stack runs the legacy press and wires no resolver, so
 * the wallet service must fail closed on every migration here. The tests below assert exactly that, and that
 * a refused migration changes nothing (routing table, messages). The accepting path (real press over HTTP,
 * real `CardKeyResolver`, scid binding, wrong-key and wrong-scid refusals, conflict resolution, `scid` kept
 * in the served routing row) is `integration_tests/private-card/test/node.test.ts`.
 *
 * Requires the `integration_tests` stack up (`docker compose up -d --wait
 * press wallet-service redis ipfs`) and `contracts/deployments/local.json`
 * to exist.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import {
  mlDsa44GenerateKeypair,
  mlDsa44Sign,
  mlDsa44GetPublicKey,
  keccak256,
  bytesToBase64Url,
  base64UrlToBytes,
  canonicalize,
} from '@membership-card-protocol/app-sdk';
import { createHash } from 'node:crypto';

/** A card of the private card format, as far as an announcement needs it: scid, the card id it hashes to, and the signing key. */
interface LiveIdentity {
  address: string;
  scid: string;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

/** `cardIdFromScid` (wallet-service/src/press/ids.ts): H('mcp/card/v1/id', scid) with u32be length prefixes, SHA3-256, lowercase hex. */
function cardIdFromScid(scid: string): string {
  const enc = new TextEncoder();
  const u32 = (n: number) => new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
  const label = enc.encode('mcp/card/v1/id');
  const body = enc.encode(scid);
  const out = Uint8Array.from([...u32(label.length), ...label, ...u32(body.length), ...body]);
  return createHash('sha3-256').update(out).digest('hex');
}

function newCardIdentity(): LiveIdentity {
  const kp = mlDsa44GenerateKeypair();
  const scid = 'Scid' + Buffer.from(crypto.getRandomValues(new Uint8Array(12))).toString('hex');
  return { address: cardIdFromScid(scid), scid, publicKey: kp.publicKey, secretKey: kp.secretKey };
}

const WALLET_SERVICE_BASE_URL = (process.env.SUITE_WALLET_SERVICE_URL ?? 'http://localhost:3002').replace(/\/$/, '');

/**
 * Payload structure for card_migration announcements (from card_migration.md).
 * Must be canonicalized before signing.
 */
interface CardBindingAnnouncementPayload {
  type: 'card_registration' | 'card_migration';
  card_hash: string;
  scid?: string;
  wallet_service_id: string;
  endpoint: string;
  timestamp: string;
  nonce: string;
}

interface SignatureEntry {
  public_key: string;
  role: 'wallet_service' | 'cardholder';
  signature: string;
}

interface AnnouncementEnvelope {
  payload: CardBindingAnnouncementPayload;
  signatures: SignatureEntry[];
}

/**
 * Construct a dual-signed card_migration announcement (from card_migration.md §3).
 * Both wallet_service and cardholder roles must sign the canonical RFC 8785 JSON.
 * The cardholder signature must use the card's primary ML-DSA-44 key (no sub-cards).
 */
function buildMigrationAnnouncement(
  cardholderCard: LiveIdentity,
  newWalletServiceId: string,
  newWalletServiceEndpoint: string,
  newWalletServicePrivateKey: Uint8Array
): AnnouncementEnvelope {
  const payload: CardBindingAnnouncementPayload = {
    type: 'card_migration',
    card_hash: cardholderCard.address,
    scid: cardholderCard.scid,
    wallet_service_id: newWalletServiceId,
    endpoint: newWalletServiceEndpoint,
    timestamp: new Date().toISOString(),
    nonce: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url'),
  };

  const canonicalBytes = canonicalize(payload);

  // Wallet service signature (over the new wallet service's key)
  const wsSignature = mlDsa44Sign(newWalletServicePrivateKey, canonicalBytes);
  const wsPublicKey = mlDsa44GetPublicKey(newWalletServicePrivateKey);

  // Cardholder signature (over the cardholder's primary key)
  const chSignature = mlDsa44Sign(cardholderCard.secretKey, canonicalBytes);

  return {
    payload,
    signatures: [
      {
        public_key: bytesToBase64Url(wsPublicKey),
        role: 'wallet_service',
        signature: Buffer.from(wsSignature).toString('base64url'),
      },
      {
        public_key: bytesToBase64Url(cardholderCard.publicKey),
        role: 'cardholder',
        signature: Buffer.from(chSignature).toString('base64url'),
      },
    ],
  };
}

/**
 * Construct a card_registration announcement (for conflict resolution testing).
 */
function buildRegistrationAnnouncement(
  cardHash: string,
  walletServiceId: string,
  walletServiceEndpoint: string,
  walletServicePrivateKey: Uint8Array
): AnnouncementEnvelope {
  const payload: CardBindingAnnouncementPayload = {
    type: 'card_registration',
    card_hash: cardHash,
    wallet_service_id: walletServiceId,
    endpoint: walletServiceEndpoint,
    timestamp: new Date().toISOString(),
    nonce: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url'),
  };

  const canonicalBytes = canonicalize(payload);
  const signature = mlDsa44Sign(walletServicePrivateKey, canonicalBytes);
  const publicKey = mlDsa44GetPublicKey(walletServicePrivateKey);

  return {
    payload,
    signatures: [
      {
        public_key: bytesToBase64Url(publicKey),
        role: 'wallet_service',
        signature: Buffer.from(signature).toString('base64url'),
      },
    ],
  };
}

/**
 * Construct a routing envelope for message delivery testing.
 */
function buildRoutingEnvelope(
  recipientCardHash: string,
  subcardHash: string,
  encryptedPayload: string
): { to: string; subcard_hash: string; payload: string } {
  return {
    to: recipientCardHash,
    subcard_hash: subcardHash,
    payload: encryptedPayload,
  };
}

describe('card_migration.md (live stack)', () => {
  let cardholderCard: LiveIdentity;
  let newWalletServiceIdentity: { id: string; publicKey: Uint8Array; secretKey: Uint8Array };

  beforeAll(async () => {
    // A card of the new format: its scid hashes to its card id, as the wallet service now requires of a migration.
    cardholderCard = newCardIdentity();

    // Generate a synthetic wallet service identity (not a real card, just keypair
    // material for signing). In a real deployment, this would be the new wallet
    // service's own registered card.
    const keypair = mlDsa44GenerateKeypair();
    newWalletServiceIdentity = {
      id: '0x' + keccak256(keypair.publicKey),
      publicKey: keypair.publicKey,
      secretKey: keypair.secretKey,
    };
  });

  const post = (body: unknown) =>
    fetch(`${WALLET_SERVICE_BASE_URL}/bindings/announce`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
  const build = (card: LiveIdentity = cardholderCard, endpoint = WALLET_SERVICE_BASE_URL) =>
    buildMigrationAnnouncement(card, newWalletServiceIdentity.id, endpoint, newWalletServiceIdentity.secretKey);
  const routingEntry = async (cardHash: string) => {
    const res = await fetch(`${WALLET_SERVICE_BASE_URL}/bindings`);
    expect(res.status).toBe(200);
    const table = (await res.json()) as { bindings?: AnnouncementEnvelope[] };
    return table.bindings?.find((b) => b.payload.card_hash === cardHash);
  };
  /** What a migration the wallet service cannot verify gets: 401, naming the missing card key resolver. */
  const expectFailsClosed = async (res: Response) => {
    expect(res.status).toBe(401);
    expect(((await res.json()) as { message?: string }).message).toMatch(/card key resolver/i);
  };

  describe('§Announcement Construction and Verification', () => {
    it('Step 1-3: a dual-signed card_migration with a signed scid is refused (401), not accepted, while no card key resolver is wired', async () => {
      await expectFailsClosed(await post(build()));
      expect(await routingEntry(cardholderCard.address)).toBeUndefined();
    });

    it('Error path: rejects a card_migration with missing wallet_service signature', async () => {
      const announcement = build();
      const tampered = { ...announcement, signatures: announcement.signatures.filter((s) => s.role === 'cardholder') };
      const response = await post(tampered);
      expect(response.status).toBe(401);
      const body = (await response.json()) as { message?: string };
      expect(body.message).toMatch(/wallet_service|signature/i);
    });

    it('Error path: rejects a card_migration with missing cardholder signature', async () => {
      const announcement = build();
      const tampered = { ...announcement, signatures: announcement.signatures.filter((s) => s.role === 'wallet_service') };
      const response = await post(tampered);
      expect(response.status).toBe(401);
      const body = (await response.json()) as { message?: string };
      expect(body.message).toMatch(/cardholder|signature|card_migration/i);
    });

    it('Error path: rejects a card_migration with invalid wallet_service signature', async () => {
      const announcement = build();
      const tampered = {
        ...announcement,
        signatures: announcement.signatures.map((s) =>
          s.role === 'wallet_service' ? { ...s, signature: 'aW52YWxpZFNpZ25hdHVyZQ==' } : s
        ),
      };
      const response = await post(tampered);
      expect(response.status).toBe(401);
      const body = (await response.json()) as { message?: string };
      expect(body.message).toMatch(/wallet_service|signature/i);
    });

    // The cardholder checks (signature, key against the DID log, scid against card_hash) come after the key
    // lookup, which cannot happen without a resolver: here they fail closed at the lookup. Their own outcomes
    // are asserted in integration_tests/private-card/test/node.test.ts against a real press and resolver.
    it('Error path: a card_migration with an invalid cardholder signature is refused (fails closed without a resolver)', async () => {
      const announcement = build();
      const tampered = {
        ...announcement,
        signatures: announcement.signatures.map((s) =>
          s.role === 'cardholder' ? { ...s, signature: 'aW52YWxpZFNpZ25hdHVyZQ==' } : s
        ),
      };
      await expectFailsClosed(await post(tampered));
    });

    it('Error path: a card_migration whose cardholder public key is not the card key is refused (fails closed without a resolver)', async () => {
      const announcement = build();
      const wrongKeypair = mlDsa44GenerateKeypair();
      const tampered = {
        ...announcement,
        signatures: announcement.signatures.map((s) =>
          s.role === 'cardholder' ? { ...s, public_key: bytesToBase64Url(wrongKeypair.publicKey) } : s
        ),
      };
      await expectFailsClosed(await post(tampered));
    });

    it('Error path: a card_migration without the scid, or with one that does not hash to card_hash, is refused', async () => {
      const kp = mlDsa44GenerateKeypair();
      const wsSign = (payload: CardBindingAnnouncementPayload): AnnouncementEnvelope => {
        const m = canonicalize(payload);
        return {
          payload,
          signatures: [
            { public_key: bytesToBase64Url(newWalletServiceIdentity.publicKey), role: 'wallet_service', signature: Buffer.from(mlDsa44Sign(newWalletServiceIdentity.secretKey, m)).toString('base64url') },
            { public_key: bytesToBase64Url(kp.publicKey), role: 'cardholder', signature: Buffer.from(mlDsa44Sign(kp.secretKey, m)).toString('base64url') },
          ],
        };
      };
      const base = build().payload;
      const { scid: _omit, ...noScid } = base;
      expect((await post(wsSign({ ...noScid, nonce: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32))) }))).status).toBe(401);
      expect((await post(wsSign({ ...base, scid: 'SomeOtherCard', nonce: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32))) }))).status).toBe(401);
      expect(await routingEntry(base.card_hash)).toBeUndefined();
    });

    it('Error path: rejects a card_migration where wallet_service public key does not match wallet_service_id', async () => {
      const announcement = build();
      const wrongKeypair = mlDsa44GenerateKeypair();
      const tampered = {
        ...announcement,
        signatures: announcement.signatures.map((s) =>
          s.role === 'wallet_service' ? { ...s, public_key: bytesToBase64Url(wrongKeypair.publicKey) } : s
        ),
      };
      const response = await post(tampered);
      expect(response.status).toBe(401);
      const body = (await response.json()) as { message?: string };
      expect(body.message).toMatch(/wallet_service|public key|wallet_service_id/i);
    });
  });

  describe('§Nonce Replay Detection', () => {
    it('A refused migration does not consume its nonce: the same announcement is refused the same way, not as a replay', async () => {
      const announcement = build();
      await expectFailsClosed(await post(announcement));
      await expectFailsClosed(await post(announcement));
    });
  });

  describe('§Conflict Resolution', () => {
    it('Step 5: a refused card_migration does not supersede a card_registration for the same card_hash', async () => {
      const card = newCardIdentity();
      const oldWalletKeypair = mlDsa44GenerateKeypair();
      const registration = buildRegistrationAnnouncement(
        card.address,
        '0x' + keccak256(oldWalletKeypair.publicKey),
        'https://old-wallet.example.com',
        oldWalletKeypair.secretKey
      );
      const regResponse = await post(registration);
      expect(regResponse.status).toBe(200);
      expect(((await regResponse.json()) as { applied?: boolean }).applied).toBe(true);
      expect((await routingEntry(card.address))?.payload.type).toBe('card_registration');

      await expectFailsClosed(await post(build(card)));

      const entry = await routingEntry(card.address);
      expect(entry?.payload.type).toBe('card_registration');
      expect(entry?.payload.endpoint).toBe('https://old-wallet.example.com');
    }, 60_000);
  });

  describe('§Routing Table Updates', () => {
    it('Step 5: a refused migration leaves no routing entry for the card', async () => {
      await expectFailsClosed(await post(build()));
      expect(await routingEntry(cardholderCard.address)).toBeUndefined();
    });
  });

  describe('§Message Delivery After Migration', () => {
    it('Step 6: a card with a refused migration does not answer 410 card_migrated', async () => {
      await expectFailsClosed(await post(build(cardholderCard, 'https://new-wallet-endpoint.example.com')));
      const subcardHash = '0x' + keccak256(mlDsa44GenerateKeypair().publicKey);
      const envelope = buildRoutingEnvelope(cardholderCard.address, subcardHash, Buffer.from('mock-message').toString('base64url'));
      const response = await fetch(`${WALLET_SERVICE_BASE_URL}/messages`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(envelope),
      });
      expect(response.status).not.toBe(410);
    });
  });

  describe('§Cross-Wallet Scenarios', () => {
    it.todo(
      'Step 4: broadcasts card_migration announcement to all peer wallet services ' +
        '(requires second wallet-service instance with peer-list configuration — ' +
        'currently only one instance in this stack)'
    );

    it.todo(
      'Step 6: old wallet service stops accepting inbound routing envelopes for the migrated card ' +
        '(requires second wallet-service instance to verify behavior)'
    );

    it.todo(
      'Step 6: old wallet service forwards queued, undelivered messages to the new wallet service ' +
        '(requires second wallet-service instance and message queue state)'
    );

    it.todo(
      'Step 6: old wallet service removes card from its local store after processing migration ' +
        '(requires second wallet-service instance to verify deletion)'
    );
  });
});
