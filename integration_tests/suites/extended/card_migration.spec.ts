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
 * `scid` that hashes to `card_hash` and the wallet service's card key resolver (card-verifier, reading the card's
 * DID log from a press-service over `PRESS_URL`) gives the key that signed. The stack runs press-service (Node
 * adapter, `env/press-service/server.ts`) and wallet-service is started with `PRESS_URL` and the pinned press keys
 * (`env/wallet-service/entrypoint.sh`), so migrations of real cards are accepted here. Cards come from the
 * `mintPrivateCard` fixture. Refusals asserted: wrong key, wrong scid, a card the press does not hold (the key
 * cannot be resolved, so it fails closed), and a refused migration changes nothing (routing table, messages).
 * That a service without `PRESS_URL` or pinned keys refuses every migration is a unit test:
 * `wallet-service/test/press-wiring.test.ts`. The same flow against an in-process press is
 * `integration_tests/private-card/test/node.test.ts`.
 *
 * Requires the `integration_tests` stack up (`docker compose up -d --wait
 * press-service wallet-service`; press-service on `SUITE_PRESS_SERVICE_URL`, default http://localhost:3003) and
 * `contracts/deployments/local.json` to exist.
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
import { mintPrivateCard } from '@membership-card-protocol/integration-fixtures';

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

  /** A real card of the private card format, held by the stack's press-service (`mintPrivateCard`). */
  const mint = async (): Promise<LiveIdentity> => {
    const c = await mintPrivateCard();
    return { address: c.address, scid: c.scid, publicKey: c.publicKey, secretKey: c.secretKey };
  };

  beforeAll(async () => {
    // The cardholder's existing card: its DID log is on the stack's press, which is where the wallet service reads the key it checks against.
    cardholderCard = await mint();

    // Generate a synthetic wallet service identity (not a real card, just keypair
    // material for signing). In a real deployment, this would be the new wallet
    // service's own registered card.
    const keypair = mlDsa44GenerateKeypair();
    newWalletServiceIdentity = {
      id: '0x' + keccak256(keypair.publicKey),
      publicKey: keypair.publicKey,
      secretKey: keypair.secretKey,
    };
  }, 60_000);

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
  const refusedWith = async (res: Response, message: RegExp) => {
    expect(res.status).toBe(401);
    expect(((await res.json()) as { message?: string }).message).toMatch(message);
  };

  describe('§Announcement Construction and Verification', () => {
    it('Step 1-3: posts a dual-signed card_migration announcement and receives 200 OK', async () => {
      const response = await post(build());
      expect(response.status).toBe(200);
      const body = (await response.json()) as { applied?: boolean };
      expect(body.applied).toBe(true);
    });

    it('Error path: rejects a card_migration with missing wallet_service signature', async () => {
      const announcement = build();
      const tampered = { ...announcement, signatures: announcement.signatures.filter((s) => s.role === 'cardholder') };
      await refusedWith(await post(tampered), /wallet_service|signature/i);
    });

    it('Error path: rejects a card_migration with missing cardholder signature', async () => {
      const announcement = build();
      const tampered = { ...announcement, signatures: announcement.signatures.filter((s) => s.role === 'wallet_service') };
      await refusedWith(await post(tampered), /cardholder|signature|card_migration/i);
    });

    it('Error path: rejects a card_migration with invalid wallet_service signature', async () => {
      const announcement = build();
      const tampered = {
        ...announcement,
        signatures: announcement.signatures.map((s) =>
          s.role === 'wallet_service' ? { ...s, signature: 'aW52YWxpZFNpZ25hdHVyZQ==' } : s
        ),
      };
      await refusedWith(await post(tampered), /wallet_service|signature/i);
    });

    it('Error path: rejects a card_migration with invalid cardholder signature', async () => {
      const announcement = build();
      const tampered = {
        ...announcement,
        signatures: announcement.signatures.map((s) =>
          s.role === 'cardholder' ? { ...s, signature: 'aW52YWxpZFNpZ25hdHVyZQ==' } : s
        ),
      };
      await refusedWith(await post(tampered), /cardholder|signature/i);
    });

    it('Error path: rejects a card_migration where the cardholder public key is not the key of the card (wrong key)', async () => {
      const announcement = build();
      const wrongKeypair = mlDsa44GenerateKeypair();
      const tampered = {
        ...announcement,
        signatures: announcement.signatures.map((s) =>
          s.role === 'cardholder' ? { ...s, public_key: bytesToBase64Url(wrongKeypair.publicKey) } : s
        ),
      };
      await refusedWith(await post(tampered), /cardholder|public key|card_hash/i);
    });

    it('Error path: rejects a card_migration signed with a key that is not the card key, even with a matching public key (wrong key, self-consistent)', async () => {
      // Signed by, and naming, a key pair the card's DID log never held: the signature is valid for that key, the key is not the card's.
      const forged = mlDsa44GenerateKeypair();
      const impostor: LiveIdentity = { ...cardholderCard, publicKey: forged.publicKey, secretKey: forged.secretKey };
      await refusedWith(await post(build(impostor)), /cardholder|public key|card_hash/i);
      expect(await routingEntry(cardholderCard.address)).toBeDefined(); // the earlier accepted migration is untouched
    });

    it('Error path: rejects a card_migration without the scid, or with a scid that does not hash to card_hash (wrong scid)', async () => {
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
      const nonce = () => bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32)));
      const other = await mint(); // a real card, but not this one
      const base = build(await mint()).payload;
      const { scid: _omit, ...noScid } = base;
      await refusedWith(await post(wsSign({ ...noScid, nonce: nonce() })), /scid/i);
      await refusedWith(await post(wsSign({ ...base, scid: 'SomeOtherCard', nonce: nonce() })), /scid/i);
      await refusedWith(await post(wsSign({ ...base, scid: other.scid, nonce: nonce() })), /scid/i);
      expect(await routingEntry(base.card_hash)).toBeUndefined();
    });

    it('Error path: rejects a card_migration for a card the press does not hold (fails closed: the key cannot be resolved)', async () => {
      const unknown = newCardIdentity();
      await refusedWith(await post(build(unknown)), /cardholder|public key|card_hash|lookup/i);
      expect(await routingEntry(unknown.address)).toBeUndefined();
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
      await refusedWith(await post(tampered), /wallet_service|public key|wallet_service_id/i);
    });
  });

  describe('§Nonce Replay Detection', () => {
    it('Error path: rejects a replay of the same nonce', async () => {
      const announcement = build();
      expect((await post(announcement)).status).toBe(200);

      const secondResponse = await post(announcement);
      expect(secondResponse.status).toBe(409);
      const body = (await secondResponse.json()) as { message?: string };
      expect(body.message).toMatch(/nonce|replay/i);
    });
  });

  describe('§Conflict Resolution', () => {
    it('Step 5: card_migration supersedes card_registration for the same card_hash', async () => {
      // A fresh card, so state from the other tests does not interfere.
      const conflictTestCard = await mint();

      const oldWalletKeypair = mlDsa44GenerateKeypair();
      const regResponse = await post(
        buildRegistrationAnnouncement(
          conflictTestCard.address,
          '0x' + keccak256(oldWalletKeypair.publicKey),
          'https://old-wallet.example.com',
          oldWalletKeypair.secretKey
        )
      );
      expect(regResponse.status).toBe(200);
      expect(((await regResponse.json()) as { applied?: boolean }).applied).toBe(true);
      expect((await routingEntry(conflictTestCard.address))?.payload.type).toBe('card_registration');

      const migResponse = await post(build(conflictTestCard));
      expect(migResponse.status).toBe(200);
      expect(((await migResponse.json()) as { applied?: boolean }).applied).toBe(true);

      const entry = await routingEntry(conflictTestCard.address);
      expect(entry?.payload.type).toBe('card_migration');
      expect(entry?.payload.endpoint).toBe(WALLET_SERVICE_BASE_URL);
      expect(entry?.payload.scid).toBe(conflictTestCard.scid); // N2: the served row keeps the signed scid
    }, 60_000);

    it('Step 5: card_registration does NOT supersede card_migration for the same card_hash', async () => {
      const conflictTestCard2 = await mint();

      const migResponse = await post(build(conflictTestCard2));
      expect(migResponse.status).toBe(200);
      expect(((await migResponse.json()) as { applied?: boolean }).applied).toBe(true);
      expect((await routingEntry(conflictTestCard2.address))?.payload.type).toBe('card_migration');

      const newWalletKeypair = mlDsa44GenerateKeypair();
      const regResponse = await post(
        buildRegistrationAnnouncement(
          conflictTestCard2.address,
          '0x' + keccak256(newWalletKeypair.publicKey),
          'https://new-wallet.example.com',
          newWalletKeypair.secretKey
        )
      );
      expect(regResponse.status).toBe(200);
      // Not applied: card_migration takes precedence
      expect(((await regResponse.json()) as { applied?: boolean }).applied).toBe(false);

      const entry = await routingEntry(conflictTestCard2.address);
      expect(entry?.payload.type).toBe('card_migration');
      expect(entry?.payload.endpoint).toBe(WALLET_SERVICE_BASE_URL);
    }, 60_000);

    it('Step 5: a refused card_migration does not supersede a card_registration for the same card_hash', async () => {
      const card = await mint();
      const oldWalletKeypair = mlDsa44GenerateKeypair();
      expect(
        (await post(buildRegistrationAnnouncement(card.address, '0x' + keccak256(oldWalletKeypair.publicKey), 'https://old-wallet.example.com', oldWalletKeypair.secretKey))).status
      ).toBe(200);
      const forged = mlDsa44GenerateKeypair();
      await refusedWith(await post(build({ ...card, publicKey: forged.publicKey, secretKey: forged.secretKey })), /cardholder|public key|card_hash/i);
      const entry = await routingEntry(card.address);
      expect(entry?.payload.type).toBe('card_registration');
      expect(entry?.payload.endpoint).toBe('https://old-wallet.example.com');
    }, 60_000);
  });

  describe('§Routing Table Updates', () => {
    it('Step 5: updates routing table to reflect new wallet_service_id', async () => {
      const card = await mint();
      const response = await post(build(card));
      expect(response.status).toBe(200);

      const tableResponse = await fetch(`${WALLET_SERVICE_BASE_URL}/bindings`);
      expect(tableResponse.status).toBe(200);
      const table = (await tableResponse.json()) as { bindings?: AnnouncementEnvelope[] };
      expect(Array.isArray(table.bindings)).toBe(true);

      const entry = table.bindings?.find((b) => b.payload.card_hash === card.address);
      expect(entry).toBeDefined();
      expect(entry?.payload.type).toBe('card_migration');
      expect(entry?.payload.wallet_service_id).toBe(newWalletServiceIdentity.id);
      expect(entry?.payload.endpoint).toBe(WALLET_SERVICE_BASE_URL);
      expect(entry?.payload.scid).toBe(card.scid);
      expect(entry?.signatures).toHaveLength(2);
      expect(entry?.signatures?.find((s) => s.role === 'wallet_service')).toBeDefined();
      expect(entry?.signatures?.find((s) => s.role === 'cardholder')).toBeDefined();
    });
  });

  describe('§Message Delivery After Migration', () => {
    it('Step 6 (self-routing): returns 410 when sending to a migrated card held by a different wallet service', async () => {
      const card = await mint();
      const migResponse = await post(build(card, 'https://new-wallet-endpoint.example.com'));
      expect(migResponse.status).toBe(200);

      // The wallet service doesn't hold it (wallet_service_id in the routing table
      // doesn't match its own id), so it returns 410 with redirect info.
      const subcardHash = '0x' + keccak256(mlDsa44GenerateKeypair().publicKey);
      const envelope = buildRoutingEnvelope(card.address, subcardHash, Buffer.from('mock-message').toString('base64url'));
      const response = await fetch(`${WALLET_SERVICE_BASE_URL}/messages`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(envelope),
      });

      expect(response.status).toBe(410);
      const body = (await response.json()) as { error?: string; wallet_service_id?: string; endpoint?: string };
      expect(body.error).toBe('card_migrated');
      expect(body.wallet_service_id).toBe(newWalletServiceIdentity.id);
      expect(body.endpoint).toBe('https://new-wallet-endpoint.example.com');
    });

    it('a card whose migration was refused does not answer 410 card_migrated', async () => {
      const card = newCardIdentity(); // the press does not hold it
      await refusedWith(await post(build(card, 'https://never-routed.example.com')), /cardholder|public key|card_hash|lookup/i);
      const envelope = buildRoutingEnvelope(card.address, '0x' + keccak256(mlDsa44GenerateKeypair().publicKey), Buffer.from('mock-message').toString('base64url'));
      const response = await fetch(`${WALLET_SERVICE_BASE_URL}/messages`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(envelope) });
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
