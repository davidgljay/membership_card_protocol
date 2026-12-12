import { describe, it, expect } from 'vitest';
import type { IpfsProvider, RpcProvider } from '@membership-card-protocol/verifier';
import { createCardVerifier } from '../../src/verification/CardVerifier.js';
import { mlDsa44GenerateKeypair, mlDsa44Sign } from '../../src/crypto/mldsa.js';
import { mlKem768GenerateKeypair } from '../../src/crypto/mlkem.js';
import { keccak256 } from '../../src/crypto/hashes.js';
import { buildMessagePayload, signMessageEnvelope } from '../../src/messaging/envelope.js';
import { fanOutMessageToSubCards, type SubCardRecipient } from '../../src/messaging/fanout.js';
import {
  handleInboundRoutingEnvelope,
  signerTrust,
  editTarget,
  reactionTarget,
  retractionTarget,
  resolveEditRoot,
} from '../../src/messaging/inbound.js';
import { messageId } from '../../src/messaging/envelope.js';
import type { StorageProvider } from '../../src/providers/StorageProvider.js';
import type { CardVerifier, EnvelopeVerificationResult } from '../../src/verification/index.js';

const TRUSTED_ROOT = 'aa'.repeat(32);

const fakeIpfs: IpfsProvider = {
  fetch: async () => {
    throw new Error('not used — fetchAnnotations is false');
  },
};

function fakeRpc(overrides: Partial<RpcProvider> = {}): RpcProvider {
  return {
    getCardEntry: async () => null,
    isPolicyAuthorizer: async () => false,
    getPressAuthorization: async () => null,
    getSubCardEntry: async () => null,
    getLogEntries: async () => [],
    getEasAnnotations: async () => [],
    ...overrides,
  };
}

function makeInMemoryStorage(): StorageProvider {
  const store = new Map<string, Uint8Array>();
  return {
    get: async (key) => store.get(key),
    set: async (key, value) => {
      store.set(key, value);
    },
    delete: async (key) => {
      store.delete(key);
    },
  };
}

async function buildRoutingEnvelopeFixture() {
  const sender = mlDsa44GenerateKeypair();
  const senderHash = keccak256(sender.publicKey);
  const recipientCardHash = 'r'.repeat(64);
  const subCardKeypair = mlKem768GenerateKeypair();
  const subCards: SubCardRecipient[] = [{ subCardHash: 'subcard-0', mlKemPublicKey: subCardKeypair.publicKey }];

  const payload = buildMessagePayload({
    type: 'text',
    content: { body: 'hello inbound', format: 'plain', attachments: [] },
    recipients: [recipientCardHash],
    senders: [senderHash],
    protocolVersion: '0.1',
  });
  const envelope = await signMessageEnvelope(payload, [
    { publicKey: sender.publicKey, sign: (m) => mlDsa44Sign(sender.secretKey, m) },
  ]);
  const [routingEnvelope] = fanOutMessageToSubCards(recipientCardHash, envelope, subCards);

  return {
    routingEnvelope: routingEnvelope!,
    mlKemSecretKey: subCardKeypair.secretKey,
    mlKemPublicKey: subCardKeypair.publicKey,
    recipientCardHash,
    envelope,
  };
}

describe('handleInboundRoutingEnvelope (Step 5.2)', () => {
  it('accepts a validly signed envelope after decryption, via verifyEnvelope (not a hand-rolled check)', async () => {
    const { routingEnvelope, mlKemSecretKey } = await buildRoutingEnvelopeFixture();
    const cardVerifier = createCardVerifier({
      rpc: fakeRpc(),
      ipfs: fakeIpfs,
      appCertificationRoot: TRUSTED_ROOT,
      loginServiceCertificationRoot: '5e'.repeat(32), // card login: login service branch node (not on any test chain)
      trustedRoots: [TRUSTED_ROOT],
      fetchAnnotations: false,
    });
    const storage = makeInMemoryStorage();

    const result = await handleInboundRoutingEnvelope({
      routingEnvelope,
      mlKemSecretKey,
      cardVerifier,
      storage,
    });

    expect(result.accepted).toBe(true);
    if (result.accepted) {
      expect(result.verification.signatures[0]!.signature_valid).toBe(true);
      expect(result.duplicate).toBe(false);
    }
  });

  it('rejects an envelope with an invalid signature via the verifier result — never displayed', async () => {
    const { mlKemSecretKey, mlKemPublicKey, recipientCardHash, envelope } = await buildRoutingEnvelopeFixture();

    // Tamper with the signed payload after signing (simulates a forged or
    // corrupted envelope) — re-encrypt the tampered envelope through the
    // same fan-out path so the routing envelope's ciphertext carries the
    // tampered content, exactly as a malicious or corrupted relay might
    // deliver. Signatures were computed over the original payload, so
    // verifying against the tampered one must fail.
    const tamperedEnvelope = {
      ...envelope,
      payload: { ...envelope.payload, content: { ...envelope.payload.content, body: 'tampered' } },
    };
    const subCards: SubCardRecipient[] = [{ subCardHash: 'subcard-0', mlKemPublicKey }];
    const [tamperedRoutingEnvelope] = fanOutMessageToSubCards(recipientCardHash, tamperedEnvelope, subCards);

    const cardVerifier = createCardVerifier({
      rpc: fakeRpc(),
      ipfs: fakeIpfs,
      appCertificationRoot: TRUSTED_ROOT,
      loginServiceCertificationRoot: '5e'.repeat(32), // card login: login service branch node (not on any test chain)
      trustedRoots: [TRUSTED_ROOT],
      fetchAnnotations: false,
    });
    const storage = makeInMemoryStorage();

    const result = await handleInboundRoutingEnvelope({
      routingEnvelope: tamperedRoutingEnvelope!,
      mlKemSecretKey,
      cardVerifier,
      storage,
    });

    expect(result.accepted).toBe(false);
    if (!result.accepted) {
      expect(result.code).toBe('no_valid_signature');
    }
  });

  it('a retransmitted duplicate (same message ID, simulated relay-restart) is stored once, not twice', async () => {
    const { routingEnvelope, mlKemSecretKey } = await buildRoutingEnvelopeFixture();
    const cardVerifier = createCardVerifier({
      rpc: fakeRpc(),
      ipfs: fakeIpfs,
      appCertificationRoot: TRUSTED_ROOT,
      loginServiceCertificationRoot: '5e'.repeat(32), // card login: login service branch node (not on any test chain)
      trustedRoots: [TRUSTED_ROOT],
      fetchAnnotations: false,
    });
    const storage = makeInMemoryStorage();
    const setSpy: string[] = [];
    const originalSet = storage.set.bind(storage);
    storage.set = async (key, value) => {
      setSpy.push(key);
      return originalSet(key, value);
    };

    const first = await handleInboundRoutingEnvelope({ routingEnvelope, mlKemSecretKey, cardVerifier, storage });
    // Simulate relay restart: the exact same routing envelope (same
    // ciphertext, since fan-out is deterministic per this fixture — a
    // real device receives the *identical* payload retransmitted, per
    // message_routing.md) arrives again.
    const second = await handleInboundRoutingEnvelope({ routingEnvelope, mlKemSecretKey, cardVerifier, storage });

    expect(first.accepted).toBe(true);
    expect(second.accepted).toBe(true);
    if (first.accepted && second.accepted) {
      expect(first.messageId).toBe(second.messageId);
      expect(first.duplicate).toBe(false);
      expect(second.duplicate).toBe(true);
    }
    // Only one write for this message's history key, not two.
    expect(setSpy.filter((k) => k.includes(first.accepted ? first.messageId : ''))).toHaveLength(1);
  });
});

// --- G4: every signer must verify; trust problems are reported, never hidden ---

type SigResult = EnvelopeVerificationResult['signatures'][number];

function sigResult(overrides: Partial<SigResult> = {}): SigResult {
  return {
    signer_card: '0xsigner',
    signature_valid: true,
    scope_clean: true,
    chain_reaches_trusted_root: true,
    chain_card_addresses: [],
    app_card_chain_valid: true,
    revocation: { status: 'not_revoked', code: null, effective_date: null, data_freshness_seconds: 0 },
    was_valid_at_signing_time: true,
    is_currently_valid: true,
    log_updates: [],
    policy_compliant: true,
    policy_match: null,
    press_subsequently_revoked: false,
    non_compliance_reported: false,
    addressed_to_verifier: true,
    errors: [],
    annotations: [],
    ...overrides,
  } as SigResult;
}

function stubVerifier(signatures: SigResult[]): CardVerifier {
  return { verifyEnvelope: async () => ({ signatures }) } as unknown as CardVerifier;
}

async function runWith(signatures: SigResult[]) {
  const { routingEnvelope, mlKemSecretKey } = await buildRoutingEnvelopeFixture();
  return handleInboundRoutingEnvelope({
    routingEnvelope,
    mlKemSecretKey,
    cardVerifier: stubVerifier(signatures),
    storage: makeInMemoryStorage(),
  });
}

describe('handleInboundRoutingEnvelope: every signer, and trust (G4)', () => {
  it('a fully trusted signer is accepted with trusted: true', async () => {
    const result = await runWith([sigResult()]);
    expect(result.accepted).toBe(true);
    if (result.accepted) {
      expect(result.trusted).toBe(true);
      expect(result.signers).toEqual([{ signer_card: '0xsigner', problems: [] }]);
    }
  });

  it('one valid and one invalid co-signer rejects the whole envelope', async () => {
    const result = await runWith([sigResult(), sigResult({ signer_card: '0xforged', signature_valid: false })]);
    expect(result.accepted).toBe(false);
    if (!result.accepted) {
      expect(result.code).toBe('signature_invalid');
      expect(result.reason).toMatch(/0xforged/);
    }
  });

  it('an envelope with no signatures is rejected', async () => {
    const result = await runWith([]);
    expect(result.accepted).toBe(false);
  });

  it('a revoked sender is accepted only as untrusted, with the reason', async () => {
    const result = await runWith([
      sigResult({ revocation: { status: 'revoked', code: 801, effective_date: '2026-12-01T00:00:00Z', data_freshness_seconds: 0 }, is_currently_valid: false }),
    ]);
    expect(result.accepted).toBe(true);
    if (result.accepted) {
      expect(result.trusted).toBe(false);
      expect(result.signers[0]!.problems).toEqual(['revoked', 'not_currently_valid']);
    }
  });

  it('a broken chain is accepted only as untrusted', async () => {
    const result = await runWith([sigResult({ chain_reaches_trusted_root: false })]);
    expect(result.accepted && result.trusted).toBe(false);
    if (result.accepted) expect(result.signers[0]!.problems).toEqual(['chain_untrusted']);
  });

  it('a policy failure is accepted only as untrusted', async () => {
    const result = await runWith([sigResult({ policy_compliant: false })]);
    expect(result.accepted && result.trusted).toBe(false);
    if (result.accepted) expect(result.signers[0]!.problems).toEqual(['policy_noncompliant']);
  });

  it('signerTrust flags scope, app card, unknown revocation and skipped chains', () => {
    const [a, b] = signerTrust({
      signatures: [
        sigResult({ scope_clean: false, app_card_chain_valid: false, chain_reaches_trusted_root: 'skipped' }),
        sigResult({ revocation: { status: 'unknown', code: null, effective_date: null, data_freshness_seconds: 0 } }),
      ],
    } as EnvelopeVerificationResult);
    expect(a!.problems).toEqual(['chain_untrusted', 'scope_violation', 'app_card_untrusted']);
    expect(b!.problems).toEqual(['revocation_unknown']);
  });

  it('a real co-signed envelope with one tampered signature is rejected', async () => {
    const a = mlDsa44GenerateKeypair();
    const b = mlDsa44GenerateKeypair();
    const subCardKeypair = mlKem768GenerateKeypair();
    const recipientCardHash = 'r'.repeat(64);
    const payload = buildMessagePayload({
      type: 'text',
      content: { body: 'co-signed', format: 'plain', attachments: [] },
      recipients: [recipientCardHash],
      senders: [keccak256(a.publicKey), keccak256(b.publicKey)],
      protocolVersion: '0.1',
    });
    const envelope = await signMessageEnvelope(payload, [
      { publicKey: a.publicKey, sign: (m) => mlDsa44Sign(a.secretKey, m) },
      { publicKey: b.publicKey, sign: (m) => mlDsa44Sign(a.secretKey, m) }, // b's slot, signed with a's key: forged
    ]);
    const [routingEnvelope] = fanOutMessageToSubCards(recipientCardHash, envelope, [
      { subCardHash: 'subcard-0', mlKemPublicKey: subCardKeypair.publicKey },
    ]);
    const cardVerifier = createCardVerifier({
      rpc: fakeRpc(),
      ipfs: fakeIpfs,
      appCertificationRoot: TRUSTED_ROOT,
      loginServiceCertificationRoot: '5e'.repeat(32),
      trustedRoots: [TRUSTED_ROOT],
      fetchAnnotations: false,
    });
    const result = await handleInboundRoutingEnvelope({
      routingEnvelope: routingEnvelope!,
      mlKemSecretKey: subCardKeypair.secretKey,
      cardVerifier,
      storage: makeInMemoryStorage(),
    });
    expect(result.accepted).toBe(false);
    if (!result.accepted) expect(result.code).toBe('signature_invalid');
  });
});

describe('message-type-specific handling helpers (Step 5.2)', () => {
  it('editTarget returns edit_of for an edit message', () => {
    const payload = buildMessagePayload({
      type: 'edit',
      content: { body: 'v2', format: 'plain' },
      recipients: ['r'],
      senders: ['s'],
      protocolVersion: '0.1',
      editOf: 'original-hash',
    });
    expect(editTarget(payload)).toBe('original-hash');
  });

  it('reactionTarget returns content.target for a reaction message', () => {
    const payload = buildMessagePayload({
      type: 'reaction',
      content: { emoji: '🎉', target: 'target-hash', retract: false },
      recipients: ['r'],
      senders: ['s'],
      protocolVersion: '0.1',
    });
    expect(reactionTarget(payload)).toBe('target-hash');
  });

  it('retractionTarget returns the envelope-level retracts field when present', () => {
    const payload = buildMessagePayload({
      type: 'text',
      content: { body: '' },
      recipients: ['r'],
      senders: ['s'],
      protocolVersion: '0.1',
      retracts: 'retracted-hash',
    });
    expect(retractionTarget(payload)).toBe('retracted-hash');
  });

  it('resolveEditRoot follows edit_of pointers to the original, edit_of-less payload', async () => {
    const original = buildMessagePayload({
      type: 'text',
      content: { body: 'v1' },
      recipients: ['r'],
      senders: ['s'],
      protocolVersion: '0.1',
      timestamp: '2026-01-01T00:00:00.000Z',
    });
    const originalId = messageId(original);

    const edit1 = buildMessagePayload({
      type: 'edit',
      content: { body: 'v2', format: 'plain' },
      recipients: ['r'],
      senders: ['s'],
      protocolVersion: '0.1',
      editOf: originalId,
      timestamp: '2026-01-01T00:01:00.000Z',
    });
    const edit1Id = messageId(edit1);

    const edit2 = buildMessagePayload({
      type: 'edit',
      content: { body: 'v3', format: 'plain' },
      recipients: ['r'],
      senders: ['s'],
      protocolVersion: '0.1',
      editOf: edit1Id,
      timestamp: '2026-01-01T00:02:00.000Z',
    });

    const store = new Map([
      [originalId, original],
      [edit1Id, edit1],
    ]);
    const root = await resolveEditRoot(edit2, async (hash) => store.get(hash));
    expect(root).toBe(originalId);
  });
});
