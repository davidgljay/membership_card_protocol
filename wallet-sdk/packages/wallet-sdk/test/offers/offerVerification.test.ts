import { describe, it, expect, vi } from 'vitest';
import {
  assembleAndSignTargetedOffer,
  assembleAndSignOpenOffer,
  mlDsa44GenerateKeypair,
  mlDsa44Sign,
} from '@membership-card-protocol/app-sdk';
import type { SecureKeyProvider } from '@membership-card-protocol/app-sdk';
import { reviewTargetedOffer, reviewOpenOffer } from '../../src/offers/offerVerification.js';
import { ISSUER_CARD, ISSUER_SCID, PRESS_CARD, WRONG_ISSUER_CARD, bundleFor, reviewOptions } from '../helpers/offerReview.js';

function makeFakeSecureKeyProvider(keyId: string, keypair: { publicKey: Uint8Array; secretKey: Uint8Array }): SecureKeyProvider {
  return {
    generateKey: vi.fn(async () => keypair.publicKey),
    sign: vi.fn(async (id: string, message: Uint8Array) => {
      if (id !== keyId) throw new Error(`no key for ${id}`);
      return mlDsa44Sign(keypair.secretKey, message);
    }),
    getPublicKey: vi.fn(async (id: string) => (id === keyId ? keypair.publicKey : undefined)),
    delete: vi.fn(),
  };
}

async function targeted(issuer: { publicKey: Uint8Array; secretKey: Uint8Array }, o: { issuerCard?: string; bundle?: ReturnType<typeof bundleFor> } = {}) {
  return assembleAndSignTargetedOffer({
    secureKeyProvider: makeFakeSecureKeyProvider('issuer-key', issuer),
    issuerSigningKeyId: 'issuer-key',
    policyId: 'policy-cid',
    issuerCard: o.issuerCard ?? ISSUER_CARD,
    pressCard: PRESS_CARD,
    bundle: o.bundle ?? bundleFor(),
    fieldValues: {},
  });
}

async function open(issuer: { publicKey: Uint8Array; secretKey: Uint8Array }, issuerPubkey = issuer.publicKey) {
  const { offer } = await assembleAndSignOpenOffer({
    secureKeyProvider: makeFakeSecureKeyProvider('issuer-key', issuer),
    issuerSigningKeyId: 'issuer-key',
    policyId: 'policy-cid',
    issuerCard: ISSUER_CARD,
    issuerPubkey,
    pressCard: PRESS_CARD,
    maxAcceptances: 5,
    proposedFields: {},
  });
  return offer;
}

describe('reviewTargetedOffer', () => {
  it('approves a fully valid offer: the bundle names the issuer, the DID-log key verifies, the verifier says valid', async () => {
    const issuer = mlDsa44GenerateKeypair();
    const offer = await targeted(issuer);
    const result = await reviewTargetedOffer(offer, reviewOptions(issuer.publicKey, { presses: [PRESS_CARD] }));
    expect(result.approved).toBe(true);
    if (!result.approved) throw new Error('unreachable');
    expect(result.issuerVerification.result).toBe('valid');
    expect('pressAdvisoryWarning' in result).toBe(false);
  });

  it('rejects when the bundle does not name the issuer card (issuer_binding_mismatch)', async () => {
    const issuer = mlDsa44GenerateKeypair();
    const offer = await targeted(issuer, { bundle: bundleFor('QmSomeoneElseScid') });
    const result = await reviewTargetedOffer(offer, reviewOptions(issuer.publicKey));
    expect(result.approved).toBe(false);
    if (result.approved) throw new Error('unreachable');
    expect(result.code).toBe('issuer_binding_mismatch');
  });

  it('rejects an offer whose issuer_card is not the card id of the bundle identifier', async () => {
    const issuer = mlDsa44GenerateKeypair();
    const offer = await targeted(issuer, { issuerCard: WRONG_ISSUER_CARD });
    const result = await reviewTargetedOffer(offer, reviewOptions(issuer.publicKey));
    expect(result.approved).toBe(false);
    if (result.approved) throw new Error('unreachable');
    expect(result.code).toBe('issuer_binding_mismatch');
  });

  it('rejects an offer with an empty issuer chain (no issuer named)', async () => {
    const issuer = mlDsa44GenerateKeypair();
    const offer = await targeted(issuer, { bundle: { issuer_chain: [], policy_chain: [] } });
    const result = await reviewTargetedOffer(offer, reviewOptions(issuer.publicKey));
    expect(result.approved).toBe(false);
    if (result.approved) throw new Error('unreachable');
    expect(result.code).toBe('issuer_binding_mismatch');
  });

  it('rejects an offer with an invalid identifier in the bundle (a full DID is not an identifier)', async () => {
    const issuer = mlDsa44GenerateKeypair();
    const offer = await targeted(issuer, { bundle: bundleFor('did:webvh:' + ISSUER_SCID + ':example.com') });
    const result = await reviewTargetedOffer(offer, reviewOptions(issuer.publicKey));
    expect(result.approved).toBe(false);
    if (result.approved) throw new Error('unreachable');
    expect(result.code).toBe('issuer_binding_mismatch');
  });

  it('rejects on an invalid issuer_signature (a key that is not the one in the DID log)', async () => {
    const issuer = mlDsa44GenerateKeypair();
    const other = mlDsa44GenerateKeypair();
    const offer = await targeted(issuer);
    const result = await reviewTargetedOffer(offer, reviewOptions(other.publicKey));
    expect(result.approved).toBe(false);
    if (result.approved) throw new Error('unreachable');
    expect(result.code).toBe('issuer_signature_invalid');
  });

  it('rejects when the issuer card has no resolvable signing key', async () => {
    const issuer = mlDsa44GenerateKeypair();
    const offer = await targeted(issuer);
    const options = { ...reviewOptions(issuer.publicKey), keys: { signingKey: async () => null } };
    const result = await reviewTargetedOffer(offer, options);
    expect(result.approved).toBe(false);
    if (result.approved) throw new Error('unreachable');
    expect(result.code).toBe('issuer_binding_mismatch');
  });

  it('rejects when the verifier cannot rely on the issuer chain (any result but valid or revoked)', async () => {
    const issuer = mlDsa44GenerateKeypair();
    const offer = await targeted(issuer);
    for (const result of ['invalid', 'unreadable', 'unavailable', 'not_latest', 'chain_unconfirmed'] as const) {
      const r = await reviewTargetedOffer(offer, reviewOptions(issuer.publicKey, { result, reason: 'X' }));
      expect(r.approved).toBe(false);
      if (r.approved) throw new Error('unreachable');
      expect(r.code).toBe('issuer_chain_not_trusted');
    }
  });

  it('rejects a revoked issuer card (issuer_card_not_currently_valid)', async () => {
    const issuer = mlDsa44GenerateKeypair();
    const offer = await targeted(issuer);
    const r = await reviewTargetedOffer(offer, reviewOptions(issuer.publicKey, { result: 'revoked' }));
    expect(r.approved).toBe(false);
    if (r.approved) throw new Error('unreachable');
    expect(r.code).toBe('issuer_card_not_currently_valid');
  });

  it('rejects when the named press is not in the governance record press list', async () => {
    const issuer = mlDsa44GenerateKeypair();
    const offer = await targeted(issuer);
    const r = await reviewTargetedOffer(offer, reviewOptions(issuer.publicKey, { presses: ['ee'.repeat(32)] }));
    expect(r.approved).toBe(false);
    if (r.approved) throw new Error('unreachable');
    expect(r.code).toBe('press_not_authorized');
  });

  it('returns a rejection (not a throw) when the verifier itself errors, for example a key commitment mismatch', async () => {
    const issuer = mlDsa44GenerateKeypair();
    const offer = await targeted(issuer);
    const r = await reviewTargetedOffer(offer, reviewOptions(issuer.publicKey, { throws: true }));
    expect(r.approved).toBe(false);
    if (r.approved) throw new Error('unreachable');
    expect(r.code).toBe('verification_error');
  });

  it('reads through the interfaces only: the verifier is asked about the card id of the bundle identifier, never a key hash', async () => {
    const issuer = mlDsa44GenerateKeypair();
    const offer = await targeted(issuer);
    const asked: string[] = [];
    const options = reviewOptions(issuer.publicKey);
    const inner = options.cardVerifier.verifyCard;
    options.cardVerifier.verifyCard = async (card, o) => { asked.push(card); return inner(card, o); };
    await reviewTargetedOffer(offer, options);
    expect(asked).toEqual([ISSUER_CARD]);
    expect(ISSUER_SCID).toBe('QmIssuerScid');
  });
});

describe('reviewOpenOffer', () => {
  it('approves a fully valid open offer', async () => {
    const issuer = mlDsa44GenerateKeypair();
    const offer = await open(issuer);
    const r = await reviewOpenOffer(offer, reviewOptions(issuer.publicKey, { presses: [PRESS_CARD] }));
    expect(r.approved).toBe(true);
  });

  it('rejects when the embedded issuer_pubkey is not the key in the issuer DID log', async () => {
    const issuer = mlDsa44GenerateKeypair();
    const stranger = mlDsa44GenerateKeypair();
    const offer = await open(issuer, stranger.publicKey);
    const r = await reviewOpenOffer(offer, reviewOptions(issuer.publicKey));
    expect(r.approved).toBe(false);
    if (r.approved) throw new Error('unreachable');
    expect(r.code).toBe('issuer_binding_mismatch');
  });

  it('rejects on an invalid issuer_signature', async () => {
    const issuer = mlDsa44GenerateKeypair();
    const offer = await open(issuer);
    const tampered = { ...offer, issuer_signature: offer.issuer_signature.slice(0, -4) + 'AAAA' };
    const r = await reviewOpenOffer(tampered, reviewOptions(issuer.publicKey));
    expect(r.approved).toBe(false);
    if (r.approved) throw new Error('unreachable');
    expect(r.code).toBe('issuer_signature_invalid');
  });

  it('rejects when the named press is not in the governance record press list', async () => {
    const issuer = mlDsa44GenerateKeypair();
    const offer = await open(issuer);
    const r = await reviewOpenOffer(offer, reviewOptions(issuer.publicKey, { presses: ['ee'.repeat(32)] }));
    expect(r.approved).toBe(false);
    if (r.approved) throw new Error('unreachable');
    expect(r.code).toBe('press_not_authorized');
  });
});
