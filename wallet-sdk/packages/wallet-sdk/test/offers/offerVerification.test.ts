import { describe, it, expect, vi } from 'vitest';
import {
  assembleAndSignTargetedOffer,
  mlDsa44GenerateKeypair,
  mlDsa44Sign,
} from '@membership-card-protocol/app-sdk';
import type { SecureKeyProvider } from '@membership-card-protocol/app-sdk';
import { reviewTargetedOffer, reviewOpenOffer, type OpenOfferVerifierPort, type OpenOfferVerdict } from '../../src/offers/offerVerification.js';
import { parseOfferLink, type FetchedOpenOffer } from '../../src/offers/fetchOpenOffer.js';
import { bytesToBase64Url } from '@membership-card-protocol/app-sdk';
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

// reviewOpenOffer changed with the design (open offers in the private card format): the offer is an encrypted package opened with the link's key, and what
// is checked (id, details, bundle, issuer chain, signature, registry head) is card-verifier's `verifyOfferPackage`, reached through a port. What this
// package adds is the press check against the governance list and the mapping of the verdict to codes. The old tests of the pubkey-keyed
// `issuer_pubkey` binding and of `issuer_signature` over a canonical document have no counterpart: that document no longer exists.
describe('reviewOpenOffer', () => {
  const OBJ = 'ab'.repeat(32), K = new Uint8Array(32).fill(9), PRESS_ID = 'press-1', PRESS_URL = 'https://press.example';
  const link = parseOfferLink(`o=${OBJ}&k=${bytesToBase64Url(K)}&p=${PRESS_URL}`)!;
  const fetched = (over: Partial<FetchedOpenOffer> = {}): FetchedOpenOffer => ({ link, pressId: PRESS_ID, package: { header: 'h', ciphertext: 'c', envelopes: [] }, epoch: 2, frozen: false, ...over });
  const core = { v: 2 as const, net: 'n', offer_type: 'open' as const, issuer: { scid: ISSUER_SCID, key_ref: '1-Qm' }, policy: { scid: 'QmPolicy', version: 0 }, max_acceptances: 5, expires_at: null, details_hash: '11'.repeat(32), offer_nonce: 'AAAAAAAAAAAAAAAAAAAAAA', issuer_signature: 'sig' };
  const details = { details_salt: 'AAAAAAAAAAAAAAAAAAAAAA', proposed_fields: { tier: 'silver' }, redirect_url: 'https://example.com/welcome' };
  const bundle = bundleFor();
  const issuer = { result: 'valid' as const, card: ISSUER_CARD, as_of: '2026-12-31T00:00:00Z', notes: [] as string[] };
  const okVerdict: OpenOfferVerdict = { ok: true, core, details, bundle, issuer: issuer as never, obj: OBJ, id: '22'.repeat(32) };
  const recipients = { ok: true as const, sealTo: [{ card: ISSUER_CARD, kem_public_key: 'kem' }], issuerRecoveryReceivingKey: 'rec' };
  const verifier = (o: { verdict?: OpenOfferVerdict; throws?: boolean; recipients?: Awaited<ReturnType<OpenOfferVerifierPort['claimRecipients']>> } = {}) => {
    const asked: unknown[] = [];
    const port: OpenOfferVerifierPort = {
      verifyOfferPackage: async (input) => { asked.push(input); if (o.throws) throw new Error('down'); return o.verdict ?? okVerdict; },
      claimRecipients: async () => o.recipients ?? recipients,
    };
    return { port, asked };
  };

  it('approves a verified offer and returns what the claim needs: the opened offer, the recipients, the epoch, the press and the issuer\'s verdict', async () => {
    const v = verifier();
    const r = await reviewOpenOffer(fetched(), { verifier: v.port, governancePresses: [{ press_id: PRESS_ID, url: PRESS_URL }] });
    expect(r).toMatchObject({ approved: true, core, details, bundle, obj: OBJ, epoch: 2, pressId: PRESS_ID, recipients, issuerVerification: { result: 'valid' }, link });
    // the verifier is given the package, the link's key and the link's object id, nothing the press could choose
    expect(v.asked).toEqual([{ k: K, pkg: fetched().package, obj: OBJ }]);
  });

  it('rejects, before anything is opened, a press that is not in the governance record press list', async () => {
    const v = verifier();
    for (const presses of [[{ press_id: 'other', url: PRESS_URL }], [{ press_id: PRESS_ID, url: 'https://other.example' }], []]) {
      const r = await reviewOpenOffer(fetched(), { verifier: v.port, governancePresses: presses });
      expect(r).toMatchObject({ approved: false, code: 'press_not_authorized' });
    }
    expect(v.asked).toEqual([]);
  });

  it('a held (frozen) offer is not shown as claimable: offer_frozen', async () => {
    const v = verifier();
    expect(await reviewOpenOffer(fetched({ frozen: true }), { verifier: v.port })).toMatchObject({ approved: false, code: 'offer_frozen' });
  });

  it.each([
    ['OFFER_SIGNATURE_INVALID', 'issuer_signature_invalid'],
    ['ISSUER_REVOKED', 'issuer_card_not_currently_valid'],
    ['ISSUER_INVALID', 'issuer_chain_not_trusted'],
    ['ISSUER_UNAVAILABLE', 'issuer_chain_not_trusted'],
    ['ISSUER_UNREADABLE', 'issuer_chain_not_trusted'],
    ['BUNDLE_ISSUER_MISSING', 'issuer_binding_mismatch'],
    ['BUNDLE_POLICY_MISSING', 'issuer_binding_mismatch'],
    ['OFFER_EXPIRED', 'offer_expired'],
    ['OFFER_REVOKED', 'offer_revoked'],
    ['KEY_COMMITMENT_MISMATCH', 'offer_unreadable'],
    ['AEAD_FAILED', 'offer_unreadable'],
    ['OFFER_ID_MISMATCH', 'offer_unreadable'],
    ['OFFER_MALFORMED', 'offer_malformed'],
    ['OFFER_PACKAGE_STALE', 'offer_unreadable'],
    ['OFFER_NOT_REGISTERED', 'offer_unreadable'],
    ['OFFER_HEAD_INVALID', 'verification_error'],
  ])('maps the verifier\'s %s to %s and keeps the code in the reason', async (verdictCode, code) => {
    const v = verifier({ verdict: { ok: false, code: verdictCode } });
    const r = await reviewOpenOffer(fetched(), { verifier: v.port });
    expect(r).toMatchObject({ approved: false, code });
    expect((r as { reason: string }).reason).toContain(verdictCode);
  });

  it('returns a rejection (not a throw) when the verifier errors, and when the claim recipients cannot be read', async () => {
    expect(await reviewOpenOffer(fetched(), { verifier: verifier({ throws: true }).port })).toMatchObject({ approved: false, code: 'verification_error' });
    const r = await reviewOpenOffer(fetched(), { verifier: verifier({ recipients: { ok: false, code: 'POLICY_UNREADABLE' } }).port });
    expect(r).toMatchObject({ approved: false, code: 'claim_recipients_unavailable' });
  });

  it('without a governance list the press check is skipped (alpha: one press, read from the record by the caller)', async () => {
    const r = await reviewOpenOffer(fetched(), { verifier: verifier().port });
    expect(r.approved).toBe(true);
  });
});
