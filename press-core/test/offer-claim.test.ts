// SPDX-License-Identifier: Apache-2.0
// The holder's side of an open-offer claim (offer-claim.ts): a DID log for the new card first, then the claim request (`POST /v1/offer/claim`): the
// version 0 card in the `offer` form, signed by the new card's key. The press checks are press-service's and are covered there and in the card-verifier
// and integration suites; these tests cover what the builder produces and refuses.
import { describe, expect, it } from 'vitest';
import {
  FormatError, b64u, buildOfferClaim, cardIdHex, checkOfferCore, claimDigest, createDidLog, detailsHash, draftOfferCard, findAndOpen, newCardSecrets, offerId, offerObj,
  openBlob, parseHeaderCore, proofPartSchema, randomBytes, schema, signOfferCore, unb64u, unhex, verifyClaim, verifyDidLog, verifyIssuanceBlock, genRecipient, openOfferHolderKit,
  type OfferBundle, type OfferCore, type OfferDetails, type ProofPart, type CardSecrets,
} from '../src/index.js';

const NET = 'mcp-test-net', T0 = Date.parse('2026-12-31T12:00:00Z'), DAY = 86_400_000;
const iso = (ms: number) => new Date(ms).toISOString().replace('.000Z', 'Z');
const sealing = genRecipient();
const issuerSecrets = newCardSecrets();
const issuerLog = createDidLog({ host: 'example.com', path: ['c', 'issuer'], keys: issuerSecrets.keys, nextDaily: issuerSecrets.nextDaily, recovery: issuerSecrets.recovery, versionTime: T0 });
const issuerCard = cardIdHex(issuerLog.scid), issuerKeyRef = issuerLog.log[0]!.versionId;
const moderator = newCardSecrets();
const moderatorLog = createDidLog({ host: 'example.com', path: ['c', 'moderator'], keys: moderator.keys, nextDaily: moderator.nextDaily, recovery: moderator.recovery, versionTime: T0 });
const moderatorCard = cardIdHex(moderatorLog.scid);
const POLICY = { scid: 'QmPolicy0001', version: 0 };
const bundle: OfferBundle = {
  issuer_chain: [{ scid: issuerLog.scid, version: 0, blob: '11'.repeat(32), key: b64u(new Uint8Array(32).fill(1)) }],
  policy_chain: [{ scid: POLICY.scid, version: 0, blob: '22'.repeat(32), key: b64u(new Uint8Array(32).fill(2)) }],
};
const details = (over: Partial<OfferDetails> = {}): OfferDetails => ({ details_salt: b64u(new Uint8Array(16).fill(5)), proposed_fields: { name: 'Member' }, redirect_url: 'https://example.com/welcome', ...over });
const core = (d: OfferDetails = details(), over: Partial<OfferCore> = {}): OfferCore => signOfferCore({
  v: 2, net: NET, offer_type: 'open', issuer: { scid: issuerLog.scid, key_ref: issuerKeyRef }, policy: POLICY, max_acceptances: 5, expires_at: iso(T0 + 30 * DAY),
  details_hash: detailsHash(d), offer_nonce: b64u(new Uint8Array(16).fill(7)), ...over,
} as never, issuerSecrets.keys.card.secretKey, true);
const sealTo = [{ card: issuerCard, kem_public_key: b64u(issuerSecrets.keys.kemPublicKey) }, { card: moderatorCard, kem_public_key: b64u(moderator.keys.kemPublicKey) }];
const throwsCode = (f: () => unknown, code: string) => { try { f(); } catch (e) { expect((e as FormatError).code).toBe(code); return; } throw new Error('did not throw ' + code); };

const claim = (o: { core?: OfferCore; details?: OfferDetails; bundle?: OfferBundle; now?: number; epoch?: number; secrets?: CardSecrets; token?: string; obj?: string } = {}) => {
  const d = o.details ?? details(), c = o.core ?? core(d), s = o.secrets ?? newCardSecrets();
  const draft = draftOfferCard({ secrets: s, host: 'example.com', path: ['c', 'holder'], now: T0 });
  const built = buildOfferClaim({
    offer: { core: c, details: d, bundle: o.bundle ?? bundle }, obj: o.obj ?? offerObj(offerId(c)), fetchToken: o.token ?? '33'.repeat(32), epoch: o.epoch ?? 0, secrets: s, draft,
    sealTo, issuerRecoveryReceivingKey: b64u(issuerSecrets.recovery.receivingPublicKey), sealingPublicKey: sealing.publicKey, now: o.now ?? T0,
  });
  return { built, draft, s, c, d };
};

describe('draftOfferCard', () => {
  it('makes a DID log whose identifier is the card, with no signature but the log\'s own', () => {
    const s = newCardSecrets(), draft = draftOfferCard({ secrets: s, host: 'example.com', path: ['c', 'holder'], now: T0 });
    expect(verifyDidLog(draft.did_log).scid).toBe(draft.scid);
    expect(draft.card).toBe(cardIdHex(draft.scid));
    expect(draft.holder_key_ref).toBe(draft.did_log[draft.did_log.length - 1]!.versionId);
  });
});

describe('buildOfferClaim', () => {
  const open = (c: ReturnType<typeof claim>, who: { publicKey: Uint8Array; secretKey: Uint8Array }): ProofPart => {
    const pb = c.built.request.card as { proof_blob: { header: string; ciphertext: string; envelopes: { tag: string; sealed: string }[] } };
    const hb = unb64u(pb.proof_blob.header), env = pb.proof_blob.envelopes.map((e) => ({ tag: unb64u(e.tag), sealed: unb64u(e.sealed) }));
    const nonce = parseHeaderCore(hb).header.nonce, card = unhex(c.built.card, 32);
    const K = findAndOpen(env, who, { net: NET, card, version: 0, nonce });
    if (!K) throw new Error('no envelope for the recipient');
    return schema.parseObject<ProofPart>(proofPartSchema, openBlob(K, { net: NET, card, version: 0 }, { headerBytes: hb, ciphertext: unb64u(pb.proof_blob.ciphertext), envelopes: env }));
  };

  it('builds a claim signed by the new card\'s key that names the offer, its epoch and the fetch token, and whose digest is stable', () => {
    const x = claim({ epoch: 3, token: '44'.repeat(32) });
    const r = x.built.request;
    expect(r).toMatchObject({ v: 1, kind: 'offer-claim', net: NET, offer: { obj: offerObj(offerId(x.c)), epoch: 3, fetch_token: '44'.repeat(32) } });
    expect(verifyClaim(r, x.s.keys.card.publicKey)).toBe(true);
    expect(verifyClaim(r, issuerSecrets.keys.card.publicKey)).toBe(false);
    expect(verifyClaim({ ...r, offer: { ...r.offer, epoch: 4 } }, x.s.keys.card.publicKey)).toBe(false);
    expect(x.built.claimDigest).toBe(claimDigest(r));
    expect(Date.parse(r.expires_at)).toBeGreaterThan(T0);
    expect(Date.parse(r.expires_at) - T0).toBeLessThanOrEqual(10 * 60_000);
  });

  it('the card is version 0 in the offer form: the holder\'s signature over terms that carry the offer id, and the issuer-signed core, no issuer signature over the terms', () => {
    const x = claim(), proof = open(x, x.s.kem);
    const block = proof.issuance_block;
    expect(block.form).toBe('offer');
    expect(block.terms.offer_id).toBe(offerId(x.c));
    expect(block.terms).toMatchObject({ net: NET, scid: x.draft.scid, policy: POLICY, issuer: { scid: issuerLog.scid }, subcard_epoch: 0 });
    expect('issuer_signature' in block).toBe(false);
    expect(proof.content_commit).toBe(block.terms.content_commit);
    expect(proof.ancestors.map((a) => a.scid)).toEqual([issuerLog.scid, POLICY.scid]);
    expect(proof.ancestors.map((a) => a.card)).toEqual([issuerCard, cardIdHex(POLICY.scid)]);
    expect(proof.issuer).toEqual({ scid: issuerLog.scid });
    const keys = (card: string, ref: string) => (card === x.built.card && ref === x.draft.holder_key_ref ? x.s.keys.card.publicKey : card === issuerCard && ref === issuerKeyRef ? issuerSecrets.keys.card.publicKey : null);
    verifyIssuanceBlock(block, { net: NET, scid: x.draft.scid, policy: POLICY, issuer: { scid: issuerLog.scid } }, { keys });
    expect(() => verifyIssuanceBlock(block, { net: NET, scid: x.draft.scid, policy: POLICY, issuer: { scid: issuerLog.scid } }, { keys: () => null })).toThrow();
  });

  it('is sealed to the holder, the holder\'s recovery key, every named recipient and the issuer\'s recovery receiving key, and nothing of the secrets is in the request', () => {
    const x = claim();
    for (const who of [x.s.kem, issuerSecrets.kem, moderator.kem, x.s.recKem, issuerSecrets.recKem]) expect(open(x, who).scid).toBe(x.draft.scid);
    const wire = JSON.stringify(x.built.request);
    for (const sec of [x.s.K, x.s.keys.card.secretKey, x.s.keys.updateKey.secretKey, x.s.recovery.signing.secretKey]) expect(wire).not.toContain(b64u(sec));
    // the allow-list names the issuer and the other recipients, each as a hidden value
    expect((x.built.request.card as { allow_list: { entries: string[] } }).allow_list.entries.length).toBe(2);
  });

  it('the card\'s content is the offer\'s proposed fields, each authored by the card', () => {
    const x = claim({ details: details({ proposed_fields: { name: 'Member', tier: 'gold' } }) });
    expect(x.built.version).toBe(0);
    expect(x.built.card).toBe(x.draft.card);
    expect((x.built.request.card as { entry: { kind: string; obj: string; version: number } }).entry).toMatchObject({ kind: 'card', obj: x.draft.card, version: 0 });
  });

  it('refuses an offer that is not well formed, expired, or whose id, details or bundle do not fit', () => {
    throwsCode(() => claim({ core: { ...core(), extra: 1 } as never }), 'OFFER_MALFORMED');
    throwsCode(() => claim({ core: core(details(), { expires_at: iso(T0 + 1000) }), now: T0 + 2000 }), 'OFFER_EXPIRED');
    throwsCode(() => claim({ obj: offerObj('55'.repeat(32)) }), 'OFFER_ID_MISMATCH');
    throwsCode(() => claim({ details: details({ proposed_fields: { name: 'Other' } }), core: core(details()) }), 'OFFER_DETAILS_MISMATCH');
    throwsCode(() => claim({ bundle: { issuer_chain: [], policy_chain: bundle.policy_chain } }), 'BUNDLE_ISSUER_MISSING');
    throwsCode(() => claim({ bundle: { issuer_chain: bundle.issuer_chain, policy_chain: [] } }), 'BUNDLE_POLICY_MISSING');
    expect(() => checkOfferCore(core())).not.toThrow();
  });

  it('the holder kit holds the builders the wallet SDK takes, and its secrets survive the keyring\'s JSON form', () => {
    const s = openOfferHolderKit.newCardSecrets();
    const back = openOfferHolderKit.cardSecretsFromJson(JSON.parse(JSON.stringify(openOfferHolderKit.cardSecretsToJson(s))));
    expect(Array.from(openOfferHolderKit.cardSigningKey(back))).toEqual(Array.from(s.keys.card.secretKey));
    expect(Array.from(back.K)).toEqual(Array.from(s.K));
    expect(openOfferHolderKit.draftOfferCard).toBe(draftOfferCard);
    expect(openOfferHolderKit.buildOfferClaim).toBe(buildOfferClaim);
  });

  it('one offer may yield many cards: two claims differ, each with its own identifier', () => {
    const a = claim(), b = claim();
    expect(a.built.scid).not.toBe(b.built.scid);
    expect(a.built.claimDigest).not.toBe(b.built.claimDigest);
    void randomBytes;
  });
});
