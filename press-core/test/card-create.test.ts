// SPDX-License-Identifier: Apache-2.0
// Card creation from a targeted offer (card-create.ts): the issuer signs a proposal, the holder drafts, the issuer approves the terms, the holder builds the request.
import { describe, expect, it } from 'vitest';
import {
  FormatError, b64u, buildCardCreation, cardIdHex, cardSecretsFromJson, cardSecretsToJson, checkCardDraft, draftCard, findAndOpen, genRecipient, newCardSecrets, openBlob, parseHeaderCore,
  proofPartSchema, schema, signSealingKeys, sealingPublicKeyFrom, buildSubcardRegistration, registerRequestSchema, verifyDocumentSignatures, verifyRegisterRequest, CTX, TARGETED_OFFER_CTX, targetedOfferSigningBytes, termsSigningBytes, verify as verifyCtx, sigKeygen, signCardTerms, signTargetedOffer, targetedOfferId, unb64u, unhex, verifyDidLog, verifyIssuanceBlock, verifyTargetedOffer, createDidLog,
  type CardCreation, type CardDraft, type CardSecrets, type ProofPart, type TargetedOffer,
} from '../src/index.js';

const NET = 'mcp-test-net', T0 = Date.parse('2026-12-31T12:00:00Z'), DAY = 86_400_000;
const iso = (ms: number) => new Date(ms).toISOString().replace('.000Z', 'Z');
const sealing = genRecipient();
const issuerSecrets = newCardSecrets();
const issuerLog = createDidLog({ host: 'example.com', path: ['c', 'issuer'], keys: issuerSecrets.keys, nextDaily: issuerSecrets.nextDaily, recovery: issuerSecrets.recovery, versionTime: T0 });
const issuerCard = cardIdHex(issuerLog.scid), issuerKeyRef = issuerLog.log[0]!.versionId;
const throwsCode = (f: () => unknown, code: string) => { try { f(); } catch (e) { expect((e as FormatError).code).toBe(code); return; } throw new Error('did not throw ' + code); };

const offer = (over: Partial<TargetedOffer> = {}, sk = issuerSecrets.keys.card.secretKey): TargetedOffer => signTargetedOffer({
  v: 1, kind: 'targeted-offer', net: NET, issuer: { scid: issuerLog.scid, key_ref: issuerKeyRef }, policy: { scid: 'QmPolicy0001', version: 0 }, proposed_fields: { name: 'Alice', tier: 'gold' },
  bundle: { issuer_chain: [], policy_chain: [] }, seal_to: [{ card: issuerCard, kem_public_key: b64u(issuerSecrets.keys.kemPublicKey) }],
  issuer_recovery_receiving_key: b64u(issuerSecrets.recovery.receivingPublicKey), expires_at: iso(T0 + DAY), offer_nonce: b64u(new Uint8Array(16).fill(7)), ...over,
} as never, sk, true);
const draft = (o: TargetedOffer, s: CardSecrets = newCardSecrets()) => ({ s, d: draftCard({ offer: o, secrets: s, host: 'example.com', path: ['c', 'holder'], now: T0 }) });
const create = (o: TargetedOffer, d: CardDraft, s: CardSecrets, sig = signCardTerms(d.terms, issuerSecrets.keys.card.secretKey, issuerKeyRef)): CardCreation =>
  buildCardCreation({ offer: o, draft: d, secrets: s, issuerSignature: sig, issuerPublicKey: issuerSecrets.keys.card.publicKey, sealingPublicKey: sealing.publicKey, now: T0 });

describe('targeted offer (issuer, step 1)', () => {
  it('signs, verifies, has a stable id, and any change breaks the signature', () => {
    const o = offer();
    expect(verifyTargetedOffer(o, issuerSecrets.keys.card.publicKey)).toBe(true);
    expect(verifyTargetedOffer({ ...o, proposed_fields: { name: 'Mallory' } }, issuerSecrets.keys.card.publicKey)).toBe(false);
    expect(verifyTargetedOffer(o, sigKeygen().publicKey)).toBe(false);
    expect(targetedOfferId(o)).toBe(targetedOfferId(JSON.parse(JSON.stringify(o))));
    expect(targetedOfferId(o)).not.toBe(targetedOfferId(offer({ offer_nonce: b64u(new Uint8Array(16).fill(8)) })));
  });
  it('the signing bytes are what signTargetedOffer signs, so a custody signer gives the same signature', () => {
    const o = offer(), { issuer_signature, ...u } = o;
    expect(verifyCtx(TARGETED_OFFER_CTX, targetedOfferSigningBytes(u), unb64u(issuer_signature), issuerSecrets.keys.card.publicKey)).toBe(true);
    const d = draft(o).d;
    expect(verifyCtx(CTX.issuerApprove, termsSigningBytes(d.terms), unb64u(signCardTerms(d.terms, issuerSecrets.keys.card.secretKey, issuerKeyRef).sig), issuerSecrets.keys.card.publicKey)).toBe(true);
  });
  it('an unknown member or a non-string field is OFFER_MALFORMED', () => {
    const s = newCardSecrets();
    throwsCode(() => draftCard({ offer: { ...offer(), extra: 1 } as never, secrets: s, host: 'example.com', path: ['c', 'x'], now: T0 }), 'OFFER_MALFORMED');
    throwsCode(() => draftCard({ offer: offer({ proposed_fields: { n: 1 } as never }), secrets: s, host: 'example.com', path: ['c', 'x'], now: T0 }), 'OFFER_MALFORMED');
  });
});

describe('draft and issuer checks (steps 2 and 3)', () => {
  it('the issuer accepts the draft of its own offer; the terms are the six members of the direct form', () => {
    const o = offer(), { d } = draft(o);
    checkCardDraft(o, d, T0);
    expect(Object.keys(d.terms).sort()).toEqual(['content_commit', 'issuer', 'net', 'policy', 'scid', 'subcard_epoch']);
    expect(verifyDidLog(d.did_log).scid).toBe(d.scid);
  });
  it('an expired offer is refused at every step', () => {
    const o = offer({ expires_at: iso(T0 + 1000) }), { s, d } = draft(o);
    throwsCode(() => checkCardDraft(o, d, T0 + 2000), 'OFFER_EXPIRED');
    throwsCode(() => draftCard({ offer: o, secrets: s, host: 'example.com', path: ['c', 'y'], now: T0 + 2000 }), 'OFFER_EXPIRED');
    throwsCode(() => create(o, d, s) && buildCardCreation({ offer: o, draft: d, secrets: s, issuerSignature: signCardTerms(d.terms, issuerSecrets.keys.card.secretKey, issuerKeyRef), issuerPublicKey: issuerSecrets.keys.card.publicKey, sealingPublicKey: sealing.publicKey, now: T0 + 2000 }), 'OFFER_EXPIRED');
  });
  it('a draft of another offer, changed terms, or a log that does not match its identifier is refused', () => {
    const o = offer(), other = offer({ offer_nonce: b64u(new Uint8Array(16).fill(9)) }), { d } = draft(o);
    throwsCode(() => checkCardDraft(other, d, T0), 'DRAFT_OFFER_MISMATCH');
    throwsCode(() => checkCardDraft(o, { ...d, terms: { ...d.terms, policy: { scid: 'QmPolicy0001', version: 1 } } }, T0), 'DRAFT_TERMS_MISMATCH');
    throwsCode(() => checkCardDraft(o, { ...d, terms: { ...d.terms, content_commit: '00'.repeat(32) } }, T0), 'DRAFT_TERMS_MISMATCH');
    throwsCode(() => checkCardDraft(o, { ...d, terms: { ...d.terms, subcard_epoch: 1 } }, T0), 'DRAFT_TERMS_MISMATCH');
    throwsCode(() => checkCardDraft(o, { ...d, salt: b64u(new Uint8Array(16).fill(1)) }, T0), 'DRAFT_TERMS_MISMATCH');          // fields committed with another salt
    const third = draft(o).d;
    throwsCode(() => checkCardDraft(o, { ...d, did_log: third.did_log }, T0), 'DRAFT_DID_INVALID');
    throwsCode(() => checkCardDraft(offer({ proposed_fields: { name: 'Mallory' } }), { ...d, offer_id: targetedOfferId(offer({ proposed_fields: { name: 'Mallory' } })) }, T0), 'DRAFT_TERMS_MISMATCH');
  });
});

describe('creation request (step 4)', () => {
  const open = (c: CardCreation, who: { publicKey: Uint8Array; secretKey: Uint8Array }): ProofPart => {
    const pb = c.request.proof_blob, hb = unb64u(pb.header), env = pb.envelopes.map((e) => ({ tag: unb64u(e.tag), sealed: unb64u(e.sealed) }));
    const nonce = parseHeaderCore(hb).header.nonce, card = unhex(c.card, 32);
    const K = findAndOpen(env, who, { net: NET, card, version: 0, nonce });
    if (!K) throw new Error('no envelope for the recipient');
    return schema.parseObject<ProofPart>(proofPartSchema, openBlob(K, { net: NET, card, version: 0 }, { headerBytes: hb, ciphertext: unb64u(pb.ciphertext), envelopes: env }));
  };
  const keys = (d: CardDraft, s: CardSecrets) => (card: string, keyRef: string) => {
    if (card === issuerCard && keyRef === issuerKeyRef) return issuerSecrets.keys.card.publicKey;
    if (card === d.card && keyRef === d.holder_key_ref) return s.keys.card.publicKey;
    return null;
  };
  it('builds a request whose issuance block verifies for both parties, whose proof the issuer can open, and which carries the entry for version 0', () => {
    const o = offer(), { s, d } = draft(o);
    const c = create(o, d, s);
    expect(c.request.entry).toMatchObject({ kind: 'card', net: NET, obj: d.card, version: 0, prev: '00'.repeat(32) });
    expect(c.request.did_log).toEqual(d.did_log);
    const asIssuer = open(c, issuerSecrets.kem), asHolder = open(c, s.kem);
    expect(asIssuer).toEqual(asHolder);
    expect(asIssuer.issuance_block.form).toBe('direct');
    expect(asIssuer.content_commit).toBe(d.terms.content_commit);
    verifyIssuanceBlock(asIssuer.issuance_block, { net: NET, scid: d.scid, policy: o.policy, issuer: { scid: o.issuer.scid } }, { keys: keys(d, s) });
    // the card key never leaves: nothing of the secrets is in the request
    const wire = JSON.stringify(c.request);
    for (const sec of [s.K, s.keys.card.secretKey, s.keys.updateKey.secretKey, s.recovery.signing.secretKey]) expect(wire).not.toContain(b64u(sec));
    expect(c.request.allow_list.entries.length).toBe(1);
  });
  it('an issuer signature by another key, or over other terms, is refused before anything is built', () => {
    const o = offer(), { s, d } = draft(o);
    throwsCode(() => create(o, d, s, signCardTerms(d.terms, sigKeygen().secretKey, issuerKeyRef)), 'ISSUANCE_BLOCK_INVALID');
    throwsCode(() => create(o, d, s, signCardTerms({ ...d.terms, subcard_epoch: 1 }, issuerSecrets.keys.card.secretKey, issuerKeyRef)), 'ISSUANCE_BLOCK_INVALID');
    throwsCode(() => create(o, d, s, signCardTerms(d.terms, issuerSecrets.keys.card.secretKey, '9-QmOtherKeyRef')), 'ISSUANCE_BLOCK_INVALID');
  });
  it('a wrong holder countersignature (the secrets are not the draft\'s) does not verify as the holder\'s', () => {
    const o = offer(), { s, d } = draft(o), stranger = newCardSecrets();
    const c = create(o, d, stranger);
    // a card of the stranger's keys under the draft's identifier: the holder signature is not by the key the log names
    const p = open(c, stranger.kem);
    throwsCode(() => verifyIssuanceBlock(p.issuance_block, { net: NET, scid: d.scid, policy: o.policy, issuer: { scid: o.issuer.scid } }, { keys: keys(d, s) }), 'ISSUANCE_BLOCK_INVALID');
  });
  it('a draft of another offer is refused at the holder too; replay is told apart by the offer id the issuer records', () => {
    const o = offer(), other = offer({ offer_nonce: b64u(new Uint8Array(16).fill(9)) }), { s, d } = draft(o);
    throwsCode(() => buildCardCreation({ offer: other, draft: d, secrets: s, issuerSignature: signCardTerms(d.terms, issuerSecrets.keys.card.secretKey, issuerKeyRef), issuerPublicKey: issuerSecrets.keys.card.publicKey, sealingPublicKey: sealing.publicKey, now: T0 }), 'DRAFT_OFFER_MISMATCH');
    expect(draft(o).d.offer_id).toBe(d.offer_id);        // a second draft of the same offer carries the same id: the issuer's ledger sees the replay
    expect(draft(o).d.scid).not.toBe(d.scid);
  });
});

describe('secrets', () => {
  it('survive a JSON round trip: the same keys sign and open', () => {
    const s = newCardSecrets(), back = cardSecretsFromJson(JSON.parse(JSON.stringify(cardSecretsToJson(s))));
    expect(back.K).toEqual(s.K); expect(back.keys.card).toEqual(s.keys.card); expect(back.kem).toEqual(s.kem); expect(back.recovery.signing).toEqual(s.recovery.signing);
    expect(back.keys.kemPublicKey).toEqual(s.kem.publicKey);
    expect(() => cardSecretsFromJson({ v: 2 } as never)).toThrow();
  });
});

describe('sub-card registration request', () => {
  it('builds the three signatures and the holder request, each verifying under its own key', () => {
    const h = newCardSecrets(), app = newCardSecrets(), sub = sigKeygen();
    const req = buildSubcardRegistration({
      net: NET, pressId: 'press-1', now: T0, holder: { scid: 'QmHolder0001', keyRef: '1-QmHolderKey', epoch: 0, version: 0, K: h.K, proofNonce: new Uint8Array(24).fill(3), signingKey: h.keys.card.secretKey },
      app: { scid: 'QmApp00000001', keyRef: '1-QmAppKey', signingKey: app.keys.card.secretKey }, sub, purpose: 'device', capabilities: ['sign'], attestationLevel: 'T1', sealingPublicKey: sealing.publicKey,
    });
    schema.validate(registerRequestSchema, req);
    expect(verifyDocumentSignatures(req.document, { sub: sub.publicKey, app: app.keys.card.publicKey, holder: h.keys.card.publicKey })).toBeNull();
    expect(verifyRegisterRequest(req, h.keys.card.publicKey)).toBe(true);
    expect(verifyRegisterRequest(req, app.keys.card.publicKey)).toBe(false);
    expect(req.sealed_keys[0]!.press).toBe('press-1');
    expect(JSON.stringify(req)).not.toContain(b64u(h.K));
  });
});

describe('the press sealing key', () => {
  const certKey = sigKeygen(), at = T0;
  const set = (over: Record<string, unknown> = {}, sk = certKey.secretKey) => signSealingKeys({ v: 1, kind: 'press-sealing-keys', net: NET, press: 'press-1', seq: 1, keys: [{ alg: 'X-Wing', key: b64u(sealing.publicKey), valid_from: iso(at - DAY), valid_until: iso(at + 7 * DAY) }], issued_at: iso(at), ...over } as never, sk);
  it('is read from a set the press signed, and only a live key', () => {
    expect(sealingPublicKeyFrom(set(), certKey.publicKey, at)).toEqual(sealing.publicKey);
    throwsCode(() => sealingPublicKeyFrom(set({}, sigKeygen().secretKey), certKey.publicKey, at), 'SEALING_KEYS_INVALID');
    throwsCode(() => sealingPublicKeyFrom(set(), certKey.publicKey, at + 30 * DAY), 'SEALING_KEY_UNAVAILABLE');
    throwsCode(() => sealingPublicKeyFrom(set({ keys: [] }), certKey.publicKey, at), 'SEALING_KEYS_INVALID');
  });
});
