import { describe, it, expect, vi } from 'vitest';
import {
  CTX, TARGETED_OFFER_CTX, cardIdHex, checkCardDraft, checkTargetedOffer, createDidLog, draftCard, newCardSecrets, sign as signCtx, targetedOfferId, targetedOfferSigningBytes, termsSigningBytes,
  verifyCardTerms, verifyTargetedOffer,
} from '../../../../../press-core/src/index.js';
import { assembleTargetedCardOffer, approveCardDraft, type IssuerCardKit, type OfferLedger, type TargetedCardOffer } from '../../src/offers/cardCreation.js';
import { submitCardCreation } from '../../src/press/submit.js';
import { base64UrlToBytes } from '../../src/util/base64url.js';
import type { ObliviousProtocolTransport } from '../../src/providers/ObliviousProtocolTransport.js';

// the host's kit: press-core's own functions, which this package never imports
const kit = {
  TARGETED_OFFER_CTX, ISSUER_APPROVE_CTX: CTX.issuerApprove, targetedOfferSigningBytes, termsSigningBytes, targetedOfferId, checkTargetedOffer, verifyTargetedOffer, checkCardDraft,
} as unknown as IssuerCardKit;

const NET = 'mcp-test-net', T0 = Date.parse('2026-12-31T12:00:00Z'), HOUR = 3_600_000;
const issuer = newCardSecrets();
const issuerLog = createDidLog({ host: 'example.com', path: ['c', 'i'], keys: issuer.keys, nextDaily: issuer.nextDaily, recovery: issuer.recovery, versionTime: T0 });
const keyRef = issuerLog.log[0]!.versionId;
const sign = (ctx: string, m: Uint8Array) => signCtx(ctx, m, issuer.keys.card.secretKey);
const ledger = (): OfferLedger & { used: Set<string> } => { const used = new Set<string>(); return { used, claim: async (id) => (used.has(id) ? false : (used.add(id), true)), release: async (id) => { used.delete(id); } }; };
const mkOffer = (over: { expiresAt?: number; fields?: Record<string, string> } = {}) => assembleTargetedCardOffer({
  kit, sign, net: NET, issuer: { scid: issuerLog.scid, keyRef }, policy: { scid: 'QmPolicy0001', version: 0 }, fields: over.fields ?? { name: 'Alice' }, bundle: { issuer_chain: [], policy_chain: [] },
  sealTo: [{ card: cardIdHex(issuerLog.scid), kemPublicKey: issuer.keys.kemPublicKey }], issuerRecoveryReceivingKey: issuer.recovery.receivingPublicKey, expiresAt: over.expiresAt ?? T0 + HOUR,
});
const draftOf = (offer: TargetedCardOffer) => draftCard({ offer: offer as never, secrets: newCardSecrets(), host: 'example.com', path: ['c', 'h'], now: T0 }) as never;

describe('assembleTargetedCardOffer and approveCardDraft (issuer side)', () => {
  it('assembles an offer press-core verifies under the issuer key, and approves the draft of it with signed terms the holder can verify', async () => {
    const offer = await mkOffer(), d = draftOf(offer);
    expect(verifyTargetedOffer(offer as never, issuer.keys.card.publicKey)).toBe(true);
    const r = await approveCardDraft({ kit, sign, ledger: ledger(), offer, draft: d, issuerPublicKey: issuer.keys.card.publicKey, now: T0 });
    expect(r.approved).toBe(true);
    if (!r.approved) return;
    expect(r.issuerSignature.key_ref).toBe(keyRef);
    expect(verifyCardTerms((d as { terms: never }).terms, r.issuerSignature, issuer.keys.card.publicKey)).toBe(true);
  });

  it('a replayed offer is refused: the second draft of one offer gets OFFER_ALREADY_USED and no signature', async () => {
    const offer = await mkOffer(), l = ledger(), signer = vi.fn(sign);
    const first = await approveCardDraft({ kit, sign: signer, ledger: l, offer, draft: draftOf(offer), issuerPublicKey: issuer.keys.card.publicKey, now: T0 });
    expect(first.approved).toBe(true);
    const second = await approveCardDraft({ kit, sign: signer, ledger: l, offer, draft: draftOf(offer), issuerPublicKey: issuer.keys.card.publicKey, now: T0 });
    expect(second).toEqual({ approved: false, code: 'OFFER_ALREADY_USED' });
    expect(signer).toHaveBeenCalledTimes(1);
  });

  it('an expired offer is refused and is not spent', async () => {
    const offer = await mkOffer({ expiresAt: T0 + 5000 }), l = ledger();
    const r = await approveCardDraft({ kit, sign, ledger: l, offer, draft: draftOf(offer), issuerPublicKey: issuer.keys.card.publicKey, now: T0 + 10_000 });
    expect(r).toEqual({ approved: false, code: 'OFFER_EXPIRED' });
    expect(l.used.size).toBe(0);
  });

  it('refuses an offer this issuer did not sign, a draft of another offer, and a draft whose terms differ; none of them is spent', async () => {
    const offer = await mkOffer(), other = await mkOffer({ fields: { name: 'Bob' } }), l = ledger();
    const forged = { ...offer, proposed_fields: { name: 'Mallory' } } as TargetedCardOffer;
    expect(await approveCardDraft({ kit, sign, ledger: l, offer: forged, draft: draftOf(forged), issuerPublicKey: issuer.keys.card.publicKey, now: T0 })).toEqual({ approved: false, code: 'OFFER_SIGNATURE_INVALID' });
    expect(await approveCardDraft({ kit, sign, ledger: l, offer, draft: draftOf(other), issuerPublicKey: issuer.keys.card.publicKey, now: T0 })).toEqual({ approved: false, code: 'DRAFT_OFFER_MISMATCH' });
    const d = draftOf(offer) as unknown as { terms: { content_commit: string } };
    const tampered = { ...d, terms: { ...d.terms, content_commit: '00'.repeat(32) } } as never;
    expect(await approveCardDraft({ kit, sign, ledger: l, offer, draft: tampered, issuerPublicKey: issuer.keys.card.publicKey, now: T0 })).toEqual({ approved: false, code: 'DRAFT_TERMS_MISMATCH' });
    expect(await approveCardDraft({ kit, sign, ledger: l, offer, draft: draftOf(offer), issuerPublicKey: newCardSecrets().keys.card.publicKey, now: T0 })).toEqual({ approved: false, code: 'OFFER_SIGNATURE_INVALID' });
    expect(l.used.size).toBe(0);
  });

  it('gives the offer back when the signer fails after the claim', async () => {
    const offer = await mkOffer(), l = ledger();
    await expect(approveCardDraft({ kit, sign: async () => { throw new Error('custody locked'); }, ledger: l, offer, draft: draftOf(offer), issuerPublicKey: issuer.keys.card.publicKey, now: T0 })).rejects.toThrow('custody locked');
    expect(l.used.size).toBe(0);
  });

  it('works with a custody signer that only ever sees the context and the bytes', async () => {
    const seen: string[] = [];
    const custody = async (ctx: string, m: Uint8Array) => { seen.push(ctx); return signCtx(ctx, m, issuer.keys.card.secretKey); };
    const offer = await assembleTargetedCardOffer({ kit, sign: custody, net: NET, issuer: { scid: issuerLog.scid, keyRef }, policy: { scid: 'QmPolicy0001', version: 0 }, fields: { n: 'x' }, bundle: { issuer_chain: [], policy_chain: [] }, sealTo: [], issuerRecoveryReceivingKey: null, expiresAt: T0 + HOUR });
    expect(verifyTargetedOffer(offer as never, issuer.keys.card.publicKey)).toBe(true);
    expect(base64UrlToBytes(offer.offer_nonce).length).toBe(16);
    expect(seen).toEqual([TARGETED_OFFER_CTX]);
  });
});

describe('submitCardCreation', () => {
  it('POSTs the request to /v1/update through the press destination and returns the certificate, or the code', async () => {
    const calls: unknown[] = [];
    const t = (res: unknown, status = 200): ObliviousProtocolTransport => ({ request: async (d, o) => { calls.push([d, o.method, o.path]); return { status, headers: {}, body: new TextEncoder().encode(JSON.stringify(res)) }; } });
    const cert = { time: 'x', recertified: false }, att = { as_of: 'x' };
    expect(await submitCardCreation({ any: 1 }, { transport: t({ ok: true, certificate: cert, attestation: att }), pressBaseUrl: 'https://press.example' })).toEqual({ ok: true, certificate: cert, attestation: att });
    expect(calls[0]).toEqual([{ kind: 'press', baseUrl: 'https://press.example' }, 'POST', '/v1/update']);
    expect(await submitCardCreation({}, { transport: t({ ok: false, code: 'ISSUANCE_BLOCK_INVALID' }, 400), pressBaseUrl: 'https://press.example' })).toEqual({ ok: false, code: 'ISSUANCE_BLOCK_INVALID', status: 400 });
  });
});
