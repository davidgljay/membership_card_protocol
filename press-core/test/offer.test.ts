// SPDX-License-Identifier: Apache-2.0
// Step 5.4, core half: open offers (design 2.2 to 2.6, 2.10, 2.11, 2.12). Rows 42 (key and token), 54 (claim code is unknown), 53 (limits), 159 (vectors), Q-offer-core.
import { describe, expect, it } from 'vitest';
import {
  OFFER_CTX, buildOfferEntry, buildOfferPackage, checkOfferCore, checkOfferLimits, checkOfferTimes, detailsHash, fetchCheck, fetchToken, formatOfferLink, offerAad, offerCoreSchema, offerId, offerObj,
  openOfferPackage, parseOfferLink, resolveOfferLimits, signClaim, signOfferCore, signOfferUpdate, verifyClaim, verifyOfferCore, verifyOfferUpdate, claimDigest, signReceipt, verifyReceipt,
  checkOfferChain, entryDigest, genRecipient, sigKeygen, b64u, hex, unhex, schema, FormatError, type OfferCore, type OfferDetails,
} from '../src/index.js';

const NET = 'mcp-test-net', T0 = Date.parse('2026-12-31T12:00:00Z');
const iso = (ms: number) => new Date(ms).toISOString().replace('.000Z', 'Z');
const issuer = sigKeygen(new Uint8Array(32).fill(1)), issuerKem = genRecipient(new Uint8Array(32).fill(2));
const details: OfferDetails = { details_salt: b64u(new Uint8Array(16).fill(4)), proposed_fields: { role: 'member' }, display_message: 'welcome' };
const core = (over: Partial<OfferCore> = {}): OfferCore => signOfferCore({
  v: 2, net: NET, offer_type: 'open', issuer: { scid: 'QmIssuer0001', key_ref: '1-QmIssuerKey' }, policy: { scid: 'QmPolicy0001', version: 1 }, max_acceptances: 3, expires_at: iso(T0 + 86_400_000),
  claim_rate_per_minute: 300, details_hash: detailsHash(details), offer_nonce: b64u(new Uint8Array(16).fill(7)), ...over,
} as never, issuer.secretKey, true);
const throwsCode = (f: () => unknown, code: string) => { try { f(); } catch (e) { expect((e as FormatError).code).toBe(code); return; } throw new Error('did not throw ' + code); };

describe('offer core (Q-offer-core, 2.5)', () => {
  it('a signed core validates, signs under mcp/offer/v1/issuer and has a stable id', () => {
    const c = core(); schema.validate(offerCoreSchema, c);
    expect(verifyOfferCore(c, issuer.publicKey)).toBe(true);
    expect(verifyOfferCore({ ...c, max_acceptances: 4 }, issuer.publicKey)).toBe(false);
    expect(OFFER_CTX.issuer).toBe('mcp/offer/v1/issuer');
    expect(offerId(c)).toBe(offerId(JSON.parse(JSON.stringify(c))));
    expect(offerId(c)).not.toBe(offerId(core({ offer_nonce: b64u(new Uint8Array(16).fill(8)) })));
    expect(offerObj(offerId(c))).not.toBe(offerId(c));
  });
  it('54: claim_code_hash and every other unknown member is refused; the core has no free text', () => {
    throwsCode(() => checkOfferCore({ ...core(), claim_code_hash: '00'.repeat(32) } as never), 'OFFER_MALFORMED');
    throwsCode(() => checkOfferCore({ ...core(), display_message: 'x' } as never), 'OFFER_MALFORMED');
    throwsCode(() => checkOfferCore({ ...core(), v: 1 } as never), 'OFFER_MALFORMED');
    throwsCode(() => checkOfferCore({ ...core(), offer_type: 'targeted' } as never), 'OFFER_MALFORMED');
    throwsCode(() => checkOfferCore({ ...core(), max_acceptances: 0 } as never), 'OFFER_MALFORMED');
    expect(() => checkOfferCore(core())).not.toThrow();
    expect(() => checkOfferCore(core({ max_acceptances: null }))).not.toThrow();
  });
  it('the details hash binds the salt and fields', () => {
    expect(detailsHash(details)).toBe(detailsHash({ ...details }));
    expect(detailsHash({ ...details, proposed_fields: { role: 'x' } })).not.toBe(detailsHash(details));
  });
});

describe('policy limits (2.10, P6, P8, P9; row 53)', () => {
  it('governance defaults apply when the policy is silent', () => {
    expect(resolveOfferLimits(undefined)).toEqual({ max_acceptances_cap: 1000, max_validity_days: 90, allow_unbounded: false, max_active_offers_per_issuer: 20, claim_rate_cap_per_minute: 1200 });
    expect(resolveOfferLimits({ max_acceptances_cap: 10 }).max_acceptances_cap).toBe(10);
  });
  it('over the cap, too long, unbounded without permission, over the rate cap are refused', () => {
    const lim = resolveOfferLimits(undefined);
    expect(() => checkOfferLimits(core(), lim, T0)).not.toThrow();
    throwsCode(() => checkOfferLimits(core({ max_acceptances: 1001 }), lim, T0), 'OFFER_LIMIT_EXCEEDED');
    throwsCode(() => checkOfferLimits(core({ expires_at: iso(T0 + 91 * 86_400_000) }), lim, T0), 'OFFER_LIMIT_EXCEEDED');
    throwsCode(() => checkOfferLimits(core({ max_acceptances: null, expires_at: null }), lim, T0), 'OFFER_LIMIT_EXCEEDED');
    expect(() => checkOfferLimits(core({ max_acceptances: null, expires_at: null }), { ...lim, allow_unbounded: true }, T0)).not.toThrow();
    throwsCode(() => checkOfferLimits(core({ claim_rate_per_minute: 1201 }), lim, T0), 'OFFER_LIMIT_EXCEEDED');
  });
  it('expiry in the past is OFFER_EXPIRED', () => { throwsCode(() => checkOfferTimes(core({ expires_at: iso(T0 - 1000) }), T0), 'OFFER_EXPIRED'); expect(() => checkOfferTimes(core(), T0)).not.toThrow(); });
});

describe('identifiers, token, AAD, package (2.2, 2.5; rows 42, 59, 159)', () => {
  const k = new Uint8Array(32).fill(9);
  const c = core(), obj = offerObj(offerId(c));
  it('fetch token is per press and per offer; only a check value is stored', () => {
    const t = fetchToken(k, obj, 'press-1');
    expect(t).not.toBe(fetchToken(k, obj, 'press-2')); expect(t).not.toBe(fetchToken(k, offerObj('22'.repeat(32)), 'press-1')); expect(t).not.toBe(fetchToken(new Uint8Array(32).fill(1), obj, 'press-1'));
    expect(fetchCheck(t)).not.toBe(t); expect(fetchCheck(t)).toMatch(/^[0-9a-f]{64}$/);
  });
  it('the AAD names net, object, version and the label offer', () => {
    expect(hex(offerAad(NET, obj, 0))).not.toBe(hex(offerAad(NET, obj, 1)));
    expect(hex(offerAad(NET, obj, 0))).not.toBe(hex(offerAad('other', obj, 0)));
  });
  const bundle = { issuer_chain: [], policy_chain: [] };
  const pkg = () => buildOfferPackage({ k, net: NET, offerObj: obj, version: 0, core: c, details, bundle, issuerKemPublicKey: issuerKem.publicKey });
  it('opens under k, with a deterministic issuer envelope that opens to k; a wrong k, version or object fails the commitment', () => {
    const p = pkg(); const o = openOfferPackage(k, NET, obj, 0, p);
    expect(o.core).toEqual(c); expect(o.details).toEqual(details);
    throwsCode(() => openOfferPackage(new Uint8Array(32).fill(1), NET, obj, 0, p), 'KEY_COMMITMENT_MISMATCH');
    throwsCode(() => openOfferPackage(k, NET, obj, 1, p), 'KEY_COMMITMENT_MISMATCH');
    throwsCode(() => openOfferPackage(k, NET, offerObj('33'.repeat(32)), 0, p), 'KEY_COMMITMENT_MISMATCH');
    expect(p.envelopes.length).toBe(1); expect(hex(p.hash)).toMatch(/^[0-9a-f]{64}$/);
    expect(hex(p.hash)).not.toBe(hex(buildOfferPackage({ k, net: NET, offerObj: obj, version: 1, core: c, details, bundle, issuerKemPublicKey: issuerKem.publicKey }).hash));
  });
  it('the press can check the package without k except at publish: header, hash and envelope count', () => {
    const p = pkg(); expect(p.headerBytes.length).toBeGreaterThan(60);
  });
  it('the entry is public and holds no issuer, policy, counter or card', () => {
    const e = buildOfferEntry(NET, obj, 0, 0, hex(pkg().hash), '00'.repeat(32));
    expect(Object.keys(e).sort()).toEqual(['blob', 'epoch', 'kind', 'net', 'obj', 'prev', 'state', 'version']);
    expect(JSON.stringify(e)).not.toContain('QmIssuer0001');
  });
});

describe('chains of the offer entry', () => {
  const e0 = buildOfferEntry(NET, '11'.repeat(32), 0, 0, '22'.repeat(32), '00'.repeat(32));
  const d0 = hex(entryDigest(e0));
  it('rotate bumps version and epoch; revoke is terminal; nothing follows a revoked head', () => {
    expect(checkOfferChain(e0, { ...e0, version: 1, epoch: 1, blob: '33'.repeat(32), prev: d0 }, { action: 'rotate' }).epoch).toBe(1);
    expect(() => checkOfferChain(e0, { ...e0, version: 1, prev: d0 }, { action: 'confirm' })).not.toThrow();
    const rev = checkOfferChain(e0, { ...e0, version: 1, state: 'revoked', prev: d0 }, { action: 'revoke' });
    throwsCode(() => checkOfferChain(rev, { ...rev, version: 2, prev: hex(entryDigest(rev)) }, { action: 'rotate' }), 'OFFER_REVOKED');
    throwsCode(() => checkOfferChain(e0, { ...e0, version: 2, prev: d0 }, { action: 'rotate' }), 'OFFER_ENTRY_INVALID');
    throwsCode(() => checkOfferChain(e0, { ...e0, version: 1, epoch: 0, blob: '33'.repeat(32), prev: d0 }, { action: 'rotate' }), 'OFFER_ENTRY_INVALID');
  });
});

describe('claim request, update order, receipt, link (2.3, 2.12, 2.7 step 14)', () => {
  const newCard = sigKeygen();
  it('claim signature covers the whole request; the digest is the idempotency key', () => {
    const body = { v: 1 as const, kind: 'offer-claim' as const, net: NET, expires_at: iso(T0 + 300_000), offer: { obj: '11'.repeat(32), epoch: 0, fetch_token: '22'.repeat(32) }, card: { any: 'thing' } };
    const r = signClaim(body, newCard.secretKey, true);
    expect(verifyClaim(r, newCard.publicKey)).toBe(true);
    expect(verifyClaim({ ...r, offer: { ...r.offer, epoch: 1 } }, newCard.publicKey)).toBe(false);
    expect(claimDigest(r)).toBe(claimDigest(JSON.parse(JSON.stringify(r)))); expect(claimDigest(r)).not.toBe(claimDigest({ ...r, offer: { ...r.offer, epoch: 1 } }));
  });
  it('update order: rotate needs the issuer role; revoke may be the policy holder; confirm is issuer only', () => {
    const o = signOfferUpdate({ v: 1, kind: 'offer-update', net: NET, obj: '11'.repeat(32), action: 'rotate', version: 1, prev: '00'.repeat(32), epoch: 1, blob: '22'.repeat(32), role: 'issuer', key_ref: '1-QmKey', ordered_at: iso(T0) }, issuer.secretKey);
    expect(verifyOfferUpdate(o, issuer.publicKey)).toBe(true); expect(verifyOfferUpdate({ ...o, action: 'revoke' }, issuer.publicKey)).toBe(false);
    throwsCode(() => signOfferUpdate({ ...o, role: 'policy_holder' } as never, issuer.secretKey), 'OFFER_UPDATE_ROLE');
    throwsCode(() => signOfferUpdate({ ...o, action: 'confirm', role: 'policy_holder' } as never, issuer.secretKey), 'OFFER_UPDATE_ROLE');
    expect(() => signOfferUpdate({ ...o, action: 'revoke', role: 'policy_holder', blob: null } as never, issuer.secretKey)).not.toThrow();
  });
  it('receipt signs net, offer id, card and number under its own context', () => {
    const r = signReceipt({ net: NET, offer_id: '11'.repeat(32), card_obj: '22'.repeat(32), claim_no: 3 }, issuer.secretKey);
    expect(verifyReceipt(r, issuer.publicKey)).toBe(true); expect(verifyReceipt({ ...r, claim_no: 4 }, issuer.publicKey)).toBe(false);
  });
  it('the link keeps everything in the fragment and round trips', () => {
    const l = formatOfferLink({ router: 'https://router.example', o: '11'.repeat(32), k: new Uint8Array(32).fill(5), p: 'https://press.example', w: 'https://wallet.example', h: 'QmHint000001' });
    expect(l.split('#')[0]).toBe('https://router.example/offer'); expect(l.split('#')[0]).not.toContain('11');
    const p = parseOfferLink(l); expect(p.o).toBe('11'.repeat(32)); expect(hex(p.k)).toBe('05'.repeat(32)); expect(p.p).toBe('https://press.example');
    throwsCode(() => parseOfferLink('https://router.example/offer?o=11#k=x'), 'OFFER_LINK_INVALID');
  });
});
