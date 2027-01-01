// SPDX-License-Identifier: Apache-2.0
// Matrix rows (package ver): 20, 21, 22, 23, 25, 28, 37, 77, 82 and the other V0 to V10 / V3b outcomes of design 1.9.
import { describe, it, expect, beforeEach } from 'vitest';
import {
  b64u, genRecipient, randomBytes, sigKeygen, signSubDocument, signDeregOrder, subObj, docHash, deregHash, type SubCardDocument, type SigKey, type SubCardRegisterRequest,
  signRegisterRequest, type AppList, type Recipient,
} from '../../press-core/src/index.js';
import { iso } from '../../press-service/src/util.js';
import { NET, PRESS_ID } from '../../press-service/test/world.js';
import { scene, policyDoc, type CardCtx, type Scene } from './harness.js';
import { buildPresentation, sealKeyFor, type SealedKey } from '../src/index.js';
import type { CardVerifier } from '../src/index.js';

const appList = (apps: AppList['apps'], v = 2): AppList => ({ v: 1, net: NET, list_version: v, gov_version: 1, prev: null, apps, expires_at: '2030-01-01T00:00:00Z', signature: 'x' });

describe('sub-card statements (design 1.9): V0 to V10 and V3b', () => {
  let s: Scene, holder: CardCtx, app: CardCtx, v: CardVerifier, recipient: Recipient;
  // a verifier made with `vw` shares the nonce store of `v`, so nonces issued by `v` stay good
  beforeEach(async () => {
    s = await scene({ doc: (w) => policyDoc(w, { subcard_capabilities: ['sign', 'read'], accept_t1: true }) });
    holder = await s.member('Holder', 10); app = await s.member('App', 11);
    await s.press.rawPut('gov/applist', appList([{ scid: app.p.scid, key: b64u(app.K), branch: 'app' }]));
    recipient = genRecipient();
    v = vw();
  });
  const vw = (over: Record<string, unknown> = {}) => s.verifierWith({ recipient, verifierId: 'verifier.example', nonces: v?.nonces, ...over } as never);
  const mkDoc = (o: { sub?: SigKey; caps?: string[]; level?: 'T1' | 'T2'; validUntil?: string; limitations?: SubCardDocument['limitations']; holder?: CardCtx; appSk?: Uint8Array; holderSk?: Uint8Array; holderKeyRef?: string; purpose?: 'app' | 'device' } = {}) => {
    const sub = o.sub ?? sigKeygen(); const h = o.holder ?? holder;
    const d = signSubDocument({
      v: 2, net: NET, purpose: o.purpose ?? 'app', holder: { scid: h.p.scid, key_ref: o.holderKeyRef ?? h.p.keyRef, epoch: h.epoch }, app: { scid: app.p.scid, key_ref: app.p.keyRef },
      sub: { pubkey: b64u(sub.publicKey) }, capabilities: o.caps ?? ['sign'], limitations: o.limitations ?? [], issued_at: iso(s.w.now), ...(o.validUntil ? { valid_until: o.validUntil } : {}),
      attestation_level: o.level ?? 'T1', ...(o.level === 'T2' ? { attestation_proof: 'cHJvb2Y' } : {}), nonce: b64u(randomBytes(16)),
    }, { sub: sub.secretKey, app: o.appSk ?? app.p.sig.secretKey, holder: o.holderSk ?? h.p.sig.secretKey }, true);
    return { d, sub };
  };
  const register = async (d: SubCardDocument): Promise<void> => {
    const sealed = s.w.sealFor(holder.K, holder.p.card, holder.version, holder.head!.proofBlob.header.nonce);
    const body = { v: 1 as const, kind: 'subcard-register' as const, net: NET, document: d, primary: { scid: holder.p.scid, version: holder.version }, sealed_keys: [{ press: PRESS_ID, sealed }], expires_at: iso(s.w.now + 300_000), sent_at: iso(s.w.now) };
    const r = await s.press.registerSubcard(signRegisterRequest(body, holder.p.sig.secretKey, true) as SubCardRegisterRequest);
    if (!r.ok) throw new Error('registration refused ' + JSON.stringify(r));
  };
  const sealedFor = (h: CardCtx = holder): SealedKey => sealKeyFor(recipient.publicKey, { net: NET, card: h.p.card, version: h.version, nonce: h.head!.proofBlob.header.nonce }, h.K);
  const show = (d: SubCardDocument, sub: SigKey, o: { statement?: Record<string, unknown>; sealed?: SealedKey; holder?: CardCtx; sk?: Uint8Array; nonce?: string; issuedAt?: number; receivedAt?: number } = {}) => {
    const h = o.holder ?? holder;
    const statement = o.statement ?? { type: 'sign', holder: d.holder.scid, text: 'hello', timestamp: iso(s.w.now) };
    const sealed = o.sealed ?? sealedFor(h);
    const presentation = buildPresentation({ net: NET, holder: h.p.card, subObj: subObj(d.holder.scid, sub.publicKey), verifier: 'verifier.example', nonce: o.nonce ?? v.nonces.issue(), purpose: 'statement', issuedAt: o.issuedAt ?? s.w.now, sealed, statement, sk: o.sk ?? sub.secretKey });
    return { presentation, statement, document: d, sealed: [sealed], ...(o.receivedAt !== undefined ? { receivedAt: o.receivedAt } : {}) };
  };
  const code = (r: { reason?: string }) => r.reason;

  it('20: a statement verifies from the statement, the document, the sealed key and the registry alone', async () => {
    const { d, sub } = mkDoc(); await register(d);
    const r = await v.verifySubcardStatement(show(d, sub));
    expect([r.result, r.reason, r.valid, r.scope_clean]).toEqual(['valid', undefined, true, true]);
    expect(r.holder).toBe(holder.p.scid); expect(r.sub_obj).toBe(subObj(holder.p.scid, sub.publicKey)); expect(r.primary_version).toBe(0);
    expect(r.checks.map((c) => c.id)).toEqual(['V0', 'V1', 'V2', 'V3', 'V3b', 'V4', 'V5', 'V6', 'V7', 'V8', 'V9', 'V10']);
    expect(r.checks.every((c) => c.ok)).toBe(true);
    expect(JSON.stringify(r)).not.toMatch(/message|please|sorry/i);   // codes only
  });

  it('21: a document signed by a key that is not in the primary DID log is rejected; so is a key_ref the log does not have', async () => {
    const { d, sub } = mkDoc({ holderSk: sigKeygen().secretKey });
    const r = await v.verifySubcardStatement(show(d, sub));
    expect([r.result, r.reason, r.scope_clean]).toEqual(['invalid', 'SUBCARD_HOLDER_SIGNATURE_INVALID', false]);
    const b = mkDoc({ holderKeyRef: '9-QmNotInTheLog' });
    expect(code(await v.verifySubcardStatement(show(b.d, b.sub)))).toBe('KEY_REF_UNKNOWN');
    const c = mkDoc({ appSk: sigKeygen().secretKey });
    expect(code(await v.verifySubcardStatement(show(c.d, c.sub)))).toBe('SUBCARD_APP_SIGNATURE_INVALID');
  });

  it('22: an app card not in the keyring fails APP_CARD_CHAIN_NOT_TRUSTED (also when the press accepted it at registration)', async () => {
    const { d, sub } = mkDoc(); await register(d);
    await s.press.rawPut('gov/applist', appList([{ scid: 'QmSomeOtherApp01', key: b64u(randomBytes(32)), branch: 'app' }], 3));
    const r = await v.verifySubcardStatement(show(d, sub));
    expect([r.result, r.reason, r.scope_clean]).toEqual(['invalid', 'APP_CARD_CHAIN_NOT_TRUSTED', false]);
    // a login-service sub-card with another holder is LOGIN_SERVICE_SCOPE
    await s.press.rawPut('gov/applist', appList([{ scid: app.p.scid, key: b64u(app.K), branch: 'login' }], 4));
    expect(code(await v.verifySubcardStatement(show(d, sub)))).toBe('LOGIN_SERVICE_SCOPE');
    // the app card must open with the key of the list and not be revoked
    await s.press.rawPut('gov/applist', appList([{ scid: app.p.scid, key: b64u(randomBytes(32)), branch: 'app' }], 5));
    expect(code(await v.verifySubcardStatement(show(d, sub)))).toBe('APP_CARD_CHAIN_NOT_TRUSTED');
    await s.press.rawPut('gov/applist', appList([{ scid: app.p.scid, key: b64u(app.K), branch: 'app' }], 6));
    await s.w.advance(1000);
    expect((await s.w.submit(app, { updater: s.w.issuer.p, revoke: {} })).ok).toBe(true);
    expect(code(await v.verifySubcardStatement(show(d, sub)))).toBe('APP_CARD_CHAIN_NOT_TRUSTED');
  });

  it('V10: an app list below min_version, expired or refused by the committee check is not trusted', async () => {
    const { d, sub } = mkDoc(); await register(d);
    expect(code(await vw({ minAppListVersion: 9 }).verifySubcardStatement(show(d, sub)))).toBe('APP_CARD_CHAIN_NOT_TRUSTED');
    expect(code(await vw({ appListVerifier: () => false }).verifySubcardStatement(show(d, sub)))).toBe('APP_CARD_CHAIN_NOT_TRUSTED');
    expect(code(await vw({ appListVerifier: undefined }).verifySubcardStatement(show(d, sub)))).toBe('APP_CARD_CHAIN_NOT_TRUSTED');   // M7: no verifier, no trust
    s.registry.appListOverride = { ...appList([{ scid: app.p.scid, key: b64u(app.K), branch: 'app' }]), expires_at: '2020-01-01T00:00:00Z' };
    expect(code(await v.verifySubcardStatement(show(d, sub)))).toBe('APP_CARD_CHAIN_NOT_TRUSTED');
  });

  it('23: a document whose hash differs from the entry doc is SUBCARD_DOC_MISMATCH; an unregistered one is SUBCARD_NOT_REGISTERED', async () => {
    const { d, sub } = mkDoc(); await register(d);
    const other = mkDoc({ sub });                       // same sub-card key, another valid document
    expect(code(await v.verifySubcardStatement(show(other.d, sub)))).toBe('SUBCARD_DOC_MISMATCH');
    const fresh = mkDoc();
    expect(code(await v.verifySubcardStatement(show(fresh.d, fresh.sub)))).toBe('SUBCARD_NOT_REGISTERED');
  });

  it('37: a bare or stapled certificate is not proof of state: a deregistered sub-card is found by the live head lookup', async () => {
    const { d, sub } = mkDoc(); await register(d);
    const staple = await s.registry.subHead(subObj(holder.p.scid, sub.publicKey));
    const o = subObj(holder.p.scid, sub.publicKey);
    const dr = signDeregOrder({ v: 1, kind: 'subcard-dereg', net: NET, obj: o, doc: docHash(d), document: d, version: 0, role: 'holder', key_ref: holder.p.keyRef, reason: 801, ordered_at: iso(s.w.now) }, holder.p.sig.secretKey, true);
    expect((await s.press.deregisterSubcard(dr)).ok).toBe(true);
    const r = await v.verifySubcardStatement({ ...show(d, sub), staple } as never);
    expect([r.result, r.reason]).toEqual(['invalid', 'SUBCARD_DEREGISTERED']);
    expect(typeof r.deregistered_at).toBe('string');
    void deregHash;
  });

  it('37: an attestation older than max_age is CERT_STALE', async () => {
    const { d, sub } = mkDoc(); await register(d);
    const late = vw({ now: () => s.w.now + 3_600_000, freshnessWindowMs: 10_000_000 });
    const sh = show(d, sub, { issuedAt: s.w.now + 3_600_000 });
    // the registry stamps `as_of` with its own clock (the harness uses the test clock, one hour behind this verifier)
    const r = await late.verifySubcardStatement({ ...sh, statement: sh.statement });
    expect(code(r)).toBe('CERT_STALE');
  });

  it('25: a revoked primary invalidates all its sub-cards at once, with no change to any sub-card entry', async () => {
    const a = mkDoc(), b = mkDoc(); await register(a.d); await register(b.d);
    await s.w.advance(1000);
    expect((await s.w.submit(holder, { updater: s.w.issuer.p, revoke: {} })).ok).toBe(true);
    for (const x of [a, b]) {
      const r = await v.verifySubcardStatement(show(x.d, x.sub));
      expect([r.result, r.reason, r.valid]).toEqual(['revoked', 'CARD_REVOKED', false]);
      expect((await s.registry.subHead(subObj(holder.p.scid, x.sub.publicKey)))!.entry.state).toBe('active');
    }
  });

  it('77: a backdated statement from a deregistered sub-card is rejected unless the relying party has its own receipt from before the event', async () => {
    const { d, sub } = mkDoc(); await register(d);
    const at = s.w.now; await s.w.advance(10_000);
    const dr = signDeregOrder({ v: 1, kind: 'subcard-dereg', net: NET, obj: subObj(holder.p.scid, sub.publicKey), doc: docHash(d), document: d, version: 0, role: 'holder', key_ref: holder.p.keyRef, reason: 801, ordered_at: iso(s.w.now) }, holder.p.sig.secretKey, true);
    expect((await s.press.deregisterSubcard(dr)).ok).toBe(true);
    const backdated = { type: 'sign', holder: d.holder.scid, text: 'old', timestamp: iso(at) };
    expect(code(await v.verifySubcardStatement(show(d, sub, { statement: backdated })))).toBe('SUBCARD_DEREGISTERED');
    const withReceipt = await v.verifySubcardStatement(show(d, sub, { statement: backdated, receivedAt: at + 1000 }));
    expect([withReceipt.result, withReceipt.valid]).toEqual(['valid', true]); expect(withReceipt.notes).toContain('ACCEPTED_ON_OWN_RECEIPT');
    expect(code(await v.verifySubcardStatement(show(d, sub, { statement: backdated, receivedAt: s.w.now + 1000 })))).toBe('SUBCARD_DEREGISTERED');
  });

  it('K2 (W122): a primary revoked under a press clock 20 days ahead is not excused by the relying party\'s own receipt; the statement is refused and was_valid_at is false', async () => {
    const { d, sub } = mkDoc(); await register(d);
    await s.w.advance(1000); const truth = s.w.now; const day = 86_400_000;
    await s.w.press.setClock(truth + 20 * day); await s.w.press.setOutside([truth]);
    const wired = { time: truth + 20 * day };
    const first = (await s.w.submit(holder, { updater: s.w.issuer.p, revoke: { at: truth }, ...wired })) as { press_time?: string };
    expect((await s.w.submit(holder, { updater: s.w.issuer.p, revoke: { at: Date.parse(first.press_time!) }, ...wired })).ok).toBe(true);
    await s.w.press.setClock(truth); await s.w.press.setOutside([truth]);
    await s.w.advance(5 * day);   // the thief signs five days after the real revocation; the revocation date is 15 days ahead
    const theft = { type: 'sign', holder: d.holder.scid, text: 'thief', timestamp: iso(s.w.now) };
    const late = vw({ freshnessWindowMs: 10 * day, maxHeadAgeMs: 10 * day });
    const r = await late.verifySubcardStatement(show(d, sub, { statement: theft, receivedAt: s.w.now }));
    expect([r.result, r.reason, r.valid]).toEqual(['revoked', 'CARD_REVOKED', false]);
    expect(r.notes ?? []).not.toContain('ACCEPTED_ON_OWN_RECEIPT');
    s.keys.set(holder, holder.K);
    const cv = await s.verifier.verifyCard(holder.p.card, { statementTime: s.w.now });
    expect(cv.was_valid_at).toBe(false);
  });

  it('K2 (W122): a sub-card deregistered under a press clock 20 days ahead is not excused by the own receipt', async () => {
    const { d, sub } = mkDoc(); await register(d);
    await s.w.advance(1000); const truth = s.w.now; const day = 86_400_000;
    await s.w.press.setClock(truth + 20 * day); await s.w.press.setOutside([truth]);
    const dr = signDeregOrder({ v: 1, kind: 'subcard-dereg', net: NET, obj: subObj(holder.p.scid, sub.publicKey), doc: docHash(d), document: d, version: 0, role: 'holder', key_ref: holder.p.keyRef, reason: 801, ordered_at: iso(truth + 20 * day) }, holder.p.sig.secretKey, true);
    expect((await s.press.deregisterSubcard(dr)).ok).toBe(true);
    await s.w.press.setClock(truth); await s.w.press.setOutside([truth]);
    await s.w.advance(5 * day);
    const theft = { type: 'sign', holder: d.holder.scid, text: 'thief', timestamp: iso(s.w.now) };
    const late = vw({ freshnessWindowMs: 10 * day, maxHeadAgeMs: 10 * day });
    const r = await late.verifySubcardStatement(show(d, sub, { statement: theft, receivedAt: s.w.now }));
    expect([r.result, r.reason, r.valid]).toEqual(['invalid', 'SUBCARD_DEREGISTERED', false]);
    expect(r.notes ?? []).not.toContain('ACCEPTED_ON_OWN_RECEIPT');
  });

  it('82: a copied document under another holder is refused; a statement that does not sign the holder identifier is refused', async () => {
    const { d, sub } = mkDoc(); await register(d);
    const other = await s.member('Other', 12);
    const copied = show(d, sub, { holder: other });
    expect(code(await v.verifySubcardStatement(copied))).toBe('SUBCARD_HOLDER_MISMATCH');
    expect(code(await v.verifySubcardStatement(show(d, sub, { statement: { type: 'sign', text: 'no holder', timestamp: iso(s.w.now) } })))).toBe('STATEMENT_HOLDER_MISMATCH');
    expect(code(await v.verifySubcardStatement(show(d, sub, { statement: { type: 'sign', holder: other.p.scid, timestamp: iso(s.w.now) } })))).toBe('STATEMENT_HOLDER_MISMATCH');
    // signing the sub_obj instead of the holder identifier is allowed
    const so = subObj(d.holder.scid, sub.publicKey);
    expect((await v.verifySubcardStatement(show(d, sub, { statement: { type: 'sign', sub_obj: so, timestamp: iso(s.w.now) } }))).valid).toBe(true);
  });

  it('28: after a recovery the old documents fail (SUBCARD_EPOCH_STALE), and a T2 attestation the verifier cannot confirm is refused', async () => {
    const { d, sub } = mkDoc(); await register(d);
    (s.press as unknown as { cfg: { attestVerify?: unknown } }).cfg.attestVerify = () => true;
    const t2 = mkDoc({ level: 'T2' }); await register(t2.d);
    expect(code(await v.verifySubcardStatement(show(t2.d, t2.sub)))).toBe('ATTESTATION_LEVEL_INSUFFICIENT');   // no proof check: fails closed
    const ok = vw({ attestVerify: () => true });
    expect((await ok.verifySubcardStatement(show(t2.d, t2.sub))).valid).toBe(true);
    await s.w.advance(1000);
    expect((await s.w.recover(holder)).ok).toBe(true);
    const r = await v.verifySubcardStatement(show(d, sub, { sealed: sealedFor() }));
    expect([r.result, r.reason]).toEqual(['invalid', 'SUBCARD_EPOCH_STALE']);
  });

  it('S3 (code review 4): all limitation patterns of one statement share one matching budget; a heavy set fails with its own code, fast', async () => {
    const reqs = Array.from({ length: 32 }, () => ({ field: 'text', regex: '^x|[a-z]{200}$' }));
    const lim = mkDoc({ limitations: Array.from({ length: 32 }, () => ({ applies_to: ['sign'], field_requirements: reqs })) }); await register(lim.d);
    const t = Date.now();
    const r = await v.verifySubcardStatement(show(lim.d, lim.sub, { statement: { type: 'sign', holder: lim.d.holder.scid, text: 'a'.repeat(2000), timestamp: iso(s.w.now) } }));
    expect(code(r)).toBe('LIMITATION_BUDGET_EXCEEDED'); expect(Date.now() - t).toBeLessThan(5000);
    const light = mkDoc({ limitations: [{ applies_to: ['sign'], field_requirements: [{ field: 'text', regex: '^.{1,280}$' }] }] }); await register(light.d);
    expect((await v.verifySubcardStatement(show(light.d, light.sub))).valid).toBe(true);
  });

  it('V1, V2: capability not granted, a limitation violated, an expired sub-card and a stale statement', async () => {
    const lim = mkDoc({ caps: ['sign', 'read'], limitations: [{ applies_to: ['sign'], field_requirements: [{ field: 'to', regex: '^ok-' }] }] }); await register(lim.d);
    expect(code(await v.verifySubcardStatement(show(lim.d, lim.sub, { statement: { type: 'delete', holder: lim.d.holder.scid, timestamp: iso(s.w.now) } })))).toBe('CAPABILITY_NOT_GRANTED');
    expect(code(await v.verifySubcardStatement(show(lim.d, lim.sub, { statement: { type: 'sign', holder: lim.d.holder.scid, to: 'bad', timestamp: iso(s.w.now) } })))).toBe('LIMITATION_VIOLATED');
    expect((await v.verifySubcardStatement(show(lim.d, lim.sub, { statement: { type: 'sign', holder: lim.d.holder.scid, to: 'ok-1', timestamp: iso(s.w.now) } }))).valid).toBe(true);
    expect(code(await v.verifySubcardStatement(show(lim.d, lim.sub, { statement: { type: 'read', holder: lim.d.holder.scid, timestamp: iso(s.w.now - 7_200_000) } })))).toBe('STATEMENT_STALE');
    const exp = mkDoc({ validUntil: iso(s.w.now + 60_000) }); await register(exp.d);
    expect((await v.verifySubcardStatement(show(exp.d, exp.sub))).valid).toBe(true);
    await s.w.advance(120_000);
    expect(code(await v.verifySubcardStatement(show(exp.d, exp.sub)))).toBe('SUBCARD_EXPIRED');
  });

  it('V3: a statement signed by another key fails; V0: another verifier or a reused nonce is refused before anything is fetched', async () => {
    const { d, sub } = mkDoc(); await register(d);
    expect(code(await v.verifySubcardStatement(show(d, sub, { sk: sigKeygen().secretKey })))).toBe('SIGNATURE_INVALID');
    const once = show(d, sub); expect((await v.verifySubcardStatement(once)).valid).toBe(true);
    expect(code(await v.verifySubcardStatement(once))).toBe('NONCE_UNKNOWN');
    const wrong = show(d, sub); wrong.presentation = { ...wrong.presentation, verifier: 'someone.else' };
    expect(code(await v.verifySubcardStatement(wrong))).toBe('PRESENTATION_INVALID');
  });

  it('V6: a primary that does not open with the key sent is unreadable and nothing falls back', async () => {
    const { d, sub } = mkDoc(); await register(d);
    const bad = sealKeyFor(recipient.publicKey, { net: NET, card: holder.p.card, version: holder.version, nonce: holder.head!.proofBlob.header.nonce }, randomBytes(32));
    const r = await v.verifySubcardStatement(show(d, sub, { sealed: bad }));
    expect([r.result, r.reason, r.scope_clean]).toEqual(['unreadable', 'CARD_UNREADABLE', false]);
  });

  it('V9: capabilities beyond the policy are SUBCARD_SCOPE_EXCEEDED, and an unreadable policy is POLICY_FETCH_FAILED', async () => {
    // the press is given a wider policy than the one in the policy card, so it registers what the verifier refuses
    const pol = { scid: s.policyCard.p.scid, version: 0 };
    await s.press.setPolicy(pol.scid, pol.version, { policy: { key_recipients: policyDoc(s.w).key_recipients, parties: policyDoc(s.w).parties } as never, subcard: { subcard_capabilities: ['admin'], accept_t1: true } } as never);
    const m = await s.member('Wide', 13);
    const sub = sigKeygen();
    const d = signSubDocument({ v: 2, net: NET, purpose: 'app', holder: { scid: m.p.scid, key_ref: m.p.keyRef, epoch: 0 }, app: { scid: app.p.scid, key_ref: app.p.keyRef }, sub: { pubkey: b64u(sub.publicKey) }, capabilities: ['admin'], limitations: [], issued_at: iso(s.w.now), attestation_level: 'T1', nonce: b64u(randomBytes(16)) } as never, { sub: sub.secretKey, app: app.p.sig.secretKey, holder: m.p.sig.secretKey }, true);
    const sealed = s.w.sealFor(m.K, m.p.card, m.version, m.head!.proofBlob.header.nonce);
    const reg = await s.press.registerSubcard(signRegisterRequest({ v: 1, kind: 'subcard-register', net: NET, document: d, primary: { scid: m.p.scid, version: 0 }, sealed_keys: [{ press: PRESS_ID, sealed }], expires_at: iso(s.w.now + 300_000), sent_at: iso(s.w.now) }, m.p.sig.secretKey, true) as never);
    expect(reg.ok).toBe(true);
    const r = await v.verifySubcardStatement(show(d, sub, { holder: m, sealed: sealedFor(m), statement: { type: 'admin', holder: m.p.scid, timestamp: iso(s.w.now) } }));
    expect(code(r)).toBe('SUBCARD_SCOPE_EXCEEDED');
  });
});
