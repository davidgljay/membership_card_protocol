// SPDX-License-Identifier: Apache-2.0
// Step 5.4, core half: sub-cards (design document 1.2 to 1.6, 1.10, 1.13). Matrix rows 19 (no link in an entry), 24 (key rules as functions),
// 39 (capabilities, linear-time regex), 40 (login-service scope), 79 (DNS-admin primary), 76 (app branch rules, with applist.test.ts), 159 (vectors).
import { describe, expect, it } from 'vitest';
import {
  SUB_CTX, SUB_LABEL, attestationBinding, buildDeregEntry, buildSubcardEntry, checkAppForDocument, checkAttestationLevel, checkDocumentFields, checkLimitations, checkPrimaryAllowed,
  checkSubcardChain, deregOrderSchema, checkSubcardScope, deregHash, docHash, isLinearTimeRegex, resolveSubcardLimits, routeId, signDeregOrder, signSubDocument, subObj, verifyDeregOrder, verifyDocumentSignatures,
  subcardEntrySchema, b64u, hex, sigKeygen, cardIdHex, canonBytes, schema, H, type SubCardDocument, type AppEntry,
} from '../src/index.js';

const NET = 'mcp-test-net', T0 = Date.parse('2026-12-31T12:00:00Z');
const iso = (ms: number) => new Date(ms).toISOString().replace('.000Z', 'Z');
const holderScid = 'QmHolder0001', appScid = 'QmApp0000001';
const sub = sigKeygen(new Uint8Array(32).fill(1)), app = sigKeygen(new Uint8Array(32).fill(2)), holder = sigKeygen(new Uint8Array(32).fill(3));
const draft = (over: Partial<SubCardDocument> = {}): Omit<SubCardDocument, 'sub_signature' | 'app_signature' | 'holder_signature'> => ({
  v: 2, net: NET, purpose: 'app', holder: { scid: holderScid, key_ref: '1-QmHolderKey', epoch: 0 }, app: { scid: appScid, key_ref: '1-QmAppKey' },
  sub: { pubkey: b64u(sub.publicKey) }, capabilities: ['message.send'], limitations: [], issued_at: iso(T0), valid_until: iso(T0 + 30 * 86_400_000),
  attestation_level: 'T1', nonce: b64u(new Uint8Array(16).fill(9)), ...over,
});
const doc = (over: Partial<SubCardDocument> = {}) => signSubDocument(draft(over), { sub: sub.secretKey, app: app.secretKey, holder: holder.secretKey }, true);

describe('identifiers and hashes (design 1.2)', () => {
  it('sub_obj, route_id, doc_hash, dereg_hash use distinct labels and are stable', () => {
    const d = doc();
    expect(subObj(holderScid, sub.publicKey)).toMatch(/^[0-9a-f]{64}$/);
    expect(routeId(sub.publicKey)).not.toBe(subObj(holderScid, sub.publicKey));
    expect(subObj('QmOther000001', sub.publicKey)).not.toBe(subObj(holderScid, sub.publicKey));
    expect(docHash(d)).toBe(docHash(JSON.parse(JSON.stringify(d))));
    expect(docHash(d)).not.toBe(docHash({ ...d, capabilities: ['x'] }));
    const order = signDeregOrder({ v: 1, kind: 'subcard-dereg', net: NET, obj: subObj(holderScid, sub.publicKey), doc: docHash(d), document: d, version: 0, role: 'subcard', reason: 811, ordered_at: iso(T0) }, sub.secretKey);
    expect(deregHash(order)).toMatch(/^[0-9a-f]{64}$/);
    // W107: the order carries the document and the signature covers it; without it the schema refuses
    expect(() => schema.validate(deregOrderSchema, order)).not.toThrow();
    const { document: _doc, ...bare } = order; void _doc;
    expect(() => schema.validate(deregOrderSchema, bare)).toThrow();
    expect(verifyDeregOrder({ ...order, document: { ...d, nonce: 'AAAAAAAAAAAAAAAAAAAAAA' } }, sub.publicKey)).toBe(false);
    expect(SUB_LABEL.regKey).toBe('mcp/subcard/v1/reg-key');
  });
  it('the attestation binding covers net, holder, nonce and both keys', () => {
    const a = attestationBinding(NET, holderScid, new Uint8Array(16).fill(1), sub.publicKey);
    expect(hex(a)).not.toBe(hex(attestationBinding(NET, 'QmOther000001', new Uint8Array(16).fill(1), sub.publicKey)));
    expect(hex(a)).not.toBe(hex(attestationBinding(NET, holderScid, new Uint8Array(16).fill(2), sub.publicKey)));
    expect(hex(a)).not.toBe(hex(attestationBinding(NET, holderScid, new Uint8Array(16).fill(1), sub.publicKey, new Uint8Array(1184))));
  });
});

describe('document signatures (design 1.4 step 3, 1.10; row 82 half)', () => {
  const keys = { sub: sub.publicKey, app: app.publicKey, holder: holder.publicKey };
  it('three signatures in order verify; each covers the earlier ones', () => {
    expect(verifyDocumentSignatures(doc(), keys)).toBeNull();
    const d = doc();
    expect(verifyDocumentSignatures({ ...d, capabilities: ['x'] }, keys)).toBe('SUBCARD_SUB_SIGNATURE_INVALID');
    expect(verifyDocumentSignatures({ ...d, sub_signature: doc({ nonce: b64u(new Uint8Array(16).fill(1)) }).sub_signature }, keys)).toBe('SUBCARD_SUB_SIGNATURE_INVALID');
    expect(verifyDocumentSignatures({ ...d, app_signature: b64u(new Uint8Array(2420)) }, keys)).toBe('SUBCARD_APP_SIGNATURE_INVALID');
    expect(verifyDocumentSignatures({ ...d, holder_signature: b64u(new Uint8Array(2420)) }, keys)).toBe('SUBCARD_HOLDER_SIGNATURE_INVALID');
    expect(verifyDocumentSignatures(d, { ...keys, app: sigKeygen().publicKey })).toBe('SUBCARD_APP_SIGNATURE_INVALID');
    expect(verifyDocumentSignatures(d, { ...keys, holder: sigKeygen().publicKey })).toBe('SUBCARD_HOLDER_SIGNATURE_INVALID');
  });
  it('a copied document under another holder carries no valid sub_signature for the new holder and nonce (row 82)', () => {
    const d = doc();
    const moved = { ...d, holder: { ...d.holder, scid: 'QmOther000001' } };
    expect(verifyDocumentSignatures(moved, keys)).toBe('SUBCARD_SUB_SIGNATURE_INVALID');
  });
});

describe('R1, R4: document fields', () => {
  const ok = { net: NET, now: T0, maxRegistrationDelayMs: 3_600_000 };
  it('accepts a well-formed document and refuses wrong net, version, unknown members and a wrong purpose', () => {
    expect(() => checkDocumentFields(doc(), ok)).not.toThrow();
    for (const [bad, code] of [[{ ...doc(), v: 1 }, 'SUBCARD_DOC_MALFORMED'], [{ ...doc(), net: 'other' }, 'SUBCARD_DOC_MALFORMED'], [{ ...doc(), extra: 1 }, 'SUBCARD_DOC_MALFORMED'], [{ ...doc(), purpose: 'x' }, 'SUBCARD_DOC_MALFORMED']] as const)
      expect(() => checkDocumentFields(bad as never, ok)).toThrow(code);
  });
  it('34: too old, valid_until passed', () => {
    expect(() => checkDocumentFields(doc({ issued_at: iso(T0 - 7_200_000) }), ok)).toThrow('SUBCARD_STALE_REQUEST');
    expect(() => checkDocumentFields(doc({ issued_at: iso(T0 + 7_200_000) }), ok)).toThrow('SUBCARD_STALE_REQUEST');
    expect(() => checkDocumentFields(doc({ valid_until: iso(T0 - 1000) }), ok)).toThrow('SUBCARD_EXPIRED');
  });
});

describe('39: capabilities, limitations, linear-time regex (R8, R13)', () => {
  it('capabilities must lie within the policy list; validity within subcard_max_validity_days (absent means no limit)', () => {
    expect(() => checkSubcardScope(doc(), { subcard_capabilities: ['message.send', 'x'] }, T0)).not.toThrow();
    expect(() => checkSubcardScope(doc(), { subcard_capabilities: ['x'] }, T0)).toThrow('SUBCARD_SCOPE_EXCEEDED');
    expect(() => checkSubcardScope(doc(), { subcard_capabilities: ['message.send'], subcard_max_validity_days: 10 }, T0)).toThrow('SUBCARD_SCOPE_EXCEEDED');
    expect(() => checkSubcardScope(doc({ valid_until: undefined }), { subcard_capabilities: ['message.send'], subcard_max_validity_days: 10 }, T0)).toThrow('SUBCARD_SCOPE_EXCEEDED');
    expect(() => checkSubcardScope(doc({ valid_until: undefined }), { subcard_capabilities: ['message.send'] }, T0)).not.toThrow();
    expect(() => checkSubcardScope(doc(), { subcard_capabilities: ['message.send'], subcard_max_validity_days: 365 }, T0)).not.toThrow();
  });
  it('a regex over 256 characters, or one that is not linear-time, is refused; a plain one passes', () => {
    const lim = (regex: string) => [{ applies_to: ['message.send'], field_requirements: [{ field: 'to', regex }] }];
    expect(() => checkLimitations(doc({ limitations: lim('^[a-z]+@example\\.com$') }))).not.toThrow();
    expect(() => checkLimitations(doc({ limitations: lim('a'.repeat(257)) }))).toThrow('SUBCARD_DOC_MALFORMED');
    for (const bad of ['(a+)+$', '(a|aa)+', '(.*)*', '^(\\w+\\s?)*$', '(a)\\1', '(?=a)a', '(?<!a)b', '(?:a*)*'])
      expect(isLinearTimeRegex(bad), bad).toBe(false);
    for (const good of ['^[a-z]{1,10}$', '^https://example\\.com/.*$', '(abc|def)x', '^(a|b)$', '[0-9]+'])
      expect(isLinearTimeRegex(good), good).toBe(true);
    expect(isLinearTimeRegex('(')).toBe(false);
    expect(() => checkLimitations(doc({ limitations: lim('(a+)+$') }))).toThrow('SUBCARD_DOC_MALFORMED');
  });
});

describe('40: app branch and login-service scope (R9, R10, R11)', () => {
  const entry = (branch: 'wallet' | 'app' | 'login'): AppEntry => ({ scid: appScid, key: b64u(new Uint8Array(32).fill(5)), branch });
  it('purpose device needs the wallet branch; app needs the app branch; a server card needs the login branch', () => {
    expect(() => checkAppForDocument(doc({ purpose: 'device' }), entry('wallet'))).not.toThrow();
    expect(() => checkAppForDocument(doc({ purpose: 'device' }), entry('app'))).toThrow('APP_CARD_CHAIN_NOT_TRUSTED');
    expect(() => checkAppForDocument(doc({ purpose: 'app' }), entry('app'))).not.toThrow();
    expect(() => checkAppForDocument(doc({ purpose: 'app' }), undefined)).toThrow('APP_CARD_CHAIN_NOT_TRUSTED');
  });
  it('a login-service branch sub-card with another holder is refused; a server card in its allowed shape registers', () => {
    expect(() => checkAppForDocument(doc({ purpose: 'app' }), entry('login'))).toThrow('LOGIN_SERVICE_SCOPE');
    expect(() => checkAppForDocument(doc({ purpose: 'server', holder: { scid: appScid, key_ref: '1-QmHolderKey', epoch: 0 }, attestation_level: 'S1' }), entry('login'))).not.toThrow();
    expect(() => checkAppForDocument(doc({ purpose: 'server', attestation_level: 'S1' }), entry('login'))).toThrow('LOGIN_SERVICE_SCOPE');
    expect(() => checkAppForDocument(doc({ purpose: 'server', holder: { scid: appScid, key_ref: '1-QmHolderKey', epoch: 0 }, attestation_level: 'S1' }), entry('app'))).toThrow('APP_CARD_CHAIN_NOT_TRUSTED');
  });
  it('attestation level: S1 only in server shape, T1 only if the policy accepts it, T2 needs a proof bound to the request', () => {
    const t2 = (over: Partial<SubCardDocument> = {}) => doc({ attestation_level: 'T2', attestation_proof: b64u(new Uint8Array(8)), ...over });
    expect(() => checkAttestationLevel(doc(), { accept_t1: true }, () => true)).not.toThrow();
    expect(() => checkAttestationLevel(doc(), { accept_t1: false }, () => true)).toThrow('ATTESTATION_LEVEL_INSUFFICIENT');
    expect(() => checkAttestationLevel(t2(), {}, () => true)).not.toThrow();
    expect(() => checkAttestationLevel(t2(), {}, () => false)).toThrow('ATTESTATION_LEVEL_INSUFFICIENT');
    expect(() => checkAttestationLevel(doc({ attestation_level: 'T2' }), {}, () => true)).toThrow('ATTESTATION_LEVEL_INSUFFICIENT');
    expect(() => checkAttestationLevel(doc({ attestation_level: 'S1' }), {}, () => true)).toThrow('ATTESTATION_LEVEL_INSUFFICIENT');
  });
});

describe('79: a DNS-admin primary is refused (domains are not in the private format yet, L5)', () => {
  it('refuses registration when the primary is a DNS-admin card', () => {
    expect(() => checkPrimaryAllowed({ dns_admin: true })).toThrow('DNS_ADMIN_PRIMARY_REFUSED');
    expect(() => checkPrimaryAllowed({ dns_admin: false })).not.toThrow();
    expect(() => checkPrimaryAllowed({})).not.toThrow();
  });
});

describe('limits with fixed defaults (design 1.13)', () => {
  it('absent means 64 active and 30 per day; subcard_max_validity_days absent means none', () => {
    expect(resolveSubcardLimits(undefined)).toEqual({ max_active_subcards: 64, register_rate: 30, max_validity_days: null });
    expect(resolveSubcardLimits({ max_active_subcards: 5, subcard_max_validity_days: 90 })).toEqual({ max_active_subcards: 5, register_rate: 30, max_validity_days: 90 });
  });
});

describe('registry entry and permanence (design 1.3, 1.7; row 29, 30 as functions, N1 to N4)', () => {
  const d = doc(), obj = subObj(holderScid, sub.publicKey);
  it('version 0 is active with a zero prev; version 1 is deregistered, keeps doc, carries dereg and the digest of version 0', () => {
    const e0 = buildSubcardEntry(NET, obj, d);
    expect(e0).toMatchObject({ kind: 'subcard', net: NET, obj, version: 0, state: 'active', doc: docHash(d), dereg: null, prev: '00'.repeat(32) });
    schema.validate(subcardEntrySchema, e0);
    const order = signDeregOrder({ v: 1, kind: 'subcard-dereg', net: NET, obj, doc: docHash(d), document: d, version: 0, role: 'subcard', reason: 811, ordered_at: iso(T0) }, sub.secretKey);
    const e1 = buildDeregEntry(e0, order);
    expect(e1).toMatchObject({ version: 1, state: 'deregistered', doc: e0.doc, dereg: deregHash(order) });
    expect(() => checkSubcardChain(null, e0)).not.toThrow();
    expect(() => checkSubcardChain(e0, e1)).not.toThrow();
  });
  it('nothing follows a deregistered head (SUBCARD_TERMINAL); version 2 does not exist; shapes are enforced', () => {
    const e0 = buildSubcardEntry(NET, obj, d);
    const order = signDeregOrder({ v: 1, kind: 'subcard-dereg', net: NET, obj, doc: docHash(d), document: d, version: 0, role: 'subcard', reason: 811, ordered_at: iso(T0) }, sub.secretKey);
    const e1 = buildDeregEntry(e0, order);
    expect(() => checkSubcardChain(e1, { ...e0 })).toThrow('SUBCARD_TERMINAL');
    expect(() => checkSubcardChain(e1, { ...e1, version: 2 } as never)).toThrow('SUBCARD_TERMINAL');
    expect(() => checkSubcardChain(e0, { ...e1, doc: '11'.repeat(32) })).toThrow('SUBCARD_DOC_MISMATCH');
    expect(() => checkSubcardChain(e0, { ...e1, prev: '22'.repeat(32) })).toThrow('SUBCARD_ENTRY_INVALID');
    expect(() => checkSubcardChain(null, e1)).toThrow('SUBCARD_ENTRY_INVALID');
    expect(() => checkSubcardChain(e0, { ...e0, version: 1, state: 'active' })).toThrow('SUBCARD_ENTRY_INVALID');
    expect(() => schema.validate(subcardEntrySchema, { ...e0, version: 2 })).toThrow();
    expect(() => schema.validate(subcardEntrySchema, { ...e0, holder: 'x' })).toThrow();
  });
  it('19: an entry contains only hashes: no DID, card id or app id appears in it', () => {
    const e0 = buildSubcardEntry(NET, obj, d);
    const text = new TextDecoder().decode(canonBytes(e0));
    for (const secret of [holderScid, appScid, cardIdHex(holderScid), cardIdHex(appScid), b64u(sub.publicKey)]) expect(text).not.toContain(secret);
    expect(Object.keys(e0).sort()).toEqual(['dereg', 'doc', 'kind', 'net', 'obj', 'prev', 'state', 'version']);
  });
});

describe('deregistration orders (design 1.5, D5)', () => {
  const d = doc(), obj = subObj(holderScid, sub.publicKey);
  it('sign and verify per role; reason must be an 8xx code', () => {
    const mk = (role: 'holder' | 'app' | 'subcard', sk: Uint8Array, reason = 801) => signDeregOrder({ v: 1, kind: 'subcard-dereg', net: NET, obj, doc: docHash(d), document: d, version: 0, role, ...(role === 'subcard' ? {} : { key_ref: '1-QmKey' }), reason, ordered_at: iso(T0) }, sk);
    expect(verifyDeregOrder(mk('holder', holder.secretKey), holder.publicKey)).toBe(true);
    expect(verifyDeregOrder(mk('holder', holder.secretKey), app.publicKey)).toBe(false);
    expect(verifyDeregOrder(mk('subcard', sub.secretKey, 811), sub.publicKey)).toBe(true);
    expect(() => mk('subcard', sub.secretKey, 300)).toThrow('SUBCARD_DEREG_REASON_INVALID');
    const o = mk('holder', holder.secretKey);
    expect(verifyDeregOrder({ ...o, role: 'app' }, holder.publicKey)).toBe(false);
  });
  it('the context of each signature is distinct', () => {
    expect(new Set(Object.values(SUB_CTX)).size).toBe(Object.values(SUB_CTX).length);
    expect(hex(H('x'))).toBeTruthy();
  });
});
