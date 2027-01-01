// SPDX-License-Identifier: Apache-2.0
// Sub-cards (design document 1.2 to 1.6, 1.10, 1.13; step 5.4, pure part): identifiers, the document and its three signatures, the
// hash-only registry entry and its permanence rules, the registration and deregistration objects, and every check a reader makes that
// needs no storage (R1, R4 time rules, R8, R9, R10, R11, R13, D5, N1 to N4). A sub-card has no DID, no content key and no blob.
import { FormatError, b64u, hex, unb64u, utf8 } from './bytes.js';
import { H, entryDigest } from './hash.js';
import { canonBytes } from './jcs.js';
import { signObject, verifyObject } from './sig.js';
import * as S from './schema.js';
import type { AppEntry } from './governance.js';
import { compileRegex } from './safe-regex.js';

export const SUB_LABEL = {
  regKey: 'mcp/subcard/v1/reg-key', route: 'mcp/subcard/v1/route', doc: 'mcp/subcard/v1/doc', dereg: 'mcp/subcard/v1/dereg', attest: 'mcp/subcard/v1/attest',
} as const;
/** Signature contexts (the FIPS 204 context string is the label, so one purpose cannot stand in for another). */
export const SUB_CTX = {
  pop: 'mcp/subcard/v1/pop', app: 'mcp/subcard/v1/app', holder: 'mcp/subcard/v1/holder', register: 'mcp/subcard/v1/register', dereg: 'mcp/subcard/v1/dereg',
  attestProof: 'mcp/subcard/v1/attest-proof',
} as const;

export const DEFAULT_MAX_ACTIVE_SUBCARDS = 64;
export const DEFAULT_REGISTER_RATE = 30;
export const MAX_REGISTRATION_DELAY_MS = 3_600_000;
export const MAX_REGEX_LENGTH = 256;

// ---- identifiers (1.2) ---------------------------------------------------------------------------------------------------------------
export const subObj = (holderScid: string, subPublicKey: Uint8Array): string => hex(H(SUB_LABEL.regKey, utf8(holderScid), subPublicKey));
export const routeId = (subPublicKey: Uint8Array): string => hex(H(SUB_LABEL.route, subPublicKey));
export const docHash = (doc: unknown): string => hex(H(SUB_LABEL.doc, canonBytes(doc)));
export const deregHash = (order: unknown): string => hex(H(SUB_LABEL.dereg, canonBytes(order)));
/** What a T2 attestation must be bound to (1.4 step 2): net, holder, nonce, sub key and KEM key. */
export const attestationBinding = (net: string, holderScid: string, nonce: Uint8Array, subPublicKey: Uint8Array, kemPublicKey?: Uint8Array): Uint8Array =>
  H(SUB_LABEL.attest, utf8(net), utf8(holderScid), nonce, subPublicKey, kemPublicKey ?? new Uint8Array(0));

// ---- the document (1.10) -------------------------------------------------------------------------------------------------------------
export type Limitation = { applies_to: string[]; field_requirements: { field: string; regex: string }[] };
export interface SubCardDocument {
  v: 2; net: string; purpose: 'app' | 'device' | 'server';
  holder: { scid: string; key_ref: string; epoch: number }; app: { scid: string; key_ref: string };
  sub: { pubkey: string; kem_pubkey?: string };
  capabilities: string[]; limitations: Limitation[]; dns_path_scope?: string;
  issued_at: string; valid_until?: string; attestation_level: 'T2' | 'T1' | 'S1'; attestation_proof?: string; nonce: string;
  sub_signature: string; app_signature: string; holder_signature: string;
}
export type UnsignedSubCardDocument = Omit<SubCardDocument, 'sub_signature' | 'app_signature' | 'holder_signature'>;
const SCID = S.re(/^[A-Za-z0-9]{1,128}$/), KEYREF = S.re(/^[0-9]{1,6}-[A-Za-z0-9]{1,128}$/), NET = S.re(/^[A-Za-z0-9._-]{1,64}$/);
export const subCardDocumentSchema: S.S = S.obj({
  v: S.lit(2), net: NET, purpose: S.oneOfLit('app', 'device', 'server'),
  holder: S.obj({ scid: SCID, key_ref: KEYREF, epoch: S.int(0, 0xffffffff) }), app: S.obj({ scid: SCID, key_ref: KEYREF }),
  sub: S.obj({ pubkey: S.b64u(1312), kem_pubkey: S.opt(S.b64u(1184)) }),
  capabilities: S.arr(S.str(128), 64),
  limitations: S.arr(S.obj({ applies_to: S.arr(S.str(128), 64), field_requirements: S.arr(S.obj({ field: S.str(256), regex: S.str(1024) }), 32) }), 32),
  dns_path_scope: S.opt(S.str(1024)), issued_at: S.date, valid_until: S.opt(S.date), attestation_level: S.oneOfLit('T2', 'T1', 'S1'),
  attestation_proof: S.opt(S.b64u()), nonce: S.b64u(16),
  sub_signature: S.b64u(2420), app_signature: S.b64u(2420), holder_signature: S.b64u(2420),
});
const strip = <T extends object>(o: T): T => JSON.parse(JSON.stringify(o)) as T;   // drops undefined members
const without = (d: object, ...ks: string[]) => { const c = { ...d } as Record<string, unknown>; for (const k of ks) delete c[k]; return c; };

/** Signs in the order of 1.4 step 3: the sub-card key (possession), then the app card key, then the primary key. */
export function signSubDocument(draft: UnsignedSubCardDocument, sks: { sub: Uint8Array; app: Uint8Array; holder: Uint8Array }, deterministic = false): SubCardDocument {
  const d = strip(draft);
  const sub_signature = b64u(signObject(SUB_CTX.pop, d, sks.sub, deterministic));
  const app_signature = b64u(signObject(SUB_CTX.app, { ...d, sub_signature }, sks.app, deterministic));
  const holder_signature = b64u(signObject(SUB_CTX.holder, { ...d, sub_signature, app_signature }, sks.holder, deterministic));
  return { ...d, sub_signature, app_signature, holder_signature } as SubCardDocument;
}
/** Checks the three signatures in order. Returns the error code of the first that fails, or null. */
export function verifyDocumentSignatures(d: SubCardDocument, keys: { sub: Uint8Array; app: Uint8Array; holder: Uint8Array }): string | null {
  const ok = (ctx: string, body: unknown, sig: string, pk: Uint8Array) => { try { return verifyObject(ctx, body, unb64u(sig), pk); } catch { return false; } };
  const base = without(d, 'sub_signature', 'app_signature', 'holder_signature');
  if (!ok(SUB_CTX.pop, base, d.sub_signature, keys.sub)) return 'SUBCARD_SUB_SIGNATURE_INVALID';
  if (!ok(SUB_CTX.app, { ...base, sub_signature: d.sub_signature }, d.app_signature, keys.app)) return 'SUBCARD_APP_SIGNATURE_INVALID';
  if (!ok(SUB_CTX.holder, without(d, 'holder_signature'), d.holder_signature, keys.holder)) return 'SUBCARD_HOLDER_SIGNATURE_INVALID';
  return null;
}

const fe = (code: string, d?: string) => new FormatError(code, d ? `${code}:${d}` : code);
const malformed = (m?: string): never => { throw fe('SUBCARD_DOC_MALFORMED', m); };
/** R1 and the time rules of R4: shape, net, registration delay, valid_until. */
export function checkDocumentFields(d: SubCardDocument, c: { net: string; now: number; maxRegistrationDelayMs?: number }): void {
  try { S.validate(subCardDocumentSchema, d); } catch (e) { return malformed(e instanceof FormatError ? e.code : 'schema'); }
  if (d.net !== c.net) malformed('net');
  const delay = c.maxRegistrationDelayMs ?? MAX_REGISTRATION_DELAY_MS;
  if (Math.abs(c.now - Date.parse(d.issued_at)) > delay) throw new FormatError('SUBCARD_STALE_REQUEST');
  if (d.valid_until !== undefined && Date.parse(d.valid_until) <= c.now) throw new FormatError('SUBCARD_EXPIRED');
  if (d.purpose === 'server' ? d.attestation_level !== 'S1' : d.attestation_level === 'S1') throw new FormatError('ATTESTATION_LEVEL_INSUFFICIENT');
}

// ---- policy scope (R8) -----------------------------------------------------------------------------------------------------------------
export interface SubcardPolicy { subcard_capabilities?: string[]; subcard_max_validity_days?: number; max_active_subcards?: number; accept_t1?: boolean | undefined }
/** Capabilities within the policy's list (a policy that lists none allows none); validity within `subcard_max_validity_days` when the policy sets it (absent: no limit). */
export function checkSubcardScope(d: SubCardDocument, p: SubcardPolicy, now: number): void {
  const allowed = new Set(p.subcard_capabilities ?? []);
  if (!d.capabilities.every((c) => allowed.has(c))) throw fe('SUBCARD_SCOPE_EXCEEDED', 'capabilities');
  if (p.subcard_max_validity_days !== undefined) {
    if (d.valid_until === undefined || Date.parse(d.valid_until) > now + p.subcard_max_validity_days * 86_400_000) throw fe('SUBCARD_SCOPE_EXCEEDED', 'validity');
  }
}
export const resolveSubcardLimits = (p?: SubcardPolicy) => ({
  max_active_subcards: p?.max_active_subcards ?? DEFAULT_MAX_ACTIVE_SUBCARDS, register_rate: DEFAULT_REGISTER_RATE, max_validity_days: p?.subcard_max_validity_days ?? null,
});

/**
 * R13 (SPEC-QUESTIONS Q-regex-engine): a regex is accepted when it is at most 256 characters, compiles, uses none of the constructs a linear-time
 * (RE2 style) engine lacks (back-references, look-around, named groups) and, because the reference implementation runs it on a backtracking
 * engine, has no quantified group whose body holds a quantifier or an alternation (the shapes behind exponential blow-up).
 */
export function isLinearTimeRegex(src: string): boolean {
  if (src.length > MAX_REGEX_LENGTH) return false;
  try { new RegExp(src); compileRegex(src); } catch { return false; }
  type G = { quant: boolean; alt: boolean };
  const stack: G[] = []; let cur: G = { quant: false, alt: false };
  const quantAt = (i: number): { q: boolean; unbounded: boolean; len: number } => {
    const ch = src[i];
    if (ch === '*' || ch === '+') return { q: true, unbounded: true, len: 1 };
    if (ch === '?') return { q: true, unbounded: false, len: 1 };
    if (ch === '{') { const m = /^\{(\d+)(,(\d*))?\}/.exec(src.slice(i)); if (m) return { q: true, unbounded: m[2] === undefined ? Number(m[1]) > 1 : m[3] === '' || Number(m[3]) > 1, len: m[0].length }; }
    return { q: false, unbounded: false, len: 0 };
  };
  let i = 0;
  while (i < src.length) {
    const ch = src[i]!;
    if (ch === '\\') {
      const n = src[i + 1]; if (n === undefined || /[1-9kK]/.test(n)) return false; i += 2;
    } else if (ch === '[') {
      i++; if (src[i] === '^') i++;
      for (; i < src.length && src[i] !== ']'; i++) if (src[i] === '\\') i++;
      i++;
    } else if (ch === '(') {
      if (src[i + 1] === '?') { if (src[i + 2] !== ':') return false; i += 3; } else i++;
      stack.push(cur); cur = { quant: false, alt: false };
      continue;
    } else if (ch === ')') {
      const inner = cur; cur = stack.pop()!; if (!cur) return false;
      const q = quantAt(i + 1);
      if (q.q && q.unbounded && (inner.quant || inner.alt)) return false;
      cur.quant ||= inner.quant || q.q; cur.alt ||= inner.alt;
      i += 1 + q.len; continue;
    } else if (ch === '|') { cur.alt = true; i++; continue; }
    else i++;
    const q = quantAt(i);
    if (q.q) { cur.quant = true; i += q.len; if (src[i] === '?') i++; }
  }
  return stack.length === 0;
}
/** R13: every `limitations` regex (and `dns_path_scope`) is at most 256 characters and linear-time. */
export function checkLimitations(d: SubCardDocument): void {
  for (const l of d.limitations) for (const r of l.field_requirements) if (!isLinearTimeRegex(r.regex)) malformed('regex');
  if (d.dns_path_scope !== undefined && !isLinearTimeRegex(d.dns_path_scope)) malformed('dns_path_scope');
}

// ---- app branch, login scope, attestation (R9, R10, R11) --------------------------------------------------------------------------------
/** The app must be in the governance keyring (an entry resolved by the caller) on the branch its purpose needs; a login-service sub-card has holder == app (R10). */
export function checkAppForDocument(d: SubCardDocument, entry: AppEntry | undefined): void {
  const notTrusted = (): never => { throw new FormatError('APP_CARD_CHAIN_NOT_TRUSTED'); };
  if (!entry || entry.scid !== d.app.scid) return notTrusted();
  const branch = entry.branch ?? 'app';
  if (d.purpose === 'device') { if (branch !== 'wallet') notTrusted(); return; }
  if (d.purpose === 'server') {
    if (branch !== 'login') return notTrusted();
    if (d.holder.scid !== d.app.scid) throw new FormatError('LOGIN_SERVICE_SCOPE');
    return;
  }
  if (branch === 'wallet') return notTrusted();
  if (branch === 'login' && d.app.scid !== d.holder.scid) throw new FormatError('LOGIN_SERVICE_SCOPE');
}
/** R11: T2 needs a proof the injected verifier accepts for this document's binding; T1 only if the policy accepts it; S1 only in server shape. */
export function checkAttestationLevel(d: SubCardDocument, p: { accept_t1?: boolean | undefined }, verifyProof: (d: SubCardDocument) => boolean): void {
  const bad = (): never => { throw new FormatError('ATTESTATION_LEVEL_INSUFFICIENT'); };
  if (d.attestation_level === 'S1') { if (d.purpose !== 'server') bad(); return; }
  if (d.purpose === 'server') bad();
  if (d.attestation_level === 'T1') { if (!p.accept_t1) bad(); return; }
  if (d.attestation_proof === undefined || !verifyProof(d)) bad();
}
/** L5: a primary that administers a DNS domain is refused until domains are in the private format. */
export function checkPrimaryAllowed(p: { dns_admin?: boolean }): void { if (p.dns_admin) throw new FormatError('DNS_ADMIN_PRIMARY_REFUSED'); }

// ---- registry entry (1.3) ------------------------------------------------------------------------------------------------------------
export interface SubcardEntry { kind: 'subcard'; net: string; obj: string; version: 0 | 1; state: 'active' | 'deregistered'; doc: string; dereg: string | null; prev: string }
export const subcardEntrySchema: S.S = S.obj({
  kind: S.lit('subcard'), net: NET, obj: S.hex32, version: S.int(0, 1), state: S.oneOfLit('active', 'deregistered'), doc: S.hex32, dereg: S.nullable(S.hex32), prev: S.hex32,
});
const ZERO = '00'.repeat(32);
export const buildSubcardEntry = (net: string, obj: string, doc: SubCardDocument): SubcardEntry => ({ kind: 'subcard', net, obj, version: 0, state: 'active', doc: docHash(doc), dereg: null, prev: ZERO });
export const buildDeregEntry = (head: SubcardEntry, order: DeregistrationOrder): SubcardEntry =>
  ({ kind: 'subcard', net: head.net, obj: head.obj, version: 1, state: 'deregistered', doc: head.doc, dereg: deregHash(order), prev: hex(entryDigest(head)) });
/** N1, N3, N4: shape, version chain, permanence. A deregistered head refuses every further entry. */
export function checkSubcardChain(head: SubcardEntry | null, next: SubcardEntry): void {
  const bad = (c: string): never => { throw new FormatError(c); };
  if (head && head.state === 'deregistered') bad('SUBCARD_TERMINAL');
  try { S.validate(subcardEntrySchema, next); } catch { bad('SUBCARD_ENTRY_INVALID'); }
  if (!head) { if (next.version !== 0 || next.state !== 'active' || next.prev !== ZERO || next.dereg !== null) bad('SUBCARD_ENTRY_INVALID'); return; }
  if (next.obj !== head.obj || next.net !== head.net || next.version !== 1 || next.state !== 'deregistered' || next.dereg === null) bad('SUBCARD_ENTRY_INVALID');
  if (next.doc !== head.doc) bad('SUBCARD_DOC_MISMATCH');
  if (next.prev !== hex(entryDigest(head))) bad('SUBCARD_ENTRY_INVALID');
}

// ---- wire objects (1.5) --------------------------------------------------------------------------------------------------------------
export interface DeregistrationOrder {
  v: 1; kind: 'subcard-dereg'; net: string; obj: string; doc: string; /** the signed sub-card document itself: the press keeps no private record, so it checks `docHash(document) == doc == entry.doc` and reads the parties from it */ document: SubCardDocument;
  version: number; role: 'holder' | 'app' | 'subcard'; key_ref?: string; reason: number; ordered_at: string; signature: string;
}
export const deregOrderSchema: S.S = S.obj({
  v: S.lit(1), kind: S.lit('subcard-dereg'), net: NET, obj: S.hex32, doc: S.hex32, document: subCardDocumentSchema, version: S.int(0, 1), role: S.oneOfLit('holder', 'app', 'subcard'), key_ref: S.opt(KEYREF),
  reason: S.int(800, 899), ordered_at: S.date, signature: S.b64u(),
});
export function signDeregOrder(o: Omit<DeregistrationOrder, 'signature'>, sk: Uint8Array, deterministic = false): DeregistrationOrder {
  if (!Number.isInteger(o.reason) || o.reason < 800 || o.reason > 899) throw new FormatError('SUBCARD_DEREG_REASON_INVALID');
  return { ...o, signature: b64u(signObject(SUB_CTX.dereg, o, sk, deterministic)) };
}
export function verifyDeregOrder(o: DeregistrationOrder, pk: Uint8Array): boolean {
  const { signature, ...body } = o;
  try { return verifyObject(SUB_CTX.dereg, body, unb64u(signature), pk); } catch { return false; }
}
export interface SubCardRegisterRequest {
  v: 1; kind: 'subcard-register'; net: string; document: SubCardDocument; primary: { scid: string; version: number };
  sealed_keys: { press: string; sealed: { tag: string; sealed: string; seq?: number } }[]; expires_at: string; sent_at: string; request_signature: string;
}
export const registerRequestSchema: S.S = S.obj({
  v: S.lit(1), kind: S.lit('subcard-register'), net: NET, document: subCardDocumentSchema, primary: S.obj({ scid: SCID, version: S.int(0) }),
  sealed_keys: S.arr(S.obj({ press: S.str(128), sealed: S.any }), 8), expires_at: S.date, sent_at: S.date, request_signature: S.b64u(),
});
export function signRegisterRequest(r: Omit<SubCardRegisterRequest, 'request_signature'>, holderSk: Uint8Array, deterministic = false): SubCardRegisterRequest {
  return { ...r, request_signature: b64u(signObject(SUB_CTX.register, r, holderSk, deterministic)) };
}
export function verifyRegisterRequest(r: SubCardRegisterRequest, holderPk: Uint8Array): boolean {
  const { request_signature, ...body } = r;
  try { return verifyObject(SUB_CTX.register, body, unb64u(request_signature), holderPk); } catch { return false; }
}
/** A request lives at most 10 minutes (1.4 step 7). */
export function checkRequestTimes(r: { sent_at: string; expires_at: string }, now: number): void {
  const sent = Date.parse(r.sent_at), exp = Date.parse(r.expires_at);
  if (exp - sent > 600_000 || now > exp) throw new FormatError('SUBCARD_STALE_REQUEST');
  if (sent > now + 120_000) throw new FormatError('SUBCARD_STALE_REQUEST');
}
