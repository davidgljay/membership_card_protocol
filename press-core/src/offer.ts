// SPDX-License-Identifier: Apache-2.0
// Open offers (design document 2.2 to 2.6, 2.10 to 2.12; step 5.4, pure part): the offer core schema (SPEC-QUESTIONS Q-offer-core), details, ids,
// fetch token, AAD and encryption key, the encrypted package, the public entry, claim request, update order, receipt and link.
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { FormatError, b64u, concat, ctEq, hex, lp, u64be, unb64u, unhex, utf8, randomBytes } from './bytes.js';
import { H, aadHash, kdf, keyCommitment, entryDigest } from './hash.js';
import { canonBytes, parseCanonical } from './jcs.js';
import { signObject, verifyObject } from './sig.js';
import { type Envelope, checkRequiredEnvelopes, envelopesHash, sealEnvelope } from './envelope.js';
import * as S from './schema.js';

export const OFFER_CTX = { issuer: 'mcp/offer/v1/issuer', claim: 'mcp/offer/v1/claim', update: 'mcp/offer/v1/update', receipt: 'mcp/offer/v1/receipt' } as const;
const NET = S.re(/^[A-Za-z0-9._-]{1,64}$/), SCID = S.re(/^[A-Za-z0-9]{1,128}$/), KEYREF = S.re(/^[0-9]{1,6}-[A-Za-z0-9]{1,128}$/);
const ZERO = '00'.repeat(32);

// ---- core and details (2.5) ----------------------------------------------------------------------------------------------------------
export interface OfferCore {
  v: 2; net: string; offer_type: 'open'; issuer: { scid: string; key_ref: string }; policy: { scid: string; version: number };
  max_acceptances: number | null; expires_at: string | null; claim_rate_per_minute?: number; details_hash: string; offer_nonce: string; issuer_signature: string;
}
export interface OfferDetails { details_salt: string; proposed_fields: Record<string, string>; display_message?: string; redirect_url?: string; terms?: string }
export interface AncestorRef { scid: string; version: number; blob: string; key: string }
export interface OfferBundle { issuer_chain: AncestorRef[]; policy_chain: AncestorRef[] }
/** The core has no free text and no claim code (H5, H8); an unknown member is refused. */
export const offerCoreSchema: S.S = S.obj({
  v: S.lit(2), net: NET, offer_type: S.lit('open'), issuer: S.obj({ scid: SCID, key_ref: KEYREF }), policy: S.obj({ scid: SCID, version: S.int(0) }),
  max_acceptances: S.nullable(S.int(1, 0xffffffff)), expires_at: S.nullable(S.date), claim_rate_per_minute: S.opt(S.int(1, 1_000_000)),
  details_hash: S.hex32, offer_nonce: S.b64u(16), issuer_signature: S.b64u(),
});
const ancestorRefSchema = S.obj({ scid: SCID, version: S.int(0), blob: S.hex32, key: S.b64u(32) });
export const offerDetailsSchema: S.S = S.obj({
  details_salt: S.b64u(16), proposed_fields: S.any, display_message: S.opt(S.str(4096)), redirect_url: S.opt(S.str(2048)), terms: S.opt(S.str(16384)),
});
export const offerBodySchema: S.S = S.obj({ core: offerCoreSchema, details: offerDetailsSchema, bundle: S.obj({ issuer_chain: S.arr(ancestorRefSchema, 16), policy_chain: S.arr(ancestorRefSchema, 16) }) });
const strip = <T extends object>(o: T): T => JSON.parse(JSON.stringify(o)) as T;
export function checkOfferCore(c: OfferCore): void { try { S.validate(offerCoreSchema, c); } catch (e) { throw new FormatError('OFFER_MALFORMED', 'OFFER_MALFORMED:' + (e instanceof FormatError ? e.code : '')); } }
export const signOfferCore = (c: Omit<OfferCore, 'issuer_signature'>, sk: Uint8Array, det = false): OfferCore => { const u = strip(c); return { ...u, issuer_signature: b64u(signObject(OFFER_CTX.issuer, u, sk, det)) } as OfferCore; };
export function verifyOfferCore(c: OfferCore, issuerPk: Uint8Array): boolean {
  const { issuer_signature, ...u } = c;
  try { return verifyObject(OFFER_CTX.issuer, u, unb64u(issuer_signature), issuerPk); } catch { return false; }
}
export const detailsHash = (d: OfferDetails): string => { const { details_salt, ...rest } = d; return hex(H('mcp/offer/v1/details', unb64u(details_salt), canonBytes(rest))); };

// ---- identifiers (2.2) ---------------------------------------------------------------------------------------------------------------
export const offerId = (c: OfferCore): string => hex(H('mcp/offer/v1/id', canonBytes(c)));
export const offerObj = (id: string): string => hex(H('mcp/offer/v1/reg-key', unhex(id, 32)));
export const fetchToken = (k: Uint8Array, obj: string, pressId: string): string => hex(H('mcp/offer/v1/fetch', k, unhex(obj, 32), utf8(pressId)));
export const fetchCheck = (token: string): string => hex(H('mcp/offer/v1/fetch-check', unhex(token, 32)));
export const offerAad = (net: string, obj: string, version: number): Uint8Array => concat(lp(utf8(net)), lp(unhex(obj, 32)), lp(u64be(version)), lp(utf8('offer')));
const offerAadHash = (net: string, obj: string, version: number) => aadHash(offerAad(net, obj, version));
const encKey = (k: Uint8Array, nonce: Uint8Array, ah: Uint8Array) => kdf(k, nonce, concat(utf8('mcp/offer/v1/enc'), ah));

// ---- package (2.5) -------------------------------------------------------------------------------------------------------------------
export interface OfferPackage { headerBytes: Uint8Array; ciphertext: Uint8Array; envelopes: Envelope[]; hash: Uint8Array }
export const offerPackageHash = (headerBytes: Uint8Array, ciphertext: Uint8Array) => H('mcp/offer/v1/pkg', headerBytes, ciphertext);
export function buildOfferPackage(i: { k: Uint8Array; net: string; offerObj: string; version: number; core: OfferCore; details: OfferDetails; bundle: OfferBundle; issuerKemPublicKey: Uint8Array; nonce?: Uint8Array }): OfferPackage {
  const nonce = i.nonce ?? randomBytes(24), ah = offerAadHash(i.net, i.offerObj, i.version);
  const body = canonBytes({ core: i.core, details: i.details, bundle: i.bundle });
  const ciphertext = xchacha20poly1305(encKey(i.k, nonce, ah), nonce, offerAad(i.net, i.offerObj, i.version)).encrypt(body);
  const env = sealEnvelope(i.k, i.issuerKemPublicKey, { net: i.net, card: unhex(i.offerObj, 32), version: i.version, nonce }, 'deterministic');
  const envelopes = [env];
  const headerBytes = concat(new Uint8Array([1]), lp(utf8('offer')), nonce, keyCommitment(i.k, nonce, 'offer', ah), envelopesHash(envelopes));
  return { headerBytes, ciphertext, envelopes, hash: offerPackageHash(headerBytes, ciphertext) };
}
export function parseOfferHeader(b: Uint8Array): { nonce: Uint8Array; commitment: Uint8Array; envelopesHash: Uint8Array } {
  const want = 1 + 4 + 5 + 24 + 32 + 32;
  if (b.length !== want || b[0] !== 1 || new TextDecoder().decode(b.subarray(5, 10)) !== 'offer') throw new FormatError('BAD_HEADER');
  return { nonce: b.slice(10, 34), commitment: b.slice(34, 66), envelopesHash: b.slice(66, 98) };
}
export function openOfferPackage(k: Uint8Array, net: string, obj: string, version: number, p: { headerBytes: Uint8Array; ciphertext: Uint8Array; envelopes: Envelope[] }): { core: OfferCore; details: OfferDetails; bundle: OfferBundle } {
  const h = parseOfferHeader(p.headerBytes);
  if (!ctEq(envelopesHash(p.envelopes), h.envelopesHash)) throw new FormatError('ENVELOPES_HASH_MISMATCH');
  const ah = offerAadHash(net, obj, version);
  if (!ctEq(keyCommitment(k, h.nonce, 'offer', ah), h.commitment)) throw new FormatError('KEY_COMMITMENT_MISMATCH');
  let plain: Uint8Array;
  try { plain = xchacha20poly1305(encKey(k, h.nonce, ah), h.nonce, offerAad(net, obj, version)).decrypt(p.ciphertext); } catch { throw new FormatError('AEAD_FAILED'); }
  const o = parseCanonical(plain); S.validate(offerBodySchema, o);
  return o as unknown as { core: OfferCore; details: OfferDetails; bundle: OfferBundle };
}
/** At publish the readers check the issuer's envelope is exactly the deterministic one for k (P4). */
export function checkIssuerEnvelope(p: { headerBytes: Uint8Array; envelopes: Envelope[] }, k: Uint8Array, net: string, obj: string, version: number, issuerKemPublicKey: Uint8Array): void {
  const h = parseOfferHeader(p.headerBytes);
  checkRequiredEnvelopes(p.envelopes, k, { net, card: unhex(obj, 32), version, nonce: h.nonce }, [issuerKemPublicKey]);
}

// ---- policy limits (2.10) ------------------------------------------------------------------------------------------------------------
export interface OfferLimits { max_acceptances_cap: number; max_validity_days: number; allow_unbounded: boolean; max_active_offers_per_issuer: number; claim_rate_cap_per_minute: number }
export const DEFAULT_OFFER_LIMITS: OfferLimits = { max_acceptances_cap: 1000, max_validity_days: 90, allow_unbounded: false, max_active_offers_per_issuer: 20, claim_rate_cap_per_minute: 1200 };
export const resolveOfferLimits = (p?: Partial<OfferLimits>): OfferLimits => ({ ...DEFAULT_OFFER_LIMITS, ...(p ?? {}) });
/** P6, P8: an offer may be stricter than the policy, never looser. */
export function checkOfferLimits(c: OfferCore, lim: OfferLimits, now: number): void {
  const over = (): never => { throw new FormatError('OFFER_LIMIT_EXCEEDED'); };
  if (c.max_acceptances === null && c.expires_at === null && !lim.allow_unbounded) over();
  if (c.max_acceptances !== null && c.max_acceptances > lim.max_acceptances_cap) over();
  if (c.expires_at !== null && Date.parse(c.expires_at) > now + lim.max_validity_days * 86_400_000) over();
  if (c.claim_rate_per_minute !== undefined && c.claim_rate_per_minute > lim.claim_rate_cap_per_minute) over();
}
export function checkOfferTimes(c: OfferCore, now: number): void { if (c.expires_at !== null && Date.parse(c.expires_at) <= now) throw new FormatError('OFFER_EXPIRED'); }
/** V-O3, V-O5: a card is judged by its version 0 certificate time. */
export function checkCardAgainstOffer(c: OfferCore, cardV0Time: number, offerRevokedAt: number | null): void {
  if (c.expires_at !== null && cardV0Time >= Date.parse(c.expires_at)) throw new FormatError('OFFER_EXPIRED');
  if (offerRevokedAt !== null && cardV0Time >= offerRevokedAt) throw new FormatError('CARD_ISSUED_AFTER_OFFER_REVOKED');
}

// ---- public entry (2.5) --------------------------------------------------------------------------------------------------------------
export interface OfferEntry { kind: 'offer'; net: string; obj: string; version: number; state: 'open' | 'revoked'; epoch: number; blob: string; prev: string }
export const offerEntrySchema: S.S = S.obj({ kind: S.lit('offer'), net: NET, obj: S.hex32, version: S.int(0), state: S.oneOfLit('open', 'revoked'), epoch: S.int(0), blob: S.hex32, prev: S.hex32 });
export const buildOfferEntry = (net: string, obj: string, version: number, epoch: number, blob: string, prev: string, state: 'open' | 'revoked' = 'open'): OfferEntry =>
  ({ kind: 'offer', net, obj, version, state, epoch, blob, prev });
export const OFFER_ZERO_PREV = ZERO;
/** Version 0 at publication; +1 per rotation, confirmation and revocation; a claim never changes it; revoked is terminal. Returns `next`. */
export function checkOfferChain(head: OfferEntry | null, next: OfferEntry, o: { action?: 'rotate' | 'revoke' | 'confirm' } = {}): OfferEntry {
  const bad = (c = 'OFFER_ENTRY_INVALID'): never => { throw new FormatError(c); };
  if (head?.state === 'revoked') bad('OFFER_REVOKED');
  try { S.validate(offerEntrySchema, next); } catch { bad(); }
  if (!head) { if (next.version !== 0 || next.epoch !== 0 || next.state !== 'open' || next.prev !== ZERO) bad(); return next; }
  if (next.obj !== head.obj || next.net !== head.net || next.version !== head.version + 1 || next.prev !== hex(entryDigest(head))) bad();
  const a = o.action;
  if (a === 'rotate') { if (next.state !== 'open' || next.epoch !== head.epoch + 1 || next.blob === head.blob) bad(); }
  else if (a === 'revoke') { if (next.state !== 'revoked' || next.epoch !== head.epoch || next.blob !== head.blob) bad(); }
  else if (a === 'confirm') { if (next.state !== 'open' || next.epoch !== head.epoch || next.blob !== head.blob) bad(); }
  else bad();
  return next;
}

// ---- wire objects (2.12) -------------------------------------------------------------------------------------------------------------
export interface ClaimRequest { v: 1; kind: 'offer-claim'; net: string; expires_at: string; offer: { obj: string; epoch: number; fetch_token: string }; card: unknown; claim_signature: string }
export const signClaim = (r: Omit<ClaimRequest, 'claim_signature'>, newCardSk: Uint8Array, det = false): ClaimRequest => ({ ...r, claim_signature: b64u(signObject(OFFER_CTX.claim, r, newCardSk, det)) });
export function verifyClaim(r: ClaimRequest, newCardPk: Uint8Array): boolean {
  const { claim_signature, ...body } = r;
  try { return verifyObject(OFFER_CTX.claim, body, unb64u(claim_signature), newCardPk); } catch { return false; }
}
export const claimDigest = (r: ClaimRequest): string => hex(H('mcp/offer/v1/claim-digest', canonBytes(r)));
export interface OfferUpdateOrder {
  v: 1; kind: 'offer-update'; net: string; obj: string; action: 'rotate' | 'revoke' | 'confirm'; version: number; prev: string; epoch: number; blob: string | null;
  sealed_keys?: { press: string; sealed: unknown }[]; role: 'issuer' | 'policy_holder'; key_ref: string; ordered_at: string; signature: string;
}
export function signOfferUpdate(o: Omit<OfferUpdateOrder, 'signature'>, sk: Uint8Array, det = false): OfferUpdateOrder {
  if (o.action !== 'revoke' && o.role !== 'issuer') throw new FormatError('OFFER_UPDATE_ROLE');
  return { ...o, signature: b64u(signObject(OFFER_CTX.update, o, sk, det)) };
}
export function verifyOfferUpdate(o: OfferUpdateOrder, pk: Uint8Array): boolean {
  const { signature, ...body } = o;
  try { return verifyObject(OFFER_CTX.update, body, unb64u(signature), pk); } catch { return false; }
}
export interface ClaimReceipt { net: string; offer_id: string; card_obj: string; claim_no: number; signature: string }
export const signReceipt = (r: Omit<ClaimReceipt, 'signature'>, pressSk: Uint8Array): ClaimReceipt => ({ ...r, signature: b64u(signObject(OFFER_CTX.receipt, r, pressSk)) });
export function verifyReceipt(r: ClaimReceipt, pressPk: Uint8Array): boolean {
  const { signature, ...body } = r;
  try { return verifyObject(OFFER_CTX.receipt, body, unb64u(signature), pressPk); } catch { return false; }
}

// ---- link (2.3) ----------------------------------------------------------------------------------------------------------------------
export function formatOfferLink(l: { router: string; o: string; k: Uint8Array; p: string; w?: string; h?: string }): string {
  const q = new URLSearchParams({ o: l.o, k: b64u(l.k), p: l.p, ...(l.w ? { w: l.w } : {}), ...(l.h ? { h: l.h } : {}) });
  return `${l.router}/offer#${q.toString()}`;
}
export function parseOfferLink(url: string): { o: string; k: Uint8Array; p: string; w?: string; h?: string } {
  const i = url.indexOf('#'); if (i < 0) throw new FormatError('OFFER_LINK_INVALID');
  const q = new URLSearchParams(url.slice(i + 1)), o = q.get('o'), k = q.get('k'), p = q.get('p');
  if (!o || !/^[0-9a-f]{64}$/.test(o) || !k || !p) throw new FormatError('OFFER_LINK_INVALID');
  let kb: Uint8Array; try { kb = unb64u(k); } catch { throw new FormatError('OFFER_LINK_INVALID'); }
  if (kb.length !== 32) throw new FormatError('OFFER_LINK_INVALID');
  return { o, k: kb, p, ...(q.get('w') ? { w: q.get('w')! } : {}), ...(q.get('h') ? { h: q.get('h')! } : {}) };
}
