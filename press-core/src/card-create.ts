// SPDX-License-Identifier: Apache-2.0
// Card creation from a targeted offer (PCF 4.2, 4.8 `direct` form; design 2.13 and review-4 finding 19). Pure builders, runtime-neutral: no Node API, no Buffer.
//
// The exchange has four steps and two parties, because the issuer signs the version 0 terms and the terms hold the content commitment, which depends
// on the DID identifier, which only exists once the holder's keys do:
//   1. issuer  `signTargetedOffer`   a signed proposal: fields, policy, who the card is sealed to, expiry.
//   2. holder  `draftCard`           fresh keys and a DID log; the terms the issuer must approve (no press involved yet).
//   3. issuer  `checkCardDraft`, `signCardTerms`   refuses an expired offer, a draft that does not match the offer, a replayed offer (the caller's ledger).
//   4. holder  `buildCardCreation`   countersigns the terms and builds the update request (`POST /v1/update`) for version 0.
// The press sees step 4 only. Nothing here reads the network or the clock: the caller passes `now`.
import { FormatError, b64u, hex, randomBytes, unb64u, unhex } from './bytes.js';
import { canonBytes } from './jcs.js';
import { CTX, H, cardIdHex } from './hash.js';
import { allowEntry, allowListHash, fetchKeyFor, fetchPubHash, signUpdateHeader as signHeader, type UpdateHeader } from './requests.js';
import * as S from './schema.js';
import { sign as signCtx, verify as verifyCtx, sigKeygen, signObject, verifyObject, type SigKey } from './sig.js';
import { genRecipient, sealEnvelope, type Envelope, type Recipient } from './envelope.js';
import { createDidLog, newDidKeys, type DidKeys, type RecoveryKeys } from './did-build.js';
import { verifyDidLog, type DidLog } from './did.js';
import { buildVersion, contentCommitOf, padContent, ZERO_PREV, type Ancestor, type IssuanceBlock, type ProofBody, type Terms } from './version.js';
import type { OfferBundle } from './offer.js';
import { checkSealingKeySet, selectSealingKey, verifySealingKeys, type SealingKeySet } from './sealing.js';

export const TARGETED_OFFER_CTX = 'mcp/offer/v1/targeted';
const SCID = S.re(/^[A-Za-z0-9]{1,128}$/, 128), KEYREF = S.re(/^[0-9]{1,6}-[A-Za-z0-9]{1,128}$/), NET = S.re(/^[A-Za-z0-9._-]{1,64}$/, 64);
const isoSec = (ms: number): string => new Date(Math.floor(ms / 1000) * 1000).toISOString().replace('.000Z', 'Z');

// ---- the targeted offer (step 1) ------------------------------------------------------------------------------------------------------------------
export interface SealTo { card: string; kem_public_key: string }
export interface TargetedOffer {
  v: 1; kind: 'targeted-offer'; net: string; issuer: { scid: string; key_ref: string }; policy: { scid: string; version: number };
  /** the fields the card will hold; the holder adds none (the issuer signs a commitment to exactly these) */
  proposed_fields: Record<string, string>;
  /** the ancestors the card names (issuer chain first, then the policy chain): scid, version, blob hash and the key that opens each */
  bundle: OfferBundle;
  /** the key recipients the version 0 proof blob is sealed to (the issuer included), each with its X-Wing public key */
  seal_to: SealTo[];
  /** the issuer's recovery receiving key (public), which every card it issues carries an envelope for; null when the issuer has none */
  issuer_recovery_receiving_key: string | null;
  expires_at: string; offer_nonce: string; issuer_signature: string;
}
const ancestorRef = S.obj({ scid: SCID, version: S.int(0), blob: S.hex32, key: S.b64u(32) });
export const targetedOfferSchema: S.S = S.obj({
  v: S.lit(1), kind: S.lit('targeted-offer'), net: NET, issuer: S.obj({ scid: SCID, key_ref: KEYREF }), policy: S.obj({ scid: SCID, version: S.int(0) }),
  proposed_fields: S.any, bundle: S.obj({ issuer_chain: S.arr(ancestorRef, 16), policy_chain: S.arr(ancestorRef, 16) }),
  seal_to: S.arr(S.obj({ card: S.hex32, kem_public_key: S.b64u(1216) }), 12), issuer_recovery_receiving_key: S.nullable(S.b64u(1216)),
  expires_at: S.date, offer_nonce: S.b64u(16), issuer_signature: S.b64u(),
});
export function checkTargetedOffer(o: TargetedOffer): void {
  try { S.validate(targetedOfferSchema, o); } catch (e) { throw new FormatError('OFFER_MALFORMED', 'OFFER_MALFORMED:' + (e instanceof FormatError ? e.code : '')); }
  const f = o.proposed_fields as unknown;
  if (!f || typeof f !== 'object' || Array.isArray(f) || Object.values(f as object).some((v) => typeof v !== 'string')) throw new FormatError('OFFER_MALFORMED', 'proposed_fields must map names to strings');
}
/** the bytes a signer signs for the offer (everything but the signature), for a signer that holds no raw key (a custody provider signs `bytes` under `TARGETED_OFFER_CTX`) */
export const targetedOfferSigningBytes = (o: Omit<TargetedOffer, 'issuer_signature'>): Uint8Array => canonBytes(JSON.parse(JSON.stringify(o)));
const strip = <T extends object>(o: T): T => JSON.parse(JSON.stringify(o)) as T;
export function signTargetedOffer(o: Omit<TargetedOffer, 'issuer_signature'>, issuerSk: Uint8Array, det = false): TargetedOffer {
  const u = strip(o);
  return { ...u, issuer_signature: b64u(signObject(TARGETED_OFFER_CTX, u, issuerSk, det)) } as TargetedOffer;
}
/** the signature only; time, shape and the issuer's key validity are the caller's checks (`checkTargetedOffer`, `checkOfferTime`) */
export function verifyTargetedOffer(o: TargetedOffer, issuerPk: Uint8Array): boolean {
  const { issuer_signature, ...u } = o;
  try { return verifyObject(TARGETED_OFFER_CTX, u, unb64u(issuer_signature), issuerPk); } catch { return false; }
}
/** the identifier an issuer records so one offer yields one card */
export const targetedOfferId = (o: TargetedOffer): string => hex(H('mcp/offer/v1/targeted-id', canonBytes(o)));
export function checkOfferTime(o: TargetedOffer, now: number): void { if (Date.parse(o.expires_at) <= now) throw new FormatError('OFFER_EXPIRED'); }

// ---- the holder's secrets (step 2) ----------------------------------------------------------------------------------------------------------------
/** Everything the holder must keep to run the card: persist it (wallet keyring) BEFORE signing anything with it. */
export interface CardSecrets {
  keys: DidKeys; nextDaily: SigKey; recovery: RecoveryKeys; kem: Recipient; recKem: Recipient;
  /** the content key of the card */
  K: Uint8Array;
}
export function newCardSecrets(): CardSecrets {
  const kem = genRecipient(), recKem = genRecipient();
  const keys = newDidKeys(); keys.kemPublicKey = kem.publicKey;
  return { keys, nextDaily: sigKeygen(), recovery: { signing: sigKeygen(), receivingPublicKey: recKem.publicKey }, kem, recKem, K: randomBytes(32) };
}
const k2j = (k: SigKey) => ({ pk: b64u(k.publicKey), sk: b64u(k.secretKey) });
const j2k = (j: { pk: string; sk: string }): SigKey => ({ publicKey: unb64u(j.pk), secretKey: unb64u(j.sk) });
const r2j = (r: Recipient) => ({ pk: b64u(r.publicKey), sk: b64u(r.secretKey) });
const j2r = (j: { pk: string; sk: string }): Recipient => ({ publicKey: unb64u(j.pk), secretKey: unb64u(j.sk) });
/** a JSON-safe form for a keyring entry or any secret store */
export const cardSecretsToJson = (s: CardSecrets) => ({
  v: 1 as const, update: k2j(s.keys.updateKey), card: k2j(s.keys.card), kem: r2j(s.kem), next_daily: k2j(s.nextDaily), recovery: k2j(s.recovery.signing), rec_kem: r2j(s.recKem), K: b64u(s.K),
});
export type CardSecretsJson = ReturnType<typeof cardSecretsToJson>;
export function cardSecretsFromJson(j: CardSecretsJson): CardSecrets {
  if (!j || j.v !== 1) throw new FormatError('SECRETS_MALFORMED');
  const kem = j2r(j.kem), recKem = j2r(j.rec_kem);
  return { keys: { updateKey: j2k(j.update), card: j2k(j.card), kemPublicKey: kem.publicKey }, nextDaily: j2k(j.next_daily), recovery: { signing: j2k(j.recovery), receivingPublicKey: recKem.publicKey }, kem, recKem, K: unb64u(j.K) };
}

// ---- the draft (step 2) and the issuer's checks (step 3) -----------------------------------------------------------------------------------------
export interface CardDraft {
  v: 1; kind: 'card-draft'; offer_id: string; scid: string; card: string; did_log: DidLog; terms: Terms; salt: string; holder_key_ref: string;
}
const contentOf = (net: string, scid: string, fields: Record<string, string>, salt: string, card: string) => ({
  v: 1 as const, net, scid, version: 0, salt, fields, authors: Object.fromEntries(Object.keys(fields).map((k) => [k, card])), notes: [] as { id: string; author: string; text: string }[],
});
/** the content commitment of a version 0 card with these fields (shared by the targeted and the open-offer builders) */
export const cardContentCommit = (net: string, scid: string, fields: Record<string, string>, salt: string, card: string): string => commitFor(net, scid, fields, salt, card);
const commitFor = (net: string, scid: string, fields: Record<string, string>, salt: string, card: string): string =>
  hex(contentCommitOf(padContent(contentOf(net, scid, fields, salt, card))));

export interface DraftInput { offer: TargetedOffer; secrets: CardSecrets; host: string; path: string[]; now: number }
/** Holder, step 2: a DID log with the holder's keys and the terms for the issuer to approve. Makes no signature but the log's own. */
export function draftCard(i: DraftInput): CardDraft {
  checkTargetedOffer(i.offer); checkOfferTime(i.offer, i.now);
  const r = createDidLog({ host: i.host, path: i.path, keys: i.secrets.keys, nextDaily: i.secrets.nextDaily, recovery: i.secrets.recovery, versionTime: i.now });
  const card = cardIdHex(r.scid), salt = b64u(randomBytes(16));
  const terms: Terms = { net: i.offer.net, scid: r.scid, policy: i.offer.policy, issuer: { scid: i.offer.issuer.scid }, subcard_epoch: 0, content_commit: commitFor(i.offer.net, r.scid, i.offer.proposed_fields, salt, card) };
  return { v: 1, kind: 'card-draft', offer_id: targetedOfferId(i.offer), scid: r.scid, card, did_log: r.log, terms, salt, holder_key_ref: r.log[r.log.length - 1]!.versionId };
}
/**
 * Issuer, step 3: does the draft hold exactly what this offer proposed? Throws FormatError with a code: OFFER_EXPIRED, DRAFT_OFFER_MISMATCH (another offer),
 * DRAFT_DID_INVALID (the log does not verify, or its identifier is not the draft's), DRAFT_TERMS_MISMATCH (net, policy, issuer, epoch or the content commitment
 * differs from what the offer proposes). Replay (one offer, one card) is the caller's ledger: record `targetedOfferId` only after this passes.
 */
export function checkCardDraft(offer: TargetedOffer, d: CardDraft, now: number): void {
  checkTargetedOffer(offer); checkOfferTime(offer, now);
  if (d.offer_id !== targetedOfferId(offer)) throw new FormatError('DRAFT_OFFER_MISMATCH');
  const v = verifyDidLog(d.did_log);
  if (!v.ok || v.scid !== d.scid || cardIdHex(d.scid) !== d.card || d.holder_key_ref !== v.versionId) throw new FormatError('DRAFT_DID_INVALID');
  const t = d.terms;
  const want = commitFor(offer.net, d.scid, offer.proposed_fields, d.salt, d.card);
  if (t.net !== offer.net || t.scid !== d.scid || t.issuer.scid !== offer.issuer.scid || t.policy.scid !== offer.policy.scid || t.policy.version !== offer.policy.version
    || t.subcard_epoch !== 0 || t.content_commit !== want || t.offer_id !== undefined || Object.keys(t).length !== 6) throw new FormatError('DRAFT_TERMS_MISMATCH');
}
export const signCardTerms = (terms: Terms, issuerSk: Uint8Array, keyRef: string, det = false): { key_ref: string; sig: string } =>
  ({ key_ref: keyRef, sig: b64u(signCtx(CTX.issuerApprove, canonBytes(terms), issuerSk, det)) });
/** the bytes the issuer signs under `CTX.issuerApprove` (and the holder under `CTX.holderApprove`) */
export const termsSigningBytes = (terms: Terms): Uint8Array => canonBytes(terms);
export const verifyCardTerms = (terms: Terms, s: { sig: string }, issuerPk: Uint8Array): boolean => verifyCtx(CTX.issuerApprove, canonBytes(terms), unb64u(s.sig), issuerPk);

// ---- the creation request (step 4) -----------------------------------------------------------------------------------------------------------------
/** The wire form of `POST /v1/update` (the press-service `UpdateRequest`), structurally. */
export interface CardCreationRequest {
  entry: { kind: 'card'; net: string; obj: string; version: number; blob: string; did_log: string; prev: string };
  header: UpdateHeader; header_signature: string;
  proof_blob: { header: string; ciphertext: string; envelopes: { tag: string; sealed: string }[] }; content_blob: { header: string; ciphertext: string };
  did_log: DidLog; fetch_public_key: string; allow_list: { nonce: string; entries: string[] }; sealed_key: { tag: string; sealed: string };
}
export interface CardCreation { request: CardCreationRequest; scid: string; card: string; version: number; entryDigest: string; proofBlobHash: string; proofNonce: Uint8Array }
export interface CreationInput {
  offer: TargetedOffer; draft: CardDraft; secrets: CardSecrets; issuerSignature: { key_ref: string; sig: string };
  /** the press's current sealing public key (X-Wing), from its signed sealing key set */
  sealingPublicKey: Uint8Array; now: number; validUntil?: number;
}
/**
 * Holder, step 4: countersigns the terms with the card key and builds the version 0 update request. Refuses (FormatError) a draft that is not for this offer,
 * an issuer signature that does not verify under the key the offer names, and an expired offer. The caller has opened the issuer key from its DID log;
 * `issuerPublicKey` is that key.
 */
export function buildCardCreation(i: CreationInput & { issuerPublicKey: Uint8Array }): CardCreation {
  const { offer: o, draft: d, secrets: s } = i;
  checkTargetedOffer(o); checkOfferTime(o, i.now);
  if (d.offer_id !== targetedOfferId(o)) throw new FormatError('DRAFT_OFFER_MISMATCH');
  if (i.issuerSignature.key_ref !== o.issuer.key_ref || !verifyCardTerms(d.terms, i.issuerSignature, i.issuerPublicKey)) throw new FormatError('ISSUANCE_BLOCK_INVALID', 'the issuer signature does not verify over the terms');
  const card = d.card, log = d.did_log, keyRef = log[log.length - 1]!.versionId;
  const direct: IssuanceBlock = {
    form: 'direct', terms: d.terms, issuer_signature: i.issuerSignature,
    holder_signature: { key_ref: keyRef, sig: b64u(signObject(CTX.holderApprove, d.terms, s.keys.card.secretKey)) },
  };
  const ancestors: Ancestor[] = [...o.bundle.issuer_chain, ...o.bundle.policy_chain].map((a) => ({ card: cardIdHex(a.scid), ...a }));
  const body: Omit<ProofBody, 'content_commit'> = {
    v: 1, net: o.net, scid: d.scid, version: 0, prev: ZERO_PREV, policy: o.policy, issuer: { scid: o.issuer.scid },
    valid_until: i.validUntil !== undefined ? isoSec(i.validUntil) : null, revoked: false, revoked_at: null, revoked_at_original: null, revocation_code: null, subcard_epoch: 0,
    recovery_commitment: (log[log.length - 1]!.parameters.nextKeyHashes as string[])[0]!, recovery_receiving_key: b64u(s.recovery.receivingPublicKey),
    rotation_kind: 'routine', compromised_since: null, successor: null, replaces: null, update_code: 300, key_possession: [], ancestors,
    issuance_block: direct, updater_ref: { card, key_ref: keyRef, signer: 'current' },
  };
  const recKems = [...o.seal_to.map((x) => unb64u(x.kem_public_key)), s.keys.kemPublicKey];
  const seen = (k: Uint8Array) => recKems.some((x) => x.length === k.length && x.every((b, n) => b === k[n]));
  const recKeys = [...recKems];
  for (const k of [s.recovery.receivingPublicKey, ...(o.issuer_recovery_receiving_key ? [unb64u(o.issuer_recovery_receiving_key)] : [])]) if (!seen(k) && !recKeys.includes(k)) recKeys.push(k);
  const content = { salt: d.salt, fields: o.proposed_fields, authors: contentOf(o.net, d.scid, o.proposed_fields, d.salt, card).authors, notes: [] };
  const built = buildVersion({ K: s.K, body, content, recipients: recKeys, updaterSk: s.keys.card.secretKey }, keyRef);
  if (built.proof.content_commit !== d.terms.content_commit) throw new FormatError('DRAFT_TERMS_MISMATCH', 'the built content does not match the committed terms');
  const fetchPk = fetchKeyFor(s.K).publicKey, allowNonce = randomBytes(16);
  const allowCards = [...new Set([cardIdHex(o.issuer.scid), ...o.seal_to.map((x) => x.card)])];
  const entries = allowCards.map((x) => allowEntry(allowNonce, unhex(x, 32)));
  const e = built.entry;
  const { header, signature } = signHeader({
    v: 1, net: o.net, kind: 'update', entry_digest: hex(built.entryDigestBytes), updater: card, key_ref: keyRef, signer: 'current', update_kind: 500,
    expires_at: isoSec(i.now + 300_000), fetch_pub_hash: hex(fetchPubHash(fetchPk)), allow_list_hash: hex(allowListHash(allowNonce, entries)),
  }, s.keys.card.secretKey);
  const nonce = built.proofBlob.header.nonce;
  const sealed = sealEnvelope(s.K, i.sealingPublicKey, { net: o.net, card: unhex(card, 32), version: 0, nonce }, 'random');
  const enc = (x: Envelope) => ({ tag: b64u(x.tag), sealed: b64u(x.sealed) });
  const request: CardCreationRequest = {
    entry: e, header, header_signature: signature, proof_blob: { header: b64u(built.proofBlob.headerBytes), ciphertext: b64u(built.proofBlob.ciphertext), envelopes: built.proofBlob.envelopes.map(enc) },
    content_blob: { header: b64u(built.contentBlob.headerBytes), ciphertext: b64u(built.contentBlob.ciphertext) },
    did_log: log, fetch_public_key: b64u(fetchPk), allow_list: { nonce: b64u(allowNonce), entries: entries.map((x) => b64u(x)) }, sealed_key: { tag: b64u(sealed.tag), sealed: b64u(sealed.sealed) },
  };
  return { request, scid: d.scid, card, version: 0, entryDigest: hex(built.entryDigestBytes), proofBlobHash: hex(built.proofBlob.hash), proofNonce: nonce };
}

// ---- the press's sealing key -----------------------------------------------------------------------------------------------------------------------
/**
 * The key a version is sealed to, from the press's signed sealing key set (`GET /v1/press/sealing-keys`): the set must verify under the press's
 * certificate key (pinned by the caller), be well formed, and hold a key valid at `now`. Throws FormatError: SEALING_KEYS_INVALID, SEALING_KEY_TOO_LONG,
 * SEALING_KEY_UNAVAILABLE.
 */
export function sealingPublicKeyFrom(set: SealingKeySet, pressCertPublicKey: Uint8Array, now: number): Uint8Array {
  if (!verifySealingKeys(set, pressCertPublicKey)) throw new FormatError('SEALING_KEYS_INVALID', 'the sealing key set is not signed by the press certificate key');
  checkSealingKeySet(set);
  const k = selectSealingKey(set, now, false);
  if (!k) throw new FormatError('SEALING_KEY_UNAVAILABLE');
  return unb64u(k.key);
}
