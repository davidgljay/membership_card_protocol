// SPDX-License-Identifier: Apache-2.0
// Step 5.4: open offers with private counters (design rev 7, part 2). The public registry holds one `kind: "offer"` entry per offer and nothing
// per claim. The press keeps the counter, the limits and the fetch check privately; a claim writes the card entry and moves the counter in ONE
// storage transaction (2.7). The press never stores the link key k, nor a card's content key K.
import {
  CTX, H, OFFER_CTX, buildOfferEntry, canonBytes, cardIdHex, checkCardAgainstOffer, checkIssuerEnvelope, checkOfferChain, checkOfferCore, checkOfferLimits, checkOfferTimes,
  claimDigest, detailsHash, entryDigest, fetchCheck, fetchToken, hex, mayIssue, offerId, offerObj, offerPackageHash, openOfferPackage, parseOfferHeader, permissionsOf,
  resolveOfferLimits, schema, signObject, signReceipt, unb64u, unhex, verifyClaim, verifyDidLog, verifyObject, verifyOfferCore, verifyOfferUpdate,
  type ClaimReceipt, type ClaimRequest, type OfferCore, type OfferEntry, type OfferUpdateOrder, type ProofPart,
} from '../../press-core/src/index.js';
import type { PressService } from './press.js';
import { Refuse, attestation, certify, currentKeyFor, currentSigKey, keyAt, kemKeyOfState, lastState, loadState, notice, sigKeyOfState, type Ctx } from './core.js';
import type { Certificate, Env, Head, HeadAttestation, RegistryEntry, Res, UpdateRequest } from './types.js';
import { DAY, HOUR, MIN, decEnv, iso, pad10, secs } from './util.js';

export interface OfferHook { check(c: Ctx, i: { proof: ProofPart; e: RegistryEntry; issuerCard: string; updaterCard: string; card: string }): Promise<void> }
export interface OfferPriv {
  issuer: string; issuer_scid: string; policy: { scid: string; version: number }; offer_id: string; id_hex: string;
  max: number | null; claims: number; expires_at: string | null; rate_per_min: number; epoch: number; fetch_check: string;
  state: 'open' | 'revoked'; frozen: null | 'restore' | 'compromised_rotation'; revoked_at: number | null; bucket: { tokens: number; at: number };
}
type StoredEntry = { entry: OfferEntry; cert: Certificate };
export interface OfferPackageWire { header: string; ciphertext: string; envelopes: Env[] }
export interface OfferPublishRequest {
  v: 1; kind: 'offer-publish'; net: string; entry: OfferEntry; package: OfferPackageWire; sealed_key: Env; issuer: { scid: string; key_ref: string }; expires_at: string; signature: string;
}
export const signOfferPublish = (r: Omit<OfferPublishRequest, 'signature'>, sk: Uint8Array): OfferPublishRequest => ({ ...r, signature: Buffer.from(signObject(PUBLISH_CTX, r, sk, true)).toString('base64url') });
export const PUBLISH_CTX = 'mcp/offer/v1/publish';
export const DELETE_CTX = 'mcp/offer/v1/delete';
export interface OfferUpdateRequest { order: OfferUpdateOrder; signer: string; package?: OfferPackageWire; sealed_key?: Env; /** role policy_holder: the ancestor entries that open the policy (PCF 10.1) */ policy_chain?: { scid: string; version: number; blob: string; key: string }[] }
export interface OfferDeleteRequest { v: 1; kind: 'offer-package-delete'; net: string; obj: string; versions: number[]; issuer: string; key_ref: string; ordered_at: string; signature: string }
export const signOfferDelete = (r: Omit<OfferDeleteRequest, 'signature'>, sk: Uint8Array): OfferDeleteRequest => ({ ...r, signature: Buffer.from(signObject(DELETE_CTX, r, sk, true)).toString('base64url') });
export interface ClaimResult { certificate: Certificate; attestation: HeadAttestation; receipt: ClaimReceipt; revalidated?: boolean }

export const BURST = 200;
const pkgOf = (p: OfferPackageWire) => ({ headerBytes: unb64u(p.header), ciphertext: unb64u(p.ciphertext), envelopes: p.envelopes.map(decEnv) });
async function offerHead(c: Ctx, obj: string) { return c.tx.get<Head>(`of/${obj}/head`); }

/** A revoked card, or a frozen one (revocation pending), anywhere in the issuer chain refuses an open offer (rows 58, 256). */
async function chainOk(svc: PressService, c: Ctx, cards: string[]) {
  for (const x of new Set(cards)) {
    const st = await loadState(c, x);
    if (st.revoked) c.fail('CARD_REVOKED');
    if (st.freeze) c.fail('REVOCATION_PENDING');
  }
  void svc;
}

export async function publishOffer(svc: PressService, req: OfferPublishRequest): Promise<Res<{ certificate: Certificate; attestation: HeadAttestation }>> {
  return svc.exec('publish_offer', async (c) => {
    const cfg = svc.cfg;
    if (req.kind !== 'offer-publish' || req.net !== cfg.net) c.fail('BAD_REQUEST');
    const issuerCard = cardIdHex(req.issuer.scid);
    const ilog = await svc.logOf(c, issuerCard);
    const ikey = currentKeyFor(ilog, req.issuer.key_ref);
    const { signature, ...body } = req;
    let sigOk = false; try { sigOk = !!ikey && verifyObject(PUBLISH_CTX, body, unb64u(signature), ikey); } catch { sigOk = false; }
    if (!sigOk) c.fail('OFFER_REQUEST_INVALID');
    c.authed = true;
    const exp = Date.parse(req.expires_at);
    if (!Number.isFinite(exp) || c.now > exp || exp - c.now > 10 * MIN + 2 * MIN) c.failTime('ORDER_EXPIRED');
    const e = req.entry, obj = e.obj, pk = pkgOf(req.package);
    checkOfferChain(null, e);
    if (e.net !== cfg.net) c.fail('WRONG_NET');
    if ((await offerHead(c, obj))) c.fail('OFFER_EXISTS');
    // the package: opened with k, which is sealed to this press for this one request and never stored
    const hdr = parseOfferHeader(pk.headerBytes);
    const k = svc.openSealed(req.sealed_key, obj, e.version, hdr.nonce, c);
    if (!k) c.fail('SEALED_KEY_INVALID');
    if (hex(offerPackageHash(pk.headerBytes, pk.ciphertext)) !== e.blob) c.fail('OFFER_BLOB_MISMATCH');
    let body2;
    try { body2 = openOfferPackage(k!, cfg.net, obj, e.version, pk); } catch (er) { return c.fail('OFFER_PACKAGE_INVALID', (er as Error).message); }
    const core = body2.core;
    try { checkOfferCore(core); } catch { c.fail('OFFER_MALFORMED'); }
    if (core.net !== cfg.net) c.fail('WRONG_NET');
    if (core.issuer.scid !== req.issuer.scid) c.fail('OFFER_ISSUER_MISMATCH');
    const id = offerId(core);
    if (offerObj(id) !== obj) c.fail('OFFER_ID_MISMATCH');
    if (detailsHash(body2.details) !== core.details_hash) c.fail('OFFER_DETAILS_MISMATCH');
    const ik = ilog ? keyAt(ilog, core.issuer.key_ref) : null;
    if (!ik || !verifyOfferCore(core, ik)) c.fail('OFFER_SIGNATURE_INVALID');
    // P5: the issuer's own deterministic envelope
    const ist = verifyDidLog(ilog!).entries.at(-1)!;
    try { checkIssuerEnvelope(pk, k!, cfg.net, obj, e.version, kemKeyOfState(ist.state)); } catch { c.fail('OFFER_ISSUER_ENVELOPE'); }
    // policy: open offers allowed, limits, may the issuer issue under it
    const pol = await svc.policyOf(c, core.policy, body2.bundle.policy_chain.map((a) => ({ ...a, card: cardIdHex(a.scid) })));
    if (pol.offers?.allow_open_offers !== true) c.fail('OFFERS_NOT_ALLOWED');
    if (!mayIssue(pol.policy, issuerCard)) c.fail('NOT_AN_ISSUER');
    const lim = resolveOfferLimits(pol.offers?.open_offer_limits);
    try { checkOfferLimits(core, lim, c.now); checkOfferTimes(core, c.now); } catch (er) { c.fail((er as { code?: string }).code ?? 'OFFER_LIMIT_EXCEEDED'); }
    await chainOk(svc, c, [issuerCard, ...body2.bundle.issuer_chain.map((a) => cardIdHex(a.scid)), ...body2.bundle.policy_chain.map((a) => cardIdHex(a.scid))]);
    // rates: publications per hour, active offers per issuer
    const active = (await c.tx.list<number>(`oi/${issuerCard}/`)).length;
    if (active >= Math.min(lim.max_active_offers_per_issuer, c.limits().open_offers_per_issuer)) c.fail('OFFER_LIMIT_EXCEEDED');
    const hour = Math.floor(c.now / HOUR);
    if ((await c.bump(`lim/offerpub/${issuerCard}/${hour}`, HOUR)) > 30) c.fail('OFFER_RATE_LIMIT', `retry_after=${Math.ceil(((hour + 1) * HOUR - c.now) / 1000)}`);
    const time = await svc.timeFor(c, false);
    const cert = await certify(c, 'offer', e, 0, time);
    await c.tx.put(`of/${obj}/e/${pad10(0)}`, { entry: e, cert });
    await c.tx.put(`of/${obj}/head`, { version: 0, entry_digest: hex(entryDigest(e)), blob: e.blob, time: cert.time, updater: issuerCard } satisfies Head);
    await c.tx.put(`of/${obj}/pkg/${pad10(0)}`, req.package);
    const priv: OfferPriv = {
      issuer: issuerCard, issuer_scid: req.issuer.scid, policy: core.policy, offer_id: id, id_hex: id, max: core.max_acceptances, claims: 0, expires_at: core.expires_at,
      rate_per_min: core.claim_rate_per_minute ?? lim.claim_rate_cap_per_minute, epoch: 0, fetch_check: fetchCheck(fetchToken(k!, obj, cfg.pressId)),
      state: 'open', frozen: null, revoked_at: null, bucket: { tokens: BURST, at: c.now },
    };
    await c.tx.put(`of/${obj}/priv`, priv);
    await c.tx.put(`oi/${issuerCard}/${obj}`, 1);
    const st = await loadState(c, issuerCard);
    await notice(c, issuerCard, st, 'offer_published', { obj }, 'issuance');
    await c.tx.put(`c/${issuerCard}/st`, st);
    return { certificate: cert, attestation: await attestation(c, e, c.now) };
  });
}

/** rotate, revoke or confirm (2.6). Rotate replaces the package and k and raises the epoch; the counter carries over. */
export async function updateOffer(svc: PressService, req: OfferUpdateRequest): Promise<Res<{ certificate: Certificate; attestation: HeadAttestation }>> {
  return svc.exec('update_offer', async (c) => {
    const cfg = svc.cfg, o = req.order;
    if (!o || typeof o !== 'object' || !req.signer || o.kind !== 'offer-update' || o.net !== cfg.net) c.fail('BAD_REQUEST');
    const priv = await c.tx.get<OfferPriv>(`of/${o.obj}/priv`);
    if (!priv) c.fail('OFFER_UNKNOWN');
    const signerLog = await svc.logOf(c, req.signer);
    const key = currentKeyFor(signerLog, o.key_ref);
    if (!key || !verifyOfferUpdate(o, key)) c.fail('OFFER_REQUEST_INVALID');
    if (o.role === 'issuer' ? req.signer !== priv!.issuer : false) c.fail('OFFER_REQUEST_INVALID');
    if (o.role === 'policy_holder') {
      const pol = await svc.policyOf(c, priv!.policy, (req.policy_chain ?? []).map((a) => ({ ...a, card: cardIdHex(a.scid) })));
      if (!permissionsOf(pol.policy, req.signer, true).revoke) c.fail('OFFER_REQUEST_INVALID');
    }
    c.authed = true;
    // C3 (code review 2): a revoked signer may still end its own offer (that reduces trust) but cannot confirm or rotate one, or act for the policy
    if (!(o.role === 'issuer' && o.action === 'revoke') && (await loadState(c, req.signer)).revoked) c.fail('REQUESTER_REVOKED');
    const at = Date.parse(o.ordered_at);
    if (!Number.isFinite(at) || at > c.now + 2 * MIN || at < c.now - 10 * MIN) c.failTime('ORDER_EXPIRED');
    const head = (await offerHead(c, o.obj))!;
    const cur = (await c.tx.get<StoredEntry>(`of/${o.obj}/e/${pad10(head.version)}`))!;
    if (cur.entry.state === 'revoked') c.fail('OFFER_REVOKED');
    if (o.version !== head.version + 1 || o.prev !== head.entry_digest) c.fail('VERSION_CONFLICT');
    const trustReducing = o.action === 'revoke';
    const time = await svc.timeFor(c, trustReducing);
    if (o.action === 'rotate') {
      if (!req.package || !req.sealed_key || o.blob === null) c.fail('OFFER_PACKAGE_REQUIRED');
      const pk = pkgOf(req.package!);
      const k = svc.openSealed(req.sealed_key, o.obj, o.version, parseOfferHeader(pk.headerBytes).nonce, c);
      if (!k) c.fail('SEALED_KEY_INVALID');
      if (hex(offerPackageHash(pk.headerBytes, pk.ciphertext)) !== o.blob) c.fail('OFFER_BLOB_MISMATCH');
      let b;
      try { b = openOfferPackage(k!, cfg.net, o.obj, o.version, pk); } catch { return c.fail('OFFER_PACKAGE_INVALID'); }
      if (offerId(b.core) !== priv!.offer_id) c.fail('OFFER_ID_MISMATCH');   // the core is fixed: rotation replaces the link key and bundle only
      const ist = verifyDidLog((await svc.logOf(c, priv!.issuer))!).entries.at(-1)!;
      try { checkIssuerEnvelope(pk, k!, cfg.net, o.obj, o.version, kemKeyOfState(ist.state)); } catch { c.fail('OFFER_ISSUER_ENVELOPE'); }
      await chainOk(svc, c, [priv!.issuer, ...b.bundle.issuer_chain.map((a) => cardIdHex(a.scid))]);
      priv!.fetch_check = fetchCheck(fetchToken(k!, o.obj, cfg.pressId));
      await c.tx.put(`of/${o.obj}/pkg/${pad10(o.version)}`, req.package);
      priv!.epoch = o.epoch;
    }
    const next = buildOfferEntry(cfg.net, o.obj, o.version, o.epoch, o.action === 'rotate' ? o.blob! : cur.entry.blob, o.prev, o.action === 'revoke' ? 'revoked' : 'open');
    checkOfferChain(cur.entry, next, { action: o.action });
    if (o.action === 'revoke') { priv!.state = 'revoked'; priv!.revoked_at = secs(time) * 1000 >= 0 ? Date.parse(iso(time)) : null; await c.tx.delete(`oi/${priv!.issuer}/${o.obj}`); }
    if (o.action === 'confirm') priv!.frozen = null;
    const cert = await certify(c, 'offer', next, o.version, time);
    await c.tx.put(`of/${o.obj}/e/${pad10(o.version)}`, { entry: next, cert });
    await c.tx.put(`of/${o.obj}/head`, { version: o.version, entry_digest: hex(entryDigest(next)), blob: next.blob, time: cert.time, updater: req.signer } satisfies Head);
    await c.tx.put(`of/${o.obj}/priv`, priv);
    return { certificate: cert, attestation: await attestation(c, next, c.now) };
  });
}

/** The link holder's fetch: the token proves possession of k for this press and offer (2.3). Wrong or unknown: OFFER_LINK_STALE, no counter touched. */
export async function getOffer(svc: PressService, req: { obj: string; token: string }): Promise<Res<{ entry: OfferEntry; certificate: Certificate; package: OfferPackageWire; frozen: boolean }>> {
  return svc.exec('get_offer', async (c) => {
    const priv = /^[0-9a-f]{64}$/.test(req.obj) ? await c.tx.get<OfferPriv>(`of/${req.obj}/priv`) : undefined;
    if (!priv || !/^[0-9a-f]{64}$/.test(req.token) || fetchCheck(req.token) !== priv.fetch_check) c.failPublic('OFFER_LINK_STALE');
    c.authed = true;
    const head = (await offerHead(c, req.obj))!;
    const e = (await c.tx.get<StoredEntry>(`of/${req.obj}/e/${pad10(head.version)}`))!;
    // the package of the current epoch: the newest stored version that carries one
    const pkgs = await c.tx.list<OfferPackageWire>(`of/${req.obj}/pkg/`);
    if (pkgs.length === 0) c.fail('OFFER_REVOKED');
    return { entry: e.entry, certificate: e.cert, package: pkgs.at(-1)![1], frozen: priv!.frozen !== null };
  });
}
/** The issuer collects the header of its own offer (holds the DID, not k): row 56. Challenge is the same form as a card header request. */
export async function getOfferHeader(svc: PressService, req: { obj: string; challenge: { challenge: unknown; signature: string } }) {
  return svc.exec('get_offer_header', async (c) => {
    const ch = req.challenge.challenge as { card: string; requester: string; press: string; time: string; net: string };
    const priv = await c.tx.get<OfferPriv>(`of/${req.obj}/priv`);
    const log = priv ? await svc.logOf(c, ch.requester) : undefined;
    let ok = !!priv && !!log && ch.card === req.obj && ch.requester === priv!.issuer && ch.press === svc.cfg.pressId && ch.net === svc.cfg.net && Math.abs(c.now - Date.parse(ch.time)) <= 60_000;
    if (ok) { try { ok = verifyObject(CTX.headerChallenge, ch, unb64u(req.challenge.signature), currentSigKey(log!)); } catch { ok = false; } }
    if (!ok) throw new Refuse('REFUSED');
    const p = (await c.tx.list<OfferPackageWire>(`of/${req.obj}/pkg/`)).at(-1)![1];
    return { version: (await offerHead(c, req.obj))!.version, header: p.header, envelopes: p.envelopes };
  });
}
export async function listOffers(svc: PressService, issuerCard: string): Promise<string[]> { return (await svc.store.list<number>(`oi/${issuerCard}/`)).map(([k]) => k.split('/')[2]!); }

/** Package deletion: only a revoked offer's packages, or a non-latest version of an offer (test 66). */
export async function deleteOfferPackages(svc: PressService, req: OfferDeleteRequest): Promise<Res<{ deleted: number[] }>> {
  return svc.exec('delete_offer_packages', async (c) => {
    const priv = await c.tx.get<OfferPriv>(`of/${req.obj}/priv`);
    const key = priv ? currentKeyFor(await svc.logOf(c, priv.issuer), req.key_ref) : null;
    const { signature, ...body } = req;
    let ok = !!key && req.issuer === priv!.issuer; if (ok) { try { ok = verifyObject(DELETE_CTX, body, unb64u(signature), key!); } catch { ok = false; } }
    if (!ok) c.fail('OFFER_REQUEST_INVALID');
    c.authed = true;
    const head = (await offerHead(c, req.obj))!;
    // the package of the newest package-carrying version is the live one
    const pkgs = (await c.tx.list<OfferPackageWire>(`of/${req.obj}/pkg/`)).map(([k]) => Number(k.split('/').pop()));
    const live = Math.max(...pkgs);
    for (const v of req.versions) if (v === live && priv!.state !== 'revoked') c.fail('OFFER_PACKAGE_LIVE');
    void head;
    for (const v of req.versions) await c.tx.delete(`of/${req.obj}/pkg/${pad10(v)}`);
    return { deleted: req.versions };
  });
}

/** The claim (2.7): checks, the private counter and the card entry in ONE transaction. */
export async function claimOffer(svc: PressService, req: ClaimRequest): Promise<Res<ClaimResult>> {
  // stateless pre-check outside any transaction (the Worker's job in production): shape and the new card's own signature. Junk stops here and touches no bucket.
  let card: UpdateRequest | null = null; let newKey: Uint8Array | null = null;
  try {
    card = req.card as UpdateRequest;
    const log = card.did_log; newKey = sigKeyOfState(lastState(log));
    if (!verifyClaim(req, newKey)) newKey = null;
  } catch { newKey = null; }
  const issuerBefore = req.offer && /^[0-9a-f]{64}$/.test(req.offer.obj) ? await svc.store.get<OfferPriv>(`of/${req.offer.obj}/priv`).then(async (p) => (p ? (await svc.store.get<Head>(`c/${p.issuer}/head`))?.entry_digest ?? null : null)) : null;
  await svc.cfg.afterPrecheck?.();
  return svc.exec('claim_offer', async (c) => {
    const cfg = svc.cfg, obj = req.offer?.obj;
    const priv = obj && /^[0-9a-f]{64}$/.test(obj) ? await c.tx.get<OfferPriv>(`of/${obj}/priv`) : undefined;
    if (!priv || !req.offer || fetchCheck(req.offer.fetch_token) !== priv.fetch_check) c.failPublic('OFFER_LINK_STALE');
    if (req.net !== cfg.net) c.fail('WRONG_NET');
    c.authed = true;
    if (!newKey || !card) c.fail('CLAIM_SIGNATURE_INVALID');
    const exp = Date.parse(req.expires_at);
    if (!Number.isFinite(exp) || c.now > exp || exp - c.now > 12 * MIN) c.failTime('ORDER_EXPIRED');
    // idempotence: the same signed claim gets the same answer without touching the counter (2.7, test 69)
    const dig = claimDigest(req);
    const prior = await c.tx.get<ClaimResult>(`claim/${obj}/${dig}`);
    if (prior) { const { until: _u, ...rest } = prior as unknown as ClaimResult & { until?: number }; void _u; return rest as unknown as ClaimResult; }
    if (req.offer.epoch !== priv!.epoch) c.fail('OFFER_EPOCH_STALE');
    if (priv!.state === 'revoked') c.fail('OFFER_REVOKED');
    if (priv!.frozen) c.fail('OFFER_FROZEN', priv!.frozen);
    if (priv!.expires_at !== null && c.now >= Date.parse(priv!.expires_at)) c.fail('OFFER_EXPIRED');
    // the kill switch (allow_open_offers) is read in the hook below, where the claimed card's ancestor list is open
    // token bucket of the offer (burst 200, refill rate per minute): signed claims count, junk never reached this line
    const b = priv!.bucket, refill = ((c.now - b.at) / MIN) * priv!.rate_per_min;
    const tokens = Math.min(BURST, b.tokens + refill);
    if (tokens < 1) { await c.tx.putSticky(`of/${obj}/priv`, { ...priv!, bucket: { tokens, at: c.now } }); c.fail('OFFER_RATE_LIMIT', `retry_after=${Math.ceil(((1 - tokens) / priv!.rate_per_min) * 60)}`); }
    priv!.bucket = { tokens: tokens - 1, at: c.now };
    // M6: a signed claim uses its token even when a later check refuses it (the bucket is saved before the checks, and survives the refusal)
    await c.tx.putSticky(`of/${obj}/priv`, priv);
    if (priv!.max !== null && priv!.claims >= priv!.max) c.fail('OFFER_FULL');
    const hook: OfferHook = {
      async check(cc, i) {
        const t = i.proof.issuance_block.terms;
        if (i.e.version !== 0 || i.proof.issuance_block.form !== 'offer' || t.offer_id !== priv!.offer_id) cc.fail('OFFER_CARD_MISMATCH');
        if (i.proof.issuer.scid !== priv!.issuer_scid || i.proof.policy.scid !== priv!.policy.scid || i.proof.policy.version !== priv!.policy.version) cc.fail('OFFER_CARD_MISMATCH');
        if (i.updaterCard !== i.card) cc.fail('OFFER_CARD_MISMATCH');
        const pol = await svc.policyOf(cc, priv!.policy, i.proof.ancestors);
        if (pol.offers?.allow_open_offers !== true) cc.fail('OFFERS_NOT_ALLOWED');
        await chainOk(svc, cc, [i.issuerCard, ...i.proof.ancestors.map((a) => a.card)]);
      },
    };
    const res = await svc.updateBody(c, card!, hook);
    // V-O3, V-O5: the card is judged by its version 0 certificate time
    try { checkCardAgainstOffer({ expires_at: priv!.expires_at } as OfferCore, Date.parse(res.certificate.time), priv!.revoked_at); } catch (er) { c.fail((er as { code?: string }).code ?? 'OFFER_EXPIRED'); }
    priv!.claims += 1;
    await c.tx.put(`of/${obj}/priv`, priv);
    const receipt = signReceipt({ net: cfg.net, offer_id: priv!.offer_id, card_obj: res.certificate.obj, claim_no: priv!.claims }, cfg.certKey.secretKey);
    const out: ClaimResult = { ...res, receipt };
    const issuerNow = (await c.tx.get<Head>(`c/${priv!.issuer}/head`))?.entry_digest ?? null;
    if (issuerBefore !== null && issuerNow !== issuerBefore) out.revalidated = true;
    await c.tx.put(`claim/${obj}/${dig}`, { ...out, until: exp + 10 * MIN });   // M5: kept only for retries of this signed claim
    return out;
  });
}

/** An issuer's compromised or recovery key rotation freezes its offers until it confirms them (2.6, row 157). Called inside the key-change transaction. */
export async function freezeOffersOf(c: Ctx, issuerCard: string, reason: 'compromised_rotation') {
  for (const [k] of await c.tx.list<number>(`oi/${issuerCard}/`)) {
    const obj = k.split('/')[2]!; const p = await c.tx.get<OfferPriv>(`of/${obj}/priv`);
    if (p && p.state === 'open') { p.frozen = reason; await c.tx.put(`of/${obj}/priv`, p); }
  }
}
/** A restored press does not know the true counts: counted offers are frozen until the issuer confirms (2.9, row 70). */
export async function freezeCountedOffers(c: Ctx) {
  for (const [k, p] of await c.tx.list<OfferPriv>('of/')) { if (!k.endsWith('/priv')) continue; if (p.state === 'open' && p.max !== null) { p.frozen = 'restore'; await c.tx.put(k, p); } }
}
void H; void canonBytes; void unhex; void DAY;
