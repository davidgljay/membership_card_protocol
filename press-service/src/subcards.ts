// SPDX-License-Identifier: Apache-2.0
// Step 5.4: sub-card registry entries (design rev 7, part 1). Hash-only entries, active or deregistered (permanent).
// Registration checks R1-R14, deregistration D1-D6, entry chain N1-N4. The registry holds no document and, since round 7 (owner request,
// Q-subcard-private), neither does the press: no key, holder card or app card is kept per sub-card. A deregistration order carries the signed
// document; the press compares its hash with the entry's and reads the parties from it (W107).
import {
  FormatError, H, canonBytes, cardIdHex, checkAppForDocument, checkAppListUpdate, checkAttestationLevel, checkDocumentFields, checkLimitations, checkPrimaryAllowed,
  checkRequestTimes, checkSubcardChain, docHash, checkSubcardScope, buildDeregEntry, buildSubcardEntry, deregOrderSchema, entryDigest, hex, registerRequestSchema,
  resolveApp, resolveSubcardLimits, schema, subObj, unb64u, unhex, verifyAppList, verifyDeregOrder, verifyDocumentSignatures, verifyRegisterRequest,
  type AppList, type SubCardDocument, type SubCardRegisterRequest, type DeregistrationOrder, type SubcardEntry,
} from '../../press-core/src/index.js';
import type { PressService } from './press.js';
import { attestation, certify, currentKeyFor, freshState, loadState, notice, type Ctx } from './core.js';
import { currentRecord } from './govstate.js';
import type { Certificate, Env, Head, HeadAttestation, Res } from './types.js';
import { DAY, iso, pad10 } from './util.js';

type StoredEntry = { entry: SubcardEntry; cert: Certificate };

export async function subHead(c: Ctx, obj: string): Promise<Head | undefined> { return c.tx.get<Head>(`sc/${obj}/head`); }
async function subEntry(c: Ctx, obj: string, v: number): Promise<StoredEntry | undefined> { return c.tx.get<StoredEntry>(`sc/${obj}/e/${pad10(v)}`); }

export async function registerSubcard(svc: PressService, req: SubCardRegisterRequest): Promise<Res<{ certificate: Certificate; attestation: HeadAttestation }>> {
  return svc.exec('register_subcard', async (c) => {
    const cfg = svc.cfg;
    schema.validate(registerRequestSchema, req);
    const d: SubCardDocument = req.document;
    if (req.net !== cfg.net) c.fail('WRONG_NET');
    const holderCard = cardIdHex(d.holder.scid), appCard = cardIdHex(d.app.scid);
    // authentication: the holder's current key signs the request and the sealed key must open the primary's proof part
    const hlog = await svc.logOf(c, holderCard);
    const hkey = currentKeyFor(hlog, d.holder.key_ref);
    if (!hkey || !verifyRegisterRequest(req, hkey)) c.fail('SUBCARD_REQUEST_INVALID');
    const head = await c.tx.get<Head>(`c/${holderCard}/head`);
    if (!head) c.fail('SUBCARD_PRIMARY_UNKNOWN');
    const sealed = req.sealed_keys.find((k) => k.press === cfg.pressId)?.sealed as Env | undefined;
    const K = await svc.sealedFor(c, holderCard, head!.version, sealed);
    const { proof } = await svc.openVersion(c, holderCard, head!.version, K);
    c.authed = true;
    // idempotence: the same signed request returns the same certificate (design 1.4 step 8)
    const rd = hex(H('mcp/subcard/v1/request-digest', canonBytes(req)));
    const done = await c.tx.get<{ obj: string }>(`sc/req/${rd}`);
    if (done) {
      // Round 7 (J3): the repeat answers only while the sub-card is still active; a deregistration is permanent and a replay never reads as "active" again
      const h = await subHead(c, done.obj);
      if (h && h.version > 0) c.fail('SUBCARD_TERMINAL');
      const e = (await subEntry(c, done.obj, 0))!; return { certificate: e.cert, attestation: await attestation(c, e.entry, c.now) }; }
    // R1, R2: shape, times, the primary version is the current one
    try { checkRequestTimes(req, c.now); } catch (e) { if (e instanceof FormatError) c.failTime(e.code); throw e; }   // J8: the refusal carries the press time (W103)
    checkDocumentFields(d, { net: cfg.net, now: c.now });
    if (req.primary.scid !== d.holder.scid || req.primary.version !== head!.version) c.fail('SUBCARD_PRIMARY_NOT_CURRENT');
    // R3: the primary is not revoked (a revoked primary registers nothing; it can still deregister)
    const st = await loadState(c, holderCard);
    if (st.revoked) c.fail('SUBCARD_PRIMARY_REVOKED');
    // R5: the epoch equals the primary's current subcard_epoch
    if (d.holder.epoch !== proof.subcard_epoch) c.fail('SUBCARD_EPOCH_MISMATCH');
    // R6: the signatures: sub-card key, app card key, holder key
    const alog = await svc.logOf(c, appCard);
    const akey = currentKeyFor(alog, d.app.key_ref);
    if (!akey) c.fail('APP_CARD_UNKNOWN');
    const subPk = unb64u(d.sub.pubkey);
    const sig = verifyDocumentSignatures(d, { sub: subPk, app: akey!, holder: hkey! });
    if (sig) c.fail(sig);
    // R7, R8: policy scope
    const pol = await svc.policyOf(c, proof.policy, proof.ancestors);
    if (pol.dns_admin) checkPrimaryAllowed({ dns_admin: true });
    checkSubcardScope(d, pol.subcard ?? {}, c.now);
    // R9, R10: the app keyring of the governance record
    const list = await c.tx.get<AppList>('gov/applist');
    checkAppForDocument(d, list ? resolveApp(list, d.app.scid) : undefined);
    // R11: attestation level
    checkAttestationLevel(d, pol.subcard ?? {}, (x) => cfg.attestVerify?.(x) ?? false);
    // R13: limitation regexes
    checkLimitations(d);
    // R12: counts and rates
    const lim = c.limits(), pl = resolveSubcardLimits(pol.subcard);
    const active = (await c.tx.get<number>(`scc/${holderCard}`)) ?? 0;
    if (active >= Math.min(pl.max_active_subcards, lim.active_subcards_per_primary)) c.fail('SUBCARD_LIMIT');
    if ((await c.bump(`lim/subreg/${holderCard}/${Math.floor(c.now / DAY)}`, DAY)) > lim.registrations_per_primary_per_day) c.fail('SUBCARD_RATE_LIMIT');
    // R14, N1: the entry
    const obj = subObj(d.holder.scid, subPk);
    const prior = await subHead(c, obj);
    if (prior) c.fail('SUBCARD_TERMINAL');
    const entry = buildSubcardEntry(cfg.net, obj, d);
    checkSubcardChain(null, entry);
    const time = await svc.timeFor(c, false);
    const cert = await certify(c, 'subcard', entry, 0, time);
    await c.tx.put(`sc/${obj}/e/${pad10(0)}`, { entry, cert });
    await c.tx.put(`sc/${obj}/head`, { version: 0, entry_digest: hex(entryDigest(entry)), blob: entry.doc, time: cert.time, updater: 'register' } satisfies Head);   // W107: no holder card, no private row
    await c.tx.put(`scc/${holderCard}`, active + 1);
    await c.tx.put(`sc/req/${rd}`, { obj });
    await notice(c, holderCard, st, 'subcard_registered', {}, 'security', true);   // J5 (W113, provisional): no object name, no purpose; the holder's wallet counts its own orders
    await c.tx.put(`c/${holderCard}/st`, st);
    return { certificate: cert, attestation: await attestation(c, entry, c.now) };
  });
}

export async function deregisterSubcard(svc: PressService, order: DeregistrationOrder): Promise<Res<{ certificate: Certificate; attestation: HeadAttestation }>> {
  return svc.exec('deregister_subcard', async (c) => {
    schema.validate(deregOrderSchema, order);
    if (order.net !== svc.cfg.net) c.fail('WRONG_NET');
    // D0 (W107): the order carries the document; its hash must equal the order's `doc` and the registry entry's, and the object id must follow from it
    const head0 = await subHead(c, order.obj);
    if (!head0) c.fail('SUBCARD_UNKNOWN');
    const cur0 = (await subEntry(c, order.obj, head0!.version))!;
    const d = order.document;
    if (order.doc !== cur0.entry.doc || docHash(d) !== cur0.entry.doc || subObj(d.holder.scid, unb64u(d.sub.pubkey)) !== order.obj) c.fail('SUBCARD_DOC_MISMATCH');
    const holderCard = cardIdHex(d.holder.scid), appCard = cardIdHex(d.app.scid);
    // D1: the signer's key for the role, from the document; a device sub-card has no app party (holder or its own key only)
    let pk: Uint8Array | null = null;
    if (order.role === 'subcard') pk = unb64u(d.sub.pubkey);
    else if (order.role === 'holder') pk = order.key_ref ? currentKeyFor(await svc.logOf(c, holderCard), order.key_ref) : null;
    else pk = order.key_ref && d.purpose !== 'device' ? currentKeyFor(await svc.logOf(c, appCard), order.key_ref) : null;
    if (!pk || !verifyDeregOrder(order, pk)) c.fail('SUBCARD_REQUEST_INVALID');
    c.authed = true;
    const head = (await subHead(c, order.obj))!;
    const cur = (await subEntry(c, order.obj, head.version))!;
    // idempotence: the same order again returns its certificate
    const od = hex(H('mcp/subcard/v1/dereg-digest', canonBytes(order)));
    if (cur.entry.state === 'deregistered') {
      if ((await c.tx.get<string>(`sc/${order.obj}/dd`)) === od) return { certificate: cur.cert, attestation: await attestation(c, cur.entry, c.now) };
      c.fail('SUBCARD_TERMINAL');
    }
    // D2, D3: the order names this document and version; its time is plausible
    if (order.doc !== cur.entry.doc) c.fail('SUBCARD_DOC_MISMATCH');
    if (order.version !== cur.entry.version) c.fail('SUBCARD_ENTRY_INVALID');
    const at = Date.parse(order.ordered_at);
    if (!Number.isFinite(at) || at > c.now + 120_000 || at < c.now - 10 * 60_000) c.failTime('SUBCARD_STALE_REQUEST');
    // N3: the next entry; trust reducing, so the clock rules are the lenient ones (never refused for skew)
    const next = buildDeregEntry(cur.entry, order);
    checkSubcardChain(cur.entry, next);
    const time = await svc.timeFor(c, true);
    const cert = await certify(c, 'subcard', next, 1, time);
    await c.tx.put(`sc/${order.obj}/e/${pad10(1)}`, { entry: next, cert });
    await c.tx.put(`sc/${order.obj}/head`, { version: 1, entry_digest: hex(entryDigest(next)), blob: next.doc, time: cert.time, updater: order.role } satisfies Head);
    await c.tx.put(`sc/${order.obj}/dd`, od);
    const st = (await c.tx.get<ReturnType<typeof freshState>>(`c/${holderCard}/st`)) ?? freshState();
    // E1 (W114): only a document of the primary's current epoch counts as active; an older one was dropped from the count when the epoch rose
    if (d.holder.epoch === (st.epoch ?? 0)) await c.tx.put(`scc/${holderCard}`, Math.max(0, ((await c.tx.get<number>(`scc/${holderCard}`)) ?? 1) - 1));
    await notice(c, holderCard, st, order.role === 'app' ? 'subcard_deregistered_by_app' : 'subcard_deregistered', { role: order.role, reason: order.reason }, 'security', true);   // J5: no object name
    await c.tx.put(`c/${holderCard}/st`, st);
    return { certificate: cert, attestation: await attestation(c, next, c.now) };
  });
}

/** Adopt an app list signed by the record's limited app-list key (design 1.13): chain, expiry and key rules. */
export async function adoptAppList(svc: PressService, list: AppList): Promise<Res<{ list_version: number }>> {
  return svc.exec('adopt_app_list', async (c) => {
    c.authed = true;
    const rec = await currentRecord(c);
    if (!rec) c.fail('NOT_GOVERNED');
    const prev = (await c.tx.get<AppList>('gov/applist')) ?? null;
    verifyAppList(list, { now: c.now, rec: rec!, prev });
    checkAppListUpdate(prev, list);
    await c.tx.put('gov/applist', list);
    return { list_version: list.list_version };
  });
}

export const subcardReads = (svc: PressService) => ({
  async getObjHead(obj: string) { const pre = (await svc.store.get<Head>(`sc/${obj}/head`)) ? 'sc' : 'of'; const h = await svc.store.get<Head>(`${pre}/${obj}/head`); const e = h ? await svc.store.get<StoredEntry>(`${pre}/${obj}/e/${pad10(h.version)}`) : undefined; return e ? { entry: e.entry, certificate: e.cert } : null; },
  async getObjEntries(obj: string) { const pre = (await svc.store.get<Head>(`sc/${obj}/head`)) ? 'sc' : 'of';
    return (await svc.store.list<StoredEntry>(`${pre}/${obj}/e/`)).map(([, v]) => ({ entry: v.entry, certificate: v.cert })); },
});
void FormatError; void unhex;
