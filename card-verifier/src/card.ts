// SPDX-License-Identifier: Apache-2.0
// Checking a card (PCF 2.3, 7.1, 10.1, 10.2; process_specs/card_validation.md 0.6 Stages 3 to 5). Structured results only.
import {
  FormatError, RESULTS, recoveryKeyMatches, verifyDidLog, offerObj, cardId, b64u, cardIdHex, checkContent, decodeEnvelope, findPolicyAncestor, hex, mayIssue, usesAllUnderPolicy, POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA, parsePolicyDocument, policyFromContent, randomBytes,
  signFetchProof, unb64u, unhex, verifyProofPart, openBlob, proofPartSchema, schema, pickResult,
  type ContentPart, type PolicyDocument, type ProofPart, type Result,
} from '../../press-core/src/index.js';
import type { BlobReader, CardEntry, DidAuth, Certificate, ContentKeySource, EntryRecord, HeadAttestation, HeadRecord, PendingAnswer, PressClient, RegistryReader, StatusResult, WireBlob } from './interfaces.js';
import { MemoryNonces, MemorySeen } from './memory.js';
import { keyHashOf, openSealedKey, statementHashOf, verifyPresentationSignature } from './presentation.js';
import { checkAttestation, checkCertificate, checkDidLog, checkPending, committers, currentKey, govState, keyAt, keyValidAt, type CardLog } from './trust.js';
import { checkFieldDefinitions } from './policy.js';
import { verifySubcard, type SubcardInput } from './subcard.js';
import { verifyLink, type LinkOptions, type LinkResult } from './link.js';
import type { Check, CardResult, ChainNode, NonceStore, PresentationResult, SeenStore, StatementInput, SubcardResult, VerifierConfig } from './types.js';

export interface Deps { registry: RegistryReader; blobs: BlobReader; keys: ContentKeySource; press?: PressClient }
export interface VerifyOptions {
  /** the version a holder offered; anything but the head is `not_latest` (PCF 7.1) */
  offeredVersion?: number;
  /** the key to use instead of asking the key source (a sealed key just opened from a presentation) */
  key?: Uint8Array;
  maxHeadAgeMs?: number;
  /** when the statement was made, to fill `was_valid_at` from the revocation dates (card_validation Stage 4) */
  statementTime?: number;
  /** a stapled certificate or attestation: never accepted in alpha, so it is ignored and the live head lookup decides (tests 37, 205) */
  staple?: unknown;
  /** keys sent with a presentation (the primary's and the current keys of cards above it, PCF 2.2, 10.2); they win over the key source */
  extraKeys?: Map<string, Uint8Array>;
  /** internal: receives what the check opened, for the sub-card and presentation checks */
  sink?: { main?: Loaded; policy?: PolicyDocument | null; head?: HeadRecord; nodes?: Node[] };
}

export const iso = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
const ZERO = '00'.repeat(32);

interface Loaded {
  card: string; entry: CardEntry; cert: Certificate; proof: ProofPart; content: ContentPart | null; contentKind: 'ok' | 'deleted' | 'content_missing';
  log: CardLog; version: number; K: Uint8Array;
}
type Fail = { fail: Result; reason: string; refused?: boolean; detail?: string };
const isFail = (x: Loaded | Fail): x is Fail => 'fail' in x;
const UNREADABLE_CODES = new Set(['KEY_COMMITMENT_MISMATCH', 'AEAD_FAILED']);

class EntriesInvalid extends Error { constructor(readonly card: string) { super('REGISTRY_ENTRY_INVALID'); } }
class Run {
  /** card id -> DID identifier, learned from the ancestor list and the issuer reference: what a DID log is asked for with (M1) */
  scids = new Map<string, string>();
  learning = new Set<string>();
  heads = new Map<string, StatusResult | null>(); logs = new Map<string, CardLog | { code: string }>(); entries = new Map<string, EntryRecord[]>();
}
interface Node {
  card: string; scid: string; fetchKey: Uint8Array; relied: Loaded; head: Loaded; status: StatusResult; role: ChainNode['role']; listed: { version: number; key: Uint8Array };
}

export class CardVerifier {
  readonly seen: SeenStore; readonly nonces: NonceStore;
  constructor(readonly deps: Deps, readonly cfg: VerifierConfig) { this.seen = cfg.memory ?? new MemorySeen(); this.nonces = cfg.nonces ?? new MemoryNonces(); }

  // ---- low-level reads ------------------------------------------------------------------------------------------------------
  private proofFor(card: string, purpose: 'blob' | 'status', K: Uint8Array) {
    const r = signFetchProof({ net: this.cfg.net, press: this.cfg.pressId, card, purpose, time: iso(this.cfg.now()), nonce: purpose === 'blob' ? b64u(randomBytes(16)) : null }, K, false);
    return { proof: r.proof, signature: r.signature };
  }
  /** One combined head request for the cards in `items`. A card without a key is asked without a proof (public head only). */
  async lookup(run: Run, items: { card: string; K: Uint8Array | null }[]): Promise<void> {
    const r = await this.deps.registry.status({ cards: items.map((i) => ({ card: i.card, ...(i.K ? { proof: this.proofFor(i.card, 'status', i.K) } : {}) })) });
    if (!r.ok) throw new Error('STATUS_' + r.code);
    for (const x of r.results) run.heads.set(x.card, x);
  }
  private async headOf(run: Run, card: string): Promise<StatusResult | null> {
    if (!run.heads.has(card)) await this.lookup(run, [{ card, K: null }]);
    return run.heads.get(card) ?? null;
  }
  private async entriesCached(run: Run, card: string): Promise<EntryRecord[]> {
    let e = run.entries.get(card);
    if (!e) {
      e = await this.deps.registry.entries(card, 0);
      // M10: every entry carries a certificate that fits it, names this card, and the versions run 0, 1, 2 ... (dates are read from these)
      e.forEach((r, i) => { if (r.entry.obj !== card || r.entry.version !== i || checkCertificate(r.certificate, this.cfg, r.entry)) throw new EntriesInvalid(card); });
      run.entries.set(card, e);
    }
    return e;
  }
  /** A DID log checked against the card's registry head (used for the issuer and updater cards). */
  private async logOf(run: Run, card: string): Promise<CardLog | { code: string }> {
    const hit = run.logs.get(card); if (hit) return hit;
    const st = await this.headOf(run, card);
    let out: CardLog | { code: string };
    if (!st?.head) out = { code: 'CARD_NOT_FOUND' };
    else {
      const scid = run.scids.get(card); const K = scid ? null : await this.deps.keys.keyFor(card);
      const auth: DidAuth | undefined = scid ? { scid } : K ? { proof: this.proofFor(card, 'status', K) } : undefined;
      const c = checkDidLog(st.head.entry, await this.deps.blobs.getDidLog(card, auth), this.cfg);
      out = c.ok ? c.value : { code: c.code };
    }
    run.logs.set(card, out); return out;
  }

  /** Record `{card, scid}` of every party the card's policy lists. Best effort: a policy that cannot be read adds nothing, and the log request then fails closed. */
  private async learnPartyScids(run: Run, pre: ProofPart): Promise<void> {
    const a = findPolicyAncestor(pre.ancestors, pre.policy);
    if (!a || run.learning.has(a.card)) return;
    run.learning.add(a.card);
    try {
      const listed = unb64u(a.key), fetchKey = (await this.deps.keys.keyFor(a.card)) ?? listed;
      const q = await this.loadVersion(run, a.card, a.version, fetchKey, listed, a.blob);
      if (isFail(q) || !q.content) return;
      const p = policyFromContent(q.content).parties;
      const lists = [Array.isArray(p.revokers) ? p.revokers : [], p.updaters ?? []];
      for (const l of lists) for (const r of l) if (r.card === cardIdHex(r.scid) && !run.scids.has(r.card)) run.scids.set(r.card, r.scid);
    } catch { /* fail closed */ } finally { run.learning.delete(a.card); }
  }

  /**
   * Fetch one version against a fetch proof made with `fetchKey`, check the certificate, hash, DID log and signatures, open with `openKey`
   * (the key of that version) and read the content part. `expectBlob` is the hash the ancestor list names.
   */
  private async loadVersion(run: Run, card: string, version: number | undefined, fetchKey: Uint8Array, openKey: Uint8Array, expectBlob?: string): Promise<Loaded | Fail> {
    const res = await this.deps.blobs.getBlob({ card, ...(version !== undefined ? { version } : {}), proof: this.proofFor(card, 'blob', fetchKey) });
    if (!res.ok) return { fail: 'unreadable', reason: 'ACCESS_REFUSED', refused: true, detail: res.code };
    const entry = res.entry;
    if (entry.obj !== card || (version !== undefined && entry.version !== version)) return { fail: 'invalid', reason: 'ENTRY_MISMATCH' };
    const cc = checkCertificate(res.certificate, this.cfg, entry);
    if (cc) return { fail: 'invalid', reason: 'CERT_INVALID', detail: cc };
    if (expectBlob !== undefined && entry.blob !== expectBlob) return { fail: 'invalid', reason: 'ANCESTOR_MISMATCH', detail: 'blob hash' };
    const dl = checkDidLog(entry, res.did_log, this.cfg);
    if (!dl.ok) return { fail: 'invalid', reason: dl.code };
    run.logs.set(card, dl.value);
    // first pass: open to learn which other cards' keys are needed (the updater, the issuer), then verify with them
    const pb = res.proof_blob;
    const blob = { headerBytes: unb64u(pb.header), ciphertext: unb64u(pb.ciphertext), envelopes: (pb.envelopes ?? []).map(decodeEnvelope) };
    const cardBytes = unhex(card, 32);
    let pre: ProofPart;
    try { pre = schema.parseObject<ProofPart>(proofPartSchema, openBlob(openKey, { net: this.cfg.net, card: cardBytes, version: entry.version }, blob)); }
    catch (e) {
      const code = e instanceof FormatError ? e.code : 'DECRYPT_FAILED';
      return UNREADABLE_CODES.has(code) || code === 'DECRYPT_FAILED' ? { fail: 'unreadable', reason: 'CANNOT_OPEN', detail: code } : { fail: 'invalid', reason: code };
    }
    const issuerCard = cardIdHex(pre.issuer.scid);
    run.scids.set(issuerCard, pre.issuer.scid); for (const a of pre.ancestors) run.scids.set(a.card, a.scid);
    // N1: a revoker or updater the policy names is in neither list above; its DID comes from the policy's party lists (read through the ancestor entry the card names)
    if (!run.scids.has(pre.updater_ref.card) && pre.updater_ref.card !== card) await this.learnPartyScids(run, pre);
    const need = new Set([pre.updater_ref.card, issuerCard]);
    for (const c of need) if (c !== card) { const l = await this.logOf(run, c); if ('code' in l) return { fail: 'invalid', reason: l.code, detail: c }; }
    const logs = (c: string) => (c === card ? dl.value.log : (run.logs.get(c) as CardLog | undefined)?.log);
    // the issuer key must have been valid when version 0 was certified (R4-M13)
    const iKeyRef = pre.issuance_block.form === 'direct' ? pre.issuance_block.issuer_signature.key_ref : (pre.issuance_block.offer_core as { issuer?: { key_ref?: string } }).issuer?.key_ref ?? '';
    const issuerEntries = await this.entriesCached(run, issuerCard);
    let t0: number | null = null;
    if (pre.issuance_block.form === 'direct') t0 = Date.parse((await this.entriesCached(run, card))[0]?.certificate.time ?? '');
    else { const oe = await this.deps.registry.entries(offerObj(pre.issuance_block.terms.offer_id ?? ''), 0); t0 = oe[0] ? Date.parse(oe[0].certificate.time) : null; }   // the offer's registry object id is `offerObj(offer_id)`
    const issuerLog = logs(issuerCard);
    const issuerValid = !!issuerLog && t0 !== null && !Number.isNaN(t0) && keyValidAt(issuerLog, iKeyRef, issuerEntries, t0);
    let proof: ProofPart;
    try {
      proof = verifyProofPart({
        K: openKey, net: this.cfg.net, card: cardBytes, version: entry.version, proofBlob: blob, expectedBlobHash: unhex(entry.blob, 32),
        keys: (c, ref, sg) => {
          const l = logs(c); if (!l) return null;
          if (sg?.signer === 'recovery') {
            // C2: the recovery key counts only if it is the one the DID log entry `ref` commits to (position 0), never one the proof names
            if (!sg.recovery_public_key) return null;
            try {
              const pk = unb64u(sg.recovery_public_key);
              const info = verifyDidLog(l).entries.find((x) => x.versionId === ref);
              return info && recoveryKeyMatches(pk, info) ? pk : null;
            } catch { return null; }
          }
          return keyAt(l, ref);
        },
        issuerKeyValidAtV0: () => issuerValid,
      });
    } catch (e) { return { fail: 'invalid', reason: e instanceof FormatError ? e.code : 'PROOF_INVALID' }; }
    if (proof.prev !== entry.prev) return { fail: 'invalid', reason: 'INNER_PREV_MISMATCH' };
    // content part (PCF 2.3 step 5: a missing latest content part is a failure)
    const cb = res.content_blob as WireBlob | null;
    let content: ContentPart | null = null; let contentKind: Loaded['contentKind'] = 'ok';
    try {
      const cr = checkContent(openKey, proof, { net: this.cfg.net, card: cardBytes, version: entry.version }, cb ? { headerBytes: unb64u(cb.header), ciphertext: unb64u(cb.ciphertext) } : null, { isLatest: version === undefined, deletionCertified: res.content_status === 'deleted' });
      if (cr.kind === 'ok') content = cr.content; else contentKind = cr.kind === 'deleted' ? 'deleted' : 'content_missing';
    } catch (e) { return { fail: 'invalid', reason: e instanceof FormatError ? e.code : 'CONTENT_INVALID' }; }
    return { card, entry, cert: res.certificate, proof, content, contentKind, log: dl.value, version: entry.version, K: openKey };
  }

  // ---- the check -----------------------------------------------------------------------------------------------------------------
  async verifyCard(card: string, opts: VerifyOptions = {}): Promise<CardResult> {
    const cfg = this.cfg, now = cfg.now();
    const g = govState(cfg);
    const applicable: Result[] = []; const reasons = new Map<Result, string>(); const notes: string[] = []; const checks: Check[] = [];
    if (g.expired) { applicable.push('governance_expired'); reasons.set('governance_expired', 'GOVERNANCE_EXPIRED'); }
    if (g.unwitnessed) { applicable.push('governance_unwitnessed'); reasons.set('governance_unwitnessed', 'GOVERNANCE_UNWITNESSED'); }
    const out: CardResult = { result: 'valid', card, as_of: iso(now), notes, chain: [], policy_compliant: null, non_compliance_reported: null, checks };
    const add = (r: Result, reason: string) => { if (!applicable.includes(r)) applicable.push(r); if (!reasons.has(r)) reasons.set(r, reason); };
    const done = (): CardResult => { const r = pickResult(applicable.length ? applicable : ['valid']); out.result = r; const rs = reasons.get(r); if (rs) out.reason = rs; return out; };
    const stop = (r: Result, reason: string): CardResult => { add(r, reason); return done(); };
    const maxAge = opts.maxHeadAgeMs ?? cfg.maxHeadAgeMs ?? 60_000;
    const run = new Run();
    try {
      const keyFor = async (c: string) => opts.extraKeys?.get(c) ?? (await this.deps.keys.keyFor(c));
      const K = opts.key ?? (await keyFor(card));
      await this.lookup(run, [{ card, K }]);
      const st = run.heads.get(card);
      if (!st?.head) return stop('unavailable', 'CARD_NOT_FOUND');
      const hv = this.checkHead(st.head, maxAge, card);
      if (hv) return stop(hv.result, hv.reason);
      if (st.chain_unconfirmed) add('chain_unconfirmed', st.chain_unconfirmed === 'RECERTIFICATION_PENDING' ? 'RECERTIFICATION_PENDING' : 'CHAIN_UNCONFIRMED_BY_PRESS');
      const head = st.head;
      out.version = undefined;
      if (opts.offeredVersion !== undefined && opts.offeredVersion !== head.entry.version) return stop('not_latest', 'OFFERED_VERSION_NOT_HEAD');
      const hi = this.seen.highest(card);
      if (hi !== undefined && head.entry.version < hi) return stop('invalid', 'VERSION_REGRESSION');
      if (!K) return stop('unreadable', 'NO_KEY');
      const lv = await this.loadVersion(run, card, undefined, K, K);
      if (isFail(lv)) {
        if (lv.refused) return stop('unreadable', 'ACCESS_REFUSED');
        return stop(lv.fail, lv.reason);
      }
      if (lv.entry.version !== head.entry.version || lv.entry.blob !== head.entry.blob) return stop('invalid', 'HEAD_BLOB_MISMATCH');
      if (st.pending === 'unavailable') return stop('unavailable', 'NO_SIGNED_ANSWER');
      const pc = checkPending(st.pending, card, cfg, maxAge); if (pc) return stop('unavailable', pc);
      out.version = lv.version;
      const main = lv.proof;
      if (opts.sink) { opts.sink.main = lv; opts.sink.head = head; }
      if (this.seen.seenRevoked(card) && !main.revoked) return stop('invalid', 'REVOCATION_CLEARED');
      if (lv.contentKind !== 'ok') add('content_missing', 'CONTENT_MISSING');
      const v0 = (await this.entriesCached(run, card))[0];
      const mainV0 = v0 ? Date.parse(v0.certificate.time) : NaN;
      // own revocation and freeze
      let revokedAt: number | null = null;
      if (main.revoked) {
        revokedAt = Date.parse(main.revoked_at!);
        out.revoked = { at: main.revoked_at!, code: main.revocation_code! };
        add('revoked', 'REVOKED'); if (revokedAt > now) notes.push('REVOCATION_DATE_FUTURE');   // round 7 (J2, W110): a revocation is in force at once, whatever its date; the date only places earlier statements
      }
      // M2 (provisional owner-delegate decision 2): a card past its `valid_until` is `expired`, not `valid`; what was signed before the date stays good
      let validUntil = main.valid_until ? Date.parse(main.valid_until) : null;
      // security-review-code-5 (R3): a revocation that leaves out `valid_until` must not erase the expiry: the earlier of the dates in the revoked
      // version and the latest unrevoked version before it counts (W82)
      // round 6 (G7): when the earlier version cannot be read (the content key changed with the revocation) and the revoked version names no date, the expiry is unknown:
      // the answer to "was it valid at that time" is no, never a guess of yes
      let expiryUnknown = false;
      if (main.revoked && head.entry.version >= 1) {
        for (let v = head.entry.version - 1; v >= 0; v--) {
          const pv = await this.loadVersion(run, card, v, K, K);
          if (isFail(pv)) { expiryUnknown = validUntil === null; break; }   // (K4: a date found in a newer revoked version is enough)
          // round 8 (K4, W118): a revoked version's date counts too, so an edit after the revocation that leaves the date out cannot erase it; the walk ends at the first unrevoked version
          if (pv.proof.valid_until) { const d = Date.parse(pv.proof.valid_until); if (validUntil === null || d < validUntil) validUntil = d; }
          if (pv.proof.revoked) continue;
          break;
        }
      }
      if (validUntil !== null && validUntil <= now) add('expired', 'CARD_EXPIRED');
      if (opts.statementTime !== undefined) out.was_valid_at = !expiryUnknown && (revokedAt === null || (revokedAt > opts.statementTime && revokedAt <= now)) &&   // round 9 (K2, W122): a revocation dated in the future answers false, whatever the statement time
         (validUntil === null || validUntil > opts.statementTime);
      if (st.pending.pending) { add('revocation_pending', 'REVOCATION_PENDING'); }

      // ---- the chain: the ancestor list names every card needed to reach the root (PCF 10.1)
      const listed = main.ancestors;
      if (listed.length > (cfg.maxChainDepth ?? 16)) return stop('invalid', 'CHAIN_DEPTH_EXCEEDED');
      const nodes: Node[] = []; let unreadAncestor = false;
      const items = await Promise.all(listed.map(async (a) => ({ a, cur: await keyFor(a.card) })));
      for (const { a, cur } of items) if (a.card !== cardIdHex(a.scid)) return stop('invalid', 'ANCESTOR_MISMATCH');
      await this.lookup(run, items.map(({ a, cur }) => ({ card: a.card, K: cur ?? unb64u(a.key) })));
      for (const { a, cur } of items) {
        const listedKey = unb64u(a.key), fetchKey = cur ?? listedKey;
        const as = run.heads.get(a.card);
        if (!as?.head) return stop('unavailable', 'ANCESTOR_NOT_FOUND');
        const ah = this.checkHead(as.head, maxAge, a.card); if (ah) return stop(ah.result, ah.reason);
        const relied = await this.loadVersion(run, a.card, a.version, fetchKey, listedKey, a.blob);
        if (isFail(relied)) {
          if (relied.refused) { add('chain_unconfirmed', 'ANCESTOR_KEY_STALE'); unreadAncestor = true; continue; }
          return stop(relied.fail, relied.reason === 'CERT_INVALID' ? 'CERT_INVALID' : relied.reason === 'CANNOT_OPEN' ? 'ANCESTOR_MISMATCH' : relied.reason);
        }
        if (relied.proof.scid !== a.scid || relied.version !== a.version) return stop('invalid', 'ANCESTOR_MISMATCH');
        // the latest version of the ancestor must open too (a changed key not yet collected is chain_unconfirmed, PCF 10.2)
        let head2: Loaded | Fail = relied;
        if (as.head.entry.version > a.version) head2 = await this.loadVersion(run, a.card, undefined, fetchKey, fetchKey);
        if (isFail(head2)) {
          if (head2.refused || head2.reason === 'CANNOT_OPEN') { add('chain_unconfirmed', 'ANCESTOR_KEY_STALE'); unreadAncestor = true; continue; }
          return stop(head2.fail, head2.reason);
        }
        if (as.pending === 'unavailable') return stop('unavailable', 'NO_SIGNED_ANSWER');
        const pa = checkPending(as.pending, a.card, cfg, maxAge); if (pa) return stop('unavailable', pa);
        const role: ChainNode['role'] = a.scid === main.issuer.scid ? 'issuer' : (a.scid === main.policy.scid ? 'policy' : 'ancestor');
        nodes.push({ card: a.card, scid: a.scid, fetchKey, relied, head: head2, status: as, role, listed: { version: a.version, key: listedKey } });
      }
      const mainNode: Node = { card, scid: main.scid, fetchKey: K, relied: lv, head: lv, status: st, role: 'card', listed: { version: lv.version, key: K } };
      const all = [mainNode, ...nodes];
      if (opts.sink) opts.sink.nodes = all;
      out.chain = all.map((n) => ({ card: n.card, scid: n.scid, version: n.head.version, role: n.role, revoked: n.head.proof.revoked ? { at: n.head.proof.revoked_at!, code: n.head.proof.revocation_code! } : null, frozen_since: n.status.pending !== 'unavailable' && n.status.pending.pending ? n.status.pending.frozen_since : null }));

      // roots and the walk (every card on the list must reach a root through its issuer)
      const rootDate = (c: string): number | null | undefined => {
        if (cfg.trustedRoots.includes(c)) return null;
        const r = cfg.retiredRoots?.find((x) => x.card === c); return r ? Date.parse(r.effective_date) : undefined;
      };
      const byScid = (s: string) => all.find((n) => n.scid === s);
      const reaches = (n: Node, depth = 0, seen = new Set<string>()): boolean => {
        if (rootDate(n.card) !== undefined) return true;
        if (depth > (cfg.maxChainDepth ?? 16) || seen.has(n.card)) return false;
        seen.add(n.card);
        const nx = byScid(n.relied.proof.issuer.scid);
        return !!nx && nx !== n && reaches(nx, depth + 1, seen);
      };
      const chainUntrusted = !unreadAncestor && !all.every((n) => reaches(n));
      if (chainUntrusted) add('invalid', 'CHAIN_NOT_TRUSTED');

      // revocation table (PCF 7.1, 10.2): each card's governing date or freeze against version 0 of the card below it
      const v0Of = async (n: Node) => { const e = (await this.entriesCached(run, n.card))[0]; return e ? Date.parse(e.certificate.time) : NaN; };
      const govDate = new Map<string, number>();   // card -> governing effective date
      for (const n of all) {
        const rd = rootDate(n.card);
        if (n.head.proof.revoked) govDate.set(n.card, Date.parse(n.head.proof.revoked_at!));
        if (typeof rd === 'number') { govDate.set(n.card, Math.min(rd, govDate.get(n.card) ?? rd)); out.chain.find((c) => c.card === n.card)!.retired = iso(rd); }
      }
      for (const x of nodes) {
        const D = govDate.get(x.card); const fz = x.status.pending !== 'unavailable' && x.status.pending.pending ? Date.parse(x.status.pending.frozen_since!) : null;
        if (D === undefined && fz === null) continue;
        for (const y of all) {
          if (y === x || (y.relied.proof.issuer.scid !== x.scid && y.relied.proof.policy.scid !== x.scid)) continue;
          const yv0 = y === mainNode ? mainV0 : await v0Of(y);
          if (D !== undefined && yv0 >= D) add('invalid', 'ISSUED_AFTER_ISSUER_REVOKED');
          if (fz !== null) { if (yv0 >= fz) add('revocation_pending', 'ISSUER_FROZEN_BEFORE_ISSUE'); else if (!notes.includes('ANCESTOR_FROZEN_NOTE')) notes.push('ANCESTOR_FROZEN_NOTE'); }
        }
      }
      // a version signed by a revoked issuer on or after her date stays unconfirmed until a permitted party re-signs (R5-M7, tests 215, 251)
      if (govDate.size) for (const y of all) {
        if (await this.hasUnconfirmedEdit(run, y, govDate, all, y === mainNode ? this.policyOf(lv, nodes, run, applicable) : null)) { add('chain_unconfirmed', 'EDIT_BY_REVOKED_ISSUER'); break; }
      }

      // ---- policy (Stage 5): by the reference in the signed body, never the latest version
      if (rootDate(card) === undefined) {
        const pol = this.policyOf(lv, nodes, run, applicable);
        if (opts.sink) opts.sink.policy = pol?.doc ?? null;
        if (!pol) add('issuance_policy_unavailable', 'POLICY_UNKNOWN');
        else {
          const failed: string[] = [];
          if (usesAllUnderPolicy(pol.doc)) failed.push(POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA);   // provisional, alpha only (code review 3, N1)
          if (!mayIssue({ key_recipients: pol.doc.key_recipients, parties: pol.doc.parties }, cardIdHex(main.issuer.scid))) failed.push('NOT_AN_ISSUER');
          if (lv.content && !chainUntrusted && !unreadAncestor) failed.push(...checkFieldDefinitions(pol.doc.field_definitions, lv.content.fields as Record<string, unknown>));
          // cards issued under a policy that broke the creation rules above it inherit the flag (Stage 5a)
          failed.push(...(await this.policyCreationFailures(run, pol.node, all)));
          out.policy_compliant = failed.length === 0;
          checks.push({ id: 'policy', ok: failed.length === 0, ...(failed.length ? { code: failed[0] } : {}) });
          if (failed.length) {
            add('invalid', 'POLICY_VIOLATION');
            out.non_compliance_reported = false;
            if (this.deps.press) {
              try {
                const rep = await this.deps.press.reportNonCompliance({ v: 1, net: cfg.net, verifier: cfg.verifierId ?? null, entry: head.entry, certificate: head.certificate, attestation: head.attestation, policy: main.policy, failed, presses: committers(head.certificate) });
                out.non_compliance_reported = !!rep.ok;
              } catch { out.non_compliance_reported = false; }
            }
          }
        }
      }
      this.seen.record(card, lv.version, main.revoked);
      return done();
    } catch (e) {
      if (e instanceof EntriesInvalid) return stop('invalid', 'REGISTRY_ENTRY_INVALID');
      return stop('unavailable', e instanceof Error && /^STATUS_|network|fetch/i.test(e.message) ? 'REGISTRY_UNREACHABLE' : 'UNAVAILABLE');
    }
  }

  /** Head checks shared by cards and ancestors: certificate, then the attestation's signature, digest and age (an old head is `unavailable`, CERT_STALE). */
  private checkHead(h: HeadRecord, maxAge: number, card?: string): { result: Result; reason: string } | null {
    if (card !== undefined && h.entry.obj !== card) return { result: 'invalid', reason: 'HEAD_CARD_MISMATCH' };   // M10: the head is the one asked for
    const c = checkCertificate(h.certificate, this.cfg, h.entry);
    if (c) return { result: 'invalid', reason: 'CERT_INVALID' };
    const a = checkAttestation(h.attestation, h.entry, this.cfg, maxAge);
    if (a) return a === 'CERT_STALE' ? { result: 'unavailable', reason: 'CERT_STALE' } : { result: 'invalid', reason: a };
    return null;
  }

  /** The policy a card relies on: the ancestor entry named by `policy`, opened and parsed; null fails closed (PCF 10.1). */
  private policyOf(lv: Loaded, nodes: Node[], _run: Run, _a: Result[]): { doc: PolicyDocument; node: Node } | null {
    const a = findPolicyAncestor(lv.proof.ancestors, lv.proof.policy);
    if (!a) return null;
    const n = nodes.find((x) => x.card === a.card && x.listed.version === a.version);
    if (!n || n.relied.contentKind !== 'ok' || !n.relied.content) return null;
    try { return { doc: policyFromContent(n.relied.content), node: n }; } catch { return null; }
  }

  /** Scan the versions of `y` for edits by a card whose governing date was on or before the version's certificate time and that no permitted party re-signed. */
  private async hasUnconfirmedEdit(run: Run, y: Node, gov: Map<string, number>, all: Node[], pol: { doc: PolicyDocument } | null): Promise<boolean> {
    const certs = await this.entriesCached(run, y.card);
    const permitted = new Set<string>([cardIdHex(y.relied.proof.issuer.scid)]);
    if (pol) { const p = pol.doc.parties; if (Array.isArray(p.revokers)) for (const r of p.revokers) permitted.add(r.card); for (const r of p.updaters ?? []) permitted.add(r.card); }
    const ups: { version: number; time: number; updater: string }[] = [];
    for (let v = y.head.version; v >= 1; v--) {
      const lv = v === y.head.version ? y.head : await this.loadVersion(run, y.card, v, y.fetchKey, y.head.K);
      if (isFail(lv)) break;
      ups.push({ version: v, time: Date.parse(certs[v]!.certificate.time), updater: lv.proof.updater_ref.card });
    }
    ups.reverse();
    for (let i = 0; i < ups.length; i++) {
      const u = ups[i]!; const d = gov.get(u.updater);
      if (d === undefined || u.updater === y.card || !all.some((n) => n.card === u.updater) || d > u.time) continue;
      // a bad edit: is there a later version re-signed by a permitted party that is itself in good standing at that time?
      const cleared = ups.slice(i + 1).some((w) => permitted.has(w.updater) && (gov.get(w.updater) === undefined || gov.get(w.updater)! > w.time));
      if (!cleared) return true;
    }
    return false;
  }

  // ---- Stage 5a: policy creation compliance -------------------------------------------------------------------------------------------
  /**
   * The `policy_creation` restrictions that bind a policy card: those of the policy of its issuer, then of the policy of that issuer's issuer, up the chain
   * (card_validation Stage 5a). Each policy is opened through the ancestor list of the card whose policy it is. Returns the failures against the card's `field_definitions`.
   */
  private async policyCreationFailures(run: Run, policyNode: Node, all: Node[]): Promise<string[]> {
    if (!policyNode.relied.content) return [];
    let defs: unknown[] = [];
    try { defs = policyFromContent(policyNode.relied.content).field_definitions ?? []; } catch { return []; }   // not a policy document: nothing to check
    const restr: { name: string; required?: boolean; prohibited?: boolean; type?: string; regex?: string }[] = [];
    let cur: Node = policyNode; const seen = new Set<string>();
    while (cur && !seen.has(cur.card) && seen.size < (this.cfg.maxChainDepth ?? 16)) {
      seen.add(cur.card);
      const issuer = all.find((n) => n.scid === cur.relied.proof.issuer.scid);
      if (!issuer || issuer === cur) break;
      const ref = findPolicyAncestor(issuer.relied.proof.ancestors, issuer.relied.proof.policy);
      if (ref) {
        const listed = unb64u(ref.key), fetchKey = (await this.deps.keys.keyFor(ref.card)) ?? listed;
        const q = await this.loadVersion(run, ref.card, ref.version, fetchKey, listed, ref.blob);
        if (!isFail(q) && q.content) {
          const pc = (q.content.fields as Record<string, unknown>)['policy_creation'] as { field_restrictions?: typeof restr } | undefined;
          if (pc?.field_restrictions) restr.push(...pc.field_restrictions);
        }
      }
      cur = issuer;
    }
    const failed: string[] = [];
    const byName = new Map((defs as { name?: string; type?: string; regex?: string }[]).filter((d) => d && typeof d.name === 'string').map((d) => [d.name!, d]));
    for (const r of restr) {
      const d = byName.get(r.name);
      if (r.prohibited) { if (d) failed.push('POLICY_CREATION:PROHIBITED:' + r.name); continue; }
      if (r.required && !d) { failed.push('POLICY_CREATION:MISSING:' + r.name); continue; }
      if (!d) continue;
      if (r.type !== undefined && d.type !== r.type) failed.push('POLICY_CREATION:TYPE:' + r.name);
      // "at least as restrictive" cannot be decided for arbitrary patterns: the same pattern is required (SPEC-QUESTIONS Q-regex-restrictive)
      else if (r.regex !== undefined && d.regex !== r.regex) failed.push('POLICY_CREATION:REGEX:' + r.name);
    }
    return failed;
  }
  /** Verify a policy card itself: the card check, then Stage 5a. */
  async verifyPolicyCard(card: string, opts: VerifyOptions = {}): Promise<{ card: CardResult; compliant: boolean | null; failed: string[] }> {
    const sink: NonNullable<VerifyOptions['sink']> = {};
    const cr = await this.verifyCard(card, { ...opts, sink });
    const main = sink.nodes?.[0];
    if (!main || !main.relied.content) return { card: cr, compliant: null, failed: ['NOT_A_POLICY_CARD'] };
    try { policyFromContent(main.relied.content); } catch { return { card: cr, compliant: null, failed: ['NOT_A_POLICY_CARD'] }; }
    const failed = await this.policyCreationFailures(new Run(), main, sink.nodes!);
    return { card: cr, compliant: failed.length === 0, failed };
  }

  /** A sub-card statement (V0 to V10, V3b). */
  verifySubcardStatement(inp: SubcardInput): Promise<SubcardResult> { return verifySubcard(this, inp); }
  /** The successor link between two cards (PCF 7.3). */
  verifyLink(oldCard: string, newCard: string, o?: LinkOptions): Promise<LinkResult> { return verifyLink(this, oldCard, newCard, o); }
  /** All registry entries of a card, in order. */
  async entriesOf(card: string) { return this.entriesCached(new Run(), card); }
  /** A DID log checked against the card's registry head. */
  async didLogOf(card: string, scid?: string) { const run = new Run(); if (scid) run.scids.set(card, scid); return this.logOf(run, card); }

  // ---- V0 and the statement of a primary card (PCF 2.2, 2.3 steps 1 and 2) ------------------------------------------------------------
  /** Check a presentation of a primary card: V0, open the card with the sealed key, check the signature with the card's current key. */
  async verifyStatement(inp: StatementInput): Promise<PresentationResult> {
    const cfg = this.cfg, p = inp.presentation; const checks: Check[] = [];
    const card = hex(cardId(inp.scid));
    const res = (ok: boolean, code?: string, card_result?: CardResult): PresentationResult => ({ ok, ...(code ? { code } : {}), checks, card, ...(card_result ? { card_result } : {}) });
    const v0 = this.checkV0(p, inp, card);
    checks.push({ id: 'V0', ok: !v0, ...(v0 ? { code: v0 } : {}) });
    if (v0) return res(false, v0);
    if (!this.nonces.consume(p.nonce)) { checks[0] = { id: 'V0', ok: false, code: 'NONCE_UNKNOWN' }; return res(false, 'NONCE_UNKNOWN'); }
    const { extraKeys, primary } = this.openKeys(inp.sealed, card);
    const sink: NonNullable<VerifyOptions['sink']> = {};
    const cr = await this.verifyCard(card, { ...(primary ? { key: primary } : {}), extraKeys, sink, ...(inp.maxAgeMs !== undefined ? { maxHeadAgeMs: inp.maxAgeMs } : {}) });
    if (!sink.main) return res(false, 'CARD_UNREADABLE', cr);
    // a statement made now must be signed with the card's CURRENT key (PCF 2.3 step 2, 4.0)
    const ok = verifyPresentationSignature(p, currentKey(sink.main.log.log));
    checks.push({ id: 'SIGNATURE', ok, ...(ok ? {} : { code: 'SIGNATURE_INVALID' }) });
    return ok ? res(true, undefined, cr) : res(false, 'SIGNATURE_INVALID', cr);
  }
  /** V0 field checks, without consuming the nonce. Returns a code or null. */
  checkV0(p: import('./types.js').Presentation, inp: { statement: unknown; sealed: import('./presentation.js').SealedKey[]; purpose?: string }, holderCard: string): string | null {
    const cfg = this.cfg;
    if (p.v !== 1 || p.net !== cfg.net || p.holder !== holderCard) return 'PRESENTATION_INVALID';
    if (!cfg.verifierId || p.verifier.startsWith('multi:') || p.verifier !== cfg.verifierId) return 'PRESENTATION_INVALID';   // L5: a verifier with no id accepts nothing
    if (inp.purpose !== undefined && p.purpose !== inp.purpose) return 'PRESENTATION_INVALID';
    const primary = inp.sealed.find((s) => s.card === p.holder) ?? inp.sealed[0];
    if (!primary || keyHashOf(primary) !== p.key_hash) return 'PRESENTATION_INVALID';
    if (p.statement_hash !== statementHashOf(inp.statement)) return 'PRESENTATION_INVALID';
    const at = Date.parse(p.issued_at); if (Number.isNaN(at) || Math.abs(cfg.now() - at) > (cfg.freshnessWindowMs ?? 300_000)) return 'PRESENTATION_INVALID';
    return null;
  }
  /** Open every key sealed to this verifier: the first for `holderCard` is the primary's key; the rest are current keys of cards above it. */
  openKeys(sealed: import('./presentation.js').SealedKey[], holderCard: string): { extraKeys: Map<string, Uint8Array>; primary: Uint8Array | undefined } {
    const extraKeys = new Map<string, Uint8Array>(); let primary: Uint8Array | undefined;
    if (this.cfg.recipient) for (const s of sealed) {
      const k = openSealedKey(this.cfg.recipient, this.cfg.net, s); if (!k) continue;
      if (s.card === holderCard && !primary) primary = k; else extraKeys.set(s.card, k);
    }
    return { extraKeys, primary };
  }
}
void RESULTS; void hex; void parsePolicyDocument;
export type { Node, Loaded, Run };
export { isFail };
export type { Fail };
void ZERO;
