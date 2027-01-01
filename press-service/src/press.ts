// SPDX-License-Identifier: Apache-2.0
// The press service core (step 5.2): n = 1, f = 0, q = 1. One certificate signature; the press is both readers.
// Runtime-neutral: it sees only the Storage interface and injected hooks (clock, outside time). Every handler runs in ONE storage
// transaction that awaits nothing but storage (no outbound call inside a transaction).
import {
  CTX, FormatError, H, L, NONE_RECOVERY_KEM_HASH, authoriseKeyChange, b64u, blobHash, canonBytes, cardIdHex, checkAllowListComplete, checkBlockEqualsV0,
  checkContent, checkDeletionOrder, checkEnvelopeDeletion, checkEpochStep, checkProofRecoveryFields, checkRequiredEnvelopes, checkRevocationDate, checkRevoker,
  checkRotationFields, checkUpdateOfRevoked, unsafePolicyPattern, usesAllUnderPolicy, POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA, POLICY_FIELD, checkDateCorrection, dateSettingParty, checkFetchProof, contentAuthors, didLogHash, entryDigest, fetchKeyDerivesFrom, hex, isNoneRecovery, logExtends,
  mayIssue, openBlob, openEnvelope, parseHeaderCore, permissionsOf, pressCheckUpdate, proofPartSchema, recoveryKemHash, requiredRecipientCards,
  schema, successorSchema, signedBody, unb64u, unhex, updateHeaderSchema, registryEntrySchema, urlCarriesFetchProof, verifyAncestors, verifyDidLog, verifyObject, verifyProofPart,
  headerChallengeSchema, recoveryHoldSchema, issuedAckSchema, allowEntry, signObject, ZERO_PREV, recoveryKeyMatches,
  verifyGapRecord, verifyRecertifiedList, type AncestorKey, type Checkpoint, type DidLog, type EntryInfo, type Envelope, type ProofPart, type UpdateHeader,
} from '../../press-core/src/index.js';
import type { BackupMeta } from './types.js';
import { OP_CLASS, SHIP_FRESH_MS, DEGRADED_DATE_WINDOW_MS, allowed, checkOperatorCommand, commandHash, refusalCode, sourcesAgree, type OpName, type OperatorCommand, type PressState, type StoredState } from './state.js';
import { claimOffer, deleteOfferPackages, freezeCountedOffers, freezeOffersOf, getOffer, getOfferHeader, listOffers, publishOffer, updateOffer, type OfferHook } from './offers.js';
import { NO_EXPIRY, isNoExpiry, aeadSeal, randomBytes, sealEnvelope } from '../../press-core/src/index.js';
import { leafHashOf } from './verify.js';
import { readPolicyFromAncestors } from './policy.js';
import { ensureSealing, latestSet, rotateSealing } from './sealing.js';
import { adoptAppList, deregisterSubcard, registerSubcard, subcardReads } from './subcards.js';
import { Overlay, applyOps, type Storage, type Tx } from './storage.js';
import { appendLeaf, currentTree, mth } from './merkle.js';
import {
  Ctx, Refuse, sigKeyOfState as sigKeyOfStateLocal, attestation, certTime, certify, currentKeyFor, endFreeze, freshState, kemKeyOfState, lastState, loadState, notice, openAllow, pendingAnswer, sealAllow,
} from './core.js';
import { acceptWitness, adopt, currentRecord, activeVersion, govGate, loadChain, raiseAlerts } from './govstate.js';
import type { CheckpointWitness } from './holder.js';
import { checkAgreement, checkDeletionOrderSig, checkEnvelopeDeletionSig, checkFreezeCancel, checkRevocationOrder, deletionObjId, orderHash } from './orders.js';
import type {
  CardState, Certificate, DeletionEntry, DeletionOrder, EnvelopeDeletionOrder, Fail, FetchProofWire, Freeze, FreezeCancel, HeaderChallengeWire, Head,
  HeadAttestation, PendingAnswer, PressConfig, RecoveryHold, RegistryEntry, Res, RevocationOrder, UpdateRequest, WireBlob, Env,
} from './types.js';
import { DAY, HEX32, HEX64, HOUR, MIN, decEnv, encEnv, iso, pad10, secs } from './util.js';

const fromWire = (w: WireBlob) => ({ headerBytes: unb64u(w.header), ciphertext: unb64u(w.ciphertext), envelopes: (w.envelopes ?? []).map(decEnv) });
/** Writes whose loss is the costly one (a revocation, a freeze, a deletion, a key-change notice): they start a shipment at once. This only schedules the shipment; it decides no permission (the class table does). */
const isTrustReducing = (k: string, v: unknown) => /^fz\//.test(k) || /\/delord\//.test(k) || /^kn\//.test(k) || (/^c\/[0-9a-f]{64}\/st$/.test(k) && (v as { revoked?: boolean } | undefined)?.revoked === true);
const isTrustReducingOp = (o: { k: string; v?: unknown; del?: true }) => !o.del && isTrustReducing(o.k, o.v);
/** keys kept outside the journal and the backup (C5) */
const VOLATILE_KEY = /^(lim\/addr\/|nonce\/)/;
/** keys whose journal copy is replaced by a tombstone when the key is deleted: content blobs and, after the retry window, claim rows (M5) */
const OP_KEY_CONTENT = /^(c\/[0-9a-f]{64}\/k\/\d{10}|claim\/[0-9a-f]{64}\/[0-9a-f]+)$/;
const kemHashHex = (pk: Uint8Array) => hex(recoveryKemHash(pk));

/** The envelope nonce of the issuer's index item `seq`: derived, so the issuer recomputes it (PCF 3.5). */
export const issuedNonce = (issuerCard: string, seq: number): Uint8Array => H('mcp/issued/v1/nonce', unhex(issuerCard, 32), new TextEncoder().encode(String(seq))).slice(0, 24);

export const CTX_JOURNAL_HEAD = 'mcp/backup/v1/journal-head';
export interface JournalHeadNote { v: 1; kind: 'journal-head'; net: string; press: string; head: number; at: string; signature: string }
export class PressService {
  constructor(readonly cfg: PressConfig, readonly store: Storage) {}
  /** Round 6 (G6): a restarted press does not trust a stored OPEN until its first health test has run; until then it acts as DEGRADED (set by the production adapter). */
  protected startupHold = false;

  publicKeys() {
    return { press: this.cfg.pressId, net: this.cfg.net, cert: b64u(this.cfg.certKey.publicKey), attest: b64u(this.cfg.attestKey.publicKey) };
  }

  // ---- the state, the gate and the transaction wrapper ---------------------------------------------------------------------
  /** The stored state. A store with no state is empty, and empty is CLOSED. */
  async pressState(): Promise<PressState> { return ((await this.store.get<StoredState>('meta/state'))?.state) ?? 'CLOSED'; }
  /** What the operator and the adapters may read: the state, since when, and why it is not OPEN. */
  async getState(): Promise<StoredState & { time: string }> { return { ...(((await this.store.get<StoredState>('meta/state'))) ?? { state: 'CLOSED' as const, since: iso(0) }), time: iso(this.cfg.hooks.now()) }; }

  /** Every operation runs in ONE storage transaction, behind ONE gate: the operation's class (state.ts, OP_CLASS) against the stored state. */
  async exec<T extends object>(op: OpName, fn: (c: Ctx) => Promise<T>, o: { closedOk?: boolean } = {}): Promise<Res<T>> {
    const now = this.cfg.hooks.now();
    let trustCommitted = false;
    const result = await this.store.transaction(async (tx) => {
      let state = ((await tx.get<StoredState>('meta/state'))?.state) ?? 'CLOSED';
      if (this.startupHold && state === 'OPEN') state = 'DEGRADED';
      // `update` is classified by its content inside the body (c.gate); at the door it needs only a press that is not CLOSED
      const door = op === 'update' || op === 'claim_offer' ? 'protective' : OP_CLASS[op];
      if (!o.closedOk && !allowed(state, door)) return { ok: false, code: refusalCode(state), press_time: iso(now) } as Res<T>;
      const ov = new Overlay(tx), c = new Ctx(ov, now, this.cfg, await activeVersion(tx, this.cfg, now));
      c.state = state;
      c.sealKeys = state === 'CLOSED' ? [] : await ensureSealing(tx, this.cfg, now);   // a CLOSED press (an empty store) writes nothing
      let out: Res<T>, ops: ReturnType<Overlay['successOps']>;
      try { out = { ok: true, ...(await fn(c)) }; ops = ov.successOps(); }
      catch (e) {
        let f: Fail;
        if (e instanceof Refuse) f = { ok: false, code: e.code, ...(e.detail ? { detail: e.detail } : {}), ...(e.pressTime ? { press_time: e.pressTime } : {}), ...(this.cfg.debug && e.real ? { debug_real: e.real } : {}) };
        else if (e instanceof FormatError) f = { ok: false, code: c.authed ? e.code : 'REFUSED', ...(c.authed && e.message !== e.code ? { detail: e.message } : {}), ...(this.cfg.debug ? { debug_real: e.code + ':' + e.message } : {}) };
        else throw e;
        out = f; ops = ov.stickyOps();
      }
      const trust = await this.commit(tx, ops, now);
      if (trust) trustCommitted = true;
      // the store never blocks a trust-reducing action: it commits, says so, and raises the alarm (PR 10.1, M11)
      if (trust && out.ok) {
        const bk = await tx.get<{ failing?: { since: number } }>('meta/backup');
        if (bk?.failing) {
          (out as Record<string, unknown>).committed_not_backed_up = true;
          const n = ((await tx.get<number>('meta/alarm_seq')) ?? 0) + 1;
          await tx.put('meta/alarm_seq', n); await tx.put(`alarm/${pad10(n)}`, { kind: 'committed_not_backed_up', time: iso(now) });
        }
      }
      return out;
    });
    if (trustCommitted) { try { await this.cfg.hooks.onTrustReducing?.(); } catch { /* shipping failures are recorded by the shipper; the action stands */ } }
    return result;
  }

  /**
   * `init` (press_registry 10.1): the first signed operator command. Only on an empty store, once per press. The press leaves CLOSED as DEGRADED; the health
   * test (`assess`) opens it. The key is the operator's, set at start; a press without one does not start.
   */
  async init(cmd: OperatorCommand): Promise<Res<{ state: PressState }>> {
    const now = this.cfg.hooks.now();
    // round 6 (G8): an `init` over an off-site copy that holds manifests would start a shorter history beside it; the operator restores instead. Unreachable is refused too.
    if (this.cfg.initGuard && !checkOperatorCommand(cmd, 'init', { net: this.cfg.net, press: this.cfg.pressId }, this.cfg.operatorKey, now)) {
      let held = true; try { held = await this.cfg.initGuard(); } catch { held = true; }
      if (held) return { ok: false, code: 'BACKUP_NOT_EMPTY', press_time: iso(now) };
    }
    return this.store.transaction(async (tx) => {
      const bad = checkOperatorCommand(cmd, 'init', { net: this.cfg.net, press: this.cfg.pressId }, this.cfg.operatorKey, now);
      if (bad) return { ok: false, code: bad, press_time: iso(now) } as Res<{ state: PressState }>;
      // an empty store, or this same command's own unfinished attempt (its marker is there and no state was written); nothing else
      const mark = await tx.get<{ command: string }>('meta/init');
      if ((await tx.list('', 1)).length && !(mark?.command === commandHash(cmd) && !(await tx.get('meta/state')))) return { ok: false, code: 'NOT_EMPTY', press_time: iso(now) } as Res<{ state: PressState }>;
      await tx.put('meta/init', { at: iso(now), command: commandHash(cmd) });
      await tx.put('meta/state', { state: 'DEGRADED', since: iso(now), reason: 'init' } satisfies StoredState);
      return { ok: true, state: 'DEGRADED' as PressState };
    });
  }

  /**
   * The restore ceremony, on this press (the second operator command). The press is stopped in the sense that matters: it is CLOSED, so it serves nothing, and
   * `restoreFromOffsite` refuses any store that is not empty. The command, the holder's signed head and the checkpoint come as files.
   */
  async restoreFrom(offsite: import('./backup.js').OffsiteStore, backupKey: Uint8Array, files: { command: OperatorCommand | null; head: import('./backup.js').HolderHead | null; checkpoint: Checkpoint | null }) {
    const { restoreFromOffsite } = await import('./backup.js');
    if (!this.cfg.operatorKey || !this.cfg.holderKey) return { rows: 0, head: 0, treeSize: 0, closed: true, reason: 'OPERATOR_KEY_MISSING' };
    return restoreFromOffsite(this.store, offsite, backupKey, { net: this.cfg.net, press: this.cfg.pressId, certPublicKey: this.cfg.certKey.publicKey },
      { checkpoint: files.checkpoint, head: files.head, command: files.command, operatorKey: this.cfg.operatorKey, holderKey: this.cfg.holderKey, now: this.cfg.hooks.now() });
  }

  /** What the cadence reports after a shipment with the holder's acknowledgement worked. Not journaled. A CLOSED press records nothing. */
  async noteShipment(now: number): Promise<void> {
    await this.store.transaction(async (tx) => { if (await tx.get('meta/state')) await tx.put('meta/ship_ok_at', now); });
  }
  /** Test and operator hook: forget the last good shipment. */
  async clearShipment(): Promise<void> { await this.store.transaction(async (tx) => { await tx.delete('meta/ship_ok_at'); }); }

  /**
   * THE health test (the only thing that moves the press between OPEN and DEGRADED): the outside sources agree with the press clock AND a shipment with the
   * holder's acknowledgement succeeded within SHIP_FRESH_MS. CLOSED never changes here. The result is stored, so a restart changes nothing.
   */
  async assess(): Promise<PressState> {
    const now = this.cfg.hooks.now();
    const clockOk = this.cfg.outsideRequired ? sourcesAgree(now, this.cfg.hooks.outside(), this.cfg.minSources ?? 1) : (this.cfg.hooks.outside().length === 0 || sourcesAgree(now, this.cfg.hooks.outside(), 1));
    return this.store.transaction(async (tx) => {
      const cur = await tx.get<StoredState>('meta/state');
      if (!cur || cur.state === 'CLOSED') return 'CLOSED' as PressState;
      const at = await tx.get<number>('meta/ship_ok_at');
      const shipOk = !this.cfg.shipRequired || (typeof at === 'number' && now - at <= SHIP_FRESH_MS && at <= now + SHIP_FRESH_MS);
      const next: PressState = clockOk && shipOk ? 'OPEN' : 'DEGRADED';
      if (next !== cur.state) {
        const reason = next === 'OPEN' ? undefined : !clockOk ? 'outside_time' : 'no_shipment';
        await tx.put('meta/state', { state: next, since: iso(now), ...(reason ? { reason } : {}) } satisfies StoredState);
        const n = ((await tx.get<number>('meta/alarm_seq')) ?? 0) + 1;
        await tx.put('meta/alarm_seq', n); await tx.put(`alarm/${pad10(n)}`, { kind: `press_${next.toLowerCase()}`, time: iso(now), ...(reason ? { reason } : {}) });
      }
      return next;
    });
  }

  /** C9: the journal head, signed by the certificate key, for the independent holder to keep. A restore whose journal ends before it opens closed. */
  async journalHeadNote(): Promise<JournalHeadNote> {
    const body = { v: 1 as const, kind: 'journal-head' as const, net: this.cfg.net, press: this.cfg.pressId, head: (await this.store.get<number>('meta/jseq')) ?? 0, at: iso(this.cfg.hooks.now()) };
    return { ...body, signature: b64u(signObject(CTX_JOURNAL_HEAD, body, this.cfg.certKey.secretKey)) };
  }

  /** Record an operator alarm (backup or holder link failed). Not journaled. */
  async raiseAlarm(kind: string, now: number): Promise<void> {
    await this.store.transaction(async (tx) => {
      if (!(await tx.get('meta/state'))) return;   // an empty store (CLOSED) is never written to
      const n = ((await tx.get<number>('meta/alarm_seq')) ?? 0) + 1;
      await tx.put('meta/alarm_seq', n); await tx.put(`alarm/${pad10(n)}`, { kind, time: iso(now) });
    });
  }

  /** C5: an address is counted under a keyed hash whose key changes every day, so the store never holds the address itself */
  /** @internal */ addrKey(c: Ctx, client?: string): string {
    return hex(H('mcp/addr/v1', this.cfg.storageKey, new TextEncoder().encode(String(Math.floor(c.now / DAY))), new TextEncoder().encode(client ?? ''))).slice(0, 32);
  }
  /** M8: the limit for one address; a gateway in front of the press stands for many callers */
  /** @internal */ addrLimit(c: Ctx, client: string | undefined, base: number): number {
    return client && this.cfg.gatewayAddrs?.includes(client) ? base * c.limits().gateway_multiplier : base;
  }
  /** The journal: every state change in order, as the ordered write set of the transaction (PR 10.1). Replayable by `applyJournal`. */
  private async commit(tx: Tx, ops: Array<{ k: string; v?: unknown; del?: true }>, now: number): Promise<boolean> {
    // C5: counters per network address and fetch-proof nonces are working memory, not state: they are never journaled, so never backed up
    const volatileOps = ops.filter((o) => VOLATILE_KEY.test(o.k));
    if (volatileOps.length) { await applyOps(tx, volatileOps); ops = ops.filter((o) => !VOLATILE_KEY.test(o.k)); }
    if (ops.length === 0) return false;
    const seq = ((await tx.get<number>('meta/jseq')) ?? 0) + 1;
    await tx.put('meta/jseq', seq);
    await tx.put(`j/${pad10(seq)}`, { seq, time: iso(now), ops });
    await applyOps(tx, ops);
    for (const o of ops) {
      if (!OP_KEY_CONTENT.test(o.k)) continue;
      if (!o.del) { const idx = (await tx.get<number[]>(`jb/${o.k}`)) ?? []; idx.push(seq); await tx.put(`jb/${o.k}`, idx); }
      else await this.scrubJournal(tx, o.k);
    }
    const trust = ops.some(isTrustReducingOp);
    if (trust) { const t = await tx.get<{ seq: number; at: number }>('meta/backup_trust'); if (!t) await tx.put('meta/backup_trust', { seq, at: now }); }
    return trust;
  }
  /** A deleted content blob is also removed from the journal's rows and replaced by a tombstone, which replays successfully (PR 10.1, 6.1). */
  private async scrubJournal(tx: Tx, key: string) {
    const seqs = (await tx.get<number[]>(`jb/${key}`)) ?? [];
    for (const s of seqs) {
      const row = await tx.get<{ seq: number; time: string; ops: Array<{ k: string; v?: unknown; del?: true; tombstone?: true }> }>(`j/${pad10(s)}`);
      if (!row) continue;
      row.ops = row.ops.map((o) => (o.k === key && !o.del ? { k: key, del: true as const, tombstone: true as const } : o));
      await tx.put(`j/${pad10(s)}`, row);
      // an off-site segment holding this row must be shipped again, scrubbed (PR 10.1)
      const dirty = (await tx.get<number[]>('meta/backup_dirty')) ?? []; if (!dirty.includes(s)) { dirty.push(s); await tx.put('meta/backup_dirty', dirty); }
    }
    await tx.delete(`jb/${key}`);
  }
  async exportJournal(fromSeq = 1, limit = 1000): Promise<{ rows: Array<{ seq: number; time: string; ops: unknown[] }>; head: number }> {
    const head = (await this.store.get<number>('meta/jseq')) ?? 0;
    const rows: Array<{ seq: number; time: string; ops: unknown[] }> = [];
    for (let s = Math.max(1, fromSeq); s <= head && rows.length < limit; s++) { const r = await this.store.get<{ seq: number; time: string; ops: unknown[] }>(`j/${pad10(s)}`); if (r) rows.push(r); }
    return { rows, head };
  }

  // ---- time: ONE rule ---------------------------------------------------------------------------------------------------------
  // Dates are always checked against the press's own clock (`c.now`). The outside sources only decide OPEN or DEGRADED (`assess`). Round 6 (G4, G6, provisional, unconfirmed):
  // a certificate is dated by the press clock in every state, never by an older certified time (a deregistration is read as dated by its certificate, so the old time backdated it).
  // Only an OPEN press moves the stored last certified time forward (`certify`), so a wrong press clock cannot push later certificates into the future. The time never goes below it.
  /** @internal */ async timeFor(c: Ctx, trustReducing: boolean): Promise<number> {
    if (c.state !== 'OPEN') return Math.max(secs(c.now), (await c.tx.get<number>('meta/last_time')) ?? 0);
    return certTime(c, trustReducing);
  }

  /**
   * The revocation date rule, against the press's own clock whatever the outside sources say. Not OPEN: the date must be now, within 30 seconds, whoever signs it
   * (nobody backdates). A refusal for the date returns the press time, so a wallet whose clock is the wrong one retries with the press's.
   */
  /** @internal */ async checkRevocationDateNow(c: Ctx, i: Omit<Parameters<typeof checkRevocationDate>[0], 'certTime'>): Promise<{ doubt: { press_time: number; last_certified: number; now: number } | null }> {
    // Round 9 (K3, W123): while not OPEN the clock is in doubt, and the date is judged against the LATER of the press time and the last certified time (the time certificates already use).
    // A press clock that is behind then no longer blocks the revocation of a card younger than the error (the press time alone is before version 0).
    const last = (await c.tx.get<number>('meta/last_time')) ?? 0;
    const base = c.state === 'OPEN' ? c.now : Math.max(c.now, last);
    try {
      if (c.state !== 'OPEN') {
        if (i.effective > base + DEGRADED_DATE_WINDOW_MS) throw new FormatError('REVOCATION_DATE_IN_FUTURE');
        if (i.effective < base - DEGRADED_DATE_WINDOW_MS) throw new FormatError('BACKDATE_NOT_ALLOWED');
      }
      checkRevocationDate({ ...i, certTime: base });
    } catch (e) {
      if (e instanceof FormatError && (e.code === 'REVOCATION_DATE_IN_FUTURE' || e.code === 'BACKDATE_NOT_ALLOWED')) throw new Refuse(e.code, undefined, iso(base), e.code);
      throw e;
    }
    return { doubt: c.state === 'OPEN' ? null : { press_time: c.now, last_certified: last, now: base } };
  }

  // ---- helpers ------------------------------------------------------------------------------------------------------------
  /** @internal */ async logOf(c: Ctx, card: string) { return c.tx.get<DidLog>(`c/${card}/did`); }
  /**
   * Key lookup for signatures: the key of the DID log entry `ref` names. A recovery-signed proof names the entry BEFORE the recovery
   * entry and carries the recovery public key, which counts only if it hashes to position 0 of that entry's next-key hashes (PCF 3.2, 4.0).
   */
  /** @internal */ keysFrom(logs: Map<string, DidLog>) {
    return (card: string, ref: string, signer?: { signer: 'current' | 'recovery'; recovery_public_key?: string }): Uint8Array | null => {
      const l = logs.get(card); const e = l?.find((x) => x.versionId === ref); if (!e) return null;
      try {
        if (signer?.signer === 'recovery') {
          const pk = unb64u(signer.recovery_public_key!);
          const info = verifyDidLog(l!).entries.find((x) => x.versionId === ref);
          return info && recoveryKeyMatches(pk, info) ? pk : null;
        }
        return currentKeyOfEntry(e.state as EntryInfo['state']);
      } catch { return null; }
    };
  }
  /** @internal Opens a key sealed to one of this press's live sealing keys; records which key (an expired one is for trust-reducing requests only). */
  openSealed(env: Env | undefined, card: string, version: number, nonce: Uint8Array, c?: Ctx): Uint8Array | null {
    if (!env) return null;
    const keys = c?.sealKeys.length ? [...c.sealKeys].sort((a, b) => b.seq - a.seq) : [{ seq: 1, pub: '', sec: b64u(this.cfg.sealing.secretKey), valid_from: 0, valid_until: Infinity }];
    for (const k of keys) {
      try {
        const K = openEnvelope(decEnv(env), { publicKey: unb64u(k.pub || b64u(this.cfg.sealing.publicKey)), secretKey: unb64u(k.sec) }, { net: this.cfg.net, card: unhex(card, 32), version, nonce });
        if (K) { if (c) c.sealUsed = { seq: k.seq, expired: c.now > k.valid_until && c.sealKeys.some((x) => x.seq > k.seq) }; return K; }
      } catch { /* next key */ }
    }
    if (c && env.seq !== undefined && c.sealKeys.length && env.seq < Math.max(...c.sealKeys.map((k) => k.seq))) throw new Refuse('SEALING_KEY_STALE', 'a newer set of sealing keys is published', iso(c.now));
    return null;
  }
  /**
   * @internal The policy a card names. An injected provider (tests, an operator override) answers first; otherwise the policy is read from
   * the ancestor list of the proof part that names it (PCF 10.1). Unknown means fail closed.
   */
  async policyOf(c: Ctx, p: { scid: string; version: number }, ancestors: AncestorKey[] = []) {
    const v = (await this.cfg.policies(p)) ?? (await readPolicyFromAncestors(this, c, p, ancestors));
    if (!v) c.fail('POLICY_UNKNOWN');
    if (usesAllUnderPolicy(v!.policy)) c.fail(POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA);   // provisional, alpha only (code review 3, N1)
    return v!;
  }

  // =====================================================================================================================
  // Update (also a revocation: a revoked version is an ordinary update by a permitted party)
  // =====================================================================================================================
  async submitUpdate(req: UpdateRequest): Promise<Res<{ certificate: Certificate; attestation: HeadAttestation }>> {
    return this.exec('update', (c) => this.updateBody(c, req));
  }
  /** @internal The body of an update, run inside the caller's transaction (a claim of an open offer runs it with its counter, 2.7). */
  async updateBody(c: Ctx, req: UpdateRequest, offer?: OfferHook): Promise<{ certificate: Certificate; attestation: HeadAttestation }> {
    {
      const cfg = this.cfg, e = req.entry, header = req.header as UpdateHeader;
      schema.validate(registryEntrySchema, e); schema.validate(updateHeaderSchema, header);
      if (e.kind !== 'card') c.fail('BAD_KIND');
      const card = e.obj, net = cfg.net;
      if (e.net !== net || header.net !== net) c.fail('WRONG_NET');
      const recov = header.signer === 'recovery';
      if (recov !== (header.recovery_public_key !== undefined)) c.fail('BAD_REQUEST');
      const head = await c.tx.get<Head>(`c/${card}/head`);
      const stored = await this.logOf(c, card);
      const st = head ? await loadState(c, card) : freshState();

      // 1. authentication: the header is signed by the updater's CURRENT key (stored log; a first version uses its own log)
      const logs = new Map<string, DidLog>();
      let vr = undefined as ReturnType<typeof verifyDidLog> | undefined;
      if (!stored) {
        vr = verifyDidLog(req.did_log, { now: c.now, expectedCard: card });
        if (!vr.ok) c.fail('DID_LOG_INVALID', vr.errors[0]);
        logs.set(card, req.did_log);
      } else logs.set(card, stored);
      const updaterCard = header.updater;
      if (!logs.has(updaterCard)) { const l = await this.logOf(c, updaterCard); if (l) logs.set(updaterCard, l); }
      // a recovery-signed request: the committed recovery key, named by the latest certified entry's position 0; the card itself (PCF 3.2, 4.0)
      let recPk: Uint8Array | null = null, upKey: Uint8Array | null;
      if (recov) {
        recPk = unb64u(header.recovery_public_key!);
        // the card's own recovery key, or (for a date correction on a revoked card) the recovery key of the card above: the log of `updaterCard`
        const ul = logs.get(updaterCard);
        const li = ul ? verifyDidLog(ul).entries.at(-1) : undefined;
        if (!stored || !ul || !li || header.key_ref !== ul[ul.length - 1]!.versionId || !recoveryKeyMatches(recPk, li)) c.fail('KEY_NOT_CURRENT');
        upKey = recPk;
      } else upKey = currentKeyFor(logs.get(updaterCard), header.key_ref);
      if (!upKey) c.fail('KEY_NOT_CURRENT');
      if (!verifyObject(CTX.update, header, unb64u(req.header_signature), upKey!)) c.fail('UPDATE_SIGNATURE_INVALID');

      // 2. open the content key sealed to this press, then the proof part
      const proofW = fromWire(req.proof_blob);
      const hdr = parseHeaderCore(proofW.headerBytes).header;
      const K = this.openSealed(req.sealed_key, card, e.version, hdr.nonce, c);
      if (!K) c.fail('SEALED_KEY_INVALID');
      const ids = { net, card: unhex(card, 32), version: e.version };
      let plain: ProofPart;
      try { plain = schema.parseObject<ProofPart>(proofPartSchema, openBlob(K!, ids, proofW)); } catch { return c.fail('PROOF_OPEN_FAILED'); }
      const issuerCard = cardIdHex(plain.issuer.scid);
      if (offer) c.authed = true;
      if (!logs.has(issuerCard)) { const l = await this.logOf(c, issuerCard); if (l) logs.set(issuerCard, l); }
      const proof = verifyProofPart({ K: K!, net, card: ids.card, version: e.version, proofBlob: proofW, expectedBlobHash: unhex(e.blob, 32), keys: this.keysFrom(logs) });
      if (proof.updater_ref.card !== updaterCard) c.fail('UPDATER_MISMATCH');
      if (!offer && !head && proof.issuance_block.form === 'offer') c.fail('OFFER_CLAIM_REQUIRED');   // a card issued by an open offer enters through a claim only
      if (offer) await offer.check(c, { proof, e, issuerCard, updaterCard, card });
      const selfRecov = recov && updaterCard === card, otherRecov = recov && !selfRecov;
      // C3: the cards above this one, nearest first, with their revoked flags (the issuer, its issuer, ... up to the root)
      const chainAbove: { card: string; revoked: boolean }[] = [];
      { let x = issuerCard; const seenUp = new Set<string>([card]);
        for (let i = 0; i < 16 && x && !seenUp.has(x); i++) { seenUp.add(x); chainAbove.push({ card: x, revoked: x === card ? st.revoked : ((await c.tx.get<CardState>(`c/${x}/st`))?.revoked ?? false) }); x = (await c.tx.get<string>(`c/${x}/issuer`)) ?? ''; } }
      const dateSetter = dateSettingParty(chainAbove);
      // a revoked card signs nothing (PCF 4.0, 7.1 R5-H1); the holder's own deletion order is a different route (6.2)
      if (updaterCard !== card && ((await c.tx.get<CardState>(`c/${updaterCard}/st`))?.revoked ?? false)) c.fail('UPDATER_REVOKED');
      if (otherRecov) {
        // a date correction: the recovery key of the date-setting party or of any higher card that is not revoked (checkDateCorrection)
        if (!st.revoked) c.fail('NOT_PERMITTED');
        try { checkDateCorrection({ signerCard: updaterCard, signerRevoked: false, signerIsRevokedCard: false, usesRecoveryKey: true, signerRank: chainAbove.findIndex((x) => x.card === updaterCard) }, dateSetter, chainAbove.map((x) => x.card)); }
        catch { c.fail('NOT_PERMITTED'); }
      }
      if (!head && chainAbove[0]?.revoked && issuerCard !== card) c.fail('ISSUER_REVOKED');
      // Q3 (provisional owner-delegate decision, W79): a card is certified only while its issuer's own valid_until has not passed; cards certified before stay as they are
      if (!head && issuerCard !== card) { const iv = (await c.tx.get<CardState>(`c/${issuerCard}/st`))?.valid_until; if (iv && Date.parse(iv) <= c.now) c.fail('ISSUER_EXPIRED'); }
      if ((proof.updater_ref.signer === 'recovery') !== recov || proof.updater_ref.recovery_public_key !== header.recovery_public_key) c.fail('UPDATER_MISMATCH');

      // 3. permission: only now may the requester learn why a request is refused
      const pol = await this.policyOf(c, proof.policy, proof.ancestors);
      const isHolder = updaterCard === card, isIssuer = updaterCard === issuerCard;
      const named = pol.policy.parties.updaters?.some((r) => r.card === updaterCard) ?? false;
      const perms = permissionsOf(pol.policy, updaterCard, true);
      if (!isHolder && !isIssuer && !named && !perms.revoke && !otherRecov) c.fail('NOT_PERMITTED');
      if (!isHolder && !isIssuer && !named && !(proof.revoked)) c.fail('NOT_PERMITTED');
      c.authed = true;
      await govGate(c, proof.revoked ? 'trust_reducing' : recov ? 'recovery_rotation' : 'trust_adding');
      if (c.sealUsed?.expired && !(proof.revoked || recov)) c.fail('SEALING_KEY_STALE');

      // 4. position in the history
      if (!head) { if (e.version !== 0 || e.prev !== ZERO_PREV) c.fail('VERSION_CONFLICT'); }
      else {
        if (e.version === 0) c.fail('SCID_IN_USE');
        if (e.version !== head.version + 1 || e.prev !== head.entry_digest) c.fail('VERSION_CONFLICT');
      }
      if (proof.prev !== e.prev) c.fail('INNER_PREV_MISMATCH');
      const trustReducing = proof.revoked || recov;
      // the operation class of an update follows what it carries (state.ts): a revocation or a recovery is protective, the rest is ordinary
      c.gate(proof.revoked ? 'update.revocation' : recov ? 'update.recovery' : 'update');
      const time = await this.timeFor(c, trustReducing);

      // 5. DID log: valid, extends the certified one by at most one entry, matches the registry entry
      const sub = req.did_log;
      if (stored) {
        vr = verifyDidLog(sub, { now: Math.max(c.now, time), expectedCard: card });   // round 9 (K3): the later of the press time and the certificate time, so a press clock behind does not make an older log 'from the future'
        if (!vr.ok) c.fail('DID_LOG_INVALID', vr.errors[0]);
        if (!logExtends(stored, sub)) c.fail('DID_LOG_NOT_EXTENDING');
        if (sub.length - stored.length > 1) c.fail('DID_LOG_TOO_MANY_ENTRIES');
      } else if (sub.length !== 1) c.fail('DID_LOG_V0_LENGTH');
      const info = vr!.entries[vr!.entries.length - 1]!;
      if (hex(didLogHash(sub[sub.length - 1]!.versionId, unhex(e.blob, 32))) !== e.did_log) c.fail('DID_LOG_MISMATCH');

      // 6. the non-reader checks (signature of the header, hashes, padding, fetch key and allowed list hashes)
      const contentW = req.content_blob ? { headerBytes: unb64u(req.content_blob.header), ciphertext: unb64u(req.content_blob.ciphertext) } : null;
      const allowNonce = unb64u(req.allow_list.nonce), allowEntries = req.allow_list.entries.map((x) => unb64u(x));
      const fetchPk = unb64u(req.fetch_public_key);
      try {
        pressCheckUpdate({ entry: e, header, headerSignature: req.header_signature, proofBlob: proofW, contentBlob: contentW, updaterKey: upKey!, fetchPublicKey: fetchPk,
          allowEntries, allowNonce, net, now: c.now });
      } catch (er) { if (er instanceof FormatError && er.code === 'UPDATE_EXPIRED') c.failTime('UPDATE_EXPIRED'); throw er; }   // the press time comes back (round 6, G5)

      // 7. reader checks
      const cres = checkContent(K!, proof, ids, contentW, { isLatest: true, deletionCertified: false });
      if (cres.kind !== 'ok') c.fail('CONTENT_MISSING');
      if (unsafePolicyPattern((cres.content.fields as Record<string, unknown>)[POLICY_FIELD]) !== null) c.fail('POLICY_PATTERN_UNSAFE');   // C6
      if (usesAllUnderPolicy((cres.content.fields as Record<string, unknown>)[POLICY_FIELD])) c.fail(POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA);   // provisional, alpha only (code review 3, N1)
      if (!fetchKeyDerivesFrom(K!, fetchPk)) c.fail('FETCH_KEY_MISMATCH');
      if (!head && !mayIssue(pol.policy, issuerCard) && !(issuerCard === card)) c.fail('NOT_AN_ISSUER');
      const issuerLog = logs.get(issuerCard) ?? sub;
      const issuerInfo = issuerCard === card ? info : verifyDidLog(issuerLog).entries.at(-1)!;
      if (isNoneRecovery(issuerInfo) || issuerInfo.state.recoveryReceivingKeyHash === NONE_RECOVERY_KEM_HASH) c.fail('RECOVERY_KEY_MISSING');
      checkProofRecoveryFields(info, proof, kemHashHex);

      let prev: ProofPart | null = null, prevKeySame = false;
      if (head) {
        const pw = await c.tx.get<WireBlob>(`c/${card}/p/${pad10(head.version)}`);
        const pk = this.openSealed(req.prev_sealed_key, card, head.version, parseHeaderCore(unb64u(pw!.header)).header.nonce, c);
        for (const k of [K!, pk]) {
          if (!k) continue;
          try {
            // the previous version may have been signed by another party (a named updater, the issuer): load that card's DID log too
            const pre = schema.parseObject<ProofPart>(proofPartSchema, openBlob(k, { net, card: ids.card, version: head.version }, fromWire(pw!)));
            if (!logs.has(pre.updater_ref.card)) { const l = await this.logOf(c, pre.updater_ref.card); if (l) logs.set(pre.updater_ref.card, l); }
            prev = verifyProofPart({ K: k, net, card: ids.card, version: head.version, proofBlob: fromWire(pw!), expectedBlobHash: unhex(head.blob, 32), keys: this.keysFrom(logs) }); prevKeySame = k === K; break;
          } catch { /* try next key */ }
        }
        if (!prev) c.fail('PREV_KEY_REQUIRED');
        checkBlockEqualsV0(prev!.issuance_block, proof.issuance_block);
        if (prev!.issuer.scid !== proof.issuer.scid || prev!.policy.scid !== proof.policy.scid) c.fail('POLICY_OR_ISSUER_CHANGED');
        checkEpochStep(prev!.subcard_epoch, proof.subcard_epoch);
        if (!isHolder && proof.subcard_epoch !== prev!.subcard_epoch) c.fail('EPOCH_HOLDER_ONLY');   // E2: only the holder or the recovery key changes it
        if (proof.subcard_epoch > prev!.subcard_epoch && proof.rotation_kind !== 'routine') {   // E4: a bump for compromise needs a key rotation since the last bump (Q-epoch-e4)
          const lb = (await c.tx.get<{ len: number }>(`c/${card}/ebump`))?.len ?? 1;
          if (sub.length <= lb) c.fail('EPOCH_ROTATION_REQUIRED');
        }
        if (selfRecov && proof.subcard_epoch !== prev!.subcard_epoch + 1) c.fail('RECOVERY_EPOCH_REQUIRED');
      }
      // key change: previous card key (or recovery key) signs, new keys are proven (PCF 3.2, 4.0 H7)
      if (stored && sub.length > stored.length) {
        const prevInfo = verifyDidLog(stored).entries.at(-1)!;
        authoriseKeyChange(prevInfo, info, { net, card, version: e.version, message: signedBody(proof), signature: unb64u(proof.updater_signature), signer: recov ? 'recovery' : 'current', recoveryPublicKey: recPk ?? undefined, keyPossession: proof.key_possession });
      }
      if (selfRecov) {
        if (!stored || sub.length !== stored.length + 1 || !info.signedByRecovery) c.fail('RECOVERY_ENTRY_REQUIRED');
        if (proof.rotation_kind === 'routine') c.fail('ROTATION_KIND_REQUIRED');
      }
      if (otherRecov && sub.length !== stored!.length) c.fail('RECOVERY_ENTRY_NOT_ALLOWED');
      if (stored && sub.length > stored.length && st.revoked) c.fail('DID_KEYS_FIXED');       // after a revocation the DID keys are fixed (PCF 3.5, 7.1)
      checkRotationFields(proof, selfRecov);
      // L4 (PCF 13 item 14, test 109): no two cards share a card, update, receiving or recovery key; "none" values may repeat
      if (!stored || sub.length > stored.length) await this.registerKeys(c, card, info);
      if (!head && (proof.revoked)) c.fail('REVOKED_AT_ISSUANCE');

      // revocation and freeze rules
      const newRevocation = proof.revoked && !(prev?.revoked ?? false);
      const issuerRevoked = issuerCard === card ? st.revoked : ((await c.tx.get<CardState>(`c/${issuerCard}/st`))?.revoked ?? false);
      const linkChanged = !!proof.successor && JSON.stringify(proof.successor) !== JSON.stringify(prev?.successor ?? null);
      const successorBy = linkChanged ? await this.checkLink(c, { proof, version: e.version, card, updaterCard, issuerCard, pol, logs, issuerRevoked }) : 'other' as const;
      // nobody backdates while the press is not OPEN: a change of a revocation's date waits for OPEN (the existing correction rule then applies)
      if (prev?.revoked && proof.revoked_at !== prev.revoked_at) c.gate('update.date_correction');
      // Round 7 (J2, W110): a revocation dated in the FUTURE (a press clock that was ahead) is moved back to now by the card's date-setting party's daily key; nothing else is moved without the recovery key
      const futureFix = !!prev?.revoked && !selfRecov && !recov && !!proof.revoked_at && !!prev.revoked_at && dateSetter !== 'committee' && dateSetter.card === updaterCard
        && Date.parse(prev.revoked_at) > Math.max(c.now, time) + DEGRADED_DATE_WINDOW_MS && Math.abs(Date.parse(proof.revoked_at) - Math.max(c.now, time)) <= DEGRADED_DATE_WINDOW_MS;
      if (prev?.revoked) checkUpdateOfRevoked(prev, proof, { updaterIsHolder: isHolder, updaterAllowedByPolicy: isIssuer || named || otherRecov || successorBy === 'policy_party', successorSetBy: successorBy, dateCorrection: { authorised: otherRecov || futureFix } });
      let dateDoubt: { press_time: number; last_certified: number; now: number } | null = null;
      if (newRevocation) {
        if (!(isIssuer || perms.revoke || isHolder)) c.fail('REVOCATION_NOT_ALLOWED');
        if (isHolder) checkRevoker(selfRecov ? 'self_recovery' : 'self_daily', { usedAsPolicyRootOrIssuer: st.issuing || issuerCard === card, hasRecoveryKey: !isNoneRecovery(info) });
        const fz0 = st.freeze;
        const isDateSetter = dateSetter !== 'committee' && dateSetter.card === updaterCard;
        dateDoubt = (await this.checkRevocationDateNow(c, { effective: Date.parse(proof.revoked_at!), signer: isHolder ? (selfRecov ? 'self_recovery' : 'self') : isDateSetter ? 'date_setting_daily' : 'named_party',
          cardIssuedOthers: st.issuing, isRoot: false, endedFreezeByNamedParty: !!fz0 && fz0.signer_card !== updaterCard })).doubt;
      }
      // a date before version 0 of the card has no meaning (C3), for a new revocation and for a correction
      if (proof.revoked && head && (newRevocation || (prev?.revoked && prev.revoked_at !== proof.revoked_at))) {
        const v0 = await c.tx.get<{ cert: Certificate }>(`c/${card}/e/${pad10(0)}`);
        if (v0 && Date.parse(proof.revoked_at!) < Date.parse(v0.cert.time)) c.fail('BACKDATE_NOT_ALLOWED');
      }
      const keyChange = !!stored && sub.length > stored.length;
      // entries after a swap's final checkpoint wait for re-certification; only a revocation goes through meanwhile (PR 8.2)
      if (st.unconfirmed === 'RECERTIFICATION_PENDING' && !newRevocation) c.fail('RECERTIFICATION_PENDING');
      if (st.hold && st.hold.until > c.now && !newRevocation && !selfRecov) c.fail('RECOVERY_HOLD');   // a revocation is never delayed by a hold (PCF 3.2, R4-M11)
      if (st.freeze && !newRevocation) {
        // the one exception: a recovery-key change with the SAME content key, once per freeze (PCF 7.2 item 6, tests 134, 187)
        if (!(selfRecov && prevKeySame && !st.freeze.recovery_used)) c.fail('CARD_FROZEN');
        st.freeze.recovery_used = true;
      }
      if (selfRecov) { st.recoveries = (st.recoveries ?? 0) + 1; st.hold = null; }
      void keyChange;
      if (st.revoked && !proof.revoked) c.fail('REVOKED_FINAL');
      // Q2 (provisional owner-delegate decision, W79): a holder may not extend or remove her own valid_until; only the issuer or an updater the policy names may
      if (head && isHolder && !isIssuer && !named && st.valid_until && !proof.revoked) {   // R3: a revocation is never refused for this
        const was = Date.parse(st.valid_until), now_ = proof.valid_until ? Date.parse(proof.valid_until) : Infinity;
        if (now_ > was) c.fail('VALID_UNTIL_EXTENDED');
      }

      // Round 7 (J6, W111): nobody sets a `valid_until` in the past, except to repeat the date the press already holds: it would end the card's earlier statements (the holder shortening to a date behind her)
      if (head && proof.valid_until && !isNoExpiry(proof.valid_until) && Date.parse(proof.valid_until) < c.now && !(st.valid_until && Date.parse(st.valid_until) === Date.parse(proof.valid_until))) c.failTime('VALID_UNTIL_IN_PAST');
      // round 6 (G7, same rule as R3), round 7 (J6, J7, W111): a revocation never moves the stored date later (any key); one that changes the content key must carry the earlier `valid_until`, or NO_EXPIRY
      // when the card never had one, so a verifier that cannot read the earlier version still knows (the refusal names the date to use)
      if (head && proof.revoked) {
        const stored = st.valid_until && !isNoExpiry(st.valid_until) ? Date.parse(st.valid_until) : null, given = proof.valid_until ? Date.parse(proof.valid_until) : null;
        if (stored !== null && given !== null && given > stored) c.fail('VALID_UNTIL_REQUIRED', st.valid_until!);
        if (!prevKeySame && given === null) c.fail('VALID_UNTIL_REQUIRED', stored !== null ? st.valid_until! : NO_EXPIRY);
      }

      // envelopes and allowed-recipient list: recomputed by the reader (R3-H1, R3-H4)
      const revokedOf = async (x: string) => (x === card ? st.revoked : ((await c.tx.get<CardState>(`c/${x}/st`))?.revoked ?? false));
      const recipients = new Map<string, Uint8Array>();
      recipients.set(card, kemKeyOfState(info.state));
      if (!(await revokedOf(issuerCard))) recipients.set(issuerCard, kemKeyOfState(issuerInfo.state));
      for (const r of [...pol.policy.key_recipients, ...(pol.auditors ?? [])]) {
        if (await revokedOf(r.card)) continue;
        const l = r.card === card ? sub : await this.logOf(c, r.card);
        if (!l) c.fail('RECIPIENT_UNKNOWN');
        recipients.set(r.card, kemKeyOfState(lastState(l!)));
      }
      checkRequiredEnvelopes(proofW.envelopes, K!, { net, card: ids.card, version: e.version, nonce: hdr.nonce }, [...recipients.values()]);
      const revokedSet = new Set<string>(); for (const x of [issuerCard, ...pol.policy.key_recipients.map((r) => r.card)]) if (await revokedOf(x)) revokedSet.add(x);
      checkAllowListComplete(allowEntries, allowNonce, requiredRecipientCards(pol.policy, issuerCard, pol.auditors ?? [], (x) => revokedSet.has(x)).map((x) => unhex(x, 32)));
      // ancestors named in the proof part must exist, open under the listed key and match (tests 12, 89)
      const anc = new Map<string, { blobHash: Uint8Array; proofBlob: ReturnType<typeof fromWire> }>();
      for (const a of proof.ancestors) {
        const ent = await c.tx.get<{ entry: RegistryEntry }>(`c/${a.card}/e/${pad10(a.version)}`); const w = await c.tx.get<WireBlob>(`c/${a.card}/p/${pad10(a.version)}`);
        if (ent && w) anc.set(`${a.card}/${a.version}`, { blobHash: unhex(ent.entry.blob, 32), proofBlob: fromWire(w) });
      }
      verifyAncestors(proof, { get: (cd, v) => anc.get(`${cd}/${v}`) ?? null }, net);
      // every version of every card an issuer issues carries an envelope sealed to the issuer's recovery receiving key; a card with one carries its own (PCF 3.5, 4.3)
      let issuerRecKey: Uint8Array | null = null;
      const ia = issuerCard === card ? null : proof.ancestors.find((a) => a.card === issuerCard);
      if (ia) { const got = anc.get(`${ia.card}/${ia.version}`); if (got) { const inner = schema.parseObject<ProofPart>(proofPartSchema, openBlob(unb64u(ia.key), { net, card: unhex(ia.card, 32), version: ia.version }, got.proofBlob)); if (inner.recovery_receiving_key) issuerRecKey = unb64u(inner.recovery_receiving_key); } }
      const recKeys = [...(proof.recovery_receiving_key ? [unb64u(proof.recovery_receiving_key)] : []), ...(issuerRecKey ? [issuerRecKey] : [])];
      checkRequiredEnvelopes(proofW.envelopes, K!, { net, card: ids.card, version: e.version, nonce: hdr.nonce }, recKeys);

      // 7b. limits (PR 10.2, PCF 4.6): the first revocation of a card is accepted beyond every cap
      const lim = c.limits(), day = Math.floor(c.now / DAY);
      const firstRevocation = newRevocation && !st.revoked;
      const reserved = isIssuer || perms.revoke || selfRecov || otherRecov;
      const count = e.version + 1, pbytes = proofW.headerBytes.length + proofW.ciphertext.length + proofW.envelopes.length * 1200, cbytes = contentW ? contentW.headerBytes.length + contentW.ciphertext.length : 0;
      if (proofW.envelopes.length > lim.envelopes_per_header) c.fail('TOO_MANY_ENVELOPES');
      if (allowEntries.length > lim.allowed_recipients_per_version) c.fail('TOO_MANY_ALLOWED_RECIPIENTS');
      if (proof.ancestors.length > lim.ancestors_per_card) c.fail('TOO_MANY_ANCESTORS');
      if ((pol.auditors ?? []).length > lim.auditors_per_policy) c.fail('TOO_MANY_AUDITORS');
      if (!firstRevocation) {
        const dateCorrection = !!prev?.revoked && prev.revoked_at !== proof.revoked_at;
        const firstLink = !!prev?.revoked && !prev.successor && !!proof.successor;
        const pr = (st.post_rev ??= { versions: 0, corrections: 0, first_link_used: false });
        if (st.revoked) {   // an update of a revoked card
          if (dateCorrection) { if (++pr.corrections > lim.date_corrections) c.fail('CORRECTION_LIMIT'); }
          else if (firstLink && !pr.first_link_used) pr.first_link_used = true;     // own allowance (R5-M5)
          else {
            if (pr.versions >= lim.post_revocation_versions) c.fail('POST_REVOCATION_LIMIT');
            if ((await c.bump(`lim/postrev/${card}/${day}`, DAY)) > lim.post_revocation_per_day) c.fail('POST_REVOCATION_LIMIT');
            pr.versions += 1;
          }
        } else if (head) {
          if (count > lim.versions_per_card) c.fail('VERSION_LIMIT');
          if (!reserved && count > lim.versions_per_card - lim.versions_reserved) c.fail('VERSION_LIMIT');
          if (!reserved && (await c.bump(`lim/upd/${card}/${day}`, DAY)) > lim.updates_per_card_per_day) c.fail('UPDATE_RATE_LIMIT');
        }
        if (pbytes > lim.proof_blob_bytes - (reserved ? 0 : lim.proof_reserve_bytes) || cbytes > lim.content_blob_bytes - (reserved ? 0 : lim.content_reserve_bytes)) c.fail('BLOB_TOO_LARGE');
        if (stored && sub.length > stored.length) {   // DID log: 8 of 64 entries are for the recovery key; 16 more ordinary entries after a recovery entry (Q-recovery-capacity)
          const rec = st.recoveries ?? 0;
          if (selfRecov) {
            if ((await c.bump(`lim/rec/${card}/${day}`, DAY)) > lim.recovery_entries_per_day) c.fail('RECOVERY_DAILY_LIMIT');
            if (sub.length > lim.did_log_entries + lim.ordinary_after_recovery * rec) c.fail('DID_LOG_FULL');
          } else if (sub.length - rec > lim.did_log_entries - lim.did_log_recovery_reserved + lim.ordinary_after_recovery * rec) c.fail('DID_LOG_FULL');
        }
      }
      // new cards per issuing card per day, an alarm at 80%, and the storage budget per community (R4-M14, R3-M12)
      const ist = issuerCard === card ? st : ((await c.tx.get<CardState>(`c/${issuerCard}/st`)) ?? freshState());
      if (!head && issuerCard !== card) {
        const cap = Math.max(lim.new_cards_per_issuer_per_day, pol.policy.parties.new_cards_per_day), nn = await c.bump(`lim/new/${issuerCard}/${day}`, DAY);
        if (nn > cap) c.fail('NEW_CARDS_LIMIT');
        if (nn === Math.ceil((cap * lim.new_cards_alarm_pct) / 100)) { await notice(c, issuerCard, ist, 'new_cards_near_limit', { used: nn, cap }); await c.alarm('new_cards_near_limit', { issuer: issuerCard, used: nn, cap }); }
      }
      const bytesKey = `meta/bytes/${issuerCard}`, used = (await c.tx.get<number>(bytesKey)) ?? 0, total = (await c.tx.get<number>('meta/bytes/total')) ?? 0, add = pbytes + cbytes;
      const trustReducingWrite = proof.revoked || recov;
      if (!trustReducingWrite && (used + add > (lim.community_storage_bytes * (100 - lim.storage_reserve_pct)) / 100 || (lim.overall_storage_bytes > 0 && total + add > (lim.overall_storage_bytes * (100 - lim.storage_reserve_pct)) / 100))) c.fail('STORAGE_BUDGET');
      if (used < (lim.community_storage_bytes * lim.storage_alarm_pct) / 100 && used + add >= (lim.community_storage_bytes * lim.storage_alarm_pct) / 100) { await c.alarm('storage_near_budget', { issuer: issuerCard, used: used + add }); await notice(c, issuerCard, ist, 'storage_near_budget', {}, 'issuance'); }
      await c.tx.put(bytesKey, used + add); await c.tx.put('meta/bytes/total', total + add);
      if (!st.near_notified && (count >= Math.floor((lim.versions_per_card * lim.near_limit_pct) / 100) || pbytes >= (lim.proof_blob_bytes * lim.near_limit_pct) / 100 || cbytes >= (lim.content_blob_bytes * lim.near_limit_pct) / 100)) {
        st.near_notified = true; await notice(c, issuerCard, ist, 'card_near_limit', { card, version: e.version }, 'issuance');
      }

      // 8. commit: entry, certificate, blobs, log, keys, state; the freeze ends when the revoked version is certified
      const cert = await certify(c, 'card', e, e.version, time);
      const wireProof: WireBlob = { header: req.proof_blob.header, ciphertext: req.proof_blob.ciphertext, envelopes: req.proof_blob.envelopes ?? [] };
      await c.tx.put(`c/${card}/e/${pad10(e.version)}`, { entry: e, cert });
      await c.tx.put(`c/${card}/p/${pad10(e.version)}`, wireProof);
      await c.tx.put(`c/${card}/k/${pad10(e.version)}`, req.content_blob);
      await c.tx.put(`c/${card}/did`, sub);
      if (head && proof.subcard_epoch > (prev?.subcard_epoch ?? 0)) await c.tx.put(`c/${card}/ebump`, { len: sub.length });
      if (keyChange) await this.keyChangeNotice(c, card, lastState(stored!), sub[sub.length - 1]!.versionId, e.version, proof.rotation_kind);
      await c.tx.put(`c/${card}/issuer`, issuerCard);
      await c.tx.put(`c/${card}/fetch`, { pk: req.fetch_public_key, version: e.version });
      await c.tx.put(`c/${card}/allow`, sealAllow(cfg.storageKey, card, req.allow_list));
      const nh: Head = { version: e.version, entry_digest: hex(entryDigest(e)), blob: e.blob, time: cert.time, updater: updaterCard };
      await c.tx.put(`c/${card}/head`, nh);
      if (proof.revoked) { st.revoked = true; if (st.freeze) await endFreeze(c, card, st, time, false); }
      if (keyChange && proof.rotation_kind !== 'routine') {
        await freezeOffersOf(c, card, 'compromised_rotation');   // open offers of this issuer wait for its confirmation (2.6)
        // a rotation declared compromised or by the recovery key ends every freeze this card's older keys made (PCF 7.2 item 8, test 150)
        for (const [k] of await c.tx.list<unknown>(`fz/${card}/`)) {
          const target = k.split('/')[2]!; const tst = target === card ? st : ((await c.tx.get<CardState>(`c/${target}/st`)) ?? freshState());
          if (tst.freeze && tst.freeze.signer_card === card && tst.freeze.signer_key_ref !== sub[sub.length - 1]!.versionId) {
            await endFreeze(c, target, tst, time, false); await notice(c, target, tst, 'freeze_ended_by_rotation');
            if (target !== card) await c.tx.put(`c/${target}/st`, tst);
          }
        }
      }
      if (dateDoubt && newRevocation) {   // round 9 (K3, W123): the date came from a clock in doubt; the card and its issuer are told, and so is the caller
        const info9 = { dated: proof.revoked_at!, press_time: iso(dateDoubt.press_time), last_certified: iso(dateDoubt.last_certified), version: e.version };
        await notice(c, card, st, 'revocation_clock_in_doubt', info9);
        if (issuerCard !== card) await notice(c, issuerCard, ist, 'revocation_clock_in_doubt', { ...info9, card });
        await c.alarm('revocation_dated_clock_in_doubt', { card, ...info9 });
      }
      if (linkChanged) {   // a successor_link notice to the old card's security queue and to the successor card's (PCF 3.5, 7.3; test 138)
        const link = proof.successor as unknown as { new_card: string };
        await notice(c, card, st, 'successor_link', { old_card: card, new_card: link.new_card, version: e.version });
        const nst = await c.tx.get<CardState>(`c/${link.new_card}/st`);
        if (nst) { await notice(c, link.new_card, nst, 'successor_link', { old_card: card, new_card: link.new_card, version: e.version }); await c.tx.put(`c/${link.new_card}/st`, nst); }
      }
      if (!head && issuerCard !== card && issuerRecKey) {   // the issuer's issued-card index (PCF 3.5, R3-H4)
        const seq = ((await c.tx.get<number>(`idxseq/${issuerCard}`)) ?? 0) + 1, nonce = issuedNonce(issuerCard, seq);
        const env = sealEnvelope(unhex(card, 32), issuerRecKey, { net, card: unhex(issuerCard, 32), version: seq, nonce }, 'random');
        await c.tx.put(`idxseq/${issuerCard}`, seq);
        await c.tx.put(`idx/${issuerCard}/${pad10(seq)}`, { v: 1, kind: 'issued-card', net, seq, sealed: b64u(new Uint8Array([...env.tag, ...env.sealed])) });
        await notice(c, issuerCard, ist, 'card_issued', { seq }, 'issuance');
      }
      ist.issuing = true;
      if (issuerCard !== card) await c.tx.put(`c/${issuerCard}/st`, ist);
      // a revoked card's stored date never moves later (J7): the earlier of the two stays
      // Round 7 (E1, W114): a raised epoch cuts off every older sub-card (V7, R5), so the count of active ones starts again; a holder who recovered without the old documents is not locked out by them
      if (head && prev && proof.subcard_epoch > prev.subcard_epoch && (await c.tx.get(`scc/${card}`)) !== undefined) await c.tx.put(`scc/${card}`, 0);
      st.epoch = proof.subcard_epoch;
      st.valid_until = proof.revoked && st.valid_until && !isNoExpiry(st.valid_until) && (!proof.valid_until || Date.parse(proof.valid_until) > Date.parse(st.valid_until)) ? st.valid_until : (proof.valid_until ?? null);
      await c.tx.put(`c/${card}/st`, st);
      return { certificate: cert, attestation: await attestation(c, e, c.now), ...(dateDoubt && newRevocation ? { revocation_clock_in_doubt: { dated: proof.revoked_at!, press_time: iso(dateDoubt.press_time), last_certified: iso(dateDoubt.last_certified) } } : {}) };
    }
  }


  /** Open the stored proof part of one version with a content key; loads the DID logs the signatures need. */
  /** @internal */ async openVersion(c: Ctx, card: string, version: number, K: Uint8Array) {
    const ent = await c.tx.get<{ entry: RegistryEntry }>(`c/${card}/e/${pad10(version)}`);
    const pw = await c.tx.get<WireBlob>(`c/${card}/p/${pad10(version)}`);
    if (!ent || !pw) c.fail('NO_SUCH_VERSION');
    const blob = fromWire(pw!), ids = { net: this.cfg.net, card: unhex(card, 32), version };
    const plain = schema.parseObject<ProofPart>(proofPartSchema, openBlob(K, ids, blob));
    const logs = new Map<string, DidLog>();
    for (const x of [card, cardIdHex(plain.issuer.scid), plain.updater_ref.card]) { const l = await this.logOf(c, x); if (l) logs.set(x, l); }
    const proof = verifyProofPart({ K, net: this.cfg.net, card: ids.card, version, proofBlob: blob, expectedBlobHash: unhex(ent!.entry.blob, 32), keys: this.keysFrom(logs) });
    return { proof, ids, entry: ent!.entry };
  }
  /** @internal */ nonceOf(pw: WireBlob) { return parseHeaderCore(unb64u(pw.header)).header.nonce; }
  /** @internal */ async sealedFor(c: Ctx, card: string, version: number, env: Env | undefined): Promise<Uint8Array> {
    const pw = await c.tx.get<WireBlob>(`c/${card}/p/${pad10(version)}`);
    if (!pw) c.fail('NO_SUCH_VERSION');
    const K = this.openSealed(env, card, version, this.nonceOf(pw!), c);
    if (!K) c.fail('SEALED_KEY_INVALID');
    return K!;
  }
  /** Common time rules of a signed order: at most 2 minutes ahead, valid at most 10 minutes, id remembered (PCF 7.2 item 1). */
  /** @internal */ async orderTime(c: Ctx, id: string, signed_at: string | null, expires_at: string, maxLifeMs = 10 * MIN) {
    const exp = Date.parse(expires_at), signed = signed_at ? Date.parse(signed_at) : null;
    if (signed !== null && signed > c.now + 2 * MIN) c.failPublic('CLOCK_SKEW');
    if (signed !== null && exp - signed > maxLifeMs) c.fail('ORDER_TOO_LONG');
    if (!Number.isFinite(exp) || c.now > exp || (signed !== null && signed < c.now - 10 * MIN)) c.failTime('ORDER_EXPIRED');
    const seen = await c.tx.get<{ until: number }>(`ord/${id}`);
    if (seen && seen.until > c.now) c.fail('ORDER_REPLAY');
    return exp;
  }
  /** @internal */ async rememberOrder(c: Ctx, id: string, exp: number) { await c.tx.put(`ord/${id}`, { until: Math.max(exp + 10 * MIN, c.now + 30 * MIN) }); }

  // =====================================================================================================================
  // Freeze (PCF 7.2): a revocation order freezes the card; the press keeps no content key
  // =====================================================================================================================
  async revocationOrder(o: RevocationOrder): Promise<Res<{ frozen_since: string; frozen_until: string; renewed: boolean }>> {
    return this.exec('revocation_order', async (c) => {
      const cfg = this.cfg, lim = c.limits();
      if (!o || o.kind !== 'revocation-order' || o.net !== cfg.net || !HEX64.test(o.card) || !HEX64.test(o.signer_card) || !HEX32.test(o.order_id) || !Number.isInteger(o.version)) c.fail('BAD_REQUEST');
      const head = await c.tx.get<Head>(`c/${o.card}/head`);
      if (!head) c.fail('NO_SUCH_CARD');
      const sk = currentKeyFor(await this.logOf(c, o.signer_card), o.key_ref);
      if (!sk || !checkRevocationOrder(o, sk)) c.fail('ORDER_SIGNATURE_INVALID');
      // the signature is good: the reader opens version V with the key sealed to it and applies the authority rule, then discards the key
      const K = await this.sealedFor(c, o.card, o.version, o.sealed_keys.find((x) => x.press === cfg.pressId)?.sealed);
      const { proof } = await this.openVersion(c, o.card, o.version, K);
      const pol = await this.policyOf(c, proof.policy, proof.ancestors);
      const issuerCard = cardIdHex(proof.issuer.scid), isIssuer = o.signer_card === issuerCard;
      const signerSt = await c.tx.get<CardState>(`c/${o.signer_card}/st`);
      if (!(isIssuer || permissionsOf(pol.policy, o.signer_card, true).freeze) || signerSt?.revoked) c.fail('NOT_PERMITTED');
      c.authed = true;
      const exp = await this.orderTime(c, o.order_id, o.signed_at, o.expires_at);
      const n = await c.bump(`lim/ord/${o.signer_card}/${Math.floor(c.now / HOUR)}`, HOUR); // counted after the signature check
      if (n > lim.orders_per_signer_per_hour) c.fail('ORDER_RATE_LIMIT');
      const st = await loadState(c, o.card);
      if (st.revoked) c.fail('ALREADY_REVOKED');
      let renewed = false;
      if (st.freeze) {
        if (st.freeze.signer_card !== o.signer_card) c.fail('CARD_FROZEN');           // a second order cannot replace the freeze
        if (st.freeze.renewals >= 1) c.fail('FREEZE_RENEWAL_USED');
        st.freeze.until = Math.max(st.freeze.until, st.freeze.since + lim.freeze_max_days * DAY); // never shorter
        st.freeze.renewals = 1; renewed = true;
      } else {
        if ((isIssuer ? (st.cooldown_by[o.signer_card] ?? 0) : st.cooldown_card) > c.now) c.fail('FREEZE_COOLDOWN');
        if ((await c.tx.list(`fz/${o.signer_card}/`)).length >= lim.max_freezes_per_signer) c.fail('FREEZE_LIMIT');
        const f: Freeze = { signer_card: o.signer_card, signer_key_ref: o.key_ref, order_id: o.order_id, since: secs(c.now), until: secs(c.now) + lim.freeze_days * DAY, renewals: 0,
          order_hash: hex(H('mcp/revocation/v1/order-hash', canonBytes(o))) };
        st.freeze = f;
        await c.tx.put(`fz/${o.signer_card}/${o.card}`, { since: f.since });
        await notice(c, o.card, st, 'card_frozen', { frozen_since: iso(f.since), freeze_until: iso(f.until) });
      }
      await c.tx.put(`c/${o.card}/st`, st);
      await this.rememberOrder(c, o.order_id, exp);
      return { frozen_since: iso(st.freeze!.since), frozen_until: iso(st.freeze!.until), renewed };
    });
  }

  /** Every key change posts a notice sealed to the PREVIOUS receiving key, collectable with the PREVIOUS signing key for 30 days (PCF 3.2, test 99). */
  private async keyChangeNotice(c: Ctx, card: string, prev: EntryInfo['state'], newRef: string, version: number, kind: string) {
    const seqKey = `kn/${card}/seq`, seq = ((await c.tx.get<number>(seqKey)) ?? 0) + 1;
    const noticeKey = randomBytes(32), nonce = randomBytes(24);
    const body = canonBytes({ kind: 'key_changed', card, version, new_key_ref: newRef, rotation_kind: kind, time: iso(c.now) });
    const sealedBody = aeadSeal(noticeKey, 'notice', unhex(card, 32), body);
    const env = sealEnvelope(noticeKey, kemKeyOfState(prev), { net: this.cfg.net, card: unhex(card, 32), version: seq, nonce }, 'random');
    await c.tx.put(seqKey, seq);
    await c.tx.put(`kn/${card}/${pad10(seq)}`, { time: c.now, expires: c.now + 30 * DAY, prev_sig_pk: b64u(sigKeyOfStateLocal(prev)), version, nonce: b64u(nonce),
      key: { tag: b64u(env.tag), sealed: b64u(env.sealed) }, body: { nonce: b64u(sealedBody.nonce), commitment: b64u(sealedBody.commitment), ct: b64u(sealedBody.ciphertext) } });
  }
  /** Collect key-change notices with a challenge signed by a PREVIOUS signing key of the card, within 30 days. */
  async getKeyNotices(req: { card: string; challenge: HeaderChallengeWire }) {
    return this.exec('get_key_notices', async (c) => {
      const ch = req.challenge.challenge as { card: string; requester: string; press: string; net: string; time: string; signer: string };
      try { schema.validate(headerChallengeSchema, ch); } catch { c.fail('BAD_REQUEST'); }
      if (ch.card !== req.card || ch.requester !== req.card || ch.press !== this.cfg.pressId || ch.net !== this.cfg.net || ch.signer !== 'current' || Math.abs(c.now - Date.parse(ch.time)) > 60_000) c.fail('BAD_REQUEST');
      const items = (await c.tx.list<{ time: number; expires: number; prev_sig_pk: string; version: number; nonce: string; key: Env; body: unknown }>(`kn/${req.card}/0`)).map(([, v]) => v);
      const mine = items.filter((n) => n.expires > c.now && verifyObject(CTX.headerChallenge, ch, unb64u(req.challenge.signature), unb64u(n.prev_sig_pk)));
      if (mine.length === 0) c.fail('BAD_REQUEST');
      c.authed = true;
      return { notices: mine.map((n, i) => ({ seq: i + 1, time: iso(n.time), expires: iso(n.expires), version: n.version, nonce: n.nonce, key: n.key, body: n.body })) };
    });
  }

  /** The issuer collects its issued-card index with a challenge signed by its CURRENT key (after a recovery, the new key). */
  async getIssuedIndex(req: { card: string; challenge: HeaderChallengeWire; from_seq?: number }) {
    return this.exec('get_issued_index', async (c) => {
      const ch = req.challenge.challenge as { card: string; requester: string; press: string; net: string; time: string; signer: string };
      try { schema.validate(headerChallengeSchema, ch); } catch { c.fail('BAD_REQUEST'); }
      const key = currentKeyOfLog(await this.logOf(c, req.card));
      if (!key || ch.signer !== 'current' || ch.card !== req.card || ch.requester !== req.card || ch.press !== this.cfg.pressId || ch.net !== this.cfg.net || Math.abs(c.now - Date.parse(ch.time)) > 60_000
        || !verifyObject(CTX.headerChallenge, ch, unb64u(req.challenge.signature), key)) c.fail('BAD_REQUEST');
      c.authed = true;
      const items = (await c.tx.list<{ seq: number }>(`idx/${req.card}/`)).map(([, v]) => v).filter((i) => i.seq > (req.from_seq ?? 0));
      return { items, last_seq: (await c.tx.get<number>(`idxseq/${req.card}`)) ?? 0 };
    });
  }
  /** Items are compacted only when the issuer signs `issued-ack` with its RECOVERY key; a daily-key ack is refused (PCF 3.5, R4-M5). */
  async ackIssued(a: import('../../press-core/src/index.js').IssuedAck) {
    return this.exec('ack_issued', async (c) => {
      try { schema.validate(issuedAckSchema, a); } catch { c.fail('BAD_REQUEST'); }
      const lg = await this.logOf(c, a.issuer), li = lg ? verifyDidLog(lg).entries.at(-1) : undefined, pk = unb64u(a.recovery_public_key);
      const { signature, ...body } = a;
      if (a.net !== this.cfg.net || !lg || !li || !recoveryKeyMatches(pk, li) || !verifyObject(CTX.issuedAck, body, unb64u(signature), pk)) c.fail('BAD_REQUEST');
      c.authed = true;
      let removed = 0;
      for (const [k, v] of await c.tx.list<{ seq: number }>(`idx/${a.issuer}/`)) if (v.seq <= a.up_to_seq) { await c.tx.delete(k); removed++; }
      return { removed };
    });
  }

  /** Validates the successor link inside a revoked version (PCF 3.5, 7.3). Returns who signed it. */
  /** L4: record the keys of a new DID entry under their hash; a key already held by another card refuses the update (`KEY_SHARED`). */
  private async registerKeys(c: Ctx, card: string, info: import('../../press-core/src/index.js').EntryInfo): Promise<void> {
    const vms = (info.state.verificationMethod as { id: string; publicKeyMultibase: string }[] | undefined) ?? [];
    const items: [string, string][] = [['update', info.updateKey]];
    for (const v of vms) items.push([v.id.startsWith('#sig-') ? 'card' : 'receiving', v.publicKeyMultibase]);
    if (!isNoneRecovery(info)) items.push(['recovery', info.nextHashes[0]!]);
    const kem = info.state.recoveryReceivingKeyHash as string | undefined;
    if (kem && kem !== NONE_RECOVERY_KEM_HASH) items.push(['recovery-receiving', kem]);
    const rows = items.filter(([, v]) => v).map(([role, v]) => [`kx/${hex(H('mcp/kx/v1/' + role, new TextEncoder().encode(v)))}`, role] as [string, string]);
    // a card's update key or card key must not double as another role either
    const seenHere = new Set<string>();
    for (const [k] of rows) { if (seenHere.has(k)) c.fail('KEY_SHARED'); seenHere.add(k); }
    for (const [k] of rows) { const other = await c.tx.get<string>(k); if (other !== undefined && other !== card) c.fail('KEY_SHARED'); }
    for (const [k] of rows) await c.tx.put(k, card);
  }
  private async checkLink(c: Ctx, a: { proof: ProofPart; version: number; card: string; updaterCard: string; issuerCard: string; pol: import('./types.js').PolicyView; logs: Map<string, DidLog>; issuerRevoked: boolean }): Promise<'issuer' | 'policy_party'> {
    const s = a.proof.successor as unknown as { v: 1; kind: 'successor'; net: string; old_card: string; new_card: string; old_version: number; key_ref: string; signer: string; recovery_public_key?: string; signature: string };
    try { schema.validate(successorSchema, s); } catch { c.fail('SUCCESSOR_BAD_FIELDS'); }
    if (!a.proof.revoked) c.fail('SUCCESSOR_ON_ACTIVE_CARD');
    if (s.net !== this.cfg.net || s.old_card !== a.card || s.old_version !== a.version || s.new_card === a.card) c.fail('SUCCESSOR_BAD_FIELDS');
    const recoveryKind = s.signer.endsWith('_recovery'), partyKind = s.signer.startsWith('policy_party');
    let signerCard = a.issuerCard;
    if (partyKind) {
      if (!a.issuerRevoked) c.fail('SUCCESSOR_ISSUER_NOT_REVOKED');          // permission to revoke gives no power to link (R5-H2)
      signerCard = a.updaterCard;
      if (!a.pol.policy.parties.link_signers.some((r) => r.card === signerCard)) c.fail('SUCCESSOR_SIGNER_NOT_LISTED');
      if (((await c.tx.get<CardState>(`c/${signerCard}/st`))?.revoked ?? false)) c.fail('SUCCESSOR_SIGNER_REVOKED');
    } else {
      if (a.issuerRevoked) c.fail('SUCCESSOR_ISSUER_REVOKED');
      if (a.updaterCard !== a.issuerCard) c.fail('SUCCESSOR_SIGNER_MISMATCH');
    }
    const log = a.logs.get(signerCard) ?? (await this.logOf(c, signerCard));
    if (!log) c.fail('SUCCESSOR_SIGNER_UNKNOWN');
    let key: Uint8Array | null;
    if (recoveryKind) {
      const pk = s.recovery_public_key ? unb64u(s.recovery_public_key) : null, li = verifyDidLog(log!).entries.at(-1)!;
      key = pk && s.key_ref === log![log!.length - 1]!.versionId && recoveryKeyMatches(pk, li) ? pk : null;
    } else key = currentKeyFor(log, s.key_ref);                                // a retired key signs nothing (PCF 13 item 16)
    if (!key) c.fail('SUCCESSOR_KEY_NOT_CURRENT');
    const { signature, ...body } = s;
    if (!verifyObject(CTX.successor, body, unb64u(signature), key!)) c.fail('SUCCESSOR_SIGNATURE_INVALID');
    const n = await c.bump(`lim/link/${signerCard}/${Math.floor(c.now / DAY)}`, DAY);   // counted per signing party
    if (n > c.limits().successor_links_per_issuer_per_day && !recoveryKind) c.fail('LINK_LIMIT_RECOVERY_REQUIRED');
    return partyKind ? 'policy_party' : 'issuer';
  }

  /** A recovery hold (PCF 3.2): for 10 minutes every other key change and ordinary update is refused so the recovery entry lands on the head that will stand. */
  async recoveryHold(h: RecoveryHold): Promise<Res<{ hold_until: string }>> {
    return this.exec('recovery_hold', async (c) => {
      try { schema.validate(recoveryHoldSchema, h); } catch { c.fail('BAD_REQUEST'); }
      if (h.net !== this.cfg.net) c.fail('BAD_REQUEST');
      const head = await c.tx.get<Head>(`c/${h.card}/head`), lg = await this.logOf(c, h.card);
      const li = lg ? verifyDidLog(lg).entries.at(-1) : undefined;
      const pk = unb64u(h.recovery_public_key);
      const { signature, ...body } = h;
      if (!head || !lg || !li || !recoveryKeyMatches(pk, li) || !verifyObject(CTX.recoveryHold, body, unb64u(signature), pk)) c.fail('BAD_REQUEST');
      c.authed = true;
      const exp = await this.orderTime(c, h.order_id, h.signed_at, h.expires_at);
      if (h.version !== head!.version) c.fail('HOLD_STALE_VERSION');
      const n = await c.bump(`lim/hold/${h.card}`, HOUR);
      if (n > c.limits().holds_per_card_per_hour) c.fail('HOLD_LIMIT');
      const st = await loadState(c, h.card);
      st.hold = { until: c.now + c.limits().hold_minutes * MIN, version: h.version, order_id: h.order_id, at: c.now };
      await c.tx.put(`c/${h.card}/st`, st);
      await this.rememberOrder(c, h.order_id, exp);
      return { hold_until: iso(st.hold.until) };
    });
  }

  async freezeCancel(o: FreezeCancel): Promise<Res<{ cooldown_until: string }>> {
    return this.exec('freeze_cancel', async (c) => {
      if (!o || o.kind !== 'freeze-cancel' || o.net !== this.cfg.net || !HEX64.test(o.card) || !HEX32.test(o.order_id)) c.fail('BAD_REQUEST');
      const st = await loadState(c, o.card);
      const f = st.freeze;
      if (!f || f.order_id !== o.order_id) c.fail('NO_SUCH_FREEZE');
      const sk = currentKeyFor(await this.logOf(c, f!.signer_card), o.key_ref);
      if (!sk || !checkFreezeCancel(o, sk)) c.fail('ORDER_SIGNATURE_INVALID');
      c.authed = true;
      await this.orderTime(c, 'cancel-' + o.order_id, o.signed_at, o.expires_at);
      await endFreeze(c, o.card, st, c.now, true);
      await notice(c, o.card, st, 'freeze_cancelled');
      await c.tx.put(`c/${o.card}/st`, st);
      return { cooldown_until: iso(st.cooldown_by[f!.signer_card] ?? 0) };
    });
  }

  // =====================================================================================================================
  // Deletion (PCF 6.1, 6.2, 4.3)
  // =====================================================================================================================
  private async isRevoked(c: Ctx, card: string): Promise<boolean> { return (await c.tx.get<CardState>(`c/${card}/st`))?.revoked ?? false; }

  async deletionOrder(req: { order: DeletionOrder; sealed_key?: Env; version_keys?: Record<string, Env> }): Promise<Res<{ certificate: Certificate; receipt: { order_digest: string; versions: number[]; deleted_at: string; press: string; signature: string } }>> {
    return this.exec('deletion_order', async (c) => {
      const cfg = this.cfg, o = req.order;
      if (!o || o.kind !== 'deletion' || o.net !== cfg.net || !HEX64.test(o.card) || !HEX64.test(o.requester) || !HEX32.test(o.order_id) || !Array.isArray(o.versions)
        || o.versions.length === 0 || o.versions.length > 64 || !o.versions.every((v) => Number.isInteger(v) && v >= 0) || !/^[a-z0-9_]{1,64}$/.test(o.reason)) c.fail('BAD_REQUEST');
      if ((await c.tx.get(`sc/${o.card}/head`)) || (await c.tx.get(`of/${o.card}/head`))) c.failPublic('DELETION_TARGET_INVALID');   // a sub-card or offer object is not content (rev 7, 1.7)
      const head = await c.tx.get<Head>(`c/${o.card}/head`);
      if (!head) c.fail('NO_SUCH_CARD');
      // a revoked card's last key still signs its holder's deletion orders (PCF 6.2, R3-L4): only "current key" is required, not "not revoked"
      const sk = currentKeyFor(await this.logOf(c, o.requester), o.key_ref);
      if (!sk || !checkDeletionOrderSig(o, sk)) c.fail('ORDER_SIGNATURE_INVALID');
      const Kh = await this.sealedFor(c, o.card, head!.version, req.sealed_key);
      const { proof: hp } = await this.openVersion(c, o.card, head!.version, Kh);
      const pol = await this.policyOf(c, hp.policy, hp.ancestors);
      const issuerCard = cardIdHex(hp.issuer.scid);
      const role = o.requester === o.card ? 'holder' : o.requester === issuerCard ? 'issuer' : pol.deletion?.named?.includes(o.requester) ? 'named_party' : null;
      if (!role) c.fail('NOT_PERMITTED');
      c.authed = true;
      if (role !== 'holder' && await this.isRevoked(c, o.requester)) c.fail('REQUESTER_REVOKED');   // C3 (code review 2): only the holder's own order outlives a revocation
      const exp = await this.orderTime(c, o.order_id, null, o.expires_at, 365 * DAY);
      const st = await loadState(c, o.card);
      const vs = [...new Set(o.versions)].sort((a, b) => a - b);
      for (const v of vs) {   // refused whole: every version is checked before anything is changed
        if (v > head!.version) c.fail('DELETION_NO_SUCH_VERSION');
        if (v === head!.version) c.fail('DELETION_LATEST_VERSION');
        if (!(await c.tx.get(`c/${o.card}/e/${pad10(v)}`))) c.fail('DELETION_NO_SUCH_VERSION');
        if (role === 'holder') {
          const cw = await c.tx.get<WireBlob>(`c/${o.card}/k/${pad10(v)}`);
          const holderMay = pol.deletion?.holder_may;
          if (!cw) { checkDeletionOrder({ requester: 'holder', holderCard: o.card, content: emptyContent(), version: v, latestVersion: head!.version, policyLetsHolderDelete: holderMay, frozen: !!st.freeze }); continue; }
          const Kv = req.version_keys?.[String(v)] ? this.openSealed(req.version_keys[String(v)], o.card, v, this.nonceOf((await c.tx.get<WireBlob>(`c/${o.card}/p/${pad10(v)}`))!), c) : null;
          if (!Kv) c.fail('DELETION_KEYS_REQUIRED');
          const { proof, ids } = await this.openVersion(c, o.card, v, Kv!);
          const cr = checkContent(Kv!, proof, ids, { headerBytes: unb64u(cw.header), ciphertext: unb64u(cw.ciphertext) }, { isLatest: false, deletionCertified: false });
          if (cr.kind !== 'ok') c.fail('CONTENT_MISSING');
          checkDeletionOrder({ requester: 'holder', holderCard: o.card, content: (cr as { content: ReturnType<typeof emptyContent> }).content, version: v, latestVersion: head!.version, policyLetsHolderDelete: holderMay, frozen: !!st.freeze });
        }
      }
      for (const v of vs) { await c.tx.delete(`c/${o.card}/k/${pad10(v)}`); if (!st.deletions.includes(v)) st.deletions.push(v); }
      await c.tx.put(`c/${o.card}/st`, st);
      const entry: DeletionEntry = { kind: 'deletion', net: cfg.net, obj: deletionObjId(o.card, o.order_id), order_hash: orderHash(o), prev: ZERO_PREV };
      const time = await this.timeFor(c, true);
      const cert = await certify(c, 'deletion', entry, 0, time);
      await c.tx.put(`o/${entry.obj}`, { entry, cert });
      await c.tx.put(`c/${o.card}/delord/${o.order_id}`, { order: o, obj: entry.obj, time: cert.time, versions: vs });
      await this.rememberOrder(c, o.order_id, exp);
      const rb = { order_digest: hex(entryDigest(entry)), versions: vs, deleted_at: cert.time, press: cfg.pressId };
      return { certificate: cert, receipt: { ...rb, signature: b64u(signObject('mcp/deletion/v1/receipt', rb, cfg.certKey.secretKey)) } };
    });
  }

  async envelopeDeletionOrder(req: { order: EnvelopeDeletionOrder }): Promise<Res<{ certificate: Certificate }>> {
    return this.exec('envelope_deletion_order', async (c) => {
      const o = req.order;
      if (!o || o.kind !== 'envelope-deletion' || o.net !== this.cfg.net || !HEX64.test(o.card) || !HEX64.test(o.requester) || !HEX32.test(o.order_id) || !Array.isArray(o.versions) || o.versions.length === 0) c.fail('BAD_REQUEST');
      const head = await c.tx.get<Head>(`c/${o.card}/head`);
      if (!head) c.fail('NO_SUCH_CARD');
      const sk = currentKeyFor(await this.logOf(c, o.requester), o.key_ref);
      if (!sk || !checkEnvelopeDeletionSig(o, sk)) c.fail('ORDER_SIGNATURE_INVALID');
      // who may order: the holder (needs the issuer's agreement) or the issuer. The issuer is named by the card's own version 0.
      const v0 = await c.tx.get<WireBlob>(`c/${o.card}/p/${pad10(0)}`);
      const issuerCard = await c.tx.get<string>(`c/${o.card}/issuer`);
      if (!v0 || !issuerCard) c.fail('NO_SUCH_CARD');
      const role = o.requester === o.card ? 'holder' : o.requester === issuerCard ? 'issuer' : null;
      if (!role) c.fail('NOT_PERMITTED');
      c.authed = true;
      if (role !== 'holder' && await this.isRevoked(c, o.requester)) c.fail('REQUESTER_REVOKED');
      const exp = await this.orderTime(c, o.order_id, null, o.expires_at, 365 * DAY);
      let agreed = false;
      if (role === 'holder' && o.issuer_agreement && !(await this.isRevoked(c, issuerCard!))) {
        const ik = currentKeyFor(await this.logOf(c, issuerCard!), o.issuer_agreement.key_ref);
        agreed = !!ik && checkAgreement(o.order_id, o.issuer_agreement.signature, ik);
      }
      checkEnvelopeDeletion({ requester: role as 'holder' | 'issuer', versions: o.versions, latestVersion: head!.version, issuerAgreement: agreed });
      for (const v of o.versions) if (!(await c.tx.get(`c/${o.card}/p/${pad10(v)}`))) c.fail('DELETION_NO_SUCH_VERSION');
      for (const v of o.versions) { const w = (await c.tx.get<WireBlob>(`c/${o.card}/p/${pad10(v)}`))!; await c.tx.put(`c/${o.card}/p/${pad10(v)}`, { ...w, envelopes: [], envelopes_deleted: true }); }
      const entry: DeletionEntry = { kind: 'envelope-deletion', net: this.cfg.net, obj: deletionObjId(o.card, o.order_id), order_hash: orderHash(o), prev: ZERO_PREV };
      const cert = await certify(c, 'envelope-deletion', entry, 0, await this.timeFor(c, true));
      await c.tx.put(`o/${entry.obj}`, { entry, cert });
      await this.rememberOrder(c, o.order_id, exp);
      return { certificate: cert };
    });
  }

  // =====================================================================================================================
  // Reading: head and status, blob against a fetch proof, DID log, header against a challenge
  // =====================================================================================================================
  private async checkProof(c: Ctx, card: string, p: FetchProofWire | undefined, purpose: 'blob' | 'status') {
    const rec = await c.tx.get<{ pk: string }>(`c/${card}/fetch`);
    const code = (x: string): never => { throw new Refuse(x); };
    if (!rec || !p) code('FETCH_SIGNATURE_INVALID');   // same answer for a card that is not here and a bad signature: no existence oracle
    try {
      const f = checkFetchProof(p!.proof, p!.signature, { net: this.cfg.net, press: this.cfg.pressId, card, purpose, now: c.now, publicKey: unb64u(rec!.pk) });
      if (purpose === 'blob') {
        const key = `nonce/${card}/${f.nonce}`;
        if (await c.tx.get(key)) code('FETCH_REPLAY');
        await c.tx.put(key, { exp: c.now + 5 * MIN });
      }
    } catch (e) { if (e instanceof FormatError) code(e.code); throw e; }
  }

  /** Combined status lookup (PR 7): one request, many cards, counted once. Heads are public; the pending answer needs a fetch proof. */
  async getStatus(req: { cards: { card: string; proof?: FetchProofWire }[]; client?: string }) {
    return this.exec('get_status', async (c) => {
      const lim = c.limits();
      const n = await c.bump(`lim/addr/${this.addrKey(c, req.client)}/status/${Math.floor(c.now / HOUR)}`, HOUR);
      if (n > this.addrLimit(c, req.client, lim.status_per_addr_per_hour)) throw new Refuse('RATE_LIMITED');
      const out: { card: string; chain_unconfirmed?: string; head: { entry: RegistryEntry; certificate: Certificate; attestation: HeadAttestation } | null; pending: PendingAnswer | 'unavailable' }[] = [];
      for (const r of req.cards.slice(0, 16)) {
        if (!HEX64.test(r.card)) continue;
        const head = await c.tx.get<Head>(`c/${r.card}/head`);
        if (!head) { const u = (await c.tx.get<CardState>(`c/${r.card}/st`))?.unconfirmed; out.push({ card: r.card, head: null, pending: 'unavailable', ...(u ? { chain_unconfirmed: u } : {}) }); continue; }
        const rec = (await c.tx.get<{ entry: RegistryEntry; cert: Certificate }>(`c/${r.card}/e/${pad10(head.version)}`))!;
        const st = await loadState(c, r.card);
        let pending: PendingAnswer | 'unavailable' = 'unavailable';
        try { await this.checkProofNoNonce(c, r.card, r.proof); pending = pendingAnswer(c, r.card, st.freeze); } catch { /* no valid proof: unavailable */ }
        out.push({ card: r.card, head: { entry: rec.entry, certificate: rec.cert, attestation: await attestation(c, rec.entry, c.now) }, pending, ...(st.unconfirmed ? { chain_unconfirmed: st.unconfirmed } : {}) });
      }
      return { results: out };
    });
  }
  private async checkProofNoNonce(c: Ctx, card: string, p?: FetchProofWire) {
    const rec = await c.tx.get<{ pk: string }>(`c/${card}/fetch`);
    if (!rec || !p) throw new Refuse('FETCH_SIGNATURE_INVALID');
    try { checkFetchProof(p.proof, p.signature, { net: this.cfg.net, press: this.cfg.pressId, card, purpose: 'status', now: c.now, publicKey: unb64u(rec.pk) }); }
    catch (e) { if (e instanceof FormatError) throw new Refuse(e.code); throw e; }
  }

  /** Serve the encrypted card only against a fetch proof, by card id, never by blob hash; never in a URL. */
  async getBlob(req: { card: string; version?: number; proof: FetchProofWire; client?: string; url?: string }) {
    return this.exec('get_blob', async (c) => {
      if (req.url && urlCarriesFetchProof(req.url)) throw new Refuse('PROOF_IN_URL');
      if (!HEX64.test(req.card)) throw new Refuse('REFUSED');
      const n = await c.bump(`lim/addr/${this.addrKey(c, req.client)}/blob/${Math.floor(c.now / HOUR)}`, HOUR);
      if (n > this.addrLimit(c, req.client, c.limits().status_per_addr_per_hour)) throw new Refuse('RATE_LIMITED');
      await this.checkProof(c, req.card, req.proof, 'blob');
      const head = (await c.tx.get<Head>(`c/${req.card}/head`))!;
      const v = req.version ?? head.version;
      const rec = await c.tx.get<{ entry: RegistryEntry; cert: Certificate }>(`c/${req.card}/e/${pad10(v)}`);
      if (!rec) throw new Refuse('NO_SUCH_VERSION');
      const proof_blob = (await c.tx.get<WireBlob>(`c/${req.card}/p/${pad10(v)}`))!;
      const content = await c.tx.get<WireBlob>(`c/${req.card}/k/${pad10(v)}`);
      const st = await loadState(c, req.card);
      const content_status = content ? 'present' : st.deletions.includes(v) ? 'deleted' : 'missing';
      return { entry: rec.entry, certificate: rec.cert, proof_blob, content_blob: content ?? null, content_status, did_log: (await this.logOf(c, req.card))! };
    });
  }

  /** The DID log is public: anyone with the DID may get it and check signatures (PCF 6.3). */
  /**
   * M1 (provisional owner-delegate decision 1): the DID log is read with the DID itself (its hash is the card id) or with a fetch proof for the card,
   * never by card id alone, so a scan of the public log cannot map entries to DIDs (PCF 8). Anything else is null, with no reason.
   */
  async getDidLog(req: { card: string; scid?: string; proof?: FetchProofWire }): Promise<DidLog | null> {
    if (!req || !HEX64.test(String(req.card))) return null;
    const r = await this.exec('get_did_log', async (c) => {
      let allowed = false;
      if (typeof req.scid === 'string') { try { allowed = cardIdHex(req.scid) === req.card; } catch { allowed = false; } }
      else if (req.proof) { try { await this.checkProofNoNonce(c, req.card, req.proof); allowed = true; } catch { allowed = false; } }
      return { did_log: allowed ? ((await c.tx.get<DidLog>(`c/${req.card}/did`)) ?? null) : null };
    });
    return r.ok ? r.did_log : null;
  }
  async getEntry(card: string, version: number) { const r = await this.store.get<{ entry: RegistryEntry; cert: Certificate }>(`c/${card}/e/${pad10(version)}`); return r ? { entry: r.entry, certificate: r.cert } : null; }
  /** The public log: every certificate, in order. A scan of it shows no DID, no content and no freeze (tests 1, 13, 154). */
  async getPublicLog(from = 0, limit = 1000): Promise<Certificate[]> {
    // read by range (C5): the keys are the padded leaf indices, so a call reads at most `limit` entries, never the whole log
    const out: Certificate[] = []; const n = Math.min(Math.max(0, limit), 1000);
    for (let i = Math.max(0, from); i < Math.max(0, from) + n; i++) { const v = await this.store.get<Certificate>(`log/c/${pad10(i)}`); if (!v) break; out.push(v); }
    return out;
  }
  async getDeletionOrder(req: { card: string; order_id: string; proof: FetchProofWire }) {
    return this.exec('get_deletion_order', async (c) => {
      await this.checkProof(c, req.card, req.proof, 'blob');
      const d = await c.tx.get<{ order: DeletionOrder; obj: string; time: string }>(`c/${req.card}/delord/${req.order_id}`);
      if (!d) throw new Refuse('NO_SUCH_ORDER');
      return { order: d.order, obj: d.obj, time: d.time };
    });
  }
  async getNotices(card: string) { return (await this.store.list<Record<string, unknown>>(`n/${card}/`)).map(([, v]) => v); }
  async getAlarms() { return (await this.store.list<Record<string, unknown>>('alarm/')).map(([, v]) => v); }

  /** Header-only fetch (PCF 4.3, M13): only an allowed recipient, or the signer of a valid freeze, gets the header and envelopes. */
  async getHeader(req: { card: string; challenge: HeaderChallengeWire; client?: string }) {
    return this.exec('get_header', async (c) => {
      const lim = c.limits(), hour = Math.floor(c.now / HOUR);
      const ch = req.challenge.challenge as { card: string; requester: string; press: string; nonce: string; time: string; net: string; signer: string };
      const generic = (): never => { throw new Refuse('REFUSED'); };
      try { schema.validate(headerChallengeSchema, ch); } catch { generic(); }
      const recov = ch.signer === 'recovery';
      if (recov !== ((ch as { recovery_public_key?: string }).recovery_public_key !== undefined)) generic();
      if (ch.card !== req.card || ch.press !== this.cfg.pressId || ch.net !== this.cfg.net || Math.abs(c.now - Date.parse(ch.time)) > 60_000) generic();
      const head = await c.tx.get<Head>(`c/${req.card}/head`);
      let key: Uint8Array | null;
      if (recov) {   // the owner with only the DID and the paper keys (PCF 4.3, 13 item 27, test 208): the card's own header, nothing else
        const lg = await this.logOf(c, req.card), li = lg ? verifyDidLog(lg).entries.at(-1) : undefined;
        const pk = unb64u((ch as unknown as { recovery_public_key: string }).recovery_public_key);
        key = lg && li && ch.requester === req.card && recoveryKeyMatches(pk, li) ? pk : null;
      } else key = currentKeyOfLog(await this.logOf(c, ch.requester));
      let ok = !!head && !!key;
      if (ok) { try { ok = verifyObject(CTX.headerChallenge, ch, unb64u(req.challenge.signature), key!); } catch { ok = false; } }
      let allowed = false;
      if (ok) {
        const st = await loadState(c, req.card);
        const rec = await c.tx.get<{ nonce: string; commitment: string; ct: string }>(`c/${req.card}/allow`);
        const list = rec ? openAllow(this.cfg.storageKey, req.card, rec) : null;
        const want = b64u(allowEntry(unb64u(list?.nonce ?? ''), unhex(ch.requester, 32)));
        allowed = recov || (!!list && (list.entries.includes(want) || st.freeze?.signer_card === ch.requester));
      }
      if (!allowed) {   // a refused request uses no allowance of the card; only the address counter moves
        const n = await c.bump(`lim/addr/${this.addrKey(c, req.client)}/hdr/${hour}`, HOUR);
        if (n > this.addrLimit(c, req.client, lim.header_per_addr_per_hour)) throw new Refuse('RATE_LIMITED');   // L3: counted and enforced
        generic();
      }
      const n = await c.bump(`lim/card/${req.card}/${recov ? 'rhdr' : 'hdr'}/${hour}`, HOUR);
      if (n > (recov ? lim.header_recovery_per_card_per_hour : lim.header_per_card_per_hour)) throw new Refuse('HEADER_RATE_LIMIT');
      const pw = (await c.tx.get<WireBlob>(`c/${req.card}/p/${pad10(head!.version)}`))!;
      return { version: head!.version, header: pw.header, envelopes: pw.envelopes ?? [] };
    });
  }

  // =====================================================================================================================
  // Checkpoints on a fixed cadence (PR 3.2): never because of what was logged
  // =====================================================================================================================
  async tick() {
    return this.exec('tick', async (c) => {
      const t = await currentTree(c.tx);
      const last = (await c.tx.get<{ tree_size: number; at: number }>('meta/cp_last')) ?? { tree_size: 0, at: 0 };
      const due = (t.tree_size > last.tree_size && c.now - last.at >= 60_000) || c.now - last.at >= HOUR;
      let checkpoint: unknown = null;
      if (due) {
        const body = { v: 1 as const, kind: 'checkpoint' as const, net: this.cfg.net, press: this.cfg.pressId, tree_size: t.tree_size, root: t.root, issued_at: iso(c.now) };
        checkpoint = { ...body, signature: b64u(signObject(CTX.checkpoint, body, this.cfg.certKey.secretKey)) };
        const n = ((await c.tx.get<number>('meta/cp_seq')) ?? 0) + 1;
        await c.tx.put('meta/cp_seq', n); await c.tx.put(`cp/${pad10(n)}`, checkpoint); await c.tx.put('meta/cp_last', { tree_size: t.tree_size, at: c.now });
      }
      await raiseAlerts(c);
      const sealing = await rotateSealing(c.tx.inner, this.cfg, c.now);
      for (const prefix of ['ord/', 'nonce/', 'lim/', 'claim/']) for (const [k, v] of await c.tx.list<{ until?: number; exp?: number }>(prefix)) if ((v.until ?? v.exp ?? Infinity) < c.now) await c.tx.delete(k);
      return { checkpoint, sealing };
    });
  }
  // ---- step 5.4: sub-card registry entries, app keyring ------------------------------------------------------------------
  registerSubcard(req: import('../../press-core/src/index.js').SubCardRegisterRequest) { return registerSubcard(this, req); }
  deregisterSubcard(o: import('../../press-core/src/index.js').DeregistrationOrder) { return deregisterSubcard(this, o); }
  adoptAppList(l: import('../../press-core/src/index.js').AppList) { return adoptAppList(this, l); }
  publishOffer(r: import('./offers.js').OfferPublishRequest) { return publishOffer(this, r); }
  updateOffer(r: import('./offers.js').OfferUpdateRequest) { return updateOffer(this, r); }
  claimOffer(r: import('../../press-core/src/index.js').ClaimRequest) { return claimOffer(this, r); }
  getOffer(r: { obj: string; token: string }) { return getOffer(this, r); }
  getOfferHeader(r: { obj: string; challenge: { challenge: unknown; signature: string } }) { return getOfferHeader(this, r); }
  listOffers(issuerCard: string) { return listOffers(this, issuerCard); }
  deleteOfferPackages(r: import('./offers.js').OfferDeleteRequest) { return deleteOfferPackages(this, r); }
  getObjHead(obj: string) { return subcardReads(this).getObjHead(obj); }
  /** The latest entry of a sub-card or an open offer with its certificate and a signed head attestation (the 6.1 verifier read). */
  getSubHead(obj: string) {
    return this.exec('get_sub_head', async (c) => {
      if (!HEX64.test(obj)) throw new Refuse('NOT_FOUND');
      const pre = (await c.tx.get<Head>(`sc/${obj}/head`)) ? 'sc' : 'of';
      const h = await c.tx.get<Head>(`${pre}/${obj}/head`);
      const e = h ? await c.tx.get<{ entry: import('./types.js').SubcardEntryT | import('./types.js').OfferEntryT; cert: Certificate }>(`${pre}/${obj}/e/${pad10(h.version)}`) : undefined;
      if (!e) throw new Refuse('NOT_FOUND');
      return { entry: e.entry, certificate: e.cert, attestation: await attestation(c, e.entry, c.now) };
    });
  }
  /** The certified entries of a card in order from version `from` (`GET /v1/obj/{id}/entries`, PCF 7.1 dating of keys). Public. */
  async getCardEntries(card: string, from = 0): Promise<{ entry: RegistryEntry; certificate: Certificate }[]> {
    if (!HEX64.test(card)) return [];
    return (await this.store.list<{ entry: RegistryEntry; cert: Certificate }>(`c/${card}/e/`)).filter(([, v]) => v.entry.version >= from).map(([, v]) => ({ entry: v.entry, certificate: v.cert }));
  }
  /** The entries of any object kind: a card, a sub-card or an offer. */
  async getObjEntries(obj: string, from = 0) {
    const cards = await this.getCardEntries(obj, from);
    if (cards.length) return cards;
    return (await subcardReads(this).getObjEntries(obj)).filter((e) => (e.entry as { version: number }).version >= from);
  }
  /** A verifier's non-compliance report (PCF 10.1), kept in a ring of 1,000 for the Press Registry Body. The press reads nothing in it. */
  async receiveReport(req: { report: unknown; client?: string }) {
    return this.exec('receive_report', async (c) => {
      const r = req.report as { v?: unknown; net?: unknown; entry?: unknown; certificate?: unknown; failed?: unknown } | null;
      if (!r || typeof r !== 'object' || r.v !== 1 || r.net !== this.cfg.net || !r.entry || !r.certificate || !Array.isArray(r.failed)) throw new Refuse('REFUSED');
      if (JSON.stringify(r).length > 64 * 1024) throw new Refuse('REFUSED');
      if ((await c.bump(`lim/addr/${this.addrKey(c, req.client)}/report/${Math.floor(c.now / HOUR)}`, HOUR)) > this.addrLimit(c, req.client, c.limits().status_per_addr_per_hour)) throw new Refuse('RATE_LIMITED');
      const seq = ((await c.tx.get<number>('meta/report_seq')) ?? 0) + 1;
      await c.tx.put('meta/report_seq', seq); await c.tx.put(`report/${pad10(seq % 1000)}`, { seq, at: iso(c.now), report: r });
      return { received: seq };
    });
  }
  /** The adopted app list (`press_registry.md` 8.1), or null. */
  async getAppList() { return this.exec('get_app_list', async (c) => ({ list: (await c.tx.get<import('../../press-core/src/index.js').AppList>('gov/applist')) ?? null })); }
  /** GET /v1/press/sealing-keys: the press's published sealing keys, signed by its certificate key (PR 8.1, R4-H4). */
  async getSealingKeys() { return this.exec('get_sealing_keys', async (c) => ({ set: (await latestSet(c.tx.inner))! })); }
  /** What the off-site shipper needs: the journal head, what is shipped, rows whose shipped copy is stale. Read outside any transaction. */
  async backupState() {
    const bk = (await this.store.get<BackupMeta>('meta/backup')) ?? { shipped: 0, manifest: null, failing: null };
    return { ...bk, state: await this.pressState(), head: (await this.store.get<number>('meta/jseq')) ?? 0, dirty: (await this.store.get<number[]>('meta/backup_dirty')) ?? [], trust: (await this.store.get<{ seq: number; at: number }>('meta/backup_trust')) ?? null };
  }
  /** Not journaled: bookkeeping about the journal itself. `shipped_trust` clears the trust marker when its row has gone off-site. */
  async backupRecord(m: { shipped: number; manifest: unknown; failing: { since: number } | null; cleanedDirty?: number[] }) {
    await this.store.transaction(async (tx) => {
      const cur = (await tx.get<BackupMeta>('meta/backup')) ?? { shipped: 0, manifest: null, failing: null };
      // security-review-code-5 (B1): a manifest is recorded only if its segments run without a gap up to the shipped position and it does not go back
      if (m.manifest && !m.failing) {
        const segs = (m.manifest as { segments?: { from: number; to: number }[] }).segments ?? [];
        let expect = 1; for (const s of segs) { if (s.from !== expect) throw new Error(`BACKUP_MANIFEST_GAP:${expect}:${s.from}`); expect = s.to + 1; }
        if (expect - 1 !== m.shipped || m.shipped < cur.shipped) throw new Error(`BACKUP_MANIFEST_GAP:${expect - 1}:${m.shipped}`);
      }
      const mseq = m.failing ? cur.mseq : Math.max(cur.mseq ?? 0, (m.manifest as { seq?: number } | null)?.seq ?? 0);
      await tx.put('meta/backup', { shipped: Math.max(cur.shipped, m.shipped), manifest: m.manifest ?? cur.manifest, failing: m.failing, ...(mseq !== undefined ? { mseq } : {}) });
      if (m.cleanedDirty?.length) await tx.put('meta/backup_dirty', ((await tx.get<number[]>('meta/backup_dirty')) ?? []).filter((x) => !m.cleanedDirty!.includes(x)));
      const t = await tx.get<{ seq: number; at: number }>('meta/backup_trust');
      if (t && !m.failing && m.shipped >= t.seq) await tx.delete('meta/backup_trust');
    });
  }
  /**
   * The committee's way out of a restore that closed (PR 10.1, M8; round 6, G1). Three things are needed, none of them from the caller's say-so:
   * the operator's signed `gap` command; a gap record signed by the committee of the press's OWN governance chain (or built-in record), not one passed in; and a record that fits what was lost.
   * - The log is shorter than the checkpoint: the record lists the exact cards of the lost range (found by the operator by comparing the holder's full log copy with the journal); the lost leaf
   *   hashes come from the holder's copy and must rebuild the checkpointed root. An empty range is refused. Those cards are `chain_unconfirmed` until their issuer confirms them, and each issuer is told.
   * - The journal ends before the holder's signed head (a freeze or hold, which no public log shows, may be lost): the record must say so (`lost_private`), name the lost journal rows up to the holder's
   *   head and the cards whose freeze may be lost (none may be known). Each such card is `chain_unconfirmed` and its issuer gets a `freeze_lost` notice in the security queue; every issuer gets a
   *   `journal_rows_lost` notice: she sends her orders again.
   * Provisional and unconfirmed by the owner (SPEC-QUESTIONS Q-gap-lost-freeze).
   */
  async applyGap(g: import('../../press-core/src/index.js').GapRecord, lostLeaves: string[], cmd: OperatorCommand) {
    return this.exec('apply_gap', async (c) => {
      c.authed = true;
      const bad = checkOperatorCommand(cmd, 'gap', { net: this.cfg.net, press: this.cfg.pressId }, this.cfg.operatorKey, c.now);
      if (bad) c.fail(bad);
      const closed = await c.tx.get<{ reason?: string; restored_size: number; need: number; checkpoint: Checkpoint | null; restored_head?: number; witnessed_head?: number; restore_command?: string }>('meta/closed');
      if (!closed) c.fail('NOT_CLOSED');
      const rec = await currentRecord(c);
      if (!rec) c.fail('NOT_GOVERNED');
      if (!g || !Array.isArray(g.signatures) || !verifyGapRecord(g, rec!) || g.press !== this.cfg.pressId) c.fail('GAP_RECORD_INVALID');
      // round 8 (K7, W119): the record is for THIS restore; an old record with a new operator command is refused
      if (typeof g.restore_command !== 'string' || !closed!.restore_command || g.restore_command !== closed!.restore_command) c.fail('GAP_RESTORE_MISMATCH');
      const behind = closed!.reason === 'JOURNAL_BEHIND_HOLDER';
      if (!behind && closed!.reason !== 'JOURNAL_SHORTER_THAN_CHECKPOINT') c.fail('GAP_NOT_APPLICABLE');
      const cp = closed!.checkpoint;
      if (!cp || g.to_checkpoint.root !== cp.root || g.to_checkpoint.tree_size !== closed!.need) c.fail('GAP_RANGE_MISMATCH');
      if (!Array.isArray(g.cards) || !g.cards.every((x) => HEX64.test(x))) c.fail('GAP_RECORD_INVALID');
      const lp = g.lost_private;
      if (behind) {
        if (!lp || !Array.isArray(lp.freezes)) c.fail('GAP_LOST_PRIVATE_REQUIRED');
        if (!lp!.freezes.every((x) => x && typeof x.card === 'string' && HEX64.test(x.card))) c.fail('GAP_RECORD_INVALID');
        // round 7 (J4, W112, provisional): an empty list of lost freezes is never read as "none": the committee says so in what it signs, or the record is refused
        if (lp!.freezes.length === 0 && lp!.none_lost !== true) c.fail('GAP_NONE_LOST_REQUIRED');
        if (lp!.freezes.length > 0 && lp!.none_lost !== undefined) c.fail('GAP_RECORD_INVALID');
        // round 8 (K7, W120): a named card must be one the press knows or the lost range names; an unrelated or made-up card does not satisfy the rule
        const named = new Set(g.cards);
        for (const x of lp!.freezes) if (!named.has(x.card) && !(await c.tx.get(`c/${x.card}/st`)) && !(await c.tx.get(`c/${x.card}/issuer`))) c.fail('GAP_UNKNOWN_CARD');
        if (!(lp!.from_row <= lp!.to_row) || lp!.from_row !== (closed!.restored_head ?? -1) + 1 || lp!.to_row !== closed!.witnessed_head) c.fail('GAP_RANGE_MISMATCH');
      } else if (lp) c.fail('GAP_RECORD_INVALID');   // nothing private was lost: the record may not say so
      // the public log: the range between what was restored and the checkpoint (empty only when the log is complete, which is the behind-the-holder case)
      if (g.from_position !== closed!.restored_size || (closed!.restored_size < closed!.need ? g.to_position !== closed!.need : g.to_position !== g.from_position)) c.fail('GAP_RANGE_MISMATCH');
      if (!behind && !(g.to_position > g.from_position)) c.fail('GAP_RANGE_MISMATCH');   // an empty range hides nothing and opens nothing
      if (lostLeaves.length !== (closed!.restored_size < closed!.need ? g.to_position - g.from_position : 0)) c.fail('GAP_LEAVES_MISMATCH');
      let t = await currentTree(c.tx);
      for (const l of lostLeaves) t = await appendLeaf(c.tx, l);
      if (closed!.restored_size < closed!.need) { if (t.root !== g.to_checkpoint.root || t.tree_size !== g.to_checkpoint.tree_size) c.fail('GAP_ROOT_MISMATCH'); }
      else { const leaves = (await c.tx.list<string>('log/leaf/')).map(([, v]) => v).slice(0, closed!.need); if (mth(leaves) !== g.to_checkpoint.root) c.fail('GAP_ROOT_MISMATCH'); }   // the restore did not compare it when it closed for the holder's head
      for (const card of g.cards) {
        const st = await loadState(c, card); st.unconfirmed = 'GAP'; await c.tx.put(`c/${card}/st`, st);
        const iss = await c.tx.get<string>(`c/${card}/issuer`);
        if (iss && iss !== card) { const ist = await loadState(c, iss); await notice(c, iss, ist, 'gap_unconfirmed', { card, from: g.from_position, to: g.to_position }); await c.tx.put(`c/${iss}/st`, ist); }
      }
      for (const { card } of lp?.freezes ?? []) {
        const st = await loadState(c, card); st.unconfirmed = 'GAP'; await c.tx.put(`c/${card}/st`, st);
        const iss = (await c.tx.get<string>(`c/${card}/issuer`)) ?? card;
        const ist = iss === card ? st : await loadState(c, iss);
        await notice(c, iss, ist, 'freeze_lost', { card, from_row: lp!.from_row, to_row: lp!.to_row });   // the issuer's security queue: send the order again
        await c.tx.put(`c/${iss}/st`, ist);
        await c.alarm('freeze_lost', { card });
      }
      if (lp) {
        // every issuer is told that private rows are gone and to send her freezes and orders again, whether or not a freeze is named
        for (const [k] of await c.tx.list('idxseq/')) { const iss = k.slice('idxseq/'.length); if (!HEX64.test(iss)) continue; const ist = await loadState(c, iss); await notice(c, iss, ist, 'journal_rows_lost', { from_row: lp.from_row, to_row: lp.to_row, ...(lp.none_lost ? { none_lost: true } : {}) }); await c.tx.put(`c/${iss}/st`, ist); }
      }
      if (lp) await c.alarm('freeze_lost_unknown', { from_row: lp.from_row, to_row: lp.to_row, freezes: lp.freezes.length, ...(lp.none_lost ? { none_lost: true } : {}) });   // round 8 (K7, W120): for every lost range, not only none_lost: even a named freeze may not be the only one lost; every issuer was told and each must check her cards
      await freezeCountedOffers(c);   // the true counts of counted offers are unknown after a restore (2.9)
      await c.tx.delete('meta/closed');
      await c.tx.inner.put('meta/state', { state: 'DEGRADED', since: iso(c.now), reason: 'gap_record' } satisfies StoredState);   // not journaled; the health test opens it
      await c.alarm('gap_record_applied', { from: g.from_position, to: g.to_position, cards: g.cards.length, ...(lp ? { lost_rows: [lp.from_row, lp.to_row], freezes: lp.freezes.length } : {}) });
      return { cards: g.cards.length + (lp?.freezes.length ?? 0) };
    }, { closedOk: true });
  }
  // =====================================================================================================================
  // Standby takeover (PR 8.2): the swap takes effect at once, at the chosen checkpoint; later entries wait in RECERTIFICATION_PENDING
  // =====================================================================================================================
  /**
   * The standby, restored from the off-site journal, adopts the swap record that names it. Every card entry after the swap's final checkpoint
   * becomes `chain_unconfirmed` / `RECERTIFICATION_PENDING`; revocations, freezes and deletions found in the journal stay in force.
   */
  async beginTakeover(pkg: import('../../press-core/src/index.js').RecordPackage) {
    return this.exec('begin_takeover', async (c) => {
      c.authed = true;
      const sw = pkg.record.swap;
      if (!sw || sw.add !== this.cfg.pressId) c.fail('NOT_THE_STANDBY');
      if (await c.tx.get('meta/takeover')) c.fail('TAKEOVER_DONE');
      await adopt(c, pkg);
      const fc = sw!.final_checkpoint;
      const t = await currentTree(c.tx);
      if (t.tree_size < fc.tree_size) c.fail('JOURNAL_SHORTER_THAN_CHECKPOINT');
      const leaves = (await c.tx.list<string>('log/leaf/')).map(([, v]) => v);
      if (mth(leaves.slice(0, fc.tree_size)) !== fc.root) c.fail('FINAL_CHECKPOINT_MISMATCH');
      let pending = 0;
      for (const [, cert] of await c.tx.list<Certificate>('log/c/')) {
        if (cert.log[0]!.leaf_index < fc.tree_size || cert.kind !== 'card' || cert.recertified) continue;
        await c.tx.put(`pend/${cert.obj}/${pad10(cert.version)}`, { index: cert.log[0]!.leaf_index, leaf: leafHashOf(cert), digest: cert.entry_digest });
        const st = await loadState(c, cert.obj); st.unconfirmed = 'RECERTIFICATION_PENDING'; await c.tx.put(`c/${cert.obj}/st`, st); pending++;
      }
      await rotateSealing(c.tx.inner, this.cfg, c.now, true);   // the standby publishes a fresh set before it serves anything (PR 8.1, 8.2; test 218)
      await c.tx.put('meta/takeover', { swap_version: pkg.record.version, from: fc.tree_size, at: c.now, removed: sw!.remove });
      await c.alarm('takeover_started', { swap_version: pkg.record.version, pending });
      return { pending, final_tree_size: fc.tree_size };
    });
  }
  /**
   * A wallet sends the content key again, sealed to the standby. The standby opens the stored version, runs the proof checks (blob hash, DID
   * keys, signatures, issuance) and, if it passes, signs a new certificate: `recertified: true`, original time kept, `original_leaf` (PR 5.7).
   */
  async recertify(req: { card: string; version: number; sealed_key: Env }) {
    return this.exec('recertify', async (c) => {
      if (!HEX64.test(req.card) || !Number.isInteger(req.version)) c.fail('BAD_REQUEST');
      const pend = await c.tx.get<{ index: number; leaf: string; digest: string }>(`pend/${req.card}/${pad10(req.version)}`);
      if (!pend) c.fail('NOT_PENDING');
      const K = await this.sealedFor(c, req.card, req.version, req.sealed_key);
      const rec = (await c.tx.get<{ entry: RegistryEntry; cert: Certificate }>(`c/${req.card}/e/${pad10(req.version)}`))!;
      if (hex(entryDigest(rec.entry)) !== pend!.digest) c.fail('ENTRY_CHANGED');
      // holding the content key that opens and verifies the stored version is the permission; before that, only the generic refusal
      try { await this.openVersion(c, req.card, req.version, K); } catch { c.fail('RECERTIFICATION_CHECK_FAILED'); }
      c.authed = true;
      // the version before it must itself be confirmed (the chain is checked in order)
      if (req.version > 0 && (await c.tx.get(`pend/${req.card}/${pad10(req.version - 1)}`))) c.fail('PREVIOUS_PENDING');
      const cert = await certify(c, 'card', rec.entry, req.version, c.now, { original_leaf: pend!.leaf, time: rec.cert.time });   // the original time is kept (PR 5.7)
      await c.tx.put(`c/${req.card}/e/${pad10(req.version)}`, { entry: rec.entry, cert });
      await c.tx.delete(`pend/${req.card}/${pad10(req.version)}`);
      const left = (await c.tx.list(`pend/${req.card}/`)).length;
      const st = await loadState(c, req.card); if (left === 0) st.unconfirmed = null; await c.tx.put(`c/${req.card}/st`, st);
      return { certificate: cert, remaining: left };
    });
  }
  /** The committee's batch list of re-certified entries; the press keeps it for verifiers and refuses a list that names no pending entry. */
  async acceptRecertifiedList(list: import('../../press-core/src/index.js').RecertifiedList) {
    return this.exec('accept_recertified_list', async (c) => {
      c.authed = true;
      const rec = await currentRecord(c); const tk = await c.tx.get<{ swap_version: number }>('meta/takeover');
      if (!rec || !tk || list.swap_version !== tk.swap_version || !verifyRecertifiedList(list, rec)) c.fail('RECERTIFIED_LIST_INVALID');
      const n = ((await c.tx.get<number>('meta/rl_seq')) ?? 0) + 1; await c.tx.put('meta/rl_seq', n); await c.tx.put(`rl/${pad10(n)}`, list);
      return { batch: n };
    });
  }
  async getRecertifiedLists() { return (await this.store.list<unknown>('rl/')).map(([, v]) => v); }
  async getCheckpoints() { return (await this.store.list<unknown>('cp/')).map(([, v]) => v); }

  // =====================================================================================================================
  // Governance (PR 8): the press records changes, it does not approve them
  // =====================================================================================================================
  /** A record package signed by the committee. Verified against the adopted chain; the first record seen for a version is kept. */
  async adoptRecord(pkg: import('../../press-core/src/index.js').RecordPackage) {
    return this.exec('adopt_record', async (c) => { c.authed = true; return adopt(c, pkg); });
  }
  async getGovernance() { return this.exec('get_governance', async (c) => ({ chain: (await loadChain(c)).map((x) => ({ ...x.pkg })), adopted: c.govVersion })); }
  /** The independent holder's counter-signature of one of our checkpoints (PR 3.2). */
  async acceptWitness(w: CheckpointWitness) { return this.exec('accept_witness', async (c) => { c.authed = true; await acceptWitness(c, w); return {}; }); }
}

function currentKeyOfLog(log: DidLog | undefined): Uint8Array | null { return log ? currentKeyOfEntry(lastState(log)) : null; }
const emptyContent = () => ({ v: 1 as const, net: '', scid: '', version: 0, salt: '', fields: {}, authors: {}, notes: [] as { id: string; author: string; text: string }[], padding: '' });

/** Replay a journal (in order) into a store: restore. A tombstone replays successfully and writes nothing (PR 10.1). The rows are kept,
 *  so the restored press can ship and be restored again; the blob index used to scrub them is rebuilt. */
export async function applyJournal(tx: Tx, rows: Array<{ seq: number; time?: string; ops: Array<{ k: string; v?: unknown; del?: true; tombstone?: true }> }>) {
  let last = 0;
  for (const r of rows) {
    if (r.seq !== last + 1 && last !== 0) throw new Error(`JOURNAL_GAP:${last}:${r.seq}`);
    for (const o of r.ops) {
      if (o.tombstone) continue;
      if (o.del) { await tx.delete(o.k); if (OP_KEY_CONTENT.test(o.k)) await tx.delete(`jb/${o.k}`); } else { await tx.put(o.k, o.v); if (OP_KEY_CONTENT.test(o.k)) { const idx = (await tx.get<number[]>(`jb/${o.k}`)) ?? []; idx.push(r.seq); await tx.put(`jb/${o.k}`, idx); } }
    }
    await tx.put(`j/${pad10(r.seq)}`, r);
    last = r.seq;
  }
  await tx.put('meta/jseq', last);
}

function currentKeyOfEntry(state: EntryInfo['state']): Uint8Array { return sigKeyOfStateLocal(state); }
