// SPDX-License-Identifier: Apache-2.0
// Test world: people with real did:webvh logs, a client ("wallet") that builds update requests, orders, fetch proofs and challenges.
import {
  CTX, NONE_RECOVERY_COMMITMENT, allowEntry, allowListHash, b64u, buildVersion, cardIdHex, createDidLog, fetchKeyFor, fetchPubHash, genRecipient, hex, newDidKeys,
  nextKeyHash, randomBytes, sealEnvelope, sigKeygen, signFetchProof, signIssuanceDirect, signKeyPossession, signObject, signUpdateHeader, toMultikey, unhex, updateDidLog,
  ZERO_PREV, recoveryKemHash, H, canonBytes, type BuiltVersion, type DidKeys, type DidLog, type IssuanceBlock, type RecoveryKeys, type SigKey, type Recipient, type ProofBody,
} from '../../press-core/src/index.js';
import type { PolicyView, RegistryEntry, UpdateRequest, WireBlob, Res, Certificate, HeadAttestation, FetchProofWire } from '../src/types.js';
import { signDeletionOrder, signEnvelopeDeletion, signFreezeCancel, signRevocationOrder, signAgreement } from '../src/orders.js';
import { iso } from '../src/util.js';
import { OPERATOR_PUBLIC_KEY } from './operator.js';

/** the newest sealing key the press publishes (M9: it is random, so it is read from the signed set, not from the seeds) */
export const sealingKeyOf = (r: any): string => { if (!r.ok) throw new Error('no sealing keys: ' + JSON.stringify(r)); return r.set.keys[r.set.keys.length - 1].key; };
export const NET = 'mcp-test-net';
export const PRESS_ID = 'press-alpha-1';
export const T0 = Date.parse('2026-12-31T12:00:00Z');
export const POLICY = { scid: 'QmPolicyMember01', version: 1 };
export const ROOT_POLICY = { scid: 'QmPolicyRoot0001', version: 1 };
export const SEEDS = {
  PRESS_ID, NET,
  PRESS_CERT_SEED: '0a'.repeat(32), PRESS_ATTEST_SEED: '0b'.repeat(32), PRESS_SEAL_SEED: '0c'.repeat(32), PRESS_STORAGE_KEY: '0d'.repeat(32),
  OPERATOR_PUBLIC_KEY,
};

/** What every adapter offers (the DO through RPC, Node directly) plus the test hooks. */
export interface Press {
  publicKeys(): Promise<{ press: string; net: string; cert: string; attest: string }>;
  submitUpdate(r: UpdateRequest): Promise<Res<{ certificate: Certificate; attestation: HeadAttestation }>>;
  revocationOrder(o: ReturnType<typeof signRevocationOrder>): Promise<Res<{ frozen_since: string; frozen_until: string; renewed: boolean }>>;
  freezeCancel(o: ReturnType<typeof signFreezeCancel>): Promise<Res<{ cooldown_until: string }>>;
  getKeyNotices(r: any): Promise<Res<{ notices: any[] }>>;
  getIssuedIndex(r: any): Promise<Res<{ items: any[]; last_seq: number }>>;
  ackIssued(a: any): Promise<Res<{ removed: number }>>;
  recoveryHold(h: any): Promise<Res<{ hold_until: string }>>;
  deletionOrder(r: { order: ReturnType<typeof signDeletionOrder>; sealed_key?: unknown; version_keys?: Record<string, unknown> }): Promise<Res<{ certificate: Certificate; receipt: { order_digest: string; versions: number[]; deleted_at: string; press: string; signature: string } }>>;
  envelopeDeletionOrder(r: { order: ReturnType<typeof signEnvelopeDeletion> }): Promise<Res<{ certificate: Certificate }>>;
  getStatus(r: { cards: { card: string; proof?: FetchProofWire }[]; client?: string }): Promise<Res<{ results: { card: string; head: { entry: RegistryEntry; certificate: Certificate; attestation: HeadAttestation } | null; pending: any }[] }>>;
  getBlob(r: { card: string; version?: number; proof: FetchProofWire; client?: string; url?: string }): Promise<Res<{ entry: RegistryEntry; certificate: Certificate; proof_blob: WireBlob; content_blob: WireBlob | null; content_status: string; did_log: DidLog }>>;
  getDidLog(req: { card: string; scid?: string; proof?: FetchProofWire }): Promise<DidLog | null>;
  getEntry(card: string, v: number): Promise<{ entry: RegistryEntry; certificate: Certificate } | null>;
  getPublicLog(from?: number, limit?: number): Promise<Certificate[]>;
  getDeletionOrder(r: { card: string; order_id: string; proof: FetchProofWire }): Promise<Res<{ order: any; obj: string; time: string }>>;
  getNotices(card: string): Promise<Record<string, unknown>[]>;
  getAlarms(): Promise<Record<string, unknown>[]>;
  getHeader(r: { card: string; challenge: { challenge: unknown; signature: string }; client?: string }): Promise<Res<{ version: number; header: string; envelopes: { tag: string; sealed: string }[] }>>;
  tick(): Promise<Res<{ checkpoint: any; sealing?: any }>>;
  getSealingKeys(): Promise<Res<{ set: import('../../press-core/src/index.js').SealingKeySet }>>;
  registerSubcard(r: import('../../press-core/src/index.js').SubCardRegisterRequest): Promise<Res<{ certificate: Certificate; attestation: HeadAttestation }>>;
  deregisterSubcard(o: import('../../press-core/src/index.js').DeregistrationOrder): Promise<Res<{ certificate: Certificate; attestation: HeadAttestation }>>;
  adoptAppList(l: import('../../press-core/src/index.js').AppList): Promise<Res<{ list_version: number }>>;
  publishOffer(r: import('../src/offers.js').OfferPublishRequest): Promise<Res<{ certificate: Certificate; attestation: HeadAttestation }>>;
  updateOffer(r: import('../src/offers.js').OfferUpdateRequest): Promise<Res<{ certificate: Certificate; attestation: HeadAttestation }>>;
  claimOffer(r: import('../../press-core/src/index.js').ClaimRequest): Promise<Res<import('../src/offers.js').ClaimResult>>;
  getOffer(r: { obj: string; token: string }): Promise<Res<{ entry: any; certificate: Certificate; package: import('../src/offers.js').OfferPackageWire; frozen: boolean }>>;
  getOfferHeader(r: { obj: string; challenge: { challenge: unknown; signature: string } }): Promise<Res<{ version: number; header: string; envelopes: any[] }>>;
  listOffers(issuerCard: string): Promise<string[]>;
  deleteOfferPackages(r: import('../src/offers.js').OfferDeleteRequest): Promise<Res<{ deleted: number[] }>>;
  getObjHead(obj: string): Promise<{ entry: any; certificate: Certificate } | null>;
  getSubHead(obj: string): Promise<Res<{ entry: any; certificate: Certificate; attestation: HeadAttestation }>>;
  getAppList(): Promise<Res<{ list: any | null }>>;
  getObjEntries(obj: string, from?: number): Promise<{ entry: any; certificate: Certificate }[]>;
  adoptRecord(p: any): Promise<Res<{ version: number }>>;
  getGovernance(): Promise<Res<{ chain: any[]; adopted: number }>>;
  acceptWitness(w: any): Promise<Res<{}>>;
  setGenesis(r: any): Promise<void>;
  getCheckpoints(): Promise<any[]>;
  exportJournal(from?: number, limit?: number): Promise<{ rows: any[]; head: number }>;
  // test hooks
  setClock(ms: number | null): Promise<void>;
  setOutside(list: number[]): Promise<void>;
  setOutsideRequired(on: boolean): Promise<void>;
  setShipOk(on: boolean): Promise<void>;
  testInit(): Promise<Res<{ state: string }>>;
  assess(): Promise<'CLOSED' | 'DEGRADED' | 'OPEN'>;
  pressState(): Promise<'CLOSED' | 'DEGRADED' | 'OPEN'>;
  getState(): Promise<{ state: 'CLOSED' | 'DEGRADED' | 'OPEN'; since: string; reason?: string }>;
  init(cmd: any): Promise<Res<{ state: string }>>;
  setLimits(l: Record<string, number>): Promise<void>;
  setGateways(list: string[]): Promise<void>;
  setRace(req: UpdateRequest | null): Promise<void>;
  setPolicy(scid: string, version: number, view: PolicyView): Promise<void>;
  rawGet(k: string): Promise<unknown>;
  rawPut(k: string, v: unknown): Promise<void>;
  rawList(p: string): Promise<Array<[string, unknown]>>;
  rawJournalReplay(rows: never[]): Promise<void>;
  wipe(): Promise<void>;
  reseed(seeds: any): Promise<void>;
  beginTakeover(pkg: any): Promise<Res<{ pending: number; final_tree_size: number }>>;
  recertify(r: any): Promise<Res<{ certificate: Certificate; remaining: number }>>;
  acceptRecertifiedList(l: any): Promise<Res<{ batch: number }>>;
  restoreFromFiles(files: [string, Uint8Array][], keyHex: string, latest: any, from?: { press: string; certPublicKey: Uint8Array }, witnessedHead?: number | null): Promise<{ rows: number; head: number; treeSize: number; closed: boolean; reason?: string; error?: string; restore_command?: string }>;
  journalHeadNote(): Promise<import('../src/press.js').JournalHeadNote>;
  backupState(): Promise<{ shipped: number; head: number; dirty: number[]; failing: { since: number } | null; trust: { seq: number; at: number } | null; manifest: any }>;
  backupRecord(m: any): Promise<void>;
  applyGap(g: any, lost: string[], cmd: any): Promise<Res<{ cards: number }>>;
}

export class Person {
  scid!: string; card!: string; keys!: DidKeys; nextDaily!: SigKey; recovery!: RecoveryKeys; log!: DidLog; keyRef!: string;
  static create(host = 'example.com', seq = 0, noRecovery = false, share?: Person): Person {
    const p = new Person();
    p.keys = newDidKeys(); p.nextDaily = sigKeygen();
    p.recKem = share ? share.recKem : genRecipient();
    p.recovery = share ? share.recovery : { signing: sigKeygen(), receivingPublicKey: p.recKem.publicKey }; p.noRecovery = noRecovery;
    const kem = genRecipient(); p.keys.kemPublicKey = kem.publicKey; p.kem = kem;
    const r = createDidLog({ host, path: ['c', String(seq)], keys: p.keys, nextDaily: p.nextDaily, recovery: noRecovery ? undefined : p.recovery, versionTime: T0 });
    p.log = r.log; p.scid = r.scid; p.card = cardIdHex(r.scid); p.keyRef = r.log[0]!.versionId;
    return p;
  }
  kem!: Recipient; recKem!: Recipient; noRecovery = false;
  get sig() { return this.keys.card; }
  /** A routine key change: a log entry committed by the previous one, new card key and update key, proofs of possession are made by the caller. */
  rotate(at = T0 + 60_000): { log: DidLog; newKeys: DidKeys; nextDaily: SigKey } {
    const newKeys: DidKeys = { updateKey: this.nextDaily, card: sigKeygen(), kemPublicKey: this.kem.publicKey };
    const nextDaily = sigKeygen();
    const r = updateDidLog(this.log, { signKey: this.nextDaily, newKeys, nextDaily, versionTime: at });
    return { log: r.log, newKeys, nextDaily };
  }
  adopt(r: { log: DidLog; newKeys: DidKeys; nextDaily: SigKey }) { this.log = r.log; this.keys = r.newKeys; this.nextDaily = r.nextDaily; this.keyRef = r.log[r.log.length - 1]!.versionId; }
  /** A recovery entry: signed by the committed recovery key, which becomes this entry's update key (PCF 3.2); a new recovery key is committed. */
  recoverRotate(at = T0 + 60_000): { log: DidLog; newKeys: DidKeys; nextDaily: SigKey; newRecovery: RecoveryKeys } {
    const newKeys: DidKeys = { updateKey: this.recovery.signing, card: sigKeygen(), kemPublicKey: this.kem.publicKey };
    const nextDaily = sigKeygen(); const newRecovery: RecoveryKeys = { signing: sigKeygen(), receivingPublicKey: this.recKem.publicKey };
    const r = updateDidLog(this.log, { signKey: this.recovery.signing, newKeys, nextDaily, newRecovery, versionTime: at });
    return { log: r.log, newKeys, nextDaily, newRecovery };
  }
  adoptRecovery(r: { log: DidLog; newKeys: DidKeys; nextDaily: SigKey; newRecovery: RecoveryKeys }) { this.adopt(r); this.recovery = r.newRecovery; }
  get recoveryCommitment() { return nextKeyHash(toMultikey(this.recovery.signing.publicKey)); }
}

export interface CardCtx {
  /** a card issued by an open offer carries the offer-form issuance block */
  offerCore?: import('../../press-core/src/index.js').OfferCore;
  p: Person; issuer: Person; policy: { scid: string; version: number }; K: Uint8Array; version: number; digest: string; block: IssuanceBlock | null;
  recipients: Person[]; fields: Record<string, string>; authors: Record<string, string>; ancestors: unknown[]; epoch: number; revoked: boolean; head: BuiltVersion | null;
  lastWire?: UpdateRequest;
}
export interface BuildOpts {
  updater?: Person; updaterKeyRef?: string; fields?: Record<string, string>; authors?: Record<string, string>; newK?: Uint8Array; revoke?: { at?: number; code?: number };
  log?: DidLog; keyPossession?: unknown[]; updateCode?: number; extraRecipients?: Person[]; dropRecipients?: Person[]; dropAllow?: string[]; prevK?: Uint8Array;
  recoverySigner?: Uint8Array; revokedAt?: number; rotationKind?: 'routine' | 'compromised' | 'recovery'; compromisedSince?: string; epochBump?: number; successor?: unknown; replaces?: string; noRecoveryEnvelopes?: boolean;
  validUntil?: number; signSecret?: Uint8Array; time?: number; keepRevoked?: boolean; versionOverride?: number; prevOverride?: string; notes?: { id: string; author: string; text: string }[];
}

export class World {
  now = T0;
  constructor(public press: Press, public sealingPk: Uint8Array) {}
  static async create(press: Press) {
    await press.setClock(T0);
    const started = await press.testInit(); if (!started.ok) throw new Error('init failed ' + JSON.stringify(started));
    const w = new World(press, unb(sealingKeyOf(await press.getSealingKeys())));
    return w;
  }
  issuer!: CardCtx; moderator!: CardCtx; pk!: { cert: Uint8Array; attest: Uint8Array };
  async init(opts: { moderator?: boolean } = {}) {
    const keys = await this.press.publicKeys(); this.pk = { cert: unb(keys.cert), attest: unb(keys.attest) };
    await this.press.setPolicy(ROOT_POLICY.scid, ROOT_POLICY.version, { policy: { key_recipients: [], parties: { issuers: [], revokers: [], updaters: null, link_signers: [], new_cards_per_day: 200 } } });
    this.issuer = await this.registerRoot('Issuer', 1);
    if (opts.moderator) this.moderator = await this.registerRoot('Moderator', 2);
    await this.setPolicies();
    return this;
  }
  /** (Re)install the policy views on a press: they live in the hook, not in the store, so a restored press needs them again. */
  /** policy members of the sub-card and offer design (design 1.13, 2.10) merged into the member policy view */
  extra: import('../src/types.js').PolicyView2 = {};
  async setPolicies() {
    const ref = (c: CardCtx) => ({ card: c.p.card, scid: c.p.scid });
    const revokers = [ref(this.issuer), ...(this.moderator ? [ref(this.moderator)] : [])];
    const view: PolicyView = {
      policy: { key_recipients: revokers, parties: { issuers: [ref(this.issuer)], revokers, updaters: null, link_signers: [ref(this.issuer)], new_cards_per_day: 200 } },
      deletion: { holder_may: true }, ...this.extra,
    };
    await this.press.setPolicy(POLICY.scid, POLICY.version, view);
    await this.press.setPolicy(ROOT_POLICY.scid, ROOT_POLICY.version, { policy: { key_recipients: [], parties: { issuers: [ref(this.issuer)], revokers: [], updaters: null, link_signers: [], new_cards_per_day: 200 } } });
  }
  async registerRoot(name: string, seq: number): Promise<CardCtx> {
    const p = Person.create('example.com', seq);
    const c = this.newCard(p, p, ROOT_POLICY, [], { name });
    const r = await this.submit(c);
    if (!r.ok) throw new Error('root registration failed: ' + JSON.stringify(r));
    return c;
  }
  newCard(p: Person, issuer: Person, policy = POLICY, recipients: Person[] = [], fields: Record<string, string> = { name: 'Alice' }): CardCtx {
    return { p, issuer, policy, K: randomBytes(32), version: 0, digest: ZERO_PREV, block: null, recipients, fields, authors: Object.fromEntries(Object.keys(fields).map((k) => [k, p.card])), ancestors: [], epoch: 0, revoked: false, head: null };
  }
  /** Member card under the standard policy: envelopes for the issuer (and moderator), ancestor list naming the issuer's version 0. */
  member(name: string, seq = 10, fields: Record<string, string> = { name }, o: { noRecovery?: boolean; share?: Person } = {}): CardCtx {
    const p = Person.create('example.com', seq, o.noRecovery, o.share);
    const rec = [this.issuer.p, ...(this.moderator ? [this.moderator.p] : [])];
    const c = this.newCard(p, this.issuer.p, POLICY, rec, fields);
    const ih = this.issuer.head!;
    c.ancestors = [{ card: this.issuer.p.card, scid: this.issuer.p.scid, version: 0, blob: hex(ih.proofBlob.hash), key: b64u(this.issuer.K) }];
    return c;
  }

  /** Build (not send) the update request for the next version of a card. */
  build(c: CardCtx, o: BuildOpts = {}): { req: UpdateRequest; built: BuiltVersion; K: Uint8Array } {
    const version = o.versionOverride ?? c.version + (c.head ? 1 : 0);
    const updater = o.updater ?? c.p;
    const K = o.newK ?? c.K;
    const fields = o.fields ?? c.fields, authors = o.authors ?? c.authors;
    const log = o.log ?? c.p.log;
    const needV0cc = c.block === null;
    const mk = (cc: string, block: IssuanceBlock) => {
      const body: Omit<ProofBody, 'content_commit'> = {
        v: 1, net: NET, scid: c.p.scid, version, prev: o.prevOverride ?? c.digest, policy: c.policy, issuer: { scid: c.issuer.scid }, valid_until: o.validUntil !== undefined ? iso(o.validUntil) : null,
        revoked: !!o.revoke || (!!o.keepRevoked), revoked_at: o.revoke ? iso(o.revoke.at ?? this.now) : (o.keepRevoked ? (o.revokedAt !== undefined ? iso(o.revokedAt) : c.head!.proof.revoked_at) : null),
        revoked_at_original: o.keepRevoked ? (o.revokedAt !== undefined ? (c.head!.proof.revoked_at_original ?? c.head!.proof.revoked_at) : c.head!.proof.revoked_at_original) : null, revocation_code: o.revoke ? (o.revoke.code ?? 801) : (o.keepRevoked ? c.head!.proof.revocation_code : null),
        subcard_epoch: c.epoch + (o.epochBump ?? 0), recovery_commitment: log[log.length - 1]!.parameters.nextKeyHashes ? (log[log.length - 1]!.parameters.nextKeyHashes as string[])[0]! : c.p.recoveryCommitment,
        recovery_receiving_key: c.p.noRecovery ? null : b64u(c.p.recovery.receivingPublicKey), rotation_kind: o.rotationKind ?? 'routine', compromised_since: o.compromisedSince ?? null, successor: (o.successor ?? null) as never, replaces: o.replaces ?? null,
        update_code: o.updateCode ?? 300, key_possession: (o.keyPossession ?? []) as never, ancestors: c.ancestors as never, issuance_block: block,
        updater_ref: o.recoverySigner ? { card: updater.card, key_ref: o.updaterKeyRef ?? updater.keyRef, signer: 'recovery' as const, recovery_public_key: b64u(o.recoverySigner) } : { card: updater.card, key_ref: o.updaterKeyRef ?? updater.keyRef, signer: 'current' as const },
      };
      return body;
    };
    const recipients = [...new Set([...(o.extraRecipients ?? []), ...c.recipients, c.p])].filter((x) => !(o.dropRecipients ?? []).includes(x));
    const issuerSelf = c.issuer === c.p;
    const rec = issuerSelf ? [c.p] : [c.issuer, ...c.recipients.filter((x) => x !== c.issuer), c.p];
    const recs = (o.dropRecipients ? rec.filter((x) => !o.dropRecipients!.includes(x)) : rec).concat(o.extraRecipients ?? []);
    const recKeys = recs.map((x) => x.kem.publicKey);
    if (!o.noRecoveryEnvelopes) for (const x of [c.p, ...(issuerSelf ? [] : [c.issuer])]) if (!x.noRecovery && !recKeys.some((k) => k.length === x.recKem.publicKey.length && k.every((b, i) => b === x.recKem.publicKey[i]))) recKeys.push(x.recKem.publicKey);
    void recipients;
    const content = { salt: b64u(new Uint8Array(16).fill(7)), fields, authors, notes: o.notes ?? [] };
    const sk = o.signSecret ?? updater.sig.secretKey;
    let block = c.block;
    if (needV0cc) {
      const mkBlock = (cc: string): IssuanceBlock => {
        const terms = { net: NET, scid: c.p.scid, policy: c.policy, issuer: { scid: c.issuer.scid }, subcard_epoch: 0, content_commit: cc };
        if (c.offerCore) {
          const t = { ...terms, offer_id: hex(H('mcp/offer/v1/id', canonBytes(c.offerCore))) };
          return { form: 'offer', terms: t, offer_core: c.offerCore as never, holder_signature: { key_ref: c.p.keyRef, sig: b64u(signObject(CTX.holderApprove, t, c.p.sig.secretKey, true)) } };
        }
        return signIssuanceDirect(terms, c.issuer.sig.secretKey, c.issuer.keyRef, c.p.sig.secretKey, c.p.keyRef, true);
      };
      const pass1 = buildVersion({ K, body: mk('00'.repeat(32), mkBlock('00'.repeat(32))),
        content, recipients: recs.map((x) => x.kem.publicKey), updaterSk: sk, deterministicSignatures: true }, log[log.length - 1]!.versionId);
      block = mkBlock(pass1.proof.content_commit);
    }
    const built = buildVersion({ K, body: mk('', block!), content, recipients: recKeys, updaterSk: sk, deterministicSignatures: true }, log[log.length - 1]!.versionId);
    const e = built.entry as RegistryEntry;
    const fetchPk = fetchKeyFor(K).publicKey;
    const allowNonce = randomBytes(16);
    const required = [c.issuer.card, ...c.recipients.map((x) => x.card)];
    const allowCards = [...new Set(required)].filter((x) => !(o.dropAllow ?? []).includes(x));
    const entries = allowCards.map((x) => allowEntry(allowNonce, unhex(x, 32)));
    const { header, signature } = signUpdateHeader({
      v: 1, net: NET, kind: 'update', entry_digest: hex(built.entryDigestBytes), updater: updater.card, key_ref: o.updaterKeyRef ?? updater.keyRef, signer: o.recoverySigner ? 'recovery' : 'current', ...(o.recoverySigner ? { recovery_public_key: b64u(o.recoverySigner) } : {}), update_kind: 500,
      expires_at: iso((o.time ?? this.now) + 300_000), fetch_pub_hash: hex(fetchPubHash(fetchPk)), allow_list_hash: hex(allowListHash(allowNonce, entries)),
    }, sk, true);
    const nonce = built.proofBlob.header.nonce;
    const sealed = sealEnvelope(K, this.sealingPk, { net: NET, card: unhex(c.p.card, 32), version, nonce }, 'random');
    const prevSealed = o.prevK && c.head ? sealEnvelope(o.prevK, this.sealingPk, { net: NET, card: unhex(c.p.card, 32), version: c.version, nonce: c.head.proofBlob.header.nonce }, 'random') : undefined;
    const wire = (b: BuiltVersion['proofBlob'], withEnv: boolean): WireBlob => ({ header: b64u(b.headerBytes), ciphertext: b64u(b.ciphertext), ...(withEnv ? { envelopes: b.envelopes.map((x) => ({ tag: b64u(x.tag), sealed: b64u(x.sealed) })) } : {}) });
    const req: UpdateRequest = {
      entry: e, header, header_signature: signature, proof_blob: wire(built.proofBlob, true), content_blob: wire(built.contentBlob, false), did_log: log,
      fetch_public_key: b64u(fetchPk), allow_list: { nonce: b64u(allowNonce), entries: entries.map((x) => b64u(x)) },
      sealed_key: { tag: b64u(sealed.tag), sealed: b64u(sealed.sealed) }, ...(prevSealed ? { prev_sealed_key: { tag: b64u(prevSealed.tag), sealed: b64u(prevSealed.sealed) } } : {}),
    };
    if (needV0cc) c.block = block;
    return { req, built, K };
  }
  /** Build and send; on success advance the card context. */
  async submit(c: CardCtx, o: BuildOpts = {}, mutate?: (r: UpdateRequest) => void) {
    const prevK = c.K, hadHead = !!c.head;
    const { req, built, K } = this.build(c, { ...(o.newK && hadHead ? { prevK } : {}), ...o });
    mutate?.(req);
    const r = await this.press.submitUpdate(req);
    if (r.ok) {
      c.version = built.entry.version; c.digest = hex(built.entryDigestBytes); c.head = built; c.K = K; c.fields = o.fields ?? c.fields; c.authors = o.authors ?? c.authors;
      if (o.revoke) c.revoked = true;
      if (o.epochBump) c.epoch += o.epochBump;
      if (o.log) c.p.log = o.log;
      c.lastWire = req; (c.history ??= new Map()).set(built.entry.version, built); (c.ks ??= new Map()).set(built.entry.version, K);
    }
    return r;
  }
  /** A successor link by `signer` (the issuer, normally) for the next version of the old card (PCF 7.3). */
  link(old: CardCtx, signer: CardCtx, newCard: string, o: { kind?: 'issuer' | 'issuer_recovery' | 'policy_party' | 'policy_party_recovery'; keyRef?: string; sk?: Uint8Array } = {}) {
    const kind = o.kind ?? 'issuer', rec = kind.endsWith('_recovery');
    const body = { v: 1 as const, kind: 'successor' as const, net: NET, old_card: old.p.card, new_card: newCard, old_version: old.version + 1,
      key_ref: o.keyRef ?? (rec ? signer.p.log[signer.p.log.length - 1]!.versionId : signer.p.keyRef), signer: kind, ...(rec ? { recovery_public_key: b64u(signer.p.recovery.signing.publicKey) } : {}) };
    const sk = o.sk ?? (rec ? signer.p.recovery.signing.secretKey : signer.p.sig.secretKey);
    return { ...body, signature: b64u(signObject(CTX.successor, body, sk, true)) };
  }
  /** A recovery hold signed by the committed recovery key (PCF 3.2). */
  hold(c: CardCtx, o: { at?: number; id?: string; version?: number; sk?: Uint8Array; lifeMs?: number } = {}) {
    const at = o.at ?? this.now, rec = c.p.recovery.signing;
    const body = { v: 1 as const, kind: 'recovery-hold' as const, net: NET, card: c.p.card, version: o.version ?? c.version, order_id: o.id ?? hex(randomBytes(32)), signed_at: iso(at), expires_at: iso(at + (o.lifeMs ?? 600_000)), recovery_public_key: b64u(rec.publicKey) };
    return { ...body, signature: b64u(signObject(CTX.recoveryHold, body, o.sk ?? rec.secretKey, true)) };
  }
  /** A header challenge signed by the recovery key (owner with only the DID and the paper keys, PCF 4.3). */
  recoveryChallenge(p: Person, card: string, o: { requester?: string; sk?: Uint8Array; pk?: Uint8Array } = {}) {
    const ch = { v: 1 as const, kind: 'header-challenge' as const, net: NET, card, requester: o.requester ?? p.card, press: PRESS_ID, nonce: b64u(randomBytes(16)), time: iso(this.now), signer: 'recovery' as const, recovery_public_key: b64u(o.pk ?? p.recovery.signing.publicKey) };
    return { challenge: ch, signature: b64u(signObject(CTX.headerChallenge, ch, o.sk ?? p.recovery.signing.secretKey, true)) };
  }
  /** a key change: the holder's card key and update key are replaced; the previous key signs. */
  async rotateKeys(c: CardCtx, o: BuildOpts = {}) {
    const rot = c.p.rotate(this.now + 60_000);
    const oldKeyRef = c.p.keyRef, oldSk = c.p.sig.secretKey;
    const version = c.version + 1;
    const kpSig = signKeyPossession(NET, c.p.card, version, 'sig', rot.newKeys.card, true), kpUpd = signKeyPossession(NET, c.p.card, version, 'update', rot.newKeys.updateKey, true);
    const r = await this.submit(c, { ...o, log: rot.log, keyPossession: [kpSig, kpUpd], updaterKeyRef: oldKeyRef, signSecret: oldSk });
    if (r.ok) c.p.adopt(rot);
    return r;
  }

  /** A key change signed by the committed recovery key: same content key unless `newK` is given (PCF 3.2, 3.5, 7.2 item 6). */
  async recover(c: CardCtx, o: BuildOpts = {}, mutate?: (r: UpdateRequest) => void) {
    const p = c.p, rot = p.recoverRotate(this.now + 60_000), version = c.version + 1;
    const oldRec = p.recovery.signing, keyRef = p.log[p.log.length - 1]!.versionId;
    const kpSig = signKeyPossession(NET, p.card, version, 'sig', rot.newKeys.card, true), kpUpd = signKeyPossession(NET, p.card, version, 'update', rot.newKeys.updateKey, true);
    const r = await this.submit(c, { rotationKind: 'recovery', epochBump: 1, ...o, log: rot.log, keyPossession: [kpSig, kpUpd], updaterKeyRef: keyRef, signSecret: oldRec.secretKey, recoverySigner: oldRec.publicKey }, mutate);
    if (r.ok) p.adoptRecovery(rot);
    return r;
  }

  // ---- orders ---------------------------------------------------------------------------------------------------------
  sealFor(K: Uint8Array, card: string, version: number, headerNonce: Uint8Array) {
    const e = sealEnvelope(K, this.sealingPk, { net: NET, card: unhex(card, 32), version, nonce: headerNonce }, 'random');
    return { tag: b64u(e.tag), sealed: b64u(e.sealed) };
  }
  freezeOrder(target: CardCtx, signer: CardCtx, o: { at?: number; version?: number; K?: Uint8Array; id?: string; lifeMs?: number; badSig?: boolean } = {}) {
    const at = o.at ?? this.now, v = o.version ?? target.version;
    const blobHdr = (v === target.version ? target.head! : target.history?.get(v)!).proofBlob.header.nonce;
    const order = signRevocationOrder({
      v: 1, net: NET, kind: 'revocation-order', card: target.p.card, version: v, key_ref: signer.p.keyRef, signer_card: signer.p.card, order_id: o.id ?? hex(randomBytes(16)),
      signed_at: iso(at), expires_at: iso(at + (o.lifeMs ?? 600_000)),
      sealed_keys: [{ press: PRESS_ID, sealed: this.sealFor(o.K ?? target.K, target.p.card, v, blobHdr) }], ancestor_keys: [],
    }, o.badSig ? sigKeygen().secretKey : signer.p.sig.secretKey);
    return order;
  }
  /** Header of the head: for the signer of a freeze (or any allowed recipient), then open the issuer's envelope to get the current key. */
  challenge(requester: Person, card: string, nonce = b64u(randomBytes(16)), at = this.now) {
    const ch = { v: 1 as const, kind: 'header-challenge' as const, net: NET, card, requester: requester.card, press: PRESS_ID, nonce, time: iso(at), signer: 'current' as const };
    return { challenge: ch, signature: b64u(signObject(CTX.headerChallenge, ch, requester.sig.secretKey, true)) };
  }
  fetchProof(c: CardCtx, purpose: 'blob' | 'status', o: { press?: string; card?: string; at?: number; nonce?: string | null; K?: Uint8Array } = {}): FetchProofWire {
    const r = signFetchProof({ net: NET, press: o.press ?? PRESS_ID, card: o.card ?? c.p.card, purpose, time: iso(o.at ?? this.now), nonce: purpose === 'blob' ? (o.nonce ?? b64u(randomBytes(16))) : null }, o.K ?? c.K, true);
    return { proof: r.proof, signature: r.signature };
  }
  /** A deletion order with the keys the reader needs: the head's key for the policy, each named version's key to read authorship. */
  deletionReq(target: CardCtx, requester: CardCtx, versions: number[], o: { id?: string; at?: number; reason?: string } = {}) {
    const order = signDeletionOrder({ v: 1, net: NET, kind: 'deletion', card: target.p.card, versions, order_id: o.id ?? hex(randomBytes(16)), requester: requester.p.card, key_ref: requester.p.keyRef,
      reason: o.reason ?? 'harmful', expires_at: iso((o.at ?? this.now) + 3_600_000) }, requester.p.sig.secretKey);
    const nonce = (v: number) => target.history!.get(v)!.proofBlob.header.nonce;
    const version_keys: Record<string, { tag: string; sealed: string }> = {};
    for (const v of versions) version_keys[String(v)] = this.sealFor(target.ks!.get(v)!, target.p.card, v, nonce(v));
    return { order, sealed_key: this.sealFor(target.K, target.p.card, target.version, nonce(target.version)), version_keys };
  }
  /** Seal to the newest published sealing key (after the press rotated). */
  async useNewestSealingKey() { const r = await this.press.getSealingKeys(); if (r.ok) this.sealingPk = unb(r.set.keys[r.set.keys.length - 1]!.key); }
  async advance(ms: number) { this.now += ms; await this.press.setClock(this.now); }
}
export interface CardCtx { history?: Map<number, BuiltVersion>; ks?: Map<number, Uint8Array> }
import { unb64u as unb } from '../../press-core/src/index.js';
