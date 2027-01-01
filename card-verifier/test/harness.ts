// SPDX-License-Identifier: Apache-2.0
// Test harness: the press-service Node adapter, in process, is the registry and blob source. Fakes of the other interfaces.
import { TestNodePress } from '../../press-service/adapters/node.js';
import { Person, PRESS_ID, ROOT_POLICY, SEEDS, World, type CardCtx, type Press } from '../../press-service/test/world.js';
import { CTX, POLICY_FIELD, b64u, entryDigest, hex, signObject, unb64u, type DidLog } from '../../press-core/src/index.js';
import { iso } from '../../press-service/src/util.js';
import type { BlobReader, ContentKeySource, DidAuth, EntryRecord, FetchProofWire, NonComplianceReport, PressClient, RegistryReader, StatusResult, SubHeadRecord } from '../src/interfaces.js';
import { CardVerifier } from '../src/index.js';
import type { VerifierConfig } from '../src/types.js';

export { World, Person, PRESS_ID, ROOT_POLICY, type CardCtx };

/** The registry as a press serves it, with counters so a test can see what was asked. */
export class PressRegistry implements RegistryReader {
  statusCalls: { cards: { card: string; proof?: FetchProofWire }[] }[] = [];
  /** tests change what comes back */
  mutateStatus?: (r: StatusResult[]) => StatusResult[];
  mutateSubHead?: (h: SubHeadRecord) => SubHeadRecord;
  appListOverride?: unknown;
  mutateEntries?: (obj: string, es: EntryRecord[]) => EntryRecord[];
  constructor(public press: TestNodePress, public now: () => number) {}
  async status(req: { cards: { card: string; proof?: FetchProofWire }[] }) {
    this.statusCalls.push(req);
    const r = await this.press.getStatus(req as never);
    if (!r.ok) return { ok: false as const, code: (r as { code: string }).code };
    const results = r.results as unknown as StatusResult[];
    return { ok: true as const, results: this.mutateStatus ? this.mutateStatus(results) : results };
  }
  async entry(card: string, version: number): Promise<EntryRecord | null> { return (await this.press.getEntry(card, version)) as EntryRecord | null; }
  async entries(obj: string, from = 0): Promise<EntryRecord[]> {
    const out = (await this.press.getObjEntries(obj, from)) as unknown as EntryRecord[];
    return this.mutateEntries ? this.mutateEntries(obj, out) : out;
  }
  async subHead(obj: string): Promise<SubHeadRecord | null> {
    const r = await this.press.getSubHead(obj);       // the press signs the head attestation (step 6.3; before it the harness signed it)
    if (!r.ok) return null;
    const rec = { entry: r.entry, certificate: r.certificate, attestation: r.attestation } as unknown as SubHeadRecord;
    return this.mutateSubHead ? this.mutateSubHead(rec) : rec;
  }
  async appList() { return (this.appListOverride !== undefined ? this.appListOverride : ((await this.press.getAppList()) as { list: unknown }).list) as never; }
}
export class PressBlobs implements BlobReader {
  calls = 0;
  constructor(public press: TestNodePress) {}
  async getBlob(req: { card: string; version?: number; proof: FetchProofWire }) {
    this.calls++;
    const r = await this.press.getBlob(req as never);
    return r.ok ? (r as never) : { ok: false as const, code: (r as { code: string }).code };
  }
  async getDidLog(card: string, auth?: DidAuth): Promise<DidLog | null> { return this.press.getDidLog({ card, ...(auth ?? {}) } as never); }
}
export class Keys implements ContentKeySource {
  map = new Map<string, Uint8Array>();
  set(c: CardCtx | string, K: Uint8Array) { this.map.set(typeof c === 'string' ? c : c.p.card, K); return this; }
  async keyFor(card: string) { return this.map.get(card) ?? null; }
}
export class Reports implements PressClient {
  list: NonComplianceReport[] = []; ok = true;
  async reportNonCompliance(r: NonComplianceReport) { this.list.push(r); return { ok: this.ok }; }
}

export const ref = (c: CardCtx) => ({ card: c.p.card, scid: c.p.scid });
export const policyDoc = (w: World, over: Record<string, unknown> = {}) => ({
  v: 1, key_recipients: [ref(w.issuer), ref(w.moderator)],
  parties: { issuers: [ref(w.issuer)], revokers: [ref(w.issuer), ref(w.moderator)], updaters: null, link_signers: [ref(w.issuer)], new_cards_per_day: 200 }, ...over,
});

export interface Scene {
  press: TestNodePress; w: World; registry: PressRegistry; blobs: PressBlobs; keys: Keys; reports: Reports; cfg: VerifierConfig; verifier: CardVerifier;
  policyCard: CardCtx; issuerAnc: unknown; policyAnc: unknown;
  /** a new member card under the policy card, registered */
  member(name: string, seq: number, fields?: Record<string, string>, o?: { replaces?: string; validUntil?: number }): Promise<CardCtx>;
  /** a verifier with its own config over the same press */
  verifierWith(over?: Partial<VerifierConfig>): CardVerifier;
  /** a verifier over the same press with other blob reads */
  verifierWithBlobs(blobs: BlobReader, over?: Partial<VerifierConfig>): CardVerifier;
}
export interface SceneOptions {
  policyCreation?: unknown; doc?: Record<string, unknown> | ((w: World) => Record<string, unknown>); extra?: Record<string, unknown>;
  /** step 6.3: a press other than the in-process Node adapter, for example the HTTP proxy of the integration suite (same method names plus the test hooks) */
  press?: TestNodePress;
  /** step 6.3: readers other than the in-process ones, for example `HttpPress` */
  clients?: { registry: RegistryReader; blobs: BlobReader; press?: PressClient; now?: () => number };
}
export async function scene(opts: SceneOptions = {}): Promise<Scene> {
  const press = opts.press ?? new TestNodePress(SEEDS);
  const w = await World.create(press as unknown as Press);
  if (opts.extra) w.extra = opts.extra as never;
  await w.init({ moderator: true });
  // a real policy card, issued by the root issuer; members name it with the ancestor entry that opens it (PCF 10.1)
  const pp = Person.create('example.com', 60);
  const pc = w.newCard(pp, w.issuer.p, ROOT_POLICY, [w.issuer.p], {});
  const issuerAnc = { card: w.issuer.p.card, scid: w.issuer.p.scid, version: 0, blob: hex(w.issuer.head!.proofBlob.hash), key: b64u(w.issuer.K) };
  pc.ancestors = [issuerAnc];
  pc.fields = { [POLICY_FIELD]: typeof opts.doc === 'function' ? opts.doc(w) : (opts.doc ?? policyDoc(w)), ...(opts.policyCreation ? { policy_creation: opts.policyCreation } : {}) } as never; pc.authors = {};
  const pr = await w.submit(pc);
  if (!pr.ok) throw new Error('policy card refused: ' + JSON.stringify(pr));
  const policyAnc = { card: pc.p.card, scid: pc.p.scid, version: 0, blob: hex(pc.head!.proofBlob.hash), key: b64u(pc.K) };
  const keys = new Keys(), reports = new Reports();
  const pk = await press.publicKeys();
  const cfg: VerifierConfig = {
    net: 'mcp-test-net', pressId: PRESS_ID, presses: [{ id: PRESS_ID, cert: unb64u(pk.cert), attest: unb64u(pk.attest) }],
    trustedRoots: [w.issuer.p.card], now: () => w.now, verifierId: 'verifier.example', appListVerifier: () => true,
  };
  const registry = (opts.clients?.registry ?? new PressRegistry(press, () => w.now)) as PressRegistry, blobs = (opts.clients?.blobs ?? new PressBlobs(press)) as PressBlobs;
  if (opts.clients?.press) { const orig = reports.reportNonCompliance.bind(reports); reports.reportNonCompliance = async (r) => { await orig(r); return opts.clients!.press!.reportNonCompliance(r); }; }
  const mk = (over: Partial<VerifierConfig> = {}) => new CardVerifier({ registry, blobs, keys, press: reports }, { ...cfg, ...over });
  const s: Scene = {
    press, w, registry, blobs, keys, reports, cfg, verifier: mk(), policyCard: pc, issuerAnc, policyAnc,
    verifierWith: mk,
    verifierWithBlobs: (b, over = {}) => new CardVerifier({ registry, blobs: b, keys, press: reports }, { ...cfg, ...over }),
    async member(name, seq, fields = { name }, o = {}) {
      const m = w.member(name, seq, fields);
      m.policy = { scid: pp.scid, version: 0 };
      m.ancestors = [issuerAnc, policyAnc] as never;
      const r = await w.submit(m, { ...(o.replaces ? { replaces: o.replaces } : {}), ...(o.validUntil !== undefined ? { validUntil: o.validUntil } : {}) });
      if (!r.ok) throw new Error('member refused: ' + JSON.stringify(r));
      return m;
    },
  };
  return s;
}

/** A sub-issuer S (a member under the main policy) with its own policy B naming S as the issuer; `member` issues cards under S. */
export async function subIssuer(s: Scene, over: Record<string, unknown> = {}) {
  const { w } = s;
  const S = await s.member('SubIssuer', 70);
  const pp = Person.create('example.com', 71);
  const docB = { v: 1, key_recipients: [ref(S), ref(w.issuer)], parties: { issuers: [ref(S)], revokers: [ref(S), ref(w.issuer)], updaters: [ref(w.issuer)], link_signers: [], new_cards_per_day: 200 }, ...over };
  const pcB = w.newCard(pp, w.issuer.p, ROOT_POLICY, [w.issuer.p], {});
  pcB.ancestors = [s.issuerAnc] as never; pcB.fields = { [POLICY_FIELD]: docB } as never; pcB.authors = {};
  const r = await w.submit(pcB); if (!r.ok) throw new Error('policy B refused ' + JSON.stringify(r));
  const policyB = { scid: pp.scid, version: 0 };
  const ancS = { card: S.p.card, scid: S.p.scid, version: 0, blob: hex(S.head!.proofBlob.hash), key: b64u(S.K) };
  const ancB = { card: pcB.p.card, scid: pp.scid, version: 0, blob: hex(pcB.head!.proofBlob.hash), key: b64u(pcB.K) };
  const mk = async (name: string, seq: number) => {
    const p = Person.create('example.com', seq);
    const c = w.newCard(p, S.p, policyB, [S.p, w.issuer.p], { name });
    c.ancestors = [ancS, ancB, s.issuerAnc] as never;
    const x = await w.submit(c); if (!x.ok) throw new Error('member of S refused ' + JSON.stringify(x));
    return c;
  };
  return { S, pcB, member: mk, ancS, ancB, policyB, pp };
}

// ---- open offers (design 2): build, publish and claim, for the verifier and the end-to-end tests ----------------------------------------------------------
import {
  randomBytes, buildOfferEntry, buildOfferPackage, detailsHash, fetchToken, offerId, offerObj, parseOfferHeader, sealEnvelope, signClaim, signOfferCore, unhex, OFFER_ZERO_PREV,
  type OfferCore, type OfferDetails,
} from '../../press-core/src/index.js';
import { signOfferPublish } from '../../press-service/src/offers.js';
import { encEnv } from '../../press-service/src/util.js';
import { NET } from '../../press-service/test/world.js';

export interface OpenOffer { core: OfferCore; obj: string; id: string; k: Uint8Array; policy: { scid: string; version: number }; anc: unknown[]; wire: { header: string; ciphertext: string; envelopes: { tag: string; sealed: string }[] } }
/** Build and publish an open offer by the root issuer under the scene's policy card (the policy must allow open offers). Throws when the press refuses. */
export async function publishOpenOffer(s: Scene, o: { max?: number | null; expiresInMs?: number | null; signWith?: Uint8Array } = {}): Promise<OpenOffer> {
  const w = s.w, iss = w.issuer, details: OfferDetails = { details_salt: b64u(randomBytes(16)), proposed_fields: { name: 'Member' } };
  const policy = { scid: s.policyCard.p.scid, version: 0 };
  const core = signOfferCore({
    v: 2, net: NET, offer_type: 'open', issuer: { scid: iss.p.scid, key_ref: iss.p.keyRef }, policy, max_acceptances: o.max === undefined ? 5 : o.max,
    expires_at: o.expiresInMs === null ? null : iso(w.now + (o.expiresInMs ?? 30 * 86_400_000)), details_hash: detailsHash(details), offer_nonce: b64u(randomBytes(16)),
  }, o.signWith ?? iss.p.sig.secretKey, true);
  const id = offerId(core), obj = offerObj(id), k = randomBytes(32);
  const pa = s.policyAnc as { scid: string; blob: string; key: string };
  const bundle = { issuer_chain: [{ scid: iss.p.scid, version: 0, blob: hex(iss.head!.proofBlob.hash), key: b64u(iss.K) }], policy_chain: [{ scid: pa.scid, version: 0, blob: pa.blob, key: pa.key }] };
  const pkg = buildOfferPackage({ k, net: NET, offerObj: obj, version: 0, core, details, bundle, issuerKemPublicKey: iss.p.kem.publicKey });
  const nonce = parseOfferHeader(pkg.headerBytes).nonce;
  const sealed = sealEnvelope(k, w.sealingPk, { net: NET, card: unhex(obj, 32), version: 0, nonce }, 'random');
  const wire = { header: b64u(pkg.headerBytes), ciphertext: b64u(pkg.ciphertext), envelopes: pkg.envelopes.map(encEnv) };
  const req = signOfferPublish({ v: 1, kind: 'offer-publish', net: NET, entry: buildOfferEntry(NET, obj, 0, 0, hex(pkg.hash), OFFER_ZERO_PREV), package: wire, sealed_key: { tag: b64u(sealed.tag), sealed: b64u(sealed.sealed) }, issuer: { scid: iss.p.scid, key_ref: iss.p.keyRef }, expires_at: iso(w.now + 300_000) }, iss.p.sig.secretKey);
  const r = await s.press.publishOffer(req);
  if (!r.ok) throw new Error('offer refused: ' + JSON.stringify(r));
  const anc = [...bundle.issuer_chain.map((a) => ({ ...a, card: iss.p.card })), { card: s.policyCard.p.card, scid: pa.scid, version: 0, blob: pa.blob, key: pa.key }];
  return { core, obj, id, k, policy, anc, wire };
}
/** Claim an open offer with a new member card (not registered before). Returns the press answer; on success the card is ready and its key is in `s.keys`. */
export async function claimOpenOffer(s: Scene, off: OpenOffer, name: string, seq: number): Promise<{ card: CardCtx; result: { ok: boolean; code?: string } }> {
  const w = s.w, m = w.member(name, seq); m.policy = off.policy; m.offerCore = off.core; m.ancestors = off.anc as never;
  const { req, built, K } = w.build(m);
  const body = { v: 1 as const, kind: 'offer-claim' as const, net: NET, expires_at: iso(w.now + 300_000), offer: { obj: off.obj, epoch: 0, fetch_token: fetchToken(off.k, off.obj, PRESS_ID) }, card: req };
  const result = await s.press.claimOffer(signClaim(body, m.p.sig.secretKey, true));
  if (result.ok) { m.version = 0; m.digest = hex(built.entryDigestBytes); m.head = built; m.K = K; s.keys.set(m, K); }
  return { card: m, result: result as { ok: boolean; code?: string } };
}
