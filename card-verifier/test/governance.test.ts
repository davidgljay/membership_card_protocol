// SPDX-License-Identifier: Apache-2.0
// Matrix rows (package ver): 142, 188, 230, and the verifier half of the beta path (plan 6.4, row 267): a record that adds a press is a new
// record in the chain, and the same verifier code reads it. Records and receipts are press-core's; the press is the press-service Node adapter.
import { describe, it, expect } from 'vitest';
import {
  DAY_MS, b64u, hex, sigKeygen, signObject, signRecordWitness, signListWitness, signLoginList, loginListHash, recordHash, unb64u, keyRefOf, signRecord, CTX,
  type GovRecord, type LoginList,
} from '../../press-core/src/index.js';
import { committee, genesis, nextRecord, pressEntry, loginKey } from '../../press-service/test/govworld.js';
import { iso } from '../../press-service/src/util.js';
import { scene, type Scene } from './harness.js';
import { CardVerifier, configFromGovernance, governanceView, usableLoginSites, type GovernanceChain } from '../src/index.js';
import { CTX_COMMIT, CTX_APPROVAL } from '../src/trust.js';
import { PRESS_ID } from '../../press-service/test/world.js';

const holder = sigKeygen();
async function chainScene() {
  const s = await scene(); const m = await s.member('Alice', 61); s.keys.set(m, m.K);
  const pk = await s.press.publicKeys();
  const p1 = pressEntry(PRESS_ID, { cert: unb64u(pk.cert), attest: unb64u(pk.attest) });
  const k2 = { cert: sigKeygen(), attest: sigKeygen() };
  const p2 = pressEntry('press-two', { cert: k2.cert.publicKey, attest: k2.attest.publicKey });
  const g = genesis({ presses: [p1], holderPk: holder.publicKey, days: 90, notBefore: s.w.now - DAY_MS });
  return { s, m, g, p1, p2, k2, pk };
}
const verifierFor = (s: Scene, chain: () => GovernanceChain) => {
  const cfg = configFromGovernance({ net: s.cfg.net, pressId: s.cfg.pressId, now: () => s.w.now, trustedRoots: s.cfg.trustedRoots, verifierId: 'v.example' }, chain);
  return new CardVerifier({ registry: s.registry, blobs: s.blobs, keys: s.keys, press: s.reports }, cfg);
};
const witness = (r: GovRecord, seen: number) => signRecordWitness(r.net, recordHash(r), seen, holder.secretKey);

describe('142: a record the independent holder has not seen is governance_unwitnessed once the fallback delay has run', () => {
  it('the card is valid while the unwitnessed record waits, then governance_unwitnessed after 21 days from first sight', async () => {
    const { s, m, g, p2 } = await chainScene();
    const r2 = nextRecord(g, { presses: [...g.presses, p2] });
    const t0 = s.w.now;
    const v = verifierFor(s, () => ({ genesisHash: recordHash(g), records: [{ pkg: { record: g, witness: [] }, ev: { builtIn: true } }, { pkg: { record: r2, witness: [] }, ev: { firstSeen: t0 } }] }));
    expect((await v.verifyCard(m.p.card)).result).toBe('valid');
    await s.w.advance(10 * DAY_MS);
    expect((await v.verifyCard(m.p.card)).result).toBe('valid');          // record 2 still waits: the card still checks under record 1
    await s.w.advance(11 * DAY_MS + 1000);
    const r = await v.verifyCard(m.p.card);
    expect(r.result).toBe('governance_unwitnessed');
  });
  it('a holder receipt shortens the wait to 7 days and clears the result; a receipt dated ahead of the verifier clock is ignored', async () => {
    const { s, m, g, p2 } = await chainScene();
    const r2 = nextRecord(g, { presses: [...g.presses, p2] });
    const t0 = s.w.now;
    const good = witness(r2, t0);
    const mk = (w: ReturnType<typeof witness>) => verifierFor(s, () => ({ genesisHash: recordHash(g), records: [{ pkg: { record: g, witness: [] }, ev: { builtIn: true } }, { pkg: { record: r2, witness: [w] }, ev: { firstSeen: t0 } }] }));
    await s.w.advance(8 * DAY_MS);
    expect((await mk(good).verifyCard(m.p.card)).result).toBe('valid');                                    // active at 7 days, witnessed
    expect(governanceView({ genesisHash: recordHash(g), records: [{ pkg: { record: g, witness: [] }, ev: { builtIn: true } }, { pkg: { record: r2, witness: [good] }, ev: { firstSeen: t0 } }] }, s.w.now).active.record.version).toBe(2);
    const future = witness(r2, s.w.now + 3_600_000);
    const v = governanceView({ genesisHash: recordHash(g), records: [{ pkg: { record: g, witness: [] }, ev: { builtIn: true } }, { pkg: { record: r2, witness: [future] }, ev: { firstSeen: t0 } }] }, s.w.now);
    expect(v.active.record.version).toBe(1);                                                             // the future receipt does not count; the 21 days have not run
    expect(v.active.unwitnessed).toEqual([2]);
  });
});

describe('188: a new install uses the shipped records; the holder is named in record 1; a date-only renewal counts at once; receipts travel with the record', () => {
  it('shipped records count at once, a renewal needs no wait, and the holder key comes from the previous record', async () => {
    const { s, g, p2 } = await chainScene();
    const r2 = nextRecord(g, { presses: [...g.presses, p2] });
    const r3 = nextRecord(r2, { not_before: iso(s.w.now), expires_at: iso(s.w.now + 90 * DAY_MS) });          // renewal: dates only
    const now = s.w.now;
    const shipped = governanceView({ genesisHash: recordHash(g), records: [g, r2, r3].map((r) => ({ pkg: { record: r, witness: [] }, ev: { builtIn: true } })) }, now);
    expect(shipped.active.record.version).toBe(3);
    expect(shipped.presses.map((p) => p.id).sort()).toEqual(['press-alpha-1', 'press-two']);
    expect(shipped.holder).toEqual(holder.publicKey);                                  // named in record 1, carried by record 2
    // a record downloaded later, not shipped, is not a shortcut: renewal counts at once, a press addition waits
    const fresh = governanceView({ genesisHash: recordHash(g), records: [{ pkg: { record: g, witness: [] }, ev: { builtIn: true } }, { pkg: { record: r2, witness: [] }, ev: { firstSeen: now } }] }, now);
    expect(fresh.active.record.version).toBe(1);
    expect(fresh.active.pending[0]).toMatchObject({ version: 2 });
    const renewedOnly = nextRecord(g, { not_before: iso(now), expires_at: iso(now + 90 * DAY_MS) });
    expect(governanceView({ genesisHash: recordHash(g), records: [{ pkg: { record: g, witness: [] }, ev: { builtIn: true } }, { pkg: { record: renewedOnly, witness: [] }, ev: { firstSeen: now } }] }, now).active.record.version).toBe(2);
    // a genesis that does not match what shipped is refused
    expect(() => governanceView({ genesisHash: '00'.repeat(32), records: [{ pkg: { record: g, witness: [] }, ev: { builtIn: true } }] }, now)).toThrow();
  });
  it('an expired record gives governance_expired', async () => {
    const { s, m, g } = await chainScene();
    const v = verifierFor(s, () => ({ genesisHash: recordHash(g), records: [{ pkg: { record: g, witness: [] }, ev: { builtIn: true } }] }));
    expect((await v.verifyCard(m.p.card)).result).toBe('valid');
    await s.w.advance(100 * DAY_MS);
    expect((await v.verifyCard(m.p.card)).result).toBe('governance_expired');
  });
});

describe('230: the holder signs a list witness; a site counts 24 hours after seen_at', () => {
  it('counts a new login site only a day after the receipt, refuses a forged receipt, keeps the old list when the holder is unreachable', async () => {
    const { s, g } = await chainScene();
    const now = s.w.now;
    const rec = { ...g, login_sites: { ...g.login_sites, key: keyRefOf(loginKey), min_version: 1 } } as GovRecord;
    const list = (v: number, prev: LoginList | null, sites: string[]) => signLoginList({ v: 1, net: rec.net, list_version: v, gov_version: 1, prev: prev ? loginListHash(prev) : null, sites: sites.map((origin) => ({ origin, added_at: iso(now) })), expires_at: iso(now + 20 * DAY_MS) }, loginKey.secretKey);
    const l1 = list(1, null, ['a.example']);
    const rec2 = { ...rec, login_sites: { ...rec.login_sites, min_hash: loginListHash(l1) } } as GovRecord;
    const l2 = list(2, l1, ['a.example', 'phish.example']);
    const w1 = signListWitness(rec.net, 'login', 1, loginListHash(l1), now - 2 * DAY_MS, holder.secretKey);
    const w2 = (at: number) => signListWitness(rec.net, 'login', 2, loginListHash(l2), at, holder.secretKey);
    const hist = [{ list: l1, witness: w1 }];
    const sites = (at: number, reach = true, wit = w2(at)) => usableLoginSites(rec2, { list: l2, witness: wit }, hist, now + 25 * 3_600_000, reach).map((x) => x.origin);
    expect(sites(now + 25 * 3_600_000 - 23 * 3_600_000)).toEqual(['a.example']);              // seen 23 hours ago: not yet
    expect(sites(now + 25 * 3_600_000 - 25 * 3_600_000)).toEqual(['a.example', 'phish.example']);
    const forged = signListWitness(rec.net, 'login', 2, loginListHash(l2), now - 5 * DAY_MS, sigKeygen().secretKey);
    expect(sites(0, true, forged)).toEqual(['a.example']);                                      // not signed by the holder in the record: no receipt, no new site
    expect(sites(0, false, w2(now + 24 * 3_600_000))).toEqual(['a.example']);                                  // holder unreachable: the previous list
  });
});

describe('beta path, verifier half (plan 6.4): a record that adds a press changes nothing in cards, DIDs or verifier code', () => {
  /** a certificate for the same entry under record 2: n = 2, f = 0, q = 2, signed by both presses */
  const cosign = (s: Scene, m: Awaited<ReturnType<Scene['member']>>, k2: { cert: ReturnType<typeof sigKeygen> }, govVersion: number, both: boolean) => async () => {
    const pkeys = (s.press as unknown as { cfg: { certKey: { secretKey: Uint8Array } } }).cfg.certKey;
    const e = (await s.registry.entry(m.p.card, 0))!;
    const base = e.certificate;
    const commit = (press: string, sk: Uint8Array) => { const mm = { net: base.net, gov_version: govVersion, obj: base.obj, version: base.version, entry_digest: base.entry_digest, round: 0 as const, clock: base.commits[0]!.clock };
      return { press, alg: 'ML-DSA-44', clock: mm.clock, sig: b64u(signObject(CTX_COMMIT, mm, sk)) }; };
    const approval = (press: string, sk: Uint8Array) => ({ press, alg: 'ML-DSA-44', sig: b64u(signObject(CTX_APPROVAL, { net: base.net, gov_version: govVersion, entry_digest: base.entry_digest }, sk)) });
    return { ...base, gov_version: govVersion, commits: [commit(PRESS_ID, pkeys.secretKey), ...(both ? [commit('press-two', k2.cert.secretKey)] : [])], approvals: [approval(PRESS_ID, pkeys.secretKey), ...(both ? [approval('press-two', k2.cert.secretKey)] : [])], log: [] };
  };
  it('the alpha certificate (record 1, q = 1) still checks once record 2 (two presses, q = 2) is active; a record-2 certificate needs both commits', async () => {
    const { s, m, g, p2, k2 } = await chainScene();
    const r2 = nextRecord(g, { presses: [...g.presses, p2] });
    const records = [{ pkg: { record: g, witness: [] }, ev: { builtIn: true } }, { pkg: { record: r2, witness: [] }, ev: { builtIn: true } }];
    const v = verifierFor(s, () => ({ genesisHash: recordHash(g), records }));
    const view = governanceView({ genesisHash: recordHash(g), records }, s.w.now);
    expect(view.state.rules).toEqual({ 1: { presses: ['press-alpha-1'], q: 1 }, 2: { presses: ['press-alpha-1', 'press-two'], q: 2 } });
    expect((await v.verifyCard(m.p.card)).result).toBe('valid');
    const { checkCertificate } = await import('../src/trust.js');
    const cfg = configFromGovernance({ net: s.cfg.net, pressId: s.cfg.pressId, now: () => s.w.now }, () => ({ genesisHash: recordHash(g), records }));
    const e = (await s.registry.entry(m.p.card, 0))!;
    expect(checkCertificate(e.certificate, cfg, e.entry)).toBeNull();                                                          // gov_version 1: one commit is enough
    expect(checkCertificate((await cosign(s, m, k2, 2, false)()) as never, cfg, e.entry)).toBe('CERT_TOO_FEW_COMMITS');       // the single-press press cannot make this one
    expect(checkCertificate((await cosign(s, m, k2, 2, true)()) as never, cfg, e.entry)).toBeNull();                          // what multi-press voting would produce
    expect(checkCertificate((await cosign(s, m, k2, 3, true)()) as never, cfg, e.entry)).toBe('CERT_GOV_VERSION');            // a record that is not in force
  });
});
void hex; void CTX; void signRecord; void committee;
