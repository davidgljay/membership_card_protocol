// SPDX-License-Identifier: Apache-2.0
// Rows 115, 116, 148, 246: reader set, certificate against the governance chain, checkpoint/leaf/consistency, re-certified certificates.
import { describe, expect, it } from 'vitest';
import { H, b64u, hex, sigKeygen, signObject, signRecertifiedList, DAY_MS, recordHash, type Checkpoint } from '../../../press-core/src/index.js';
import { TestNodePress } from '../../adapters/node.js';
import { SEEDS, World, T0, PRESS_ID } from '../world.js';
import { committee, genesis, nextRecord, pressEntry, standbyEntry, chainMap } from '../govworld.js';
import { verifyCertificateChain, certificateTime, readerSetSize, twoPassVote } from '../../src/govverify.js';
import { CTX_COMMIT, CTX_APPROVAL, leafHashOf } from '../../src/verify.js';
import { IndependentHolder, verifyCheckpointWitness, verifyMisconduct } from '../../src/holder.js';
import { inclusionProof, consistencyProof, verifyConsistency, verifyInclusion, mth, rootFromLeaves } from '../../src/merkle.js';
import { unb64u } from '../../src/util.js';
import type { Certificate } from '../../src/types.js';

const setup = async () => {
  const press = new TestNodePress(SEEDS) as any; const w = await World.create(press); await w.init({ moderator: true });
  const k = await press.publicKeys(); const keys = { cert: unb64u(k.cert), attest: unb64u(k.attest) };
  return { press, w, keys };
};

describe('115: the reader set', () => {
  it('n = 1: the press alone reads and one approval is signed; the two-pass vote runs whenever n >= 2', async () => {
    const { press, w } = await setup();
    const m = w.member('A'); const r = await press.submitUpdate(w.build(m).req) as never as { ok: true; certificate: Certificate };
    expect(r.certificate.approvals.length).toBe(1); expect(r.certificate.commits.length).toBe(1); expect(r.certificate.approvals[0]!.press).toBe(r.certificate.commits[0]!.press);
    expect(readerSetSize(1, 0)).toBe(1); expect(twoPassVote(1)).toBe(false); expect(twoPassVote(2)).toBe(true); expect(twoPassVote(3)).toBe(true);
    expect(readerSetSize(6, 1)).toBe(2);
  });
});

describe('116: a certificate verifies from its data and the governance chain only', () => {
  it('alpha certificate against a one-press record; bytes equal a beta commit; no reader class; time is the (f+1)-th smallest clock', async () => {
    const { press, w, keys } = await setup(); const holder = new IndependentHolder('mcp-test-net');
    const g = genesis({ presses: [pressEntry(PRESS_ID, keys)], holderPk: holder.publicKey });
    const m = w.member('A'); const r = await press.submitUpdate(w.build(m).req) as never as { ok: true; certificate: Certificate };
    const cert = r.certificate;
    expect(JSON.stringify(Object.keys(cert).sort())).toBe(JSON.stringify(['approvals', 'commits', 'entry', 'entry_digest', 'gov_version', 'kind', 'log', 'net', 'obj', 'original_leaf', 'recertified', 'round', 'time', 'v', 'version']));
    verifyCertificateChain(cert, { records: chainMap(g), action: 'trust_adding' });
    // a beta record with six presses, quorum 4: the SAME verifier accepts a certificate whose commits are made exactly like the alpha one
    const six = Array.from({ length: 6 }, (_, i) => ({ id: 'beta-' + i, k: sigKeygen(), a: sigKeygen() }));
    const gb = genesis({ presses: six.map((p) => pressEntry(p.id, { cert: p.k.publicKey, attest: p.a.publicKey })), holderPk: holder.publicKey, f: 1 });
    const sign = (p: typeof six[number], ctx: string, o: unknown) => b64u(signObject(ctx, o, p.k.secretKey));
    const mk = (n: number, clocks: string[]): Certificate => ({
      ...cert, gov_version: 1, log: [], time: clocks.slice().sort()[1]!,
      commits: six.slice(0, n).map((p, i) => ({ press: p.id, alg: 'ML-DSA-44' as const, clock: clocks[i]!, sig: sign(p, CTX_COMMIT, { net: cert.net, gov_version: 1, obj: cert.obj, version: cert.version, entry_digest: cert.entry_digest, round: 0, clock: clocks[i]! }) })),
      approvals: six.slice(0, 2).map((p) => ({ press: p.id, alg: 'ML-DSA-44' as const, sig: sign(p, CTX_APPROVAL, { net: cert.net, gov_version: 1, entry_digest: cert.entry_digest }) })),
    });
    const clocks = ['2026-12-31T12:00:03Z', '2026-12-31T12:00:01Z', '2026-12-31T12:00:09Z', '2026-12-31T12:00:02Z'];
    verifyCertificateChain(mk(4, clocks), { records: chainMap(gb), action: 'trust_adding' });
    expect(() => verifyCertificateChain(mk(3, clocks.slice(0, 3)), { records: chainMap(gb), action: 'trust_adding' })).toThrow(/CERT_TOO_FEW_COMMITS/);
    expect(certificateTime(clocks, 1)).toBe('2026-12-31T12:00:02Z');
    expect(() => verifyCertificateChain({ ...mk(4, clocks), time: '2026-12-31T12:00:01Z' }, { records: chainMap(gb), action: 'trust_adding' })).toThrow(/CERT_TIME/);
    // the reader class is absent, and a certificate that carries one is refused
    expect(() => verifyCertificateChain({ ...cert, approvals: [{ ...cert.approvals[0]!, class: 'reader' } as never] }, { records: chainMap(g), action: 'trust_adding' })).toThrow(/CERT_HAS_READER_CLASS/);
    expect(JSON.stringify(await press.getPublicLog())).not.toMatch(/"class"/);
    // unknown press, wrong gov_version, tampered entry
    const other = genesis({ presses: [pressEntry(PRESS_ID, { cert: sigKeygen().publicKey, attest: sigKeygen().publicKey })], holderPk: holder.publicKey });
    expect(() => verifyCertificateChain(cert, { records: chainMap(other), action: 'trust_adding' })).toThrow(/CERT_TOO_FEW_COMMITS/);
    expect(() => verifyCertificateChain({ ...cert, gov_version: 9 }, { records: chainMap(g), action: 'trust_adding' })).toThrow(/CERT_GOV_UNKNOWN/);
    expect(() => verifyCertificateChain({ ...cert, entry_digest: '00'.repeat(32) }, { records: chainMap(g), action: 'trust_adding' })).toThrow(/CERT_DIGEST/);
  });
  it('the certificate time must lie inside the record, later only for trust-reducing content (120, 144 rules); only up to the next record', async () => {
    const { press, w, keys } = await setup(); const holder = new IndependentHolder('mcp-test-net');
    const m = w.member('A'); const cert = ((await press.submitUpdate(w.build(m).req)) as never as { certificate: Certificate }).certificate;
    const short = genesis({ presses: [pressEntry(PRESS_ID, keys)], holderPk: holder.publicKey, notBefore: T0 - 60 * DAY_MS, days: 30 });  // expired 30 days ago
    expect(() => verifyCertificateChain(cert, { records: chainMap(short), action: 'trust_adding' })).toThrow(/CERT_TIME_OUTSIDE_RECORD/);
    verifyCertificateChain(cert, { records: chainMap(short), action: 'trust_reducing' }); verifyCertificateChain(cert, { records: chainMap(short), action: 'recovery_rotation' });
    const g = genesis({ presses: [pressEntry(PRESS_ID, keys)], holderPk: holder.publicKey });
    expect(() => verifyCertificateChain(cert, { records: chainMap(g), action: 'trust_adding', nextEffectiveAt: new Map([[1, T0 - 1000]]) })).toThrow(/CERT_TIME_OUTSIDE_RECORD/);
  });
});

describe('148: checkpoint, leaf, consistency, and the holder\'s check', () => {
  it('the leaf is the certificate without its log; checkpoints are signed; a consistent one is counter-signed; an inconsistent one is a signed proof of misconduct', async () => {
    const { press, w, keys } = await setup(); const holder = new IndependentHolder('mcp-test-net', undefined, () => w.now);
    const cards = [w.member('A', 20), w.member('B', 21), w.member('C', 22)];
    for (const c of cards.slice(0, 2)) await press.submitUpdate(w.build(c).req);
    const leaves = async () => (await press.getPublicLog()).map(leafHashOf);
    const leaf0 = (await press.getPublicLog())[0]!; expect(leafHashOf({ ...leaf0, log: [] })).toBe(leafHashOf(leaf0));
    await w.advance(61_000); const c1 = (await press.tick() as any).checkpoint;
    const r1 = holder.submit(PRESS_ID, keys.cert, c1, await leaves()); expect(r1.ok).toBe(true);
    if (r1.ok) expect(verifyCheckpointWitness(r1.witness, holder.publicKey)).toBe(true);
    await press.submitUpdate(w.build(cards[2]!).req); await w.advance(61_000);
    const c2 = (await press.tick() as any).checkpoint; const L2 = await leaves();
    const r2 = holder.submit(PRESS_ID, keys.cert, c2, L2); expect(r2.ok && r2.witness.consistent_from).toBe(c1.tree_size);
    // inclusion and consistency proofs verify, and break when a leaf is changed
    for (let i = 0; i < L2.length; i++) expect(verifyInclusion(L2[i]!, i, L2.length, inclusionProof(L2, i), rootFromLeaves(L2))).toBe(true);
    expect(verifyInclusion(L2[0]!, 1, L2.length, inclusionProof(L2, 0), rootFromLeaves(L2))).toBe(false);
    for (let m = 1; m <= L2.length; m++) expect(verifyConsistency(m, L2.length, mth(L2.slice(0, m)), mth(L2), consistencyProof(L2, m))).toBe(true);
    expect(verifyConsistency(2, L2.length, mth(L2.slice(0, 2)).replace(/^./, (ch) => (ch === '0' ? '1' : '0')), mth(L2), consistencyProof(L2, 2))).toBe(false);
    // the press rewrites history: a later checkpoint over a log whose early leaf differs
    const forged = L2.slice(); forged[0] = hex(H('forged')); const forgedRoot = mth(forged);
    const body = { v: 1 as const, kind: 'checkpoint' as const, net: 'mcp-test-net', press: PRESS_ID, tree_size: forged.length, root: forgedRoot, issued_at: '2026-12-31T13:00:00Z' };
    const bad = { ...body, signature: b64u(signObject('mcp/log/v1/checkpoint', body, (press as any).cfg.certKey.secretKey)) };
    const r3 = holder.submit(PRESS_ID, keys.cert, bad, forged);
    expect(r3).toMatchObject({ ok: false, code: 'CHECKPOINT_INCONSISTENT' });
    if (!r3.ok && r3.misconduct) { expect(verifyMisconduct(r3.misconduct, holder.publicKey)).toBe(true); expect(r3.misconduct.old_checkpoint).toEqual(c2); expect(r3.misconduct.new_checkpoint).toEqual(bad); }
    // a checkpoint the press did not sign is refused
    expect(holder.submit(PRESS_ID, sigKeygen().publicKey, c2, L2)).toMatchObject({ ok: false, code: 'CHECKPOINT_SIGNATURE' });
  });
});

describe('246: a re-certified certificate', () => {
  it('names the swap record, keeps the original time, carries recertified and original_leaf, needs the committee list; an ordinary certificate with such a time is refused', async () => {
    const { press, w, keys } = await setup(); const holder = new IndependentHolder('mcp-test-net');
    const standby = { cert: sigKeygen(), attest: sigKeygen() };
    const g = genesis({ presses: [pressEntry(PRESS_ID, keys)], standby: [standbyEntry('standby-1', { cert: standby.cert.publicKey, attest: standby.attest.publicKey })], holderPk: holder.publicKey });
    const m = w.member('A'); const orig = ((await press.submitUpdate(w.build(m).req)) as never as { certificate: Certificate }).certificate;
    const fc = (await (async () => { await w.advance(61_000); return (await press.tick() as any).checkpoint as Checkpoint; })());
    const swap = nextRecord(g, {
      presses: [pressEntry('standby-1', { cert: standby.cert.publicKey, attest: standby.attest.publicKey })], standby_presses: [], retired_presses: [{ press_id: PRESS_ID, key: b64u(keys.cert), final_checkpoint: fc }],
      swap: { remove: PRESS_ID, add: 'standby-1', reason: 'stolen', route: 'holder', final_checkpoint: fc }, not_before: g.not_before, expires_at: g.expires_at,
    });
    const sg = (ctx: string, o: unknown) => b64u(signObject(ctx, o, standby.cert.secretKey));
    const re: Certificate = { ...orig, gov_version: 2, recertified: true, original_leaf: leafHashOf(orig), log: [],
      commits: [{ press: 'standby-1', alg: 'ML-DSA-44', clock: orig.time, sig: sg(CTX_COMMIT, { net: orig.net, gov_version: 2, obj: orig.obj, version: orig.version, entry_digest: orig.entry_digest, round: 0, clock: orig.time }) }],
      approvals: [{ press: 'standby-1', alg: 'ML-DSA-44', sig: sg(CTX_APPROVAL, { net: orig.net, gov_version: 2, entry_digest: orig.entry_digest }) }] };
    const list = signRecertifiedList({ v: 1, kind: 'recertified-list', net: 'mcp-test-net', swap_version: 2, batch: 1, entries: [orig.entry_digest] }, committee.slice(1, 3));
    const recs = chainMap(g, swap);
    verifyCertificateChain(re, { records: recs, action: 'trust_adding', recertifiedLists: [list] });
    expect(re.time).toBe(orig.time); expect(re.recertified).toBe(true); expect(re.gov_version).toBe(2);
    expect(() => verifyCertificateChain(re, { records: recs, action: 'trust_adding' })).toThrow(/CERT_NOT_ON_RECERTIFIED_LIST/);
    expect(() => verifyCertificateChain({ ...re, original_leaf: null }, { records: recs, action: 'trust_adding', recertifiedLists: [list] })).toThrow(/CERT_RECERTIFIED_NO_ORIGINAL_LEAF/);
    const otherList = signRecertifiedList({ v: 1, kind: 'recertified-list', net: 'mcp-test-net', swap_version: 2, batch: 2, entries: ['11'.repeat(32)] }, committee.slice(0, 2));
    expect(() => verifyCertificateChain(re, { records: recs, action: 'trust_adding', recertifiedLists: [otherList] })).toThrow(/CERT_NOT_ON_RECERTIFIED_LIST/);
    // not recertified, but the same shape (a standby signing an ordinary certificate dated before the swap record's own time): refused when its time is outside the record it names
    const late = nextRecord(swap, { not_before: '2027-03-01T00:00:00Z', expires_at: '2027-04-01T00:00:00Z' });
    expect(() => verifyCertificateChain({ ...re, gov_version: 3, recertified: false, original_leaf: null }, { records: chainMap(g, swap, late), action: 'trust_adding' })).toThrow(/CERT_/);
    // a recertified certificate whose original time is outside every record in force is refused
    expect(() => verifyCertificateChain({ ...re, time: '2020-01-01T00:00:00Z' }, { records: recs, action: 'trust_adding', recertifiedLists: [list] })).toThrow(/CERT_TIME_OUTSIDE_RECORD/);
    expect(recordHash(swap)).not.toBe(recordHash(g)); void DAY_MS;
  });
});
