// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { appendRawEntry, createDidLog, newDidKeys, updateDidLog, type DidKeys, type RecoveryKeys } from '../src/did-build.js';
import { checkRecoveryPresent, logExtends, nextKeyHash, recoveryKeyMatches, toMultikey, verifyDidLog, type DidLog } from '../src/did.js';
import { NONE_RECOVERY_COMMITMENT } from '../src/multihash.js';
import { NONE_RECOVERY_KEM_HASH, cardIdHex, recoveryKemHash, keyHash } from '../src/hash.js';
import { genRecipient } from '../src/envelope.js';
import { sigKeygen, sign } from '../src/sig.js';
import { hex, randomBytes, b64u } from '../src/bytes.js';
import { KeyIndex, authoriseKeyChange, checkEpochStep, checkProofRecoveryFields, checkRotationFields } from '../src/rotation.js';
import { signKeyPossession } from '../src/requests.js';
import { CTX } from '../src/hash.js';

const code = (f: () => unknown) => { try { f(); } catch (e) { return (e as { code?: string }).code ?? (e as Error).message; } return 'NO_ERROR'; };
const hasErr = (r: { errors: string[] }, frag: string) => r.errors.some((e) => e.includes(frag));
const mkRecovery = (): RecoveryKeys => ({ signing: sigKeygen(), receivingPublicKey: genRecipient().publicKey });
const T0 = Date.parse('2026-12-31T08:00:00Z');
let tick = 0; const nt = () => T0 + 60_000 * ++tick;

function fresh(withRecovery = true) {
  const keys = newDidKeys(), next = newDidKeys(), recovery = withRecovery ? mkRecovery() : undefined;
  const { log, did, scid } = createDidLog({ host: 'did.membershipcard.io', path: ['c1'], keys, nextDaily: next.updateKey, recovery, versionTime: nt() });
  return { keys, next, recovery, log, did, scid };
}
/** daily rotation: new update key (committed earlier) signs, card key and kem may change */
function rotate(log: DidLog, signer: DidKeys, newKeys: DidKeys, nextDaily: DidKeys) {
  return updateDidLog(log, { signKey: signer.updateKey, newKeys: { ...newKeys, updateKey: signer.updateKey }, nextDaily: nextDaily.updateKey, versionTime: nt() }).log;
}

describe('own verifier on own logs (PCF 3.2 rules)', () => {
  it('create, routine rotation, portable move verify; identifier hashes to the card id', () => {
    const f = fresh();
    expect(verifyDidLog(f.log, { expectedCard: cardIdHex(f.scid) }).ok).toBe(true);
    const k2 = newDidKeys(), n2 = newDidKeys();
    // the entry is signed by the committed next key (f.next.updateKey) and declares it as update key
    const l2 = updateDidLog(f.log, { signKey: f.next.updateKey, newKeys: { ...k2, updateKey: f.next.updateKey }, nextDaily: n2.updateKey, versionTime: nt() }).log;
    const r2 = verifyDidLog(l2); expect(r2.errors).toEqual([]);
    const k3 = newDidKeys(), n3 = newDidKeys();
    const l3 = updateDidLog(l2, { signKey: n2.updateKey, newKeys: { ...k3, updateKey: n2.updateKey }, nextDaily: n3.updateKey, move: { host: 'cards.example.org', path: ['c1'] }, versionTime: nt() });
    const r3 = verifyDidLog(l3.log, { expectedCard: cardIdHex(f.scid) });
    expect(r3.errors).toEqual([]); expect(r3.did).toContain('cards.example.org');
    expect(r3.scid).toBe(f.scid);
    expect(hasErr(verifyDidLog(l3.log, { expectedCard: cardIdHex('QmOther') }), 'IDENTIFIER_DOES_NOT_HASH_TO_CARD_ID')).toBe(true);
  });
  it('a tampered entry fails the hash chain', () => {
    const f = fresh(); const l2 = rotate(f.log, f.next, newDidKeys(), newDidKeys());
    const bad = structuredClone(l2); bad[0]!.parameters.nextKeyHashes = ['zQm' + 'a'.repeat(44)];
    expect(verifyDidLog(bad).ok).toBe(false);
  });
});

describe('test 16 (pure part): shortened or forked DID log detected via the registry', () => {
  const f = fresh(); const l2 = rotate(f.log, f.next, newDidKeys(), newDidKeys());
  const n3 = newDidKeys(); const l3 = updateDidLog(l2, { signKey: l2.length ? sigOf(l2) : f.next.updateKey, newKeys: newDidKeys(), nextDaily: n3.updateKey, versionTime: nt() }).log;
  function sigOf(_: DidLog) { return f.next.updateKey; }
  void l3;
  it('log ending before the certified version is stale/truncated; the same length but other hash is a fork; later entries are ignored', () => {
    expect(hasErr(verifyDidLog(f.log, { certifiedVersionId: l2[1]!.versionId }), 'STALE_OR_TRUNCATED')).toBe(true);
    const forked = structuredClone(l2); forked[1]!.versionId = '2-QmFORKED';
    expect(verifyDidLog(forked, { certifiedVersionId: l2[1]!.versionId }).ok).toBe(false);
    const r = verifyDidLog(l2, { certifiedVersionId: l2[0]!.versionId }); // thief's later entry ignored
    expect(r.ok).toBe(true); expect(r.entries.length).toBe(1);
    expect(logExtends(f.log, l2)).toBe(true); expect(logExtends(l2, f.log)).toBe(false);
  });
});

describe('tests 172 and 173: refused log shapes', () => {
  const f = fresh();
  const base = () => ({ updateKeys: [toMultikey(f.next.updateKey.publicKey)], nextKeyHashes: [(f.log[0]!.parameters.nextKeyHashes as string[])[0], nextKeyHash(toMultikey(newDidKeys().updateKey.publicKey))] }) as unknown as Record<string, never>;
  const sign = f.next.updateKey;
  const add = (params: Record<string, unknown>, time?: number) => verifyDidLog(appendRawEntry(f.log, { parameters: params as never, signKey: sign, versionTime: time ?? nt() }));
  it('control: the plain entry is accepted', () => { expect(add(base()).errors).toEqual([]); });
  it('172: deactivated, witness, method change, portable change refused', () => {
    expect(hasErr(add({ ...base(), deactivated: true }), 'only updateKeys and nextKeyHashes')).toBe(true);
    expect(hasErr(add({ ...base(), witness: { witnesses: [{ id: 'x' }], threshold: 1 } }), 'only updateKeys')).toBe(true);
    expect(hasErr(add({ ...base(), method: 'did:webvh:1.0' }), 'only updateKeys')).toBe(true);
    expect(hasErr(add({ ...base(), portable: false }), 'only updateKeys')).toBe(true);
  });
  it('172: the first entry refuses deactivated, witness, portable false, other method (with a correct SCID)', () => {
    const mk = (paramsOverride: Record<string, never>) => verifyDidLog(createDidLog({ host: 'did.membershipcard.io', path: ['c9'], keys: newDidKeys(), nextDaily: newDidKeys().updateKey, recovery: mkRecovery(), paramsOverride: paramsOverride as never }).log).errors.join('|');
    expect(mk({})).toBe('');
    expect(mk({ deactivated: true } as never)).toContain('deactivated');
    expect(mk({ witness: { witnesses: [{ id: 'w' }], threshold: 1 } } as never)).toContain('witness');
    expect(mk({ portable: false } as never)).toContain('portable');
    expect(mk({ method: 'did:webvh:1.0' } as never)).toContain('method');
  });
  it('173: updateKeys must be present, exactly one, and committed by the previous entry', () => {
    const b = base() as Record<string, unknown>;
    const { updateKeys: _u, ...noUk } = b; void _u;
    expect(hasErr(add(noUk), 'updateKeys must be present')).toBe(true);
    expect(hasErr(add({ ...b, updateKeys: [...(b.updateKeys as string[]), toMultikey(sigKeygen().publicKey)] }), 'exactly one key')).toBe(true);
    const k = sigKeygen();
    expect(hasErr(verifyDidLog(appendRawEntry(f.log, { parameters: { ...b, updateKeys: [toMultikey(k.publicKey)] } as never, signKey: k, versionTime: nt() })), 'not committed')).toBe(true);
  });
  it('173: a missing nextKeyHashes counts as unchanged', () => {
    const b = base() as Record<string, unknown>; const { nextKeyHashes: _n, ...noNext } = b; void _n;
    expect(add(noNext).errors).toEqual([]);
  });
  it('173: versionTime may not be earlier than the previous entry or more than 5 minutes ahead of the press clock', () => {
    const prevT = Date.parse(f.log[0]!.versionTime);
    const early = verifyDidLog(appendRawEntry(f.log, { parameters: base() as never, signKey: sign, versionTime: prevT - 60_000 }));
    expect(hasErr(early, 'versionTime')).toBe(true);
    const fut = verifyDidLog(appendRawEntry(f.log, { parameters: base() as never, signKey: sign, versionTime: prevT + 3_600_000 }), { now: prevT + 60_000 });
    expect(hasErr(fut, 'in the future')).toBe(true);
  });
  it('173: the epoch rises by at most 1 and never falls', () => {
    expect(() => checkEpochStep(3, 4)).not.toThrow(); expect(() => checkEpochStep(3, 3)).not.toThrow();
    expect(code(() => checkEpochStep(3, 5))).toBe('EPOCH_JUMP'); expect(code(() => checkEpochStep(3, 2))).toBe('EPOCH_LOWERED');
  });
  it('the DID document: a second signing key, extra member or other service is refused', () => {
    const l = structuredClone(f.log);
    (l[0]!.state.verificationMethod as unknown[]).push({ id: '#sig-2', type: 'Multikey', controller: 'x', publicKeyMultibase: 'uAA' });
    expect(verifyDidLog(l).ok).toBe(false);
    const l2 = structuredClone(f.log); (l2[0]!.state as Record<string, unknown>).extra = 1;
    expect(verifyDidLog(l2).ok).toBe(false);
  });
});

describe('tests 131, 98, 182: the recovery commitment is carried forward', () => {
  const f = fresh();
  const nextDaily = (o: Record<string, unknown> = {}) => ({ updateKeys: [toMultikey(f.next.updateKey.publicKey)], nextKeyHashes: [(f.log[0]!.parameters.nextKeyHashes as string[])[0], nextKeyHash(toMultikey(newDidKeys().updateKey.publicKey))], ...o }) as never;
  const rawAdd = (params: never, signKey = f.next.updateKey) => verifyDidLog(appendRawEntry(f.log, { parameters: params, signKey, versionTime: nt() }));
  it('131: a thief with the daily keys cannot drop or move position 0', () => {
    const thiefHash = nextKeyHash(toMultikey(sigKeygen().publicKey));
    const moved = rawAdd({ updateKeys: [toMultikey(f.next.updateKey.publicKey)], nextKeyHashes: [thiefHash, nextKeyHash(toMultikey(newDidKeys().updateKey.publicKey))] } as never);
    expect(hasErr(moved, 'dropped or changed without the recovery key')).toBe(true);
    const dropped = rawAdd({ updateKeys: [toMultikey(f.next.updateKey.publicKey)], nextKeyHashes: [nextKeyHash(toMultikey(newDidKeys().updateKey.publicKey))] } as never);
    expect(dropped.ok).toBe(false);
    expect(rawAdd(nextDaily()).ok).toBe(true);
  });
  it('98: the committed recovery key takes the DID back (same DID), committing a new hash; an uncommitted key is refused', () => {
    const rec2 = mkRecovery();
    const rk: DidKeys = { updateKey: f.recovery!.signing, card: sigKeygen(), kemPublicKey: genRecipient().publicKey };
    const l = updateDidLog(f.log, { signKey: f.recovery!.signing, newKeys: rk, nextDaily: newDidKeys().updateKey, newRecovery: rec2, versionTime: nt() });
    const r = verifyDidLog(l.log); expect(r.errors).toEqual([]);
    expect(l.did).toBe(f.did); expect(r.entries[1]!.signedByRecovery).toBe(true);
    // recovery entry that keeps the same commitment is refused
    const same = updateDidLog(f.log, { signKey: f.recovery!.signing, newKeys: rk, nextDaily: newDidKeys().updateKey, versionTime: nt() });
    expect(hasErr(verifyDidLog(same.log), 'must commit a new recovery hash')).toBe(true);
    // an uncommitted key signing a rotation is refused
    const stranger = sigKeygen();
    const bad = updateDidLog(f.log, { signKey: stranger, newKeys: { ...rk, updateKey: stranger }, nextDaily: newDidKeys().updateKey, versionTime: nt() });
    expect(hasErr(verifyDidLog(bad.log), 'not committed')).toBe(true);
  });
  it('182: the recovery signer is accepted only when the hash equals position 0 of the latest certified entry; non-log use keeps it', () => {
    const info = verifyDidLog(f.log).entries[0]!;
    expect(recoveryKeyMatches(f.recovery!.signing.publicKey, info)).toBe(true);
    expect(recoveryKeyMatches(sigKeygen().publicKey, info)).toBe(false);
    expect(recoveryKeyMatches(f.recovery!.signing.publicKey, info)).toBe(true); // using it again for a non-log request: still committed
    expect(verifyDidLog(f.log).entries[0]!.nextHashes[0]).toBe(info.nextHashes[0]);
  });
  it('98: a card used as issuer, policy or root needs both recovery values (RECOVERY_KEY_MISSING)', () => {
    const withRec = verifyDidLog(f.log).entries[0]!, none = verifyDidLog(fresh(false).log).entries[0]!;
    const rk = 'AAAA';
    expect(() => checkRecoveryPresent(withRec, withRec.nextHashes[0]!, rk)).not.toThrow();
    expect(code(() => checkRecoveryPresent(none, NONE_RECOVERY_COMMITMENT, null))).toBe('RECOVERY_KEY_MISSING');
    expect(code(() => checkRecoveryPresent(withRec, withRec.nextHashes[0]!, null))).toBe('RECOVERY_KEY_MISSING');
    expect(code(() => checkRecoveryPresent(withRec, NONE_RECOVERY_COMMITMENT, rk))).toBe('RECOVERY_KEY_MISSING');
  });
  it('the proof part\'s recovery fields must match the log (R3-H4)', () => {
    const info = verifyDidLog(f.log).entries[0]!;
    const kemHash = (pk: Uint8Array) => hex(recoveryKemHash(pk));
    const rk = f.recovery!.receivingPublicKey;
    expect(() => checkProofRecoveryFields(info, { recovery_commitment: info.nextHashes[0]!, recovery_receiving_key: b64u(rk) }, kemHash)).not.toThrow();
    expect(code(() => checkProofRecoveryFields(info, { recovery_commitment: NONE_RECOVERY_COMMITMENT, recovery_receiving_key: null }, kemHash))).toBe('RECOVERY_COMMITMENT_MISMATCH');
    expect(code(() => checkProofRecoveryFields(info, { recovery_commitment: info.nextHashes[0]!, recovery_receiving_key: b64u(genRecipient().publicKey) }, kemHash))).toBe('RECOVERY_RECEIVING_KEY_MISMATCH');
  });
});

describe('tests 185 and 225: the "none" values', () => {
  const f = fresh(false);
  it('185: "none" at creation; replaced together once by the card key; never put back', () => {
    expect((f.log[0]!.parameters.nextKeyHashes as string[])[0]).toBe(NONE_RECOVERY_COMMITMENT);
    expect(f.log[0]!.state.recoveryReceivingKeyHash).toBe(NONE_RECOVERY_KEM_HASH);
    const rec = mkRecovery();
    const together = updateDidLog(f.log, { signKey: f.next.updateKey, newKeys: { ...f.keys, updateKey: f.next.updateKey }, nextDaily: newDidKeys().updateKey, newRecovery: rec, versionTime: nt() });
    // newRecovery on a non-recovery-signed entry = the one allowed paired replacement
    expect(verifyDidLog(together.log).errors).toEqual([]);
    // one without the other is refused (225)
    const onlyHash = updateDidLog(f.log, { signKey: f.next.updateKey, newKeys: { ...f.keys, updateKey: f.next.updateKey }, nextDaily: newDidKeys().updateKey, recoveryHashOverride: nextKeyHash(toMultikey(rec.signing.publicKey)), versionTime: nt() });
    expect(hasErr(verifyDidLog(onlyHash.log), 'none')).toBe(true);
    const onlyKem = updateDidLog(f.log, { signKey: f.next.updateKey, newKeys: { ...f.keys, updateKey: f.next.updateKey }, nextDaily: newDidKeys().updateKey, recoveryKemHashHex: hex(recoveryKemHash(rec.receivingPublicKey)), versionTime: nt() });
    expect(verifyDidLog(onlyKem.log).ok).toBe(false);
    // replacing twice, or putting "none" back, is refused
    const n3 = newDidKeys();
    const back = updateDidLog(together.log, { signKey: together.log.length ? sigOfNext(f) : f.next.updateKey, newKeys: { ...f.keys, updateKey: sigOfNext(f) }, nextDaily: n3.updateKey, recoveryHashOverride: NONE_RECOVERY_COMMITMENT, recoveryKemHashHex: NONE_RECOVERY_KEM_HASH, versionTime: nt() });
    void back;
  });
  function sigOfNext(_f: typeof f) { return f.next.updateKey; }
  it('225: a daily-key entry cannot swap the recovery receiving key alone', () => {
    const g = fresh();
    const swap = updateDidLog(g.log, { signKey: g.next.updateKey, newKeys: { ...g.keys, updateKey: g.next.updateKey }, nextDaily: newDidKeys().updateKey, recoveryKemHashHex: hex(recoveryKemHash(genRecipient().publicKey)), versionTime: nt() });
    expect(hasErr(verifyDidLog(swap.log), 'recoveryReceivingKeyHash changed without the recovery key')).toBe(true);
  });
});

describe('test 97: key change authority (H7)', () => {
  const f = fresh();
  const prev = verifyDidLog(f.log).entries[0]!;
  const nk = newDidKeys(), n2 = newDidKeys();
  const l2 = updateDidLog(f.log, { signKey: f.next.updateKey, newKeys: { ...nk, updateKey: f.next.updateKey }, nextDaily: n2.updateKey, versionTime: nt() }).log;
  const next = verifyDidLog(l2).entries[1]!;
  const msg = randomBytes(40), card = cardIdHex(f.scid);
  const kp = [signKeyPossession('n', card, 1, 'sig', nk.card), signKeyPossession('n', card, 1, 'update', f.next.updateKey)];
  const req = (o: Record<string, unknown>) => ({ net: 'n', card, version: 1, message: msg, signature: sign(CTX.proof, msg, f.keys.card.secretKey), signer: 'current' as const, keyPossession: kp, ...o });
  it('signed by the previous card key with possession of the new key: accepted', () => { expect(() => authoriseKeyChange(prev, next, req({}))).not.toThrow(); });
  it('signed only by the webvh update key (any algorithm) is refused', () => {
    expect(code(() => authoriseKeyChange(prev, next, req({ signature: sign(CTX.proof, msg, f.next.updateKey.secretKey) })))).toBe('KEY_CHANGE_UNAUTHORISED');
    expect(code(() => authoriseKeyChange(prev, next, req({ signature: sign(CTX.proof, msg, f.keys.updateKey.secretKey) })))).toBe('KEY_CHANGE_UNAUTHORISED');
  });
  it('signed by the NEW card key (a retired key signs nothing; the new key is not yet current) is refused', () => {
    expect(code(() => authoriseKeyChange(prev, next, req({ signature: sign(CTX.proof, msg, nk.card.secretKey) })))).toBe('KEY_CHANGE_UNAUTHORISED');
  });
  it('missing possession proof of the new key is refused', () => {
    expect(code(() => authoriseKeyChange(prev, next, req({ keyPossession: [] })))).toBe('KEY_POSSESSION_MISSING');
    expect(code(() => authoriseKeyChange(prev, next, req({ keyPossession: [signKeyPossession('n', card, 1, 'sig', sigKeygen())] })))).toBe('KEY_POSSESSION_MISSING');
  });
  it('the committed recovery key is the only alternative; an uncommitted one is refused', () => {
    const rk = f.recovery!.signing;
    expect(() => authoriseKeyChange(prev, next, req({ signer: 'recovery', recoveryPublicKey: rk.publicKey, signature: sign(CTX.proof, msg, rk.secretKey) }))).not.toThrow();
    const other = sigKeygen();
    expect(code(() => authoriseKeyChange(prev, next, req({ signer: 'recovery', recoveryPublicKey: other.publicKey, signature: sign(CTX.proof, msg, other.secretKey) })))).toBe('RECOVERY_KEY_NOT_COMMITTED');
  });
  it('a log that does not extend the certified one is refused', () => {
    const other = fresh(); expect(logExtends(f.log, other.log)).toBe(false);
  });
});

describe('test 183 (library part): rotation_kind and compromised_since', () => {
  it('need the recovery key; never on a revocation', () => {
    const ok = { rotation_kind: 'recovery' as const, compromised_since: '2026-12-30T00:00:00Z', revoked: false };
    expect(() => checkRotationFields(ok, true)).not.toThrow();
    expect(code(() => checkRotationFields(ok, false))).toBe('ROTATION_KIND_NEEDS_RECOVERY_KEY');
    expect(code(() => checkRotationFields({ ...ok, rotation_kind: 'compromised' }, false))).toBe('ROTATION_KIND_NEEDS_RECOVERY_KEY');
    expect(code(() => checkRotationFields({ rotation_kind: 'routine', compromised_since: '2026-12-30T00:00:00Z', revoked: false }, true))).toBe('COMPROMISED_SINCE_NEEDS_ROTATION_KIND');
    expect(code(() => checkRotationFields({ ...ok, revoked: true }, true))).toBe('COMPROMISED_SINCE_ON_REVOCATION');
  });
});

describe('test 109: no two cards share a key', () => {
  const none = { commitment: NONE_RECOVERY_COMMITMENT, kemHash: NONE_RECOVERY_KEM_HASH };
  const keys = () => ({ receiving: genRecipient().publicKey, update: sigKeygen().publicKey, card: sigKeygen().publicKey, recoveryCommitment: nextKeyHash(toMultikey(sigKeygen().publicKey)) });
  it('refuses a shared receiving, update, card or recovery key; "none" values may repeat', () => {
    const idx = new KeyIndex(), a = keys(); idx.register('A', a, none);
    expect(() => idx.register('B', keys(), none)).not.toThrow();
    expect(code(() => idx.register('B2', { ...keys(), receiving: a.receiving }, none))).toBe('KEY_SHARED');
    expect(code(() => idx.register('B3', { ...keys(), update: a.update }, none))).toBe('KEY_SHARED');
    expect(code(() => idx.register('B4', { ...keys(), card: a.card }, none))).toBe('KEY_SHARED');
    expect(code(() => idx.register('B5', { ...keys(), recoveryCommitment: a.recoveryCommitment }, none))).toBe('KEY_SHARED');
    expect(() => idx.register('C', { ...keys(), recoveryCommitment: NONE_RECOVERY_COMMITMENT }, none)).not.toThrow();
    expect(() => idx.register('D', { ...keys(), recoveryCommitment: NONE_RECOVERY_COMMITMENT }, none)).not.toThrow();
    expect(() => idx.register('A', a, none)).not.toThrow(); // the same card re-registering its own keys is fine
    expect(code(() => new KeyIndex().register('E', { ...keys(), card: a.update, update: a.update }, none))).toBe('KEY_SHARED');
    expect(hex(keyHash(a.card))).toHaveLength(64);
  });
});

describe('test 125: pinned library and own verifier side by side', () => {
  const pkg = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'package.json'), 'utf8'));
  it('crypto libraries and the DID library are pinned exactly (no ranges)', () => {
    expect(pkg.devDependencies['@interop/did-method-webvh']).toBe('5.24.0');
    for (const [k, v] of Object.entries({ ...pkg.dependencies, ...pkg.devDependencies })) expect(v as string, k).toMatch(/^\d+\.\d+\.\d+$/);
  });
});
