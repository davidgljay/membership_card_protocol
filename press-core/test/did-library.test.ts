// SPDX-License-Identifier: Apache-2.0
// Test 15 (and the library half of 125, 206): did:webvh 1.1 with ML-DSA-44 only, using the PINNED library
// @interop/did-method-webvh 5.24.0 with method 'did:webvh:1.1', and our own verifier on the serialised logs.
// Ported from spikes/private-card-format/did-webvh/lib-mldsa-only.mjs (passed in Phase 1).
import { describe, it, expect } from 'vitest';
import { createDID, updateDID, resolveDIDFromLog, deriveNextKeyHash, signerFromExternalKey } from '@interop/did-method-webvh';
import { generate } from '@interop/mldsa-multikey';
import { verifyDidLog, type DidLog } from '../src/did.js';
import { createDidLog, newDidKeys, updateDidLog } from '../src/did-build.js';

async function mldsaKey() {
  const kp = await generate({ algorithm: 'ML-DSA-44' });
  const signer = signerFromExternalKey({ publicKeyMultibase: kp.publicKeyMultibase, sign: kp.didKeySigner().sign });
  return { pub: kp.publicKeyMultibase as string, signer };
}
const jsonl = (log: unknown[]) => log.map((e) => JSON.stringify(e)).join('\n') + '\n';
const parse = (text: string): DidLog => text.trim().split('\n').map((l) => JSON.parse(l) as DidLog[number]);

describe('test 15: did:webvh 1.1, ML-DSA-44 only: create, rotate with next-key commitment, move host, resolve', () => {
  it('library flow: create portable, pre-rotate, move, resolve; tampering fails', async () => {
    const k1 = await mldsaKey(), k2 = await mldsaKey(), k3 = await mldsaKey(), k4 = await mldsaKey();
    const vm = (k: { pub: string }) => [{ type: 'Multikey', publicKeyMultibase: k.pub }];
    const created = await createDID({ address: 'did.membershipcard.io', paths: ['card1'], method: 'did:webvh:1.1', portable: true, signer: k1.signer, updateKeys: [k1.pub], verificationMethods: vm(k1), nextKeyHashes: [await deriveNextKeyHash(k2.pub)] });
    let log = created.log as unknown as DidLog;
    expect(log[0]!.parameters.method).toBe('did:webvh:1.1');
    expect((await resolveDIDFromLog(log as never)).doc).toBeTruthy();
    log = (await updateDID({ log: log as never, signer: k2.signer, updateKeys: [k2.pub], verificationMethods: vm(k2), nextKeyHashes: [await deriveNextKeyHash(k3.pub)] })).log as unknown as DidLog;
    expect((await resolveDIDFromLog(log as never)).doc).toBeTruthy();
    const scid = String(log[0]!.parameters.scid);
    log = (await updateDID({ log: log as never, signer: k3.signer, address: 'cards.example.org', paths: ['card1'], updateKeys: [k3.pub], verificationMethods: vm(k3), nextKeyHashes: [await deriveNextKeyHash(k4.pub)] })).log as unknown as DidLog;
    const r = await resolveDIDFromLog(log as never);
    expect(r.doc).toBeTruthy(); expect(r.meta.scid).toBe(scid);
    // our own verifier, on the SERIALISED log (the in-memory objects of the spike were once accepted where text was not)
    const own = verifyDidLog(parse(jsonl(log)), { pcfRules: false });
    expect(own.errors).toEqual([]); expect(own.scid).toBe(scid); expect(own.did).toContain('cards.example.org');
    // tamper: both reject
    const bad = structuredClone(log); (bad[1]!.parameters as Record<string, unknown>).updateKeys = [k1.pub];
    const t = await resolveDIDFromLog(bad as never).catch(() => ({ doc: null }));
    expect(t.doc).toBeFalsy(); expect(verifyDidLog(bad, { pcfRules: false }).ok).toBe(false);
  });

  it('our own builder: the library resolves logs our verifier accepts (both ways)', async () => {
    const keys = newDidKeys(), n2 = newDidKeys(), n3 = newDidKeys();
    const { log: l1 } = createDidLog({ host: 'did.membershipcard.io', path: ['c1'], keys, nextDaily: n2.updateKey });
    const l2 = updateDidLog(l1, { signKey: n2.updateKey, newKeys: { ...newDidKeys(), updateKey: n2.updateKey }, nextDaily: n3.updateKey }).log;
    const text = jsonl(l2);
    expect(verifyDidLog(parse(text)).errors).toEqual([]);
    const r = await resolveDIDFromLog(parse(text) as never);
    expect(r.doc).toBeTruthy();
  });

  it('a rotation not committed by the previous entry is rejected by both', async () => {
    const keys = newDidKeys(), n2 = newDidKeys();
    const { log: l1 } = createDidLog({ host: 'example.com', path: ['x'], keys, nextDaily: n2.updateKey });
    const bad = updateDidLog(l1, { signKey: keys.updateKey, newKeys: keys, nextDaily: n2.updateKey }).log; // old key re-signs: not committed
    expect(verifyDidLog(bad, { pcfRules: false }).ok).toBe(false);
    const r = await resolveDIDFromLog(bad as never).catch(() => ({ doc: null }));
    expect(r.doc).toBeFalsy();
  });
});
