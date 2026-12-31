// SPDX-License-Identifier: Apache-2.0
// One behavioural suite, run against the Node adapter and against the Durable Object adapter in workerd.
import { describe, it, expect, beforeEach } from 'vitest';
import { hex, unb64u, unhex, b64u, randomBytes, verifyObject, CTX, didLogHash, type DidLog, openEnvelope, decodeEnvelope } from '../../press-core/src/index.js';
import { NET, PRESS_ID, T0, World, type Press, type CardCtx } from './world.js';
import { verifyCertificate, verifyAttestation, verifyPending, checkServedDidLog, leafHashOf } from '../src/verify.js';
import { rootFromLeaves } from '../src/merkle.js';

const code = (r: { ok: boolean }) => (r.ok ? 'OK' : (r as unknown as { code: string }).code);
export function defineSuite(name: string, make: () => Promise<Press>) {
  describe(name, () => {
    let press: Press, w: World;
    beforeEach(async () => { press = await make(); w = await World.create(press); await w.init({ moderator: true }); });
    const ok = async <T extends { ok: boolean }>(p: Promise<T>) => { const r = await p; if (!r.ok) throw new Error('expected ok, got ' + code(r) + ' ' + JSON.stringify(r)); return r as Extract<T, { ok: true }>; };

    describe('baseline: registry entry, one certificate signature, serve DID log and blob', () => {
      it('registers, updates, certifies with one signature, appends to the public log, serves against a fetch proof', async () => {
        const m = w.member('Alice');
        const r0 = await ok(w.submit(m));
        verifyCertificate(r0.certificate, w.pk.cert, PRESS_ID);
        expect(r0.certificate.commits.length).toBe(1);
        expect(r0.certificate.approvals.length).toBe(1);
        expect(verifyAttestation(r0.attestation, w.pk.attest)).toBe(true);
        await w.advance(1000);
        const r1 = await ok(w.submit(m, { fields: { name: 'Alice B' }, authors: { name: m.p.card } }));
        expect((r1.certificate.entry as { version: number }).version).toBe(1);
        verifyCertificate(r1.certificate, w.pk.cert, PRESS_ID);
        const b = await ok(press.getBlob({ card: m.p.card, proof: w.fetchProof(m, 'blob') }));
        expect(b.entry.version).toBe(1);
        expect(b.content_status).toBe('present');
        expect(await press.getDidLog(m.p.card)).toEqual(m.p.log);
        // the log is an append-only Merkle log: the receipt root equals the root recomputed from the leaves
        const log = await press.getPublicLog();
        expect(log.length).toBe(4); // issuer, moderator, v0, v1
        const last = log[log.length - 1]!;
        expect(last.log[0]!.root).toBe(rootFromLeaves(log.map(leafHashOf)));
        expect(last.log[0]!.tree_size).toBe(4);
      });
      it('a second copy of version 0 is refused (SCID_IN_USE for the holder, generic REFUSED for a stranger, test 198)', async () => {
        const m = w.member('Bob');
        await ok(w.submit(m));
        const again = w.build({ ...m, head: null, block: null, version: 0, digest: '00'.repeat(32) } as CardCtx);
        expect(code(await press.submitUpdate(again.req))).toBe('SCID_IN_USE');
        const stranger = w.member('Mallory', 77);
        const forged = w.build(m, { versionOverride: 1 });
        forged.req.header = { ...forged.req.header, updater: stranger.p.card, key_ref: stranger.p.keyRef };
        expect(code(await press.submitUpdate(forged.req))).toBe('REFUSED');
      });
    });
  });
}
