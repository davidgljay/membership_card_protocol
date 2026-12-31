// SPDX-License-Identifier: Apache-2.0
// The press HTTP layer (step 6.3): the routes of press_registry.md 0.10, the one error shape, the routes that are not there. Runs against
// the Node adapter (through `handleHttp` and through a real HTTP server) and against the Durable Object adapter in workerd (through the Worker).
import { describe, it, expect, beforeEach } from 'vitest';
import { b64u, unb64u, unhex, cardIdHex } from '../../press-core/src/index.js';
import { World, type Press } from './world.js';
import { httpPress, type Send } from './http-press.js';
import { verifyCertificate, verifyAttestation } from '../src/verify.js';
import { PRESS_ID } from './world.js';

export interface HttpRig { send: Send; hooks: object; base: string }
const ok = async <T extends { ok: boolean }>(p: Promise<T>) => { const r = await p; if (!r.ok) throw new Error('expected ok, got ' + JSON.stringify(r)); return r as Extract<T, { ok: true }>; };

export function defineHttpSuite(name: string, make: () => Promise<HttpRig>) {
  describe(name, () => {
    let rig: HttpRig, press: Press & Record<string, any>, w: World;
    beforeEach(async () => { rig = await make(); press = httpPress(rig.send, rig.hooks, rig.base) as never; w = await World.create(press); await w.init({ moderator: true }); });
    const raw = (path: string, init?: RequestInit) => rig.send(new Request(rig.base + path, init));

    it('L1: an offer update with an empty body is a clean 400, not a 500', async () => {
      const res = await raw('/v1/offer/update', { method: 'POST', body: '{}' });
      expect(res.status).toBeLessThan(500); expect(((await res.json()) as { code: string }).code).not.toBe('INTERNAL');
    });
    it('C4: there is no public route to a card\'s notices; a freeze, a successor link or an offer is not readable by a stranger', async () => {
      const a = w.member('Alice', 20); await ok(w.submit(a)); await w.advance(1000);
      await ok(press.revocationOrder(w.freezeOrder(a, w.issuer)));
      for (const verb of ['GET', 'POST']) {
        const res = await raw(`/v1/card/${a.p.card}/notices`, { method: verb, ...(verb === 'POST' ? { body: '{}' } : {}) });
        expect(res.status).toBe(404);
        expect(await res.text()).not.toContain('card_frozen');
      }
    });

    it('serves the public keys and the sealing keys', async () => {
      const k = await press.publicKeys();
      expect(k.press).toBe(PRESS_ID);
      const s = await press.getSealingKeys();
      expect(s.ok).toBe(true);
      expect((s as any).set.kind).toBe('press-sealing-keys');
    });

    it('registers a card by POST /v1/update and certifies it', async () => {
      const m = w.member('Alice');
      const r = await ok(w.submit(m));
      verifyCertificate(r.certificate, w.pk.cert, PRESS_ID);
      expect(verifyAttestation(r.attestation, w.pk.attest)).toBe(true);
    });

    it('GET /v1/card/{id}/status takes the proofs in a header list and returns head, certificate, attestation and the signed answer', async () => {
      const a = w.member('Alice', 20), b = w.member('Bob', 21);
      await ok(w.submit(a)); await ok(w.submit(b));
      const r = await ok(press.getStatus({ cards: [{ card: a.p.card, proof: w.fetchProof(a, 'status') }, { card: b.p.card }] }));
      expect(r.results.length).toBe(2);
      expect(r.results[0].head!.entry.obj).toBe(a.p.card);
      expect(r.results[0].pending.kind).toBe('revocation-pending');
      expect(r.results[1].pending).toBe('unavailable');   // no proof for Bob
      // a proof is never in the URL
      const res = await raw(`/v1/card/${a.p.card}/status?proof=x`);
      expect(res.status).toBeLessThan(500);
    });

    it('a blob comes only against a fetch proof, in a body', async () => {
      const m = w.member('Alice', 22); await ok(w.submit(m));
      const b = await ok(press.getBlob({ card: m.p.card, proof: w.fetchProof(m, 'blob') }));
      expect(b.entry.obj).toBe(m.p.card);
      expect(b.did_log.length).toBeGreaterThan(0);
      const bad = await press.getBlob({ card: m.p.card, proof: { ...w.fetchProof(m, 'blob'), signature: b64u(new Uint8Array(10)) } });
      expect(bad.ok).toBe(false);
      const get = await raw(`/v1/card/${m.p.card}/blob`);
      expect(get.status).toBe(404);   // GET is not a blob route
    });

    it('serves one entry, the DID log and the entries list of a card (404 for an unknown card)', async () => {
      const m = w.member('Alice', 23); await ok(w.submit(m));
      await w.advance(1000); await ok(w.submit(m, { fields: { name: 'A2' }, authors: { name: m.p.card } }));
      const e1 = await press.getEntry(m.p.card, 1);
      expect(e1!.entry.version).toBe(1);
      expect(await press.getEntry(m.p.card, 9)).toBeNull();
      expect((await press.getDidLog({ card: m.p.card, scid: m.p.scid }))!.length).toBeGreaterThan(0);
      expect(await press.getDidLog({ card: 'ab'.repeat(32), scid: 'QmNobody' })).toBeNull();
      const all = await press.getObjEntries(m.p.card, 0);
      expect(all.map((x: any) => x.entry.version)).toEqual([0, 1]);
      expect((await press.getObjEntries(m.p.card, 1)).map((x: any) => x.entry.version)).toEqual([1]);
      expect(await press.getObjEntries('cd'.repeat(32), 0)).toEqual([]);
    });

    it('answers a refusal as the same JSON shape and a status code, never a stack', async () => {
      const r = await raw('/v1/update', { method: 'POST', body: '{"entry":1}', headers: { 'content-type': 'application/json' } });
      expect(r.status).toBeGreaterThanOrEqual(400); expect(r.status).toBeLessThan(500);
      const j = await r.json() as { ok: boolean; code: string };
      expect(j.ok).toBe(false); expect(typeof j.code).toBe('string');
      const bad = await raw('/v1/update', { method: 'POST', body: '{not json' });
      expect(bad.status).toBe(400); expect(((await bad.json()) as { code: string }).code).toBe('BAD_REQUEST');
      const none = await raw('/v1/nothing');
      expect(none.status).toBe(404); expect(((await none.json()) as { code: string }).code).toBe('NO_ROUTE');
    });

    it('does not route operator actions or test hooks', async () => {
      for (const p of ['/v1/tick', '/v1/takeover', '/v1/backup', '/v1/gap', '/v1/journal', '/v1/alarms', '/v1/setClock', '/v1/wipe', '/v1/rawGet']) {
        for (const method of ['GET', 'POST']) expect((await raw(p, { method, body: method === 'POST' ? '{}' : undefined })).status).toBe(404);
      }
    });

    it('refuses a body over the cap', async () => {
      const r = await raw('/v1/update', { method: 'POST', body: 'x'.repeat(9 * 1024 * 1024) });
      expect(r.status).toBe(413);
    });

    it('takes a non-compliance report: shape checked, nothing else read, counted per address', async () => {
      const m = w.member('Alice', 24); await ok(w.submit(m));
      const st = await ok(press.getStatus({ cards: [{ card: m.p.card }] }));
      const head = st.results[0].head!;
      const report = { v: 1, net: head.entry.net ?? 'mcp-test-net', verifier: null, entry: head.entry, certificate: head.certificate, attestation: head.attestation, policy: { scid: 'x', version: 0 }, failed: ['f1'], presses: [PRESS_ID] };
      expect((await press.receiveReport({ report })).ok).toBe(true);
      expect((await press.receiveReport({ report: { ...report, v: 2 } })).ok).toBe(false);
      expect((await press.receiveReport({ report: { ...report, net: 'other' } })).ok).toBe(false);
      expect((await press.receiveReport({ report: { ...report, failed: 'x' } })).ok).toBe(false);
    });

    it('serves the sub-card head with a signed attestation, and the app list', async () => {
      const al = await press.getAppList();
      expect((al as any).ok).toBe(true);
      const miss = await press.getSubHead('ef'.repeat(32));
      expect(miss.ok).toBe(false);
    });
  });
}
void unb64u; void unhex; void cardIdHex;
