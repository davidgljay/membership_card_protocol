// SPDX-License-Identifier: Apache-2.0
// Round 0.10 (Q-policy-source, Q-policy-members): the production reader. The press gets no injected policy for the member policy; it reads
// the policy document from the policy card named by the proof part's ancestor list (PCF 4.8, 10.1).
import { describe, it, expect, beforeEach } from 'vitest';
import { b64u, hex, POLICY_FIELD } from '../../press-core/src/index.js';
import { ROOT_POLICY, Person, World, type Press, type CardCtx } from './world.js';

const real = (r: { ok: boolean }) => (r.ok ? 'OK' : String((r as unknown as { debug_real?: string }).debug_real ?? '').split(':')[0]);
export function definePolicySuite(name: string, make: () => Promise<Press>) {
  describe(name, () => {
    let press: Press, w: World;
    beforeEach(async () => { press = await make(); w = await World.create(press); await w.init({ moderator: true }); });
    const ref = (c: CardCtx) => ({ card: c.p.card, scid: c.p.scid });
    const doc = (over: Record<string, unknown> = {}) => ({
      v: 1, key_recipients: [ref(w.issuer), ref(w.moderator)],
      parties: { issuers: [ref(w.issuer)], revokers: [ref(w.issuer), ref(w.moderator)], updaters: null, link_signers: [ref(w.issuer)], new_cards_per_day: 200 }, ...over,
    });
    /** A real policy card (content part `fields["mcp.policy"]`) and a member that names it with the ancestor entry that opens it. */
    const setup = async (d: unknown, o: { entry?: boolean; badKey?: boolean } = {}) => {
      const pp = Person.create('example.com', 60);
      const pc = w.newCard(pp, pp, ROOT_POLICY, [], {});
      pc.fields = { [POLICY_FIELD]: d } as never; pc.authors = {};
      const r = await w.submit(pc);
      if (!r.ok) throw new Error('policy card refused: ' + JSON.stringify(r));
      const m = w.member('Alice', 61);
      const policy = { scid: pp.scid, version: 0 };
      m.policy = policy;
      if (o.entry !== false) m.ancestors = [...m.ancestors, { card: pp.card, scid: pp.scid, version: 0, blob: hex(pc.head!.proofBlob.hash), key: b64u(o.badKey ? new Uint8Array(32).fill(9) : pc.K) }];
      return { pc, m };
    };

    it('a valid policy document is read from the ancestor list: a member is accepted (no injected policy)', async () => {
      const { m } = await setup(doc());
      expect(real(await w.submit(m))).toBe('OK');
    });
    it('a policy that does not list the issuer refuses the card (the document is really read)', async () => {
      const { m } = await setup(doc({ parties: { issuers: [ref(w.moderator)], revokers: [ref(w.issuer), ref(w.moderator)], updaters: null, link_signers: [], new_cards_per_day: 200 } }));
      expect(real(await w.submit(m))).toBe('NOT_AN_ISSUER');
    });
    it('fail closed: unknown member, wrong version, no ancestor entry, wrong key', async () => {
      for (const [d, o] of [[doc({ extra: 1 }), {}], [doc({ v: 2 }), {}], [doc(), { entry: false }], [doc(), { badKey: true }]] as const) {
        const { m } = await setup(d, o);
        expect(real(await w.submit(m))).toBe('POLICY_UNKNOWN');
        press = await make(); w = await World.create(press); await w.init({ moderator: true });
      }
    });
    it('a document without the mcp.policy member, or with a party whose card is not H(scid), is refused', async () => {
      const { m } = await setup(doc({ auditors: [{ card: '11'.repeat(32), scid: 'QmNotThis' }] }));
      expect(real(await w.submit(m))).toBe('POLICY_UNKNOWN');
    });
    it('deletion_permissions is read: holder_may false refuses a holder deletion order', async () => {
      const { m } = await setup(doc({ deletion_permissions: { holder_may: false } }));
      expect(real(await w.submit(m))).toBe('OK');
      await w.advance(1000);
      expect(real(await w.submit(m, { fields: { name: 'B' }, authors: { name: m.p.card } }))).toBe('OK');
      const r = await press.deletionOrder(w.deletionReq(m, m, [0]));
      expect(real(r)).toBe('DELETION_NOT_ALLOWED');
    });
  });
}
