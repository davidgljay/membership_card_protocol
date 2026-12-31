// SPDX-License-Identifier: Apache-2.0
// Matrix rows (package ver): 106, 136, 137, 204 (the successor link, PCF 7.3). Row 184 (verifier half) is here; row 139 is deferred (see README).
import { describe, it, expect } from 'vitest';
import { randomBytes } from '../../press-core/src/index.js';
import { scene, subIssuer, type CardCtx, type Scene } from './harness.js';

/** An old card, revoked by its issuer; optionally with the issuer-signed link to `to` built into the revoked head. */
async function revokedOld(s: Scene, seq: number, to?: CardCtx) {
  const old = await s.member('Old', seq);
  await s.w.advance(2000);
  expect((await s.w.submit(old, { updater: s.w.issuer.p, revoke: {} })).ok).toBe(true);
  if (to) { await s.w.advance(2000); expect((await s.w.submit(old, { updater: s.w.issuer.p, keepRevoked: true, successor: s.w.link(old, s.w.issuer, to.p.card) })).ok).toBe(true); }
  return old;
}

describe('successor links (PCF 7.3)', () => {
  it('136: a link counts only when the old card\'s latest version is revoked and carries the issuer-signed successor AND the new card names the old', async () => {
    const s = await scene();
    const old = await s.member('Old', 61); const nw = await s.member('New', 62, { name: 'New' }, { replaces: old.p.card });
    s.keys.set(old, old.K); s.keys.set(nw, nw.K);
    expect(await s.verifier.verifyLink(old.p.card, nw.p.card)).toMatchObject({ status: 'claimed_by_holder', reason: 'OLD_VALID' });       // the new card says so alone
    await s.w.advance(2000);
    expect((await s.w.submit(old, { updater: s.w.issuer.p, revoke: {} })).ok).toBe(true);
    expect(await s.verifier.verifyLink(old.p.card, nw.p.card)).toMatchObject({ status: 'claimed_by_holder', reason: 'NO_LINK_IN_OLD' });  // revoked, no link
    await s.w.advance(2000);
    expect((await s.w.submit(old, { updater: s.w.issuer.p, keepRevoked: true, successor: s.w.link(old, s.w.issuer, nw.p.card) })).ok).toBe(true);
    const r = await s.verifier.verifyLink(old.p.card, nw.p.card);
    expect(r.status).toBe('moved'); expect(r.old?.result).toBe('revoked'); expect(r.new?.result).toBe('valid');
    // the old card alone: a new card that does not name it
    const s2 = await scene(); const nw2 = await s2.member('New2', 63); s2.keys.set(nw2, nw2.K);
    const old2 = await revokedOld(s2, 64, nw2); s2.keys.set(old2, old2.K);
    expect(await s2.verifier.verifyLink(old2.p.card, nw2.p.card)).toMatchObject({ status: 'claimed_by_holder', reason: 'NEW_DOES_NOT_NAME_OLD' });
  });

  it('106: a link whose new card has another issuer and policy moves nothing; a holder-only claim (no link in the old card) is shown as claimed', async () => {
    const s = await scene(); const { member } = await subIssuer(s);
    const old = await s.member('Old', 61);
    const other = await member('Other', 62);            // another issuer and policy: it cannot take over the identity
    s.keys.set(old, old.K); s.keys.set(other, other.K);
    await s.w.advance(2000);
    expect((await s.w.submit(old, { updater: s.w.issuer.p, revoke: {} })).ok).toBe(true);
    await s.w.advance(2000);
    expect((await s.w.submit(old, { updater: s.w.issuer.p, keepRevoked: true, successor: s.w.link(old, s.w.issuer, other.p.card) })).ok).toBe(true);
    const r = await s.verifier.verifyLink(old.p.card, other.p.card);
    expect(r.status).toBe('claimed_by_holder'); expect(['NEW_DOES_NOT_NAME_OLD', 'POLICY_DIFFERS', 'ISSUER_DIFFERS']).toContain(r.reason);
  });

  it('137: two cards naming one old card: only the one the old card\'s latest version names counts; a link still counts after the issuer\'s key changed (dated, not "current")', async () => {
    const s = await scene();
    const old = await s.member('Old', 61); s.keys.set(old, old.K);
    const a = await s.member('A', 62, { name: 'A' }, { replaces: old.p.card }); const b = await s.member('B', 63, { name: 'B' }, { replaces: old.p.card });
    s.keys.set(a, a.K); s.keys.set(b, b.K);
    await s.w.advance(2000); expect((await s.w.submit(old, { updater: s.w.issuer.p, revoke: {} })).ok).toBe(true);
    await s.w.advance(2000); expect((await s.w.submit(old, { updater: s.w.issuer.p, keepRevoked: true, successor: s.w.link(old, s.w.issuer, a.p.card) })).ok).toBe(true);
    expect((await s.verifier.verifyLink(old.p.card, a.p.card)).status).toBe('moved');
    expect(await s.verifier.verifyLink(old.p.card, b.p.card)).toMatchObject({ status: 'claimed_by_holder', reason: 'LINK_NAMES_OTHER_CARD' });
    await s.w.advance(2000); expect((await s.w.rotateKeys(s.w.issuer)).ok).toBe(true);     // the issuer changes its key afterwards
    s.keys.set(s.w.issuer, s.w.issuer.K);
    expect((await s.verifier.verifyLink(old.p.card, a.p.card)).status).toBe('moved');
  });

  it('204: the new card\'s holder sends the old card\'s current key and the site reads the old card\'s link', async () => {
    const s = await scene();
    const old0 = await s.member('Old', 61); const nw = await s.member('New', 62, { name: 'New' }, { replaces: old0.p.card }); s.keys.set(nw, nw.K);
    await s.w.advance(2000);
    expect((await s.w.submit(old0, { updater: s.w.issuer.p, revoke: {} })).ok).toBe(true);
    await s.w.advance(2000);
    expect((await s.w.submit(old0, { updater: s.w.issuer.p, keepRevoked: true, successor: s.w.link(old0, s.w.issuer, nw.p.card) })).ok).toBe(true);
    const withoutKey = await s.verifier.verifyLink(old0.p.card, nw.p.card);
    expect(withoutKey).toMatchObject({ status: 'claimed_by_holder', reason: 'OLD_UNREADABLE' });       // the site has no key for the old card
    const withKey = await s.verifier.verifyLink(old0.p.card, nw.p.card, { oldKey: old0.K });          // sent by the new card's holder
    expect(withKey.status).toBe('moved');
  });

  it('184 (verifier half): a link is followed one step at a time; changing the successor with the issuer\'s current key is read as the new target, the old target is only claimed', async () => {
    const s = await scene();
    const old = await s.member('Old', 61); const a = await s.member('A', 62, { name: 'A' }, { replaces: old.p.card });
    const b = await s.member('B', 63, { name: 'B' }, { replaces: a.p.card }); const x = await s.member('X', 64, { name: 'X' }, { replaces: old.p.card });
    for (const c of [old, a, b, x]) s.keys.set(c, c.K);
    const link = async (from: CardCtx, to: CardCtx) => {
      await s.w.advance(2000); expect((await s.w.submit(from, { updater: s.w.issuer.p, revoke: {} })).ok).toBe(true);
      await s.w.advance(2000); expect((await s.w.submit(from, { updater: s.w.issuer.p, keepRevoked: true, successor: s.w.link(from, s.w.issuer, to.p.card) })).ok).toBe(true);
    };
    await link(old, a);
    const l1 = await s.verifier.verifyLink(old.p.card, a.p.card); expect([l1.status, l1.reason]).toEqual(['moved', undefined]);
    await link(a, b);                                                 // `a` is revoked in turn and points on to `b`
    // the site follows one step: old -> a is no longer a landing (a is revoked), a -> b is the next step, and old -> b is never jumped
    expect(await s.verifier.verifyLink(old.p.card, a.p.card)).toMatchObject({ status: 'claimed_by_holder', reason: 'NEW_REVOKED' });
    const l2 = await s.verifier.verifyLink(a.p.card, b.p.card); expect([l2.status, l2.reason]).toEqual(['moved', undefined]);
    expect(await s.verifier.verifyLink(old.p.card, b.p.card)).toMatchObject({ status: 'claimed_by_holder', reason: 'LINK_NAMES_OTHER_CARD' });
    // the issuer changes the successor of `old` with its current key
    await s.w.advance(2000); expect((await s.w.rotateKeys(s.w.issuer)).ok).toBe(true); s.keys.set(s.w.issuer, s.w.issuer.K);
    await s.w.advance(2000); expect((await s.w.submit(old, { updater: s.w.issuer.p, keepRevoked: true, successor: s.w.link(old, s.w.issuer, x.p.card) })).ok).toBe(true);
    const l3 = await s.verifier.verifyLink(old.p.card, x.p.card); expect([l3.status, l3.reason]).toEqual(['moved', undefined]);
    expect(await s.verifier.verifyLink(old.p.card, a.p.card)).toMatchObject({ status: 'claimed_by_holder', reason: 'LINK_NAMES_OTHER_CARD' });
  });
});
