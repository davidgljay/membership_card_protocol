import { describe, it, expect, vi } from 'vitest';
import type { ObliviousProtocolTransport } from '@membership-card-protocol/app-sdk';
import { claimOpenOffer, type OpenOfferKit } from '../../src/offers/claimOpenOffer.js';
import type { OfferCardStore, StagedOfferCard } from '../../src/offers/offerCardStore.js';
import type { ApprovedOpenOffer } from '../../src/offers/offerVerification.js';
import { parseOfferLink } from '../../src/offers/fetchOpenOffer.js';
import { bytesToBase64Url } from '@membership-card-protocol/app-sdk';

// The order of the steps and what each refusal leaves behind (`open_offer_acceptance_*.md`, design 2.7 steps 9 to 15). The kit is a stand-in that records the
// order of its calls; the real builders are press-core's (tests there, in card-verifier and in integration_tests/private-card).
const OBJ = 'ab'.repeat(32), K = new Uint8Array(32).fill(4), NOW = Date.parse('2026-12-31T12:00:00Z');
const link = parseOfferLink(`o=${OBJ}&k=${bytesToBase64Url(K)}&p=https://press.example`)!;
const core = { v: 2 as const, net: 'n', offer_type: 'open' as const, issuer: { scid: 'QmIssuer', key_ref: '1-Qm' }, policy: { scid: 'QmPolicy', version: 0 }, max_acceptances: 5, expires_at: null, details_hash: '11'.repeat(32), offer_nonce: 'AAAAAAAAAAAAAAAAAAAAAA', issuer_signature: 's' };
const approved = (): ApprovedOpenOffer => ({
  approved: true, link, pressId: 'press-1', epoch: 2, obj: OBJ, id: '22'.repeat(32), core, details: { details_salt: 'AAAAAAAAAAAAAAAAAAAAAA', proposed_fields: { tier: 'silver' }, redirect_url: 'https://example.com/welcome' },
  bundle: { issuer_chain: [], policy_chain: [] }, issuerVerification: { result: 'valid', card: 'c', as_of: 'x', notes: [] } as never,
  recipients: { ok: true, sealTo: [{ card: 'cc'.repeat(32), kem_public_key: 'kem' }], issuerRecoveryReceivingKey: 'rec' },
});

function harness(o: { staged?: StagedOfferCard; persist?: 'fail'; build?: 'fail'; draft?: 'fail'; sealing?: 'fail'; press?: { status: number; body: unknown } | 'down' } = {}) {
  const order: string[] = [];
  const kit: OpenOfferKit<{ s: number }> = {
    newCardSecrets: () => { order.push('keys'); return { s: 1 }; },
    cardSecretsToJson: (s) => ({ json: s }),
    cardSecretsFromJson: (j) => { order.push('reuse-keys'); return (j as { json: { s: number } }).json; },
    cardSigningKey: () => new Uint8Array([1]),
    draftOfferCard: (i) => { if (o.draft === 'fail') throw Object.assign(new Error('x'), { code: 'BAD_DRAFT' }); order.push('draft'); expect(i.path[0]).toBe('c'); return { scid: 'QmHolder0001', card: 'dd'.repeat(32), did_log: [{ versionId: '1-Qm' }], holder_key_ref: '1-Qm' }; },
    buildOfferClaim: (i) => {
      if (o.build === 'fail') throw Object.assign(new Error('x'), { code: 'OFFER_EXPIRED' });
      order.push('build');
      expect(i).toMatchObject({ obj: OBJ, epoch: 2, sealTo: [{ card: 'cc'.repeat(32), kem_public_key: 'kem' }], issuerRecoveryReceivingKey: 'rec', now: NOW });
      expect(i.fetchToken).toMatch(/^[0-9a-f]{64}$/);
      expect(Array.from(i.sealingPublicKey)).toEqual([9]);
      return { request: { claim: true }, scid: i.draft.scid, card: i.draft.card, version: 0, claimDigest: 'dg' };
    },
  };
  const persisted: StagedOfferCard[] = [];
  const store: OfferCardStore = {
    find: async () => { order.push('find'); return o.staged ?? null; },
    persist: async (s) => { if (o.persist === 'fail') throw new Error('keyring down'); order.push('persist'); persisted.push(s); },
  };
  const sent: unknown[] = [];
  const transport: ObliviousProtocolTransport = { request: async (d, r) => {
    sent.push([d, r.method, r.path, JSON.parse(new TextDecoder().decode(r.body))]); order.push('submit');
    if (o.press === 'down') throw new Error('relay');
    const p = o.press ?? { status: 200, body: { ok: true, certificate: { time: 't', recertified: false }, attestation: { as_of: 't' }, receipt: { claim_no: 1 } } };
    return { status: p.status, headers: {}, body: new TextEncoder().encode(JSON.stringify(p.body)) };
  } };
  const run = () => claimOpenOffer({
    kit, approved: approved(), store, transport, host: 'example.com', now: () => NOW,
    sealingPublicKey: o.sealing === 'fail' ? async () => { throw new Error('no keys'); } : async () => new Uint8Array([9]),
  });
  return { run, order, persisted, sent };
}

describe('claimOpenOffer', () => {
  it('stores the secrets BEFORE anything is signed or sent, then builds the claim for the offer\'s press and submits it to /v1/offer/claim', async () => {
    const h = harness();
    const r = await h.run();
    expect(r).toMatchObject({ ok: true, card: 'dd'.repeat(32), scid: 'QmHolder0001', certificate: { time: 't' }, receipt: { claim_no: 1 }, claim: { claim: true }, redirectUrl: 'https://example.com/welcome' });
    expect(h.order).toEqual(['find', 'keys', 'draft', 'persist', 'build', 'submit']);
    expect(h.persisted[0]).toMatchObject({ offer: OBJ, scid: 'QmHolder0001', card: 'dd'.repeat(32), holder_key_ref: '1-Qm', secrets: { json: { s: 1 } } });
    expect(h.sent).toEqual([[{ kind: 'press', baseUrl: 'https://press.example' }, 'POST', '/v1/offer/claim', { claim: true }]]);
  });

  it('the card\'s DID path is a random path of hex, never a name, when the caller gives none', async () => {
    const seen: string[][] = [];
    const store: OfferCardStore = { find: async () => null, persist: async () => undefined };
    await claimOpenOffer({
      kit: {
        newCardSecrets: () => ({}), cardSecretsToJson: (s) => s, cardSecretsFromJson: (j) => j, cardSigningKey: () => new Uint8Array(1),
        draftOfferCard: (i) => { seen.push(i.path); throw Object.assign(new Error('stop'), { code: 'STOP' }); }, buildOfferClaim: () => { throw new Error('unused'); },
      },
      approved: approved(), store, transport: { request: async () => { throw new Error('unused'); } }, host: 'example.com', now: () => NOW, sealingPublicKey: new Uint8Array([9]),
    });
    expect(seen[0]![0]).toBe('c');
    expect(seen[0]![1]).toMatch(/^[0-9a-f]{32}$/);
  });

  it('if the secrets cannot be stored nothing is built or sent: SECRETS_NOT_STORED', async () => {
    const h = harness({ persist: 'fail' });
    expect(await h.run()).toMatchObject({ ok: false, step: 'persist', code: 'SECRETS_NOT_STORED' });
    expect(h.order).not.toContain('build');
    expect(h.sent).toEqual([]);
  });

  it('a retry for the same offer reuses the card an earlier attempt made (same identifier, same DID log, same keys): one offer is never claimed with two cards', async () => {
    const staged: StagedOfferCard = { offer: OBJ, scid: 'QmHolder0001', card: 'dd'.repeat(32), did_log: [{ versionId: '1-Qm' }], holder_key_ref: '1-Qm', secrets: { json: { s: 1 } } };
    const h = harness({ staged });
    const r = await h.run();
    expect(r).toMatchObject({ ok: true, card: 'dd'.repeat(32) });
    expect(h.order).toEqual(['find', 'reuse-keys', 'build', 'submit']);
    expect(h.persisted).toEqual([]);
  });

  it('a press that lists no usable sealing key ends it before any card is made', async () => {
    const h = harness({ sealing: 'fail' });
    expect(await h.run()).toMatchObject({ ok: false, step: 'sealing', code: 'SEALING_KEY_UNAVAILABLE' });
    expect(h.order).toEqual([]);
  });

  it('a draft or build refusal is a code and nothing is sent', async () => {
    expect(await harness({ draft: 'fail' }).run()).toMatchObject({ ok: false, step: 'draft', code: 'BAD_DRAFT' });
    const b = harness({ build: 'fail' });
    expect(await b.run()).toMatchObject({ ok: false, step: 'build', code: 'OFFER_EXPIRED' });
    expect(b.sent).toEqual([]);
  });

  it('the press\'s refusal is its code, and the signed claim is kept for an identical resubmission; an unreachable press is PRESS_UNREACHABLE', async () => {
    const full = await harness({ press: { status: 422, body: { ok: false, code: 'OFFER_FULL' } } }).run();
    expect(full).toMatchObject({ ok: false, step: 'submit', code: 'OFFER_FULL', claim: { claim: true }, card: 'dd'.repeat(32) });
    const down = await harness({ press: 'down' }).run();
    expect(down).toMatchObject({ ok: false, step: 'submit', code: 'PRESS_UNREACHABLE', claim: { claim: true } });
  });

  it('a clock that moves on between steps dates the claim at the moment it is built, not when the flow started', async () => {
    let t = NOW;
    const seen: number[] = [];
    const kit: OpenOfferKit<object> = {
      newCardSecrets: () => ({}), cardSecretsToJson: (s) => s, cardSecretsFromJson: (j) => j as object, cardSigningKey: () => new Uint8Array(1),
      draftOfferCard: (i) => { seen.push(i.now); t += 120_000; return { scid: 'QmH', card: 'dd'.repeat(32), did_log: [], holder_key_ref: '1-Q' }; },
      buildOfferClaim: (i) => { seen.push(i.now); return { request: {}, scid: 'QmH', card: 'dd'.repeat(32), version: 0, claimDigest: 'x' }; },
    };
    await claimOpenOffer({
      kit, approved: approved(), store: { find: async () => null, persist: async () => undefined }, host: 'example.com', now: () => t, sealingPublicKey: new Uint8Array([9]),
      transport: { request: vi.fn(async () => ({ status: 200, headers: {}, body: new TextEncoder().encode(JSON.stringify({ ok: true, certificate: {}, attestation: {} })) })) } as never,
    });
    expect(seen).toEqual([NOW, NOW + 120_000]);
  });
});
