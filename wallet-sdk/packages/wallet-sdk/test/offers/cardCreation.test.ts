import { describe, it, expect, vi } from 'vitest';
import type { CardDraftWire, CardKeyResolver, CardVerifierPort, ObliviousProtocolTransport, TargetedCardOffer } from '@membership-card-protocol/app-sdk';
import { cardIdFromScid } from '@membership-card-protocol/app-sdk';
import {
  reviewTargetedCardOffer, createCardFromTargetedOffer, type ApprovedTargetedCardOffer, type HolderCardKit, type IssuerApproval,
} from '../../src/offers/cardCreation.js';

// The pure builders are press-core's and are covered there and in integration_tests/private-card; these tests cover this package's own part: the order of
// the steps, what is refused and with which code. The kit below is a stand-in that records the order of its calls.
const T0 = Date.parse('2026-12-31T12:00:00Z');
const ISSUER_SCID = 'QmIssuer00001', ISSUER_CARD = cardIdFromScid(ISSUER_SCID);
const offer = (over: Partial<TargetedCardOffer> = {}): TargetedCardOffer => ({
  v: 1, kind: 'targeted-offer', net: 'mcp-test-net', issuer: { scid: ISSUER_SCID, key_ref: '1-QmKey' }, policy: { scid: 'QmPolicy0001', version: 0 }, proposed_fields: { name: 'Alice' },
  bundle: { issuer_chain: [{ scid: ISSUER_SCID, version: 0, blob: '11'.repeat(32), key: 'a'.repeat(43) }], policy_chain: [] }, seal_to: [], issuer_recovery_receiving_key: null,
  expires_at: '2026-12-31T13:00:00Z', offer_nonce: 'AAAAAAAAAAAAAAAAAAAAAA', issuer_signature: 'sig', ...over,
});
const issuerKey = new Uint8Array([1, 2, 3]);
const validKit = { checkTargetedOffer: () => undefined, checkOfferTime: () => undefined, verifyTargetedOffer: (_o: TargetedCardOffer, k: Uint8Array) => k === issuerKey };
const keys = (k: Uint8Array | null = issuerKey): CardKeyResolver & { calls: unknown[][] } => { const calls: unknown[][] = []; return { calls, signingKey: async (...a: unknown[]) => { calls.push(a); return k; } } as never; };
const verifier = (result: string, reason?: string): CardVerifierPort => ({ verifyCard: async (card: string) => ({ result, ...(reason ? { reason } : {}), card, as_of: 'x', notes: [] }) as never });
const throwing = (code: string) => () => { throw Object.assign(new Error(code), { code }); };

describe('reviewTargetedCardOffer', () => {
  it('approves an offer whose issuer key comes from the DID log (read with the issuer scid, never by card id alone) and whose issuer card checks valid', async () => {
    const k = keys();
    const r = await reviewTargetedCardOffer(offer(), { kit: validKit, keys: k, cardVerifier: verifier('valid'), now: T0 });
    expect(r).toMatchObject({ approved: true, issuerPublicKey: issuerKey, issuerVerification: { result: 'valid', card: ISSUER_CARD } });
    expect(k.calls).toEqual([[ISSUER_CARD, '1-QmKey', { scid: ISSUER_SCID }]]);
  });

  it.each([
    ['a malformed offer', { ...validKit, checkTargetedOffer: throwing('OFFER_MALFORMED') }, offer(), keys(), verifier('valid'), 'offer_malformed'],
    ['an expired offer', { ...validKit, checkOfferTime: throwing('OFFER_EXPIRED') }, offer(), keys(), verifier('valid'), 'offer_expired'],
    ['an empty issuer chain', validKit, offer({ bundle: { issuer_chain: [], policy_chain: [] } }), keys(), verifier('valid'), 'issuer_binding_mismatch'],
    ['a chain whose first entry is not the issuer', validKit, offer({ bundle: { issuer_chain: [{ scid: 'QmOther000001', version: 0, blob: '11'.repeat(32), key: 'a'.repeat(43) }], policy_chain: [] } }), keys(), verifier('valid'), 'issuer_binding_mismatch'],
    ['an issuer without a key under the named reference', validKit, offer(), keys(null), verifier('valid'), 'issuer_binding_mismatch'],
    ['a signature that does not verify', { ...validKit, verifyTargetedOffer: () => false }, offer(), keys(), verifier('valid'), 'issuer_signature_invalid'],
    ['a revoked issuer', validKit, offer(), keys(), verifier('revoked'), 'issuer_card_not_currently_valid'],
    ['an issuer chain the verifier cannot confirm', validKit, offer(), keys(), verifier('unavailable'), 'issuer_chain_not_trusted'],
  ])('rejects %s with %s', async (_n, kit, o, k, v, code) => {
    const r = await reviewTargetedCardOffer(o, { kit, keys: k, cardVerifier: v, now: T0 });
    expect(r).toMatchObject({ approved: false, code });
  });

  it('a verifier or key lookup that throws is verification_error, not an approval', async () => {
    const boom = { verifyCard: async () => { throw new Error('down'); } } as unknown as CardVerifierPort;
    expect(await reviewTargetedCardOffer(offer(), { kit: validKit, keys: keys(), cardVerifier: boom, now: T0 })).toMatchObject({ approved: false, code: 'verification_error' });
    const badKeys = { signingKey: async () => { throw new Error('down'); } } as unknown as CardKeyResolver;
    expect(await reviewTargetedCardOffer(offer(), { kit: validKit, keys: badKeys, cardVerifier: verifier('valid'), now: T0 })).toMatchObject({ approved: false, code: 'verification_error' });
  });
});

describe('createCardFromTargetedOffer', () => {
  const approved = (): ApprovedTargetedCardOffer => ({ approved: true, offer: offer(), issuerPublicKey: issuerKey, issuerVerification: { result: 'valid', card: ISSUER_CARD, as_of: 'x', notes: [] } as never });
  const draft: CardDraftWire = { v: 1, kind: 'card-draft', offer_id: 'id', scid: 'QmHolder00001', card: 'cd'.repeat(32), did_log: [], terms: {} as never, salt: 's', holder_key_ref: '1-QmH' };
  const harness = (o: { approval?: IssuerApproval | 'throw'; persist?: 'fail'; build?: 'fail'; draft?: 'fail'; press?: { status: number; body: unknown } | 'down' } = {}) => {
    const order: string[] = [];
    const kit: HolderCardKit<{ s: number }> = {
      ...validKit,
      newCardSecrets: () => { order.push('keys'); return { s: 1 }; },
      cardSecretsToJson: (s) => ({ json: s }),
      draftCard: () => { if (o.draft === 'fail') throw Object.assign(new Error('x'), { code: 'OFFER_EXPIRED' }); order.push('draft'); return draft; },
      buildCardCreation: (i) => {
        if (o.build === 'fail') throw Object.assign(new Error('x'), { code: 'ISSUANCE_BLOCK_INVALID' });
        order.push('countersign+build'); expect(i.issuerPublicKey).toBe(issuerKey);
        return { request: { built: true }, scid: draft.scid, card: draft.card, version: 0, entryDigest: 'ed', proofBlobHash: 'ph', proofNonce: new Uint8Array(24) };
      },
    };
    const persisted: unknown[] = [];
    const secretStore = { persist: async (card: string, s: unknown) => { if (o.persist === 'fail') throw new Error('keyring down'); order.push('persist'); persisted.push([card, s]); } };
    const sent: unknown[] = [];
    const transport: ObliviousProtocolTransport = { request: async (d, r) => {
      sent.push([d, r.method, r.path, JSON.parse(new TextDecoder().decode(r.body))]); order.push('submit');
      if (o.press === 'down') throw new Error('relay');
      const p = o.press ?? { status: 200, body: { ok: true, certificate: { time: 't', recertified: false }, attestation: { as_of: 't' } } };
      return { status: p.status, headers: {}, body: new TextEncoder().encode(JSON.stringify(p.body)) };
    } };
    const requestIssuerApproval = vi.fn(async (d: CardDraftWire): Promise<IssuerApproval> => {
      order.push('issuer-approval'); expect(d).toBe(draft);
      if (o.approval === 'throw') throw new Error('offline');
      return o.approval ?? { approved: true, issuerSignature: { key_ref: '1-QmKey', sig: 'isig' } };
    });
    const run = () => createCardFromTargetedOffer({ kit, approved: approved(), secretStore, requestIssuerApproval, sealingPublicKey: new Uint8Array([9]), transport, pressBaseUrl: 'https://press.example', host: 'example.com', path: ['c', 'h'], now: T0 });
    return { run, order, persisted, sent, requestIssuerApproval };
  };

  it('stores the secrets BEFORE the issuer is asked to sign and before the holder countersigns, then submits to /v1/update on the press destination and returns the certificate', async () => {
    const h = harness();
    const r = await h.run();
    expect(r).toMatchObject({ ok: true, card: draft.card, scid: draft.scid, version: 0, certificate: { time: 't' } });
    expect(h.order).toEqual(['keys', 'draft', 'persist', 'issuer-approval', 'countersign+build', 'submit']);
    expect(h.persisted).toEqual([[draft.card, { json: { s: 1 } }]]);
    expect(h.sent).toEqual([[{ kind: 'press', baseUrl: 'https://press.example' }, 'POST', '/v1/update', { built: true }]]);
  });

  it('if the secrets cannot be stored nothing is asked of the issuer and nothing is signed or sent', async () => {
    const h = harness({ persist: 'fail' });
    expect(await h.run()).toEqual({ ok: false, step: 'persist', code: 'SECRETS_NOT_STORED' });
    expect(h.requestIssuerApproval).not.toHaveBeenCalled();
    expect(h.order).toEqual(['keys', 'draft']);
  });

  it('a refusal by the issuer (a replayed or expired offer) ends it with the issuer\'s code, nothing is built or sent', async () => {
    const h = harness({ approval: { approved: false, code: 'OFFER_ALREADY_USED' } });
    expect(await h.run()).toEqual({ ok: false, step: 'issuer-approval', code: 'OFFER_ALREADY_USED' });
    expect(h.order).not.toContain('countersign+build'); expect(h.sent).toEqual([]);
    expect(await harness({ approval: 'throw' }).run()).toEqual({ ok: false, step: 'issuer-approval', code: 'ISSUER_UNREACHABLE' });
  });

  it('a build refusal (a signature that does not verify) is a code and nothing is sent; a draft refusal is a code too', async () => {
    const b = harness({ build: 'fail' });
    expect(await b.run()).toEqual({ ok: false, step: 'build', code: 'ISSUANCE_BLOCK_INVALID' });
    expect(b.sent).toEqual([]);
    expect(await harness({ draft: 'fail' }).run()).toEqual({ ok: false, step: 'draft', code: 'OFFER_EXPIRED' });
  });

  it('the press\'s refusal and an unreachable press are the press code and PRESS_UNREACHABLE', async () => {
    expect(await harness({ press: { status: 400, body: { ok: false, code: 'ISSUANCE_BLOCK_INVALID' } } }).run()).toEqual({ ok: false, step: 'submit', code: 'ISSUANCE_BLOCK_INVALID' });
    expect(await harness({ press: 'down' }).run()).toEqual({ ok: false, step: 'submit', code: 'PRESS_UNREACHABLE' });
  });
});
