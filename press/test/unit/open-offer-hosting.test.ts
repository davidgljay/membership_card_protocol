/**
 * The press hosts open offers (press.md §5.2 publishOpenOffer / getOpenOffer, D18).
 */
import { describe, it, expect, vi } from 'vitest';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { handlePublishOpenOffer, handleGetOpenOffer, openOfferId } from '../../src/handlers/open-offer.js';
import { dispatch } from '../../src/ohttp-router.js';
import { createInMemoryKv } from '../../src/kv.js';
import { canonicalize } from '../../src/serialization.js';
import { toBase64url, keccak256 } from '../../src/functions/crypto.js';
import type { PressContext } from '../../src/context.js';

// G7: a policy is a card; its registry address is keccak256(recipient_pubkey).
const POLICY_PK_B64 = toBase64url(ml_dsa44.keygen(new Uint8Array(32).fill(0x55)).publicKey);


const PRESS_CID = 'bafybeipress';
const POLICY_CID = 'bafybeipolicy';
const ISSUER = ml_dsa44.keygen(new Uint8Array(32).fill(0x41));

function makeCtx(policy: Record<string, unknown> = { allow_open_offers: true }): PressContext {
  return {
    config: { PRESS_CARD_CID: PRESS_CID, PRESS_POLICY_CIDS: [POLICY_CID], STALENESS_WINDOW_SECONDS: 300 } as never,
    kv: createInMemoryKv(),
    verifier: {
      verifyCard: vi.fn().mockResolvedValue({
        chain_reaches_trusted_root: true,
        is_currently_valid: true,
        revocation: { status: 'not_revoked', code: null, effective_date: null, data_freshness_seconds: 0 },
      }),
    } as never,
    registry: {} as never,
    ipfs: {
      fetchFromIPFS: vi.fn(async () => new TextEncoder().encode(JSON.stringify({ policy_id: POLICY_CID, field_definitions: {}, approved_presses: [PRESS_CID], recipient_pubkey: POLICY_PK_B64, ...policy }))),
      pinToIPFS: vi.fn().mockResolvedValue('bafybeioffer'),
    } as never,
    gas: {} as never,
    pressPublicKey: new Uint8Array(1312),
    pressAddress: '0x' + '00'.repeat(32),
  } as PressContext;
}

function signedOffer(overrides: Record<string, unknown> = {}) {
  const unsigned = {
    offer_type: 'open',
    policy_id: POLICY_CID,
    press_card: PRESS_CID,
    issuer_card: Buffer.from(keccak256(ISSUER.publicKey)).toString('hex'),
    issuer_pubkey: toBase64url(ISSUER.publicKey),
    max_acceptances: 10,
    expires_at: new Date(Date.now() + 86400_000).toISOString(),
    proposed_fields: { tier: 'early' },
    ...overrides,
  };
  return { ...unsigned, issuer_signature: toBase64url(ml_dsa44.sign(canonicalize(unsigned), ISSUER.secretKey)) };
}

const codeOf = async (p: Promise<unknown>) => (await p.then(() => null, (e) => e?.pressCode ?? String(e))) as string | null;

describe('publishOpenOffer / getOpenOffer (D18)', () => {
  it('stores a valid offer and serves it back exactly, by offer id', async () => {
    const ctx = makeCtx();
    const offer = signedOffer();
    const res = await handlePublishOpenOffer(ctx, { offer });
    expect(res).toEqual({ offer_id: openOfferId(offer), offer_cid: 'bafybeioffer' });
    expect(await handleGetOpenOffer(ctx, res.offer_id)).toEqual(offer);
    expect(await handleGetOpenOffer(ctx, res.offer_id.slice(2))).toEqual(offer);
  });

  it('is idempotent: re-posting pins once', async () => {
    const ctx = makeCtx();
    const offer = signedOffer();
    await handlePublishOpenOffer(ctx, offer);
    await handlePublishOpenOffer(ctx, offer);
    expect(vi.mocked(ctx.ipfs.pinToIPFS)).toHaveBeenCalledTimes(1);
  });

  it('refuses an offer for another press (P-30)', async () => {
    expect(await codeOf(handlePublishOpenOffer(makeCtx(), signedOffer({ press_card: 'bafybeiother' })))).toBe('P-30');
  });

  it('refuses under a policy without allow_open_offers (P-31)', async () => {
    expect(await codeOf(handlePublishOpenOffer(makeCtx({ allow_open_offers: false }), signedOffer()))).toBe('P-31');
  });

  it('refuses a forged signature or binding (P-05)', async () => {
    const forged = { ...signedOffer(), max_acceptances: 999 };
    expect(await codeOf(handlePublishOpenOffer(makeCtx(), forged))).toBe('P-05');
    const other = ml_dsa44.keygen(new Uint8Array(32).fill(0x42));
    expect(await codeOf(handlePublishOpenOffer(makeCtx(), signedOffer({ issuer_pubkey: toBase64url(other.publicKey) })))).toBe('P-05');
  });

  it('refuses an expired offer (P-07)', async () => {
    expect(await codeOf(handlePublishOpenOffer(makeCtx(), signedOffer({ expires_at: '2020-01-01T00:00:00Z' })))).toBe('P-07');
  });

  it('through the OHTTP router: POST publishes, GET returns 200 or 404', async () => {
    const ctx = makeCtx();
    const offer = signedOffer();
    const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
    const post = await dispatch({ method: 'POST', path: '/api/open-offer', body: b64({ offer }) }, ctx);
    expect(post.status).toBe(200);
    const { offer_id } = JSON.parse(Buffer.from(post.body!, 'base64url').toString()) as { offer_id: string };
    const get = await dispatch({ method: 'GET', path: `/api/open-offer/${offer_id}` }, ctx);
    expect(get.status).toBe(200);
    expect(JSON.parse(Buffer.from(get.body!, 'base64url').toString())).toEqual(offer);
    const missing = await dispatch({ method: 'GET', path: `/api/open-offer/0x${'00'.repeat(32)}` }, ctx);
    expect(missing.status).toBe(404);
  });
});
