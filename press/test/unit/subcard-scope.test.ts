/**
 * D25 scope attenuation in the press: processSubCardRegistration step 6a,
 * error P-32 (press.md; subcards.md Step 5).
 */
import { describe, it, expect } from 'vitest';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { assertSubCardScope } from '../../src/handlers/sub-card.js';
import { createInMemoryKv } from '../../src/kv.js';
import { toBase64url } from '../../src/functions/crypto.js';
import type { PressContext } from '../../src/context.js';
import { primaryCardWorld } from './subcard-scope-helpers.js';

const HOLDER = ml_dsa44.keygen(new Uint8Array(32).fill(0x71));
const POLICY_CID = 'bafybeiscopepolicy';

async function ctxWith(policy: Record<string, unknown> | null): Promise<PressContext> {
  const w = await primaryCardWorld(HOLDER.publicKey, POLICY_CID, policy ?? {}, async (cid) => {
    throw new Error(`CID not found: ${cid}`);
  });
  if (policy === null) {
    const inner = w.fetchFromIPFS.getMockImplementation()!;
    w.fetchFromIPFS.mockImplementation(async (cid: string) => {
      if (cid === POLICY_CID) throw new Error('policy unavailable');
      return inner(cid);
    });
  }
  return {
    config: {} as never,
    kv: createInMemoryKv(),
    registry: { getCardEntry: w.getCardEntry, getCardEventLog: async () => [] } as never,
    ipfs: { fetchFromIPFS: w.fetchFromIPFS, pinToIPFS: async () => 'bafy' } as never,
  } as unknown as PressContext;
}

const doc = (capabilities: string[]) => ({ holder_primary_card_pubkey: toBase64url(HOLDER.publicKey), capabilities });
const codeOf = async (p: Promise<unknown>) => (await p.then(() => null, (e) => e?.pressCode ?? String(e))) as string | null;

describe('assertSubCardScope (D25, P-32)', () => {
  it('rejects capabilities beyond the policy subcard_capabilities', async () => {
    const ctx = await ctxWith({ field_definitions: {}, subcard_capabilities: ['note'] });
    expect(await codeOf(assertSubCardScope(ctx, doc(['note', 'card_offer_accept'])))).toBe('P-32');
  });
  it('accepts capabilities within the limit', async () => {
    const ctx = await ctxWith({ field_definitions: {}, subcard_capabilities: ['note', 'card_offer_accept'] });
    expect(await codeOf(assertSubCardScope(ctx, doc(['note', 'card_offer_accept'])))).toBeNull();
  });
  it('a policy without subcard_capabilities limits nothing', async () => {
    const ctx = await ctxWith({ field_definitions: {} });
    expect(await codeOf(assertSubCardScope(ctx, doc(['anything'])))).toBeNull();
  });
  it('an empty limit allows no capabilities', async () => {
    const ctx = await ctxWith({ field_definitions: {}, subcard_capabilities: [] });
    expect(await codeOf(assertSubCardScope(ctx, doc(['note'])))).toBe('P-32');
    expect(await codeOf(assertSubCardScope(ctx, doc([])))).toBeNull();
  });
  it('fails closed when the policy cannot be read', async () => {
    const ctx = await ctxWith(null);
    expect(await codeOf(assertSubCardScope(ctx, doc([])))).toBe('P-32');
  });
});
