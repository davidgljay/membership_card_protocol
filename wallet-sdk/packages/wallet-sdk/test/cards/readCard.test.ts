import { describe, it, expect } from 'vitest';
import type { IpfsProvider, RpcProvider } from '@membership-card-protocol/verifier';
import { readCard } from '../../src/cards/readCard.js';
import {
  encryptForCard,
  generateKeypair,
} from '../../../../../membership_card_verifier/packages/verifier/test/fixtures.js';

const b64url = (b: Uint8Array) => Buffer.from(b).toString('base64url');

function world(opts: { policy?: unknown; registered?: boolean } = {}) {
  const holder = generateKeypair();
  const issuer = generateKeypair();
  const doc = {
    policy_id: 'QmPolicy',
    recipient_pubkey: b64url(holder.publicKey),
    ancestry_pubkeys: [b64url(issuer.publicKey)],
    display_name: 'Ada',
  };
  const ipfsDocs: Record<string, Uint8Array> = { QmHead: encryptForCard(holder.publicKey, Buffer.from(JSON.stringify(doc))) };
  if (opts.policy !== undefined) ipfsDocs['QmPolicy'] = new TextEncoder().encode(JSON.stringify(opts.policy));
  const rpc = {
    getCardEntry: async (addr: string) =>
      addr === holder.address && opts.registered !== false
        ? { log_head_cid: 'QmHead', policy_address: '0x', last_press_address: '0x', forward_to: null, exists: true }
        : null,
  } as unknown as RpcProvider;
  const ipfs: IpfsProvider = {
    async fetch(cid) {
      const d = ipfsDocs[cid];
      if (!d) throw new Error(`CID not found: ${cid}`);
      return d;
    },
  };
  return { holder, issuer, ctx: { rpc, ipfs } };
}

describe('readCard', () => {
  it('returns the face: fields, policy snapshot and issuer key', async () => {
    const { holder, issuer, ctx } = world({ policy: { title: 'Members' } });
    const face = await readCard(b64url(holder.publicKey), ctx);
    expect(face).not.toBeNull();
    expect(face!.address).toBe(holder.address);
    expect(face!.fields['display_name']).toBe('Ada');
    expect(face!.policy).toEqual({ title: 'Members' });
    expect(face!.issuerPubkey).toBe(b64url(issuer.publicKey));
  });

  it('a missing policy gives policy: null, not a failure', async () => {
    const { holder, ctx } = world();
    expect((await readCard(b64url(holder.publicKey), ctx))!.policy).toBeNull();
  });

  it('an unregistered card gives null', async () => {
    const { holder, ctx } = world({ registered: false });
    expect(await readCard(b64url(holder.publicKey), ctx)).toBeNull();
  });
});
