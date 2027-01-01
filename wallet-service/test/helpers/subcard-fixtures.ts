import { vi } from 'vitest';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { routeIdFromPubkey, subcardDocHash, subcardObj } from '../../src/press/ids.js';
import type { SubHeadRecord } from '../../src/press/interfaces.js';
import type { SubCardDocument, SubcardRegistry } from '../../src/auth/subcard-uuid-signature.js';

/**
 * A sub-card for the tests: its key pair, the route id of the key (carried 0x-prefixed as `subcard_hash`), the sub-card document the
 * request carries, and a fake registry (`subHead`) holding the hash-only entry for that document. No chain and no IPFS anywhere.
 */
export function subcardKeys(holderScid = 'QmHolderScid') {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const keys = ml_dsa44.keygen(seed);
  const pubkeyB64 = Buffer.from(keys.publicKey).toString('base64url');
  const subcardHash = '0x' + routeIdFromPubkey(keys.publicKey);
  const document: SubCardDocument = {
    v: 2, net: 'test', purpose: 'device',
    holder: { scid: holderScid, key_ref: '0-abc', epoch: 0 },
    sub: { pubkey: pubkeyB64 },
    nonce: Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString('base64url'),
  };
  const obj = subcardObj(holderScid, keys.publicKey);
  return { ...keys, subcardHash, pubkeyB64, document, obj };
}
export type TestSubcard = ReturnType<typeof subcardKeys>;

/** A registry that knows the sub-card's entry. `state: 'deregistered'` is the permanent registry state; `docHash` overrides what the entry names. */
export function makeRegistry(sc: TestSubcard, o: { state?: 'active' | 'deregistered'; docHash?: string; missing?: boolean; fails?: boolean } = {}): SubcardRegistry & { calls: string[] } {
  const calls: string[] = [];
  const entry: SubHeadRecord = {
    entry: { kind: 'subcard', net: 'test', obj: sc.obj, version: o.state === 'deregistered' ? 1 : 0, state: o.state ?? 'active', doc: o.docHash ?? subcardDocHash(sc.document), dereg: null, prev: '00'.repeat(32) },
    certificate: { time: '2026-12-31T00:00:00Z', recertified: false },
    attestation: { as_of: '2026-12-31T00:00:00Z' },
  };
  return {
    calls,
    subHead: vi.fn(async (obj: string) => {
      calls.push(obj);
      if (o.fails) throw new Error('press unreachable');
      return o.missing || obj !== sc.obj ? null : entry;
    }),
  };
}
