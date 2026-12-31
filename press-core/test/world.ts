// SPDX-License-Identifier: Apache-2.0
// Test world: actors with signing and receiving keys, a fake key resolver and version builders.
import { b64u, hex, utf8 } from '../src/bytes.js';
import { cardIdHex, NONE_RECOVERY_COMMITMENT } from '../src/hash.js';
import { genRecipient, type Recipient } from '../src/envelope.js';
import { sigKeygen, type SigKey } from '../src/sig.js';
import { type BuildInput, type BuiltVersion, type KeyResolver, type ProofBody, ZERO_PREV, buildVersion, signIssuanceDirect } from '../src/version.js';

export const NET = 'mcp-test-net';
let counter = 0;
export class Actor {
  scid: string; card: string; sig: SigKey; kem: Recipient; keyRef: string;
  constructor(name: string) {
    this.scid = `Qm${name}${(++counter).toString().padStart(4, '0')}`; this.card = cardIdHex(this.scid);
    const seed = (n: number) => { const b = new Uint8Array(32); b.set(utf8(this.scid).slice(0, 32)); b[31] = n; return b; };
    this.sig = sigKeygen(seed(1)); this.kem = genRecipient(seed(2)); this.keyRef = '1-QmKeyRef' + name;
  }
}
export class Keys {
  map = new Map<string, Uint8Array>();
  add(a: Actor) { this.map.set(a.card + '/' + a.keyRef, a.sig.publicKey); return this; }
  resolver: KeyResolver = (card, ref) => this.map.get(card + '/' + ref) ?? null;
}
export const POLICY = { scid: 'QmPolicy0001', version: 1 };

export interface Cast { holder: Actor; issuer: Actor; keys: Keys }
export function cast(): Cast {
  const holder = new Actor('Holder'), issuer = new Actor('Issuer');
  return { holder, issuer, keys: new Keys().add(holder).add(issuer) };
}

export function bodyFor(c: Cast, version: number, prev: string, over: Partial<ProofBody> = {}, contentCommitForTerms = '00'.repeat(32)): Omit<ProofBody, 'content_commit'> {
  const terms = { net: NET, scid: c.holder.scid, policy: POLICY, issuer: { scid: c.issuer.scid }, subcard_epoch: 0, content_commit: contentCommitForTerms };
  return {
    v: 1, net: NET, scid: c.holder.scid, version, prev, policy: POLICY, issuer: { scid: c.issuer.scid }, valid_until: null,
    revoked: false, revoked_at: null, revoked_at_original: null, revocation_code: null, subcard_epoch: 0,
    recovery_commitment: NONE_RECOVERY_COMMITMENT, recovery_receiving_key: null, rotation_kind: 'routine', compromised_since: null,
    successor: null, replaces: null, update_code: 300, key_possession: [], ancestors: [],
    issuance_block: signIssuanceDirect(terms, c.issuer.sig.secretKey, c.issuer.keyRef, c.holder.sig.secretKey, c.holder.keyRef, true),
    updater_ref: { card: c.holder.card, key_ref: c.holder.keyRef, signer: 'current' },
    ...over,
  } as Omit<ProofBody, 'content_commit'>;
}

export const fields0: Record<string, string> = { name: 'Alice' };
export function contentOf(fields: Record<string, string> = fields0, holder?: Actor) {
  return { salt: b64u(new Uint8Array(16).fill(7)), fields, authors: holder ? Object.fromEntries(Object.keys(fields).map((k) => [k, holder.card])) : {}, notes: [] };
}

/** Issuance terms commit to content_commit of version 0, so version 0 is built in two passes. */
export function buildV0(c: Cast, K: Uint8Array, fields = fields0, extra: Partial<BuildInput> = {}): BuiltVersion {
  const content = contentOf(fields, c.holder);
  const pass1 = buildVersion({ K, body: bodyFor(c, 0, ZERO_PREV), content, recipients: [], updaterSk: c.holder.sig.secretKey, deterministicSignatures: true }, '1-QmLog');
  const cc = pass1.proof.content_commit;
  return buildVersion({
    K, body: bodyFor(c, 0, ZERO_PREV, {}, cc), content, recipients: [c.issuer.kem.publicKey, c.holder.kem.publicKey],
    updaterSk: c.holder.sig.secretKey, deterministicSignatures: true, ...extra,
  }, '1-QmLog');
}
export const prevOf = (v: BuiltVersion) => hex(v.entryDigestBytes);
