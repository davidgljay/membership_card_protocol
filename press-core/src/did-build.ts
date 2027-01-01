// SPDX-License-Identifier: Apache-2.0
// Builder for did:webvh 1.1 ML-DSA-44-only logs with the PCF 4.8 document (wallet, fixtures, tests).
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base58, base64urlnopad } from '@scure/base';
import { concat, hex, utf8, b64u } from './bytes.js';
import { canonicalize, type Json } from './jcs.js';
import { NONE_RECOVERY_KEM_HASH, recoveryKemHash } from './hash.js';
import { genRecipient } from './envelope.js';
import { NONE_RECOVERY_COMMITMENT } from './multihash.js';
import { METHOD_1_1, type DidLog, type LogEntry, nextKeyHash, toMultikey } from './did.js';
import { sigKeygen, type SigKey } from './sig.js';

export interface DidKeys {
  updateKey: SigKey;            // webvh update key: signs log entries only
  card: SigKey;                 // card signing key (#sig-N)
  kemPublicKey: Uint8Array;     // X-Wing receiving key (#kem-N)
}
const mh = (b: Uint8Array) => base58.encode(concat(new Uint8Array([0x12, 0x20]), sha256(b)));
const hashJ = (o: unknown) => mh(utf8(canonicalize(o)));
const isoNoMs = (t: number) => new Date(t).toISOString().replace(/\.\d+Z$/, 'Z');

export interface RecoveryKeys { signing: SigKey; receivingPublicKey: Uint8Array }

function stateFor(did: string, host: string, keys: DidKeys, n: number, recoveryKemHashHex: string): Record<string, Json> {
  const mkKem = 'u' + b64u(keys.kemPublicKey);
  return {
    '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/multikey/v1'],
    id: did,
    verificationMethod: [
      { id: `#sig-${n}`, type: 'Multikey', controller: did, publicKeyMultibase: toMultikey(keys.card.publicKey) },
      { id: `#kem-${n}`, type: 'Multikey', controller: did, publicKeyMultibase: mkKem },
    ],
    authentication: [`#sig-${n}`], assertionMethod: [`#sig-${n}`], keyAgreement: [`#kem-${n}`],
    service: [{ id: '#card', type: 'McardCard', serviceEndpoint: `https://${host}/v1/card/{card}` }],
    recoveryReceivingKeyHash: recoveryKemHashHex,
  };
}
function signEntry(entryNoProof: Omit<LogEntry, 'proof'>, key: SigKey, created: string, det: boolean): LogEntry {
  const mk = toMultikey(key.publicKey);
  const opts = { type: 'DataIntegrityProof', cryptosuite: 'mldsa44-jcs-2024', verificationMethod: `did:key:${mk}#vm`, created, proofPurpose: 'assertionMethod' };
  const input = concat(sha256(utf8(canonicalize(opts))), sha256(utf8(canonicalize(entryNoProof as unknown as Json))));
  const sig = ml_dsa44.sign(input, key.secretKey, det ? { extraEntropy: false } : {});
  return { ...entryNoProof, proof: [{ ...opts, proofValue: 'u' + base64urlnopad.encode(sig) }] };
}
const hostOf = (did: string) => did.split(':')[3]!;

export interface CreateOpts {
  host: string; path: string[]; keys: DidKeys; nextDaily: SigKey; recovery?: RecoveryKeys; versionTime?: number; deterministic?: boolean;
  portable?: boolean;
  /** test and tooling only: extra or replacement first-entry parameters (to build refusal cases with a correct SCID) */
  paramsOverride?: Record<string, Json>;
}
export function createDidLog(o: CreateOpts): { log: DidLog; did: string; scid: string } {
  const P = '{SCID}', addr = [o.host, ...o.path].join(':');
  const rec0 = o.recovery ? nextKeyHash(toMultikey(o.recovery.signing.publicKey)) : NONE_RECOVERY_COMMITMENT;
  const kemHash = o.recovery ? hex(recoveryKemHash(o.recovery.receivingPublicKey)) : NONE_RECOVERY_KEM_HASH;
  const t = isoNoMs(o.versionTime ?? Date.now());
  const params: Record<string, Json> = {
    method: METHOD_1_1, scid: P, updateKeys: [toMultikey(o.keys.updateKey.publicKey)], portable: o.portable ?? true,
    nextKeyHashes: [rec0, nextKeyHash(toMultikey(o.nextDaily.publicKey))], watchers: [], witness: {}, deactivated: false,
    ...(o.paramsOverride ?? {}),
  };
  const state = (did: string) => stateFor(did, o.host, o.keys, 1, kemHash);
  const tmpl = { versionId: P, versionTime: t, parameters: params, state: state(`did:webvh:${P}:${addr}`) };
  const scid = hashJ(tmpl);
  const subst = (x: unknown) => JSON.parse(JSON.stringify(x).split(P).join(scid)) as Record<string, Json>;
  let entry = { versionId: scid, versionTime: t, parameters: subst(params), state: subst(state(`did:webvh:${P}:${addr}`)) };
  entry = { ...entry, versionId: `1-${hashJ(entry)}` };
  return { log: [signEntry(entry, o.keys.updateKey, t, o.deterministic ?? false)], did: String(entry.state.id), scid };
}

export interface UpdateOpts {
  /** key that signs the log entry: the committed update key, or the recovery signing key */
  signKey: SigKey;
  /** the update key declared by this entry (equals signKey for the committed key) */
  newKeys: DidKeys;
  nextDaily: SigKey;
  /** keep the previous position-0 commitment unless given (recovery entries must give a new one) */
  newRecovery?: RecoveryKeys; recoveryKemHashHex?: string; recoveryHashOverride?: string;
  move?: { host: string; path: string[] };
  versionTime?: number; deterministic?: boolean;
}
export function updateDidLog(log: DidLog, o: UpdateOpts): { log: DidLog; did: string } {
  const prev = log[log.length - 1]!, scid = String(log[0]!.parameters.scid);
  const prevDid = String(prev.state.id), parts = prevDid.split(':');
  const host = o.move?.host ?? parts[3]!, path = o.move?.path ?? parts.slice(4);
  const did = `did:webvh:${scid}:${[host, ...path].join(':')}`;
  const prevRec = (prev.parameters.nextKeyHashes as string[] | undefined) ?? [];
  const prevNext = (() => { for (let i = log.length - 1; i >= 0; i--) { const n = log[i]!.parameters.nextKeyHashes as string[] | undefined; if (n) return n; } return prevRec; })();
  const rec0 = o.recoveryHashOverride ?? (o.newRecovery ? nextKeyHash(toMultikey(o.newRecovery.signing.publicKey)) : prevNext[0]!);
  const kemHash = o.recoveryKemHashHex ?? (o.newRecovery ? hex(recoveryKemHash(o.newRecovery.receivingPublicKey)) : String(prev.state.recoveryReceivingKeyHash));
  const n = log.length + 1;
  const prevTime = Date.parse(prev.versionTime);
  const t = isoNoMs(Math.max(o.versionTime ?? Date.now(), prevTime + 1000));
  const state = stateFor(did, host, o.newKeys, n, kemHash);
  const aka = o.move ? [...new Set([...((prev.state.alsoKnownAs as string[] | undefined) ?? []), prevDid])] : (prev.state.alsoKnownAs as string[] | undefined);
  if (aka) state.alsoKnownAs = aka;
  const params = { updateKeys: [toMultikey(o.newKeys.updateKey.publicKey)], nextKeyHashes: [rec0, nextKeyHash(toMultikey(o.nextDaily.publicKey))] };
  let e = { versionId: prev.versionId, versionTime: t, parameters: params as Record<string, Json>, state };
  e = { ...e, versionId: `${n}-${hashJ(e)}` };
  return { log: [...log, signEntry(e, o.signKey, t, o.deterministic ?? false)], did };
}
export const newDidKeys = (): DidKeys => ({ updateKey: sigKeygen(), card: sigKeygen(), kemPublicKey: genRecipient().publicKey });
export { hostOf };

/** Test and tooling helper: append an entry with arbitrary parameters and state, signed by `signKey` (to build refusal cases). */
export function appendRawEntry(log: DidLog, o: { parameters: Record<string, Json>; state?: Record<string, Json>; signKey: SigKey; versionTime?: number; deterministic?: boolean }): DidLog {
  const prev = log[log.length - 1]!;
  const n = log.length + 1;
  const t = isoNoMs(o.versionTime ?? Math.max(Date.now(), Date.parse(prev.versionTime) + 1000));
  let e = { versionId: prev.versionId, versionTime: t, parameters: o.parameters, state: o.state ?? prev.state };
  e = { ...e, versionId: `${n}-${hashJ(e)}` };
  return [...log, signEntry(e, o.signKey, t, o.deterministic ?? false)];
}
export { stateFor, toMultikey, nextKeyHash };
