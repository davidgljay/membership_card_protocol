// SPDX-License-Identifier: Apache-2.0
// did:webvh 1.1 (ML-DSA-44 only) log verification and the PCF 3.2 rules. Our own verifier, written
// from the spike's own.mjs; the pinned library (@interop/did-method-webvh 5.24.0) is a dev-time cross-check
// only, never imported here (runtime-neutral core).
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base58, base64urlnopad } from '@scure/base';
import { FormatError, b64u, concat, ctEq, hex, unb64u, utf8 } from './bytes.js';
import { canonicalize, type Json } from './jcs.js';
import { NONE_RECOVERY_KEM_HASH, cardIdHex } from './hash.js';
import { NONE_RECOVERY_COMMITMENT, webvhHash } from './multihash.js';
import { didDocumentSchema } from './objects.js';
import { validate } from './schema.js';

export const METHOD_1_1 = 'did:webvh:1.1';
const MLDSA44_CODEC = new Uint8Array([0x90, 0x24]); // varint(0x1210)

export const toMultikey = (pk: Uint8Array): string => 'u' + base64urlnopad.encode(concat(MLDSA44_CODEC, pk));
export function fromMultikey(mk: string): Uint8Array {
  if (typeof mk !== 'string' || mk[0] !== 'u') throw new FormatError('BAD_MULTIKEY');
  let b: Uint8Array; try { b = base64urlnopad.decode(mk.slice(1)); } catch { throw new FormatError('BAD_MULTIKEY'); }
  if (b[0] !== 0x90 || b[1] !== 0x24 || b.length !== 2 + 1312) throw new FormatError('NOT_MLDSA44', 'multikey codec 0x1210 and 1312-byte key required');
  return b.slice(2);
}
/** did:webvh next-key hash: multihash text of SHA-256 over the multibase-encoded public key text. */
export const nextKeyHash = (mk: string): string => webvhHash(utf8(mk));
const mh = (bytes: Uint8Array): string => base58.encode(concat(new Uint8Array([0x12, 0x20]), sha256(bytes)));
const hashJ = (o: unknown): string => mh(utf8(canonicalize(o)));

export interface LogEntry {
  versionId: string; versionTime: string;
  parameters: Record<string, Json>; state: Record<string, Json>; proof?: Json;
}
export type DidLog = LogEntry[];

export interface EntryInfo { index: number; versionId: string; updateKey: string; nextHashes: string[]; signedByRecovery: boolean; state: Record<string, Json> }
export interface LogResult { ok: boolean; errors: string[]; scid?: string; did?: string; versionId?: string; entries: EntryInfo[] }

export interface VerifyOptions {
  /** the press clock in ms; versionTime may not be more than 5 minutes later */
  now?: number;
  /** the latest version named by the latest certified registry entry; later entries are ignored, a shorter log fails (test 16) */
  certifiedVersionId?: string;
  /** the card id the identifier must hash to */
  expectedCard?: string;
  /** enable PCF rules (3.2 parameters, document, recovery carry-forward). Default true. */
  pcfRules?: boolean;
}

const MAX_SKEW_MS = 5 * 60 * 1000;

/** Verify the log's cryptographic mechanics (SCID, hash chain, pre-rotation, ML-DSA proofs) and, by default, the PCF 3.2 rules. */
export function verifyDidLog(logIn: DidLog, opts: VerifyOptions = {}): LogResult {
  const errors: string[] = []; const fail = (m: string) => { errors.push(m); };
  const entries: EntryInfo[] = [];
  let log = logIn;
  if (!Array.isArray(log) || log.length === 0) return { ok: false, errors: ['EMPTY_LOG'], entries };
  if (opts.certifiedVersionId) {
    const i = log.findIndex((e) => e.versionId === opts.certifiedVersionId);
    if (i < 0) {
      const have = log[log.length - 1]!.versionId, want = opts.certifiedVersionId;
      return { ok: false, errors: [parseInt(have, 10) < parseInt(want, 10) ? `STALE_OR_TRUNCATED: log ends at ${have}, registry says ${want}` : `LOG_FORK: ${have} is not ${want}`], entries };
    }
    log = log.slice(0, i + 1); // entries a thief appended after the certified one are ignored
  }
  let prevVersionId = '', updateKeys: string[] = [], nextHashes: string[] = [], scid = '', portable = false, method = '';
  let prevRecoveryHash: string | null = null, prevKemHash: string | null = null;
  let recoveryUsedNone2Real = false;
  for (let i = 0; i < log.length; i++) {
    const e = log[i]!;
    const { proof, ...noProof } = e as LogEntry & { proof?: Json };
    const p = e.parameters ?? {};
    if (parseInt(e.versionId, 10) !== i + 1) fail(`entry ${i + 1}: version number`);
    const claimed = (e.versionId ?? '').split('-')[1];
    if (i === 0) {
      scid = String(p.scid ?? ''); method = String(p.method ?? ''); portable = p.portable === true;
      if (!scid) fail('entry 1: no scid');
      const tmpl = JSON.parse(JSON.stringify({ ...noProof, versionId: scid }).split(scid).join('{SCID}')) as unknown;
      if (hashJ(tmpl) !== scid) fail('entry 1: SCID does not match hash of first entry');
      if (hashJ({ ...noProof, versionId: scid }) !== claimed) fail('entry 1: entryHash mismatch');
    } else if (hashJ({ ...noProof, versionId: prevVersionId }) !== claimed) fail(`entry ${i + 1}: entryHash/chain mismatch`);

    // pre-rotation: a new updateKey must be committed by the previous entry
    const declared = (p.updateKeys as string[] | undefined);
    const newUK = declared ?? updateKeys;
    const prerot = nextHashes.length > 0;
    if (i > 0 && prerot && declared) for (const k of declared) if (!nextHashes.includes(nextKeyHash(k))) fail(`entry ${i + 1}: updateKey not committed in previous nextKeyHashes`);
    const authorised = prerot || i === 0 ? newUK : updateKeys;

    // proof (ML-DSA-44 only: mldsa44-jcs-2024)
    const pr = [proof].flat()[0] as Record<string, Json> | undefined;
    let signerMk = '';
    if (!pr || pr.cryptosuite !== 'mldsa44-jcs-2024' || pr.proofPurpose !== 'assertionMethod' || typeof pr.verificationMethod !== 'string' || typeof pr.proofValue !== 'string') fail(`entry ${i + 1}: bad proof shape`);
    else {
      signerMk = pr.verificationMethod.replace(/^did:key:/, '').split('#')[0]!;
      if (!authorised.includes(signerMk)) fail(`entry ${i + 1}: proof key not in authorised updateKeys`);
      const { proofValue, ...opt } = pr;
      const input = concat(sha256(utf8(canonicalize(opt))), sha256(utf8(canonicalize(noProof))));
      let ok = false;
      try { ok = ml_dsa44.verify(base64urlnopad.decode((proofValue as string).slice(1)), input, fromMultikey(signerMk)); } catch (x) { fail(`entry ${i + 1}: ${(x as Error).message}`); }
      if (!ok) fail(`entry ${i + 1}: ML-DSA-44 signature invalid`);
    }
    const signedByRecovery = i > 0 && nextHashes.length > 0 && signerMk !== '' && nextKeyHash(signerMk) === nextHashes[0] && (declared?.[0] === signerMk);

    if (opts.pcfRules !== false) {
      // 3.2: parameters
      if (i === 0) {
        if (method !== METHOD_1_1) fail(`entry 1: method must be ${METHOD_1_1}`);
        if (!portable) fail('entry 1: portable must be true');
        if (p.deactivated === true) fail('entry 1: deactivated');
        const w = p.witness as { witnesses?: Json[]; threshold?: number } | undefined;
        if (w && ((w.witnesses?.length ?? 0) > 0 || (w.threshold ?? 0) > 0)) fail('entry 1: witness');
        for (const k of Object.keys(p)) if (!['method', 'scid', 'updateKeys', 'portable', 'nextKeyHashes', 'watchers', 'witness', 'deactivated'].includes(k)) fail(`entry 1: unknown parameter ${k}`);
      } else {
        for (const k of Object.keys(p)) {
          if (!['updateKeys', 'nextKeyHashes'].includes(k)) fail(`entry ${i + 1}: only updateKeys and nextKeyHashes may change (${k})`);
        }
      }
      if (!Array.isArray(declared) || declared.length !== 1) fail(`entry ${i + 1}: updateKeys must be present and hold exactly one key`);
      // time
      if (i > 0 && Date.parse(e.versionTime) < Date.parse(log[i - 1]!.versionTime)) fail(`entry ${i + 1}: versionTime earlier than previous`);
      if (opts.now !== undefined && Date.parse(e.versionTime) > opts.now + MAX_SKEW_MS) fail(`entry ${i + 1}: versionTime in the future`);
      // recovery commitment carried forward (H1)
      const nh = p.nextKeyHashes as string[] | undefined;
      const curNext = nh ?? nextHashes;
      const rec0 = curNext[0] ?? null;
      const kem = e.state?.recoveryReceivingKeyHash as string | undefined;
      if (i === 0) {
        if (rec0 === null) fail('entry 1: no recovery commitment at position 0 (use the none value)');
      } else if (!signedByRecovery) {
        if (rec0 !== prevRecoveryHash) {
          const noneToReal = prevRecoveryHash === NONE_RECOVERY_COMMITMENT && rec0 !== NONE_RECOVERY_COMMITMENT && prevKemHash === NONE_RECOVERY_KEM_HASH && kem !== undefined && kem !== NONE_RECOVERY_KEM_HASH;
          if (noneToReal && !recoveryUsedNone2Real) recoveryUsedNone2Real = true;
          else if (prevRecoveryHash === NONE_RECOVERY_COMMITMENT && rec0 !== NONE_RECOVERY_COMMITMENT) fail(`entry ${i + 1}: "none" replaced without the paired recovery receiving key hash, or twice`);
          else if (rec0 === NONE_RECOVERY_COMMITMENT) fail(`entry ${i + 1}: recovery commitment put back to "none"`);
          else fail(`entry ${i + 1}: recovery commitment dropped or changed without the recovery key`);
        } else if (kem !== prevKemHash && kem !== undefined) {
          const pair = prevKemHash === NONE_RECOVERY_KEM_HASH && kem !== NONE_RECOVERY_KEM_HASH;
          if (!pair) fail(`entry ${i + 1}: recoveryReceivingKeyHash changed without the recovery key`);
          else fail(`entry ${i + 1}: "none" values must be replaced together`);
        }
      } else {
        // an entry signed by the recovery key must commit a new, different hash
        if (rec0 === prevRecoveryHash) fail(`entry ${i + 1}: recovery entry must commit a new recovery hash`);
        if (prevRecoveryHash !== NONE_RECOVERY_COMMITMENT && rec0 === NONE_RECOVERY_COMMITMENT) fail(`entry ${i + 1}: recovery commitment put back to "none"`);
      }
      // document shape (4.8)
      try {
        validate(didDocumentSchema, e.state);
        const vms = (e.state.verificationMethod as { id: string; publicKeyMultibase: string }[]);
        const sigs = vms.filter((v) => v.id.startsWith('#sig-')), kems = vms.filter((v) => v.id.startsWith('#kem-'));
        if (sigs.length !== 1 || kems.length !== 1 || vms.length !== 2) fail(`entry ${i + 1}: document needs exactly one #sig- and one #kem- key`);
        if (declared && sigs[0] && declared[0] === sigs[0].publicKeyMultibase) fail(`entry ${i + 1}: webvh update key must differ from the card signing key`);
      } catch (x) { fail(`entry ${i + 1}: document: ${(x as Error).message}`); }
      prevRecoveryHash = rec0; prevKemHash = kem ?? prevKemHash;
    }
    if (i > 0 && e.state?.id !== log[i - 1]!.state?.id) {
      if (!portable) fail(`entry ${i + 1}: DID changed but not portable`);
      if (String(e.state?.id).split(':')[2] !== scid) fail('SCID changed');
      if (!((e.state?.alsoKnownAs as string[] | undefined) ?? []).includes(String(log[i - 1]!.state?.id))) fail(`entry ${i + 1}: old DID missing from alsoKnownAs`);
    }
    if (declared) updateKeys = declared;
    if (p.nextKeyHashes) nextHashes = p.nextKeyHashes as string[];
    prevVersionId = e.versionId;
    entries.push({ index: i, versionId: e.versionId, updateKey: updateKeys[0] ?? '', nextHashes: [...nextHashes], signedByRecovery, state: e.state });
  }
  if (opts.expectedCard !== undefined && cardIdHex(scid) !== opts.expectedCard) fail('IDENTIFIER_DOES_NOT_HASH_TO_CARD_ID');
  const last = log[log.length - 1]!;
  return { ok: errors.length === 0, errors, scid, did: String(last.state?.id), versionId: last.versionId, entries };
}

/** The log must extend the certified one: same entries up to the certified version (PCF 3.2, press_registry 6.3). */
export function logExtends(certified: DidLog, candidate: DidLog): boolean {
  if (candidate.length < certified.length) return false;
  return certified.every((e, i) => canonicalize(e as unknown as Json) === canonicalize(candidate[i] as unknown as Json));
}

// ---- recovery key (PCF 3.2, 3.5, 4.0) -----------------------------------------------------------------
/**
 * "A signature by the recovery key" is accepted only when the hash form of the given recovery public key equals
 * position 0 of the LATEST certified entry. Using it for a request that is not a log entry does not use up the
 * commitment (the function reads the log; it never changes it): test 182.
 */
export function recoveryKeyMatches(recoveryPublicKey: Uint8Array, latest: EntryInfo): boolean {
  return latest.nextHashes[0] === nextKeyHash(toMultikey(recoveryPublicKey));
}
export const isNoneRecovery = (latest: EntryInfo) => latest.nextHashes[0] === NONE_RECOVERY_COMMITMENT;

/** Cards used as issuer, policy or root need both recovery values to be non-null (RECOVERY_KEY_MISSING, R4-M5). */
export function checkRecoveryPresent(latest: EntryInfo, proofRecoveryCommitment: string | null, proofRecoveryReceivingKey: string | null): void {
  if (isNoneRecovery(latest) || proofRecoveryCommitment === null || proofRecoveryCommitment === NONE_RECOVERY_COMMITMENT) throw new FormatError('RECOVERY_KEY_MISSING');
  if (proofRecoveryReceivingKey === null || latest.state.recoveryReceivingKeyHash === NONE_RECOVERY_KEM_HASH) throw new FormatError('RECOVERY_KEY_MISSING');
}
export { b64u, ctEq, hex, unb64u };
