// SPDX-License-Identifier: Apache-2.0
// What a verifier checks on a certificate with the governance chain only (PR 5.7, tests 115, 116, 246).
import {
  FormatError, b64u, entryDigest, hex, quorum, recordHash, unb64u, verifyObject, certTimeAcceptable, inValidity, verifyRecertifiedList,
  type ActionClass, type Checkpoint, type GovRecord, type RecertifiedList,
} from '../../press-core/src/index.js';
import { verifyInclusion } from './merkle.js';
import { CTX_APPROVAL, CTX_COMMIT, leafHashOf } from './verify.js';
import type { Certificate } from './types.js';

export interface CertOpts {
  /** every record of the chain by version (already verified as a chain) */
  records: Map<number, GovRecord>;
  /** what the opened content is: trust-reducing and recovery rotations still count after expiry */
  action: ActionClass;
  /** the time the NEXT record took effect, per version: a certificate counts under an older record only up to then */
  nextEffectiveAt?: Map<number, number>;
  /** inclusion proofs for certificates made by a retired press: leaf index in final_checkpoint */
  inclusion?: { leaf_index: number; path: string[] };
  /** committee-signed lists of the swap (recertified certificates) */
  recertifiedLists?: RecertifiedList[];
}
/** The certificate time is the (f+1)-th smallest clock among the commits (PR 10). */
export const certificateTime = (clocks: string[], f: number): string => [...clocks].sort()[Math.min(f, clocks.length - 1)]!;

/** Throws FormatError(code). Needs the certificate and the governance chain only. */
export function verifyCertificateChain(cert: Certificate, o: CertOpts): void {
  const rec = o.records.get(cert.gov_version);
  if (!rec) throw new FormatError('CERT_GOV_UNKNOWN');
  if (cert.entry_digest !== hex(entryDigest(cert.entry))) throw new FormatError('CERT_DIGEST');
  if ('class' in (cert as unknown as object) || cert.approvals.some((a) => 'class' in (a as unknown as object))) throw new FormatError('CERT_HAS_READER_CLASS');
  const q = quorum(rec.presses.length, rec.f);
  const listed = new Map(rec.presses.map((p) => [p.press_id, p.public_key]));
  const retired = new Map(rec.retired_presses.map((p) => [p.press_id, p]));
  const clock = cert.commits.map((c) => c.clock);
  if (cert.time !== certificateTime(clock, rec.f) && !cert.recertified) throw new FormatError('CERT_TIME');
  let good = 0; const seen = new Set<string>();
  for (const c of cert.commits) {
    if (seen.has(c.press)) continue;
    const pk = listed.get(c.press) ?? retired.get(c.press)?.key;
    if (!pk) continue;
    const m = { net: cert.net, gov_version: cert.gov_version, obj: cert.obj, version: cert.version, entry_digest: cert.entry_digest, round: cert.round, clock: c.clock };
    if (!verifyObject(CTX_COMMIT, m, unb64u(c.sig), unb64u(pk))) continue;
    if (!listed.has(c.press)) {   // a retired key counts only with an inclusion proof in its final checkpoint
      const fc = (retired.get(c.press)!.final_checkpoint) as Checkpoint;
      const leaf = leafHashOf(cert);
      if (!o.inclusion || !verifyInclusion(leaf, o.inclusion.leaf_index, fc.tree_size, o.inclusion.path, fc.root)) continue;
    }
    seen.add(c.press); good++;
  }
  if (good < q) throw new FormatError('CERT_TOO_FEW_COMMITS');
  for (const a of cert.approvals) {
    const pk = listed.get(a.press) ?? retired.get(a.press)?.key;
    if (!pk || !verifyObject(CTX_APPROVAL, { net: cert.net, gov_version: cert.gov_version, entry_digest: cert.entry_digest }, unb64u(a.sig), unb64u(pk))) throw new FormatError('CERT_APPROVAL_SIGNATURE');
  }
  if (cert.recertified) {
    if (!cert.original_leaf) throw new FormatError('CERT_RECERTIFIED_NO_ORIGINAL_LEAF');
    if (!rec.swap) throw new FormatError('CERT_RECERTIFIED_NOT_A_SWAP');
    if (!(o.recertifiedLists ?? []).some((l) => verifyRecertifiedList(l, rec) && l.swap_version === rec.version && l.entries.includes(cert.entry_digest))) throw new FormatError('CERT_NOT_ON_RECERTIFIED_LIST');
    // the time is checked against the record in force at the ORIGINAL time, not the swap record it names (PR 5.7)
    const t = Date.parse(cert.time);
    const inForce = [...o.records.values()].filter((r) => r.version < rec.version && inValidity(r, t)).sort((a, b) => b.version - a.version)[0];
    if (!inForce && !certTimeAcceptable(rec, t, o.action)) throw new FormatError('CERT_TIME_OUTSIDE_RECORD');
    return;
  }
  if (cert.original_leaf !== null) throw new FormatError('CERT_ORIGINAL_LEAF_UNEXPECTED');
  if (!certTimeAcceptable(rec, Date.parse(cert.time), o.action, o.nextEffectiveAt?.get(cert.gov_version))) throw new FormatError('CERT_TIME_OUTSIDE_RECORD');
}
export { b64u, recordHash };

/** PR 6.2, 1.3: with fewer than two presses (n = 1) the reader set is the submitting press alone; the two-pass vote runs whenever n >= 2. */
export const readerSetSize = (n: number, f: number): number => (n < 2 || f === 0 && n < 2 ? 1 : f === 0 ? 1 : 2);
export const twoPassVote = (n: number): boolean => n >= 2;
