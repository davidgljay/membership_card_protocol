// SPDX-License-Identifier: Apache-2.0
// What a verifier (or a test) checks on what a press returns: certificate, head attestation, pending answer, served DID log.
import { CTX, H, L, canonBytes, didLogHash, entryDigest, hex, unb64u, unhex, verifyObject, type DidLog, verifyDidLog } from '../../press-core/src/index.js';
import type { Certificate, HeadAttestation, PendingAnswer } from './types.js';

export const CTX_COMMIT = 'mcp/vote/v1/commit';
export const CTX_APPROVAL = 'mcp/vote/v1/reader_approval';
const strip = <T extends object>(o: T, ...ks: string[]) => { const c = { ...o } as Record<string, unknown>; for (const k of ks) delete c[k]; return c; };

export const leafHashOf = (cert: Certificate): string => hex(H(L.leaf, canonBytes(strip(cert, 'log'))));

/** Alpha certificate: one commit and one approval by the press certificate key (PR 5.7, 1.3). Throws a code on failure. */
export function verifyCertificate(cert: Certificate, pressPublicKey: Uint8Array, pressId: string, q = 1): void {
  const bad = (c: string): never => { throw new Error(c); };
  if (cert.entry_digest !== hex(entryDigest(cert.entry))) bad('CERT_DIGEST');
  if (cert.commits.length < q) bad('CERT_TOO_FEW_COMMITS');
  for (const c of cert.commits) {
    if (c.press !== pressId) bad('CERT_UNKNOWN_PRESS');
    const m = { net: cert.net, gov_version: cert.gov_version, obj: cert.obj, version: cert.version, entry_digest: cert.entry_digest, round: cert.round, clock: c.clock };
    if (!verifyObject(CTX_COMMIT, m, unb64u(c.sig), pressPublicKey)) bad('CERT_COMMIT_SIGNATURE');
  }
  for (const a of cert.approvals) {
    if (!verifyObject(CTX_APPROVAL, { net: cert.net, gov_version: cert.gov_version, entry_digest: cert.entry_digest }, unb64u(a.sig), pressPublicKey)) bad('CERT_APPROVAL_SIGNATURE');
  }
  for (const r of cert.log) {
    if (!verifyObject(CTX.receipt, { net: cert.net, press: r.press, tree_size: r.tree_size, leaf_index: r.leaf_index, root: r.root }, unb64u(r.sig), pressPublicKey)) bad('CERT_RECEIPT_SIGNATURE');
  }
}
export function verifyAttestation(a: HeadAttestation, attestPublicKey: Uint8Array): boolean {
  const { signature, ...rest } = a;
  return verifyObject(CTX.head, rest, unb64u(signature), attestPublicKey);
}
export function verifyPending(a: PendingAnswer, attestPublicKey: Uint8Array): boolean {
  const { signature, ...rest } = a;
  return verifyObject(CTX.pending, rest, unb64u(signature), attestPublicKey);
}

/**
 * Test 16: the registry entry's `did_log` is H(versionId, blob). A served log is accepted only if some entry of it recomputes
 * that value (entries a thief appended later are ignored; a shortened log has no matching entry) and the log verifies up to there.
 */
export function checkServedDidLog(entry: { obj: string; blob: string; did_log: string }, served: DidLog, now?: number): { ok: true; versionId: string } | { ok: false; code: string } {
  const blob = unhex(entry.blob, 32);
  const match = served.find((e) => hex(didLogHash(e.versionId, blob)) === entry.did_log);
  if (!match) return { ok: false, code: 'DID_LOG_SHORTENED_OR_WRONG' };
  const r = verifyDidLog(served, { certifiedVersionId: match.versionId, expectedCard: entry.obj, now });
  return r.ok ? { ok: true, versionId: match.versionId } : { ok: false, code: 'DID_LOG_INVALID' };
}
