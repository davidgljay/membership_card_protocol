// SPDX-License-Identifier: Apache-2.0
// What a verifier checks on what a press returns: certificate, head attestation, pending answer, DID log, key dating (PCF 2.3 steps 3-5, press_registry 5.7, 7).
// Signature checks use the press-core primitives and contexts; nothing here implements a primitive.
import {
  CTX, H, L, canonBytes, didLogHash, entryDigest, fromMultikey, hex, unb64u, unhex, verifyDidLog, verifyObject,
  type DidLog, type EntryInfo, type LogResult,
} from '../../press-core/src/index.js';
import type { Certificate, EntryRecord, HeadAttestation, PendingAnswer } from './interfaces.js';
import type { GovernanceState, PressTrust, VerifierConfig } from './types.js';

export const CTX_COMMIT = 'mcp/vote/v1/commit';
export const CTX_APPROVAL = 'mcp/vote/v1/reader_approval';
const strip = <T extends object>(o: T, ...ks: string[]) => { const c = { ...o } as Record<string, unknown>; for (const k of ks) delete c[k]; return c; };
export const leafHashOf = (cert: Certificate): string => hex(H(L.leaf, canonBytes(strip(cert, 'log'))));
export const govState = (c: VerifierConfig): GovernanceState => (typeof c.governance === 'function' ? c.governance() : (c.governance ?? {}));

/** Certificate checks of Stage 5: digest, `q` valid commits from listed presses, governance window of `gov_version`, re-certification list. Returns a code or null. */
export function checkCertificate(cert: Certificate, cfg: VerifierConfig, expectEntry?: unknown): string | null {
  const g = govState(cfg);
  const rule = g.rules?.[cert.gov_version];
  if (g.rules && !rule) return 'CERT_GOV_VERSION';
  // the record a certificate names says which presses count and how many commits it needs (a record added later changes neither)
  const listed = new Map<string, PressTrust>(cfg.presses.filter((p) => !rule || rule.presses.includes(p.id)).map((p) => [p.id, p]));
  const known = new Map<string, PressTrust>(cfg.presses.map((p) => [p.id, p]));
  if (cert.net !== cfg.net) return 'CERT_NET';
  if (cert.entry_digest !== hex(entryDigest(cert.entry))) return 'CERT_DIGEST';
  if (expectEntry !== undefined && hex(entryDigest(expectEntry)) !== cert.entry_digest) return 'CERT_ENTRY_MISMATCH';
  let good = 0;
  const seen = new Set<string>();
  for (const c of cert.commits) {
    const p = listed.get(c.press);
    if (!p || seen.has(c.press)) continue;     // an unlisted press does not count; a press counts once
    const m = { net: cert.net, gov_version: cert.gov_version, obj: cert.obj, version: cert.version, entry_digest: cert.entry_digest, round: cert.round, clock: c.clock };
    let ok = false; try { ok = verifyObject(CTX_COMMIT, m, unb64u(c.sig), p.cert); } catch { ok = false; }
    if (ok) { good++; seen.add(c.press); }
  }
  if (good < (rule?.q ?? cfg.q ?? 1)) return 'CERT_TOO_FEW_COMMITS';
  for (const a of cert.approvals) {
    const p = listed.get(a.press); if (!p) continue;
    let ok = false; try { ok = verifyObject(CTX_APPROVAL, { net: cert.net, gov_version: cert.gov_version, entry_digest: cert.entry_digest }, unb64u(a.sig), p.cert); } catch { ok = false; }
    if (!ok) return 'CERT_APPROVAL_SIGNATURE';
  }
  for (const r of cert.log) {
    const p = known.get(r.press); if (!p) return 'CERT_RECEIPT_PRESS';
    let ok = false; try { ok = verifyObject(CTX.receipt, { net: cert.net, press: r.press, tree_size: r.tree_size, leaf_index: r.leaf_index, root: r.root }, unb64u(r.sig), p.cert); } catch { ok = false; }
    if (!ok) return 'CERT_RECEIPT_SIGNATURE';
  }
  const w = g.windows?.[cert.gov_version];
  if (g.windows) {
    if (!w) return 'CERT_GOV_VERSION';
    const t = Date.parse(cert.time);
    if (t < w.from || (w.until !== null && t > w.until)) return 'CERT_OUTSIDE_GOV_WINDOW';
  }
  if (cert.recertified && !g.recertified?.has(cert.entry_digest)) return 'CERT_RECERTIFIED_NOT_LISTED';
  return null;
}
/** Press ids that committed (for the non-compliance report). */
export const committers = (cert: Certificate): string[] => cert.commits.map((c) => c.press);

export function checkAttestation(a: HeadAttestation, entry: unknown, cfg: VerifierConfig, maxAgeMs: number): string | null {
  const p = cfg.presses.find((x) => x.id === a.press);
  if (!p) return 'ATTESTATION_PRESS';
  const { signature, ...rest } = a;
  let ok = false; try { ok = verifyObject(CTX.head, rest, unb64u(signature), p.attest); } catch { ok = false; }
  if (!ok) return 'ATTESTATION_SIGNATURE';
  if (a.net !== cfg.net || a.entry_digest !== hex(entryDigest(entry))) return 'ATTESTATION_ENTRY_MISMATCH';
  if (Math.abs(cfg.now() - Date.parse(a.as_of)) > maxAgeMs) return 'CERT_STALE';
  return null;
}
export function checkPending(a: PendingAnswer, card: string, cfg: VerifierConfig, maxAgeMs: number): string | null {
  const p = cfg.presses.find((x) => x.id === a.press);
  if (!p) return 'PENDING_PRESS';
  const { signature, ...rest } = a;
  let ok = false; try { ok = verifyObject(CTX.pending, rest, unb64u(signature), p.attest); } catch { ok = false; }
  if (!ok || a.card !== card || a.net !== cfg.net) return 'PENDING_SIGNATURE';
  if (Math.abs(cfg.now() - Date.parse(a.as_of)) > maxAgeMs) return 'CERT_STALE';
  return null;
}

// ---- DID logs ---------------------------------------------------------------------------------------------------------------
type Vm = { id: string; publicKeyMultibase: string };
const sigKeyOfState = (s: EntryInfo['state'] | Record<string, unknown>): Uint8Array =>
  fromMultikey(((s as { verificationMethod: Vm[] }).verificationMethod).find((v) => v.id.startsWith('#sig-'))!.publicKeyMultibase);

export interface CardLog { log: DidLog; result: LogResult; certifiedVersionId: string }
/**
 * The served DID log is accepted only if some entry recomputes the registry entry's `did_log` value (a shortened log has none, a thief's later
 * entries are ignored) and it verifies up to there (test 16, 206), with the identifier hashing to the card id (PCF 2.3 step 3).
 */
export function checkDidLog(entry: { obj: string; blob: string; did_log: string }, served: DidLog | null, cfg: VerifierConfig): { ok: true; value: CardLog } | { ok: false; code: string } {
  if (!served || served.length === 0) return { ok: false, code: 'DID_LOG_MISSING' };
  const blob = unhex(entry.blob, 32);
  const match = served.find((e) => hex(didLogHash(e.versionId, blob)) === entry.did_log);
  if (!match) return { ok: false, code: 'DID_LOG_SHORTENED_OR_WRONG' };
  const r = verifyDidLog(served, { certifiedVersionId: match.versionId, expectedCard: entry.obj, now: cfg.now() });
  if (!r.ok) return { ok: false, code: 'DID_LOG_INVALID' };
  const host = didHostCheck(r, cfg);
  if (host) return { ok: false, code: host };
  // C1: entries after the certified one were never certified; they are dropped here, so no later reader can take a key from them
  const certified = served.slice(0, served.findIndex((e) => e.versionId === match.versionId) + 1);
  return { ok: true, value: { log: certified, result: r, certifiedVersionId: match.versionId } };
}
const DEFAULT_SEGMENT = /^(?:c|[a-z]?[0-9a-f]{1,64})$/;
/** Allowed hosts (governance record) and no name in the path (PCF 3.3). Judged on the latest certified entry, after any move. */
function didHostCheck(r: LogResult, cfg: VerifierConfig): string | null {
  const last = r.entries[r.entries.length - 1]; const id = String((last?.state as { id?: string } | undefined)?.id ?? r.did ?? '');
  const parts = id.split(':');   // did : webvh : scid : host[%3Aport] : path...
  if (parts.length < 4) return 'DID_HOST_INVALID';
  const host = decodeURIComponent(parts[3]!), path = parts.slice(4);
  if (cfg.didHosts && !cfg.didHosts.includes(host)) return 'DID_HOST_NOT_LISTED';
  const seg = cfg.didPathSegment ?? DEFAULT_SEGMENT;
  if (path.some((p) => !seg.test(p))) return 'DID_PATH_HAS_NAME';
  return null;
}
export const keyAt = (log: DidLog, keyRef: string): Uint8Array | null => {
  const e = log.find((x) => x.versionId === keyRef); if (!e) return null;
  try { return sigKeyOfState(e.state); } catch { return null; }
};
export const currentKey = (log: DidLog): Uint8Array => sigKeyOfState(log[log.length - 1]!.state);
export const currentKeyRef = (log: DidLog): string => log[log.length - 1]!.versionId;

/**
 * R4-M13: the issuer's key is dated from the issuer's registry entries, never from the DID log's own times. The key of log version `i` began at the
 * certificate time of the first entry whose `did_log` value matches it; it was valid at `t` if it began on or before `t` and the next log version began after `t`.
 */
export function keyValidAt(log: DidLog, keyRef: string, entries: EntryRecord[], t: number): boolean {
  const began = (versionId: string): number | null => {
    for (const e of entries) if (e.entry.did_log === hex(didLogHash(versionId, unhex(e.entry.blob, 32)))) return Date.parse(e.certificate.time);
    return null;
  };
  const i = log.findIndex((x) => x.versionId === keyRef);
  if (i < 0) return false;
  const b = began(keyRef);
  if (b === null || b > t) return false;
  for (let j = i + 1; j < log.length; j++) { const nb = began(log[j]!.versionId); if (nb !== null) return nb > t; }
  return true;
}
export { hex, unb64u, unhex };
