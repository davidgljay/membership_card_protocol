// SPDX-License-Identifier: Apache-2.0
// How a verifier checks a sub-card statement: V0 to V10 and V3b of design-subcards-open-offers.md 1.9, with the codes of card_validation.md Stage 2.
// Every failing check is a hard rejection (`scope_clean: false`); no check falls back to an older primary version. Codes only.
import {
  FormatError, cardIdHex, checkAppForDocument, checkAttestationLevel, checkLimitations, checkSubcardScope, docHash, hex, resolveApp, schema, subCardDocumentSchema, subObj,
  unb64u, verifyDocumentSignatures, type AppList, type SubCardDocument,
} from '../../press-core/src/index.js';
import type { CardVerifier } from './card.js';
import type { Presentation, SubcardResult, Check } from './types.js';
import type { Result } from '../../press-core/src/index.js';
import type { SealedKey } from './presentation.js';
import { verifyPresentationSignature } from './presentation.js';
import { checkAttestation, checkCertificate, keyAt } from './trust.js';
import { iso } from './card.js';
import { safeRegexTest, type MatchBudget } from '../../press-core/src/index.js';
import { CARD_MATCH_BUDGET } from './policy.js';
/** S3 (code review 4): all sub-card patterns of one statement draw on one budget (the card budget of policy.ts) */
const safeMatch = (re: string, v: string, budget: MatchBudget): boolean => { try { return safeRegexTest(re, v, undefined, budget); } catch { return false; } };

export interface SubcardInput {
  presentation: Presentation; statement: Record<string, unknown>; document: SubCardDocument; sealed: SealedKey[];
  /** the relying party's own record of when it received the statement (M3): the only way to accept a backdated statement */
  receivedAt?: number;
  /** head attestation age limit (login 5 minutes, messages 1 hour, compromise-sensitive 0; default the verifier's) */
  maxAgeMs?: number;
}

export async function verifySubcard(vf: CardVerifier, inp: SubcardInput): Promise<SubcardResult> {
  const cfg = vf.cfg, now = cfg.now(), d = inp.document, p = inp.presentation, st = inp.statement;
  const checks: Check[] = []; const notes: string[] = [];
  const so = subObj(d.holder.scid, unb64u(d.sub.pubkey ?? ''));
  const base = { as_of: iso(now), holder: d.holder.scid, sub_obj: so, checks, notes };
  const fail = (id: string, code: string, result: Result = 'invalid', extra: Partial<SubcardResult> = {}): SubcardResult => {
    checks.push({ id, ok: false, code });
    return { ...base, result, reason: code, valid: false, scope_clean: false, ...extra };
  };
  const pass = (id: string) => { checks.push({ id, ok: true }); };
  const maxAge = inp.maxAgeMs ?? cfg.maxHeadAgeMs ?? 60_000;
  const holderCard = cardIdHex(d.holder.scid);

  // V0: verifier binding. The statement travels in a presentation that names this verifier, a nonce, and hashes the sealed key.
  const v0 = vf.checkV0(p, inp, p.holder) ?? (p.sub_obj === so ? null : 'PRESENTATION_INVALID');
  if (v0) return fail('V0', v0);
  if (!vf.nonces.consume(p.nonce)) return fail('V0', 'NONCE_UNKNOWN');
  pass('V0');
  // document shape (a document the verifier cannot read is malformed, not a signature failure)
  try { schema.validate(subCardDocumentSchema, d); checkLimitations(d); } catch { return fail('V4', 'SUBCARD_DOC_MALFORMED'); }

  // V1: capability and limits
  const type = String(st.type ?? st.message ?? '');
  if (!d.capabilities.includes(type)) return fail('V1', 'CAPABILITY_NOT_GRANTED');
  const budget: MatchBudget = { left: CARD_MATCH_BUDGET };
  for (const l of d.limitations) {
    if (!l.applies_to.includes(type) && !l.applies_to.includes('*')) continue;
    for (const r of l.field_requirements) {
      const v = st[r.field];
      if (typeof v !== 'string' || v.length > 4096) return fail('V1', 'LIMITATION_VIOLATED');
      if (!safeMatch(r.regex, v, budget)) return fail('V1', budget.left < 0 ? 'LIMITATION_BUDGET_EXCEEDED' : 'LIMITATION_VIOLATED');
    }
  }
  pass('V1');
  // V2: expiry and freshness (the relying party's own receipt replaces the statement time, M3)
  if (d.valid_until !== undefined && Date.parse(d.valid_until) <= now) return fail('V2', 'SUBCARD_EXPIRED');
  const at = Date.parse(String(st.timestamp ?? p.issued_at));
  if (inp.receivedAt === undefined && (Number.isNaN(at) || Math.abs(now - at) > (cfg.freshnessWindowMs ?? 300_000))) return fail('V2', 'STATEMENT_STALE');
  pass('V2');
  // V3: the presentation signature (it carries the statement hash) verifies under the sub-card key
  if (!verifyPresentationSignature(p, unb64u(d.sub.pubkey))) return fail('V3', 'SIGNATURE_INVALID');
  pass('V3');
  // V3b: every statement signs the holder identifier or sub_obj
  if (!(st.holder === d.holder.scid || st.sub_obj === so)) return fail('V3b', 'STATEMENT_HOLDER_MISMATCH');
  pass('V3b');
  // V4: the three document signatures, each under the key its key_ref names in that card's DID log (historic keys accepted)
  const hl = await vf.didLogOf(holderCard, d.holder.scid), al = await vf.didLogOf(cardIdHex(d.app.scid), d.app.scid);
  if ('code' in hl || 'code' in al) return fail('V4', 'KEY_REF_UNKNOWN');
  const hk = keyAt(hl.log, d.holder.key_ref), ak = keyAt(al.log, d.app.key_ref);
  if (!hk || !ak) return fail('V4', 'KEY_REF_UNKNOWN');
  const sg = verifyDocumentSignatures(d, { sub: unb64u(d.sub.pubkey), app: ak, holder: hk });
  if (sg) return fail('V4', sg);
  pass('V4');
  // V5: membership. A live head lookup (no staple is accepted in alpha): kind, document hash, state, and a head attestation within max_age
  const head = await vf.deps.registry.subHead(so);
  if (!head) return fail('V5', 'SUBCARD_NOT_REGISTERED');
  if (head.entry.kind !== 'subcard' || head.entry.obj !== so) return fail('V5', 'SUBCARD_NOT_REGISTERED');
  if (checkCertificate(head.certificate, cfg, head.entry)) return fail('V5', 'CERT_INVALID');
  const ca = checkAttestation(head.attestation, head.entry, cfg, maxAge);
  if (ca) return fail('V5', ca === 'CERT_STALE' ? 'CERT_STALE' : 'CERT_INVALID');
  if (head.entry.doc !== docHash(d)) return fail('V5', 'SUBCARD_DOC_MISMATCH');
  let deregisteredAt: string | undefined;
  if (head.entry.state !== 'active') {
    deregisteredAt = head.certificate.time;
    // a backdated statement is accepted only on the relying party's own record that it arrived before the event
    // round 9 (K2, W122): a deregistration dated in the future (a press clock that was ahead) cannot be corrected and gives no receipt a way in: refused at once
    if (inp.receivedAt !== undefined && Date.parse(deregisteredAt) <= now && inp.receivedAt < Date.parse(deregisteredAt)) notes.push('ACCEPTED_ON_OWN_RECEIPT');
    else return fail('V5', 'SUBCARD_DEREGISTERED', 'invalid', { deregistered_at: deregisteredAt });
  }
  pass('V5');
  // V6: open the primary with the sealed key (PCF 2.3 steps 2 to 6): not revoked; if it does not open, stop
  if (p.holder !== holderCard) return fail('V6', 'SUBCARD_HOLDER_MISMATCH');
  const { extraKeys, primary } = vf.openKeys(inp.sealed, holderCard);
  const sink: NonNullable<Parameters<CardVerifier['verifyCard']>[1]>['sink'] = {};
  const cr = await vf.verifyCard(holderCard, { ...(primary ? { key: primary } : {}), extraKeys, sink, maxHeadAgeMs: maxAge });
  const withPrimary = { primary: cr, ...(sink.main ? { primary_version: sink.main.version } : {}) };
  if (cr.result === 'unreadable') return fail('V6', 'CARD_UNREADABLE', 'unreadable', withPrimary);
  if (cr.result === 'revoked') {
    const revAt = cr.revoked ? Date.parse(cr.revoked.at) : now;
    // round 9 (K2, W122): a revocation dated in the future is not accepted on the own receipt (the date may come from a press clock that was ahead)
    if (inp.receivedAt !== undefined && revAt <= now && inp.receivedAt < revAt) notes.push('ACCEPTED_ON_OWN_RECEIPT');
    else return fail('V6', 'CARD_REVOKED', 'revoked', withPrimary);
  }
  if (!sink.main) return fail('V6', 'CARD_UNREADABLE', cr.result, withPrimary);
  if (sink.main.proof.scid !== d.holder.scid) return fail('V6', 'SUBCARD_HOLDER_MISMATCH', 'invalid', withPrimary);
  pass('V6');
  // V7: the epoch (a bump invalidates all earlier sub-cards and their past signatures)
  if (d.holder.epoch !== sink.main.proof.subcard_epoch) return fail('V7', 'SUBCARD_EPOCH_STALE', 'invalid', withPrimary);
  pass('V7');
  // V8: the primary's chain reaches a recognised root and complies with its policy; any result but valid is passed on with its reason
  if (cr.result !== 'valid' && !(cr.result === 'revoked' && notes.includes('ACCEPTED_ON_OWN_RECEIPT'))) {
    if (cr.result === 'issuance_policy_unavailable') return fail('V9', 'POLICY_FETCH_FAILED', cr.result, withPrimary);
    return fail('V8', cr.reason ?? 'CHAIN_NOT_TRUSTED', cr.result, withPrimary);
  }
  pass('V8');
  // V9: capabilities within the policy of the version the primary was issued under
  if (sink.policy === null) return fail('V9', 'POLICY_FETCH_FAILED', 'invalid', withPrimary);
  const pol = sink.policy;
  if (pol) {
    try {
      checkSubcardScope(d, { ...(pol.subcard_capabilities ? { subcard_capabilities: pol.subcard_capabilities } : {}), ...(pol.subcard_max_validity_days !== undefined ? { subcard_max_validity_days: pol.subcard_max_validity_days } : {}) }, now);
    } catch (e) { return fail('V9', e instanceof FormatError ? e.code : 'SUBCARD_SCOPE_EXCEEDED', 'invalid', withPrimary); }
  }
  pass('V9');
  // V10: the app card is in the governance keyring (checked on every verification, not only by the press at registration)
  const list = await vf.deps.registry.appList();
  const listErr = list ? checkAppList(list, vf) : 'NO_LIST';
  if (listErr) return fail('V10', 'APP_CARD_CHAIN_NOT_TRUSTED', 'invalid', withPrimary);
  const entry = resolveApp(list!, d.app.scid);
  try { checkAppForDocument(d, entry); } catch (e) { return fail('V10', e instanceof FormatError ? e.code : 'APP_CARD_CHAIN_NOT_TRUSTED', 'invalid', withPrimary); }
  const ar = await vf.verifyCard(cardIdHex(d.app.scid), { key: unb64u(entry!.key), maxHeadAgeMs: maxAge });
  if (ar.result !== 'valid') return fail('V10', 'APP_CARD_CHAIN_NOT_TRUSTED', 'invalid', withPrimary);
  try { checkAttestationLevel(d, { accept_t1: pol?.accept_t1 }, cfg.attestVerify ?? (() => false)); } catch { return fail('V10', 'ATTESTATION_LEVEL_INSUFFICIENT', 'invalid', withPrimary); }
  pass('V10');
  return { ...base, result: 'valid', valid: true, scope_clean: true, ...(deregisteredAt ? { deregistered_at: deregisteredAt } : {}), ...withPrimary };
}

/** The app list of the governance record: right net, not expired, at or above the minimum version, committee-signed (the check is injected). Returns a code or null. */
function checkAppList(l: AppList, vf: CardVerifier): string | null {
  const cfg = vf.cfg;
  if (l.net !== cfg.net) return 'LIST_NET';
  if (Date.parse(l.expires_at) <= cfg.now()) return 'LIST_EXPIRED';
  if (cfg.minAppListVersion !== undefined && l.list_version < cfg.minAppListVersion) return 'LIST_BELOW_MIN_VERSION';
  // M7: without a signature check the list is not trusted (fail closed); `configFromGovernance` supplies one from the active record
  if (!cfg.appListVerifier || !cfg.appListVerifier(l)) return 'LIST_SIGNATURE';
  return null;
}
void hex;
