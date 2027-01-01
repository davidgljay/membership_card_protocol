// SPDX-License-Identifier: Apache-2.0
// Matrix row 43 (design 2.3): a link holder verifies an open offer from the package, the secret `k` of the link and the bundle alone.
// "Alone" means no other secret: the public registry head and the issuer's DID log are read, nothing is asked of the issuer or the press that only they hold.
import {
  FormatError, b64u, cardIdHex as cardIdOf, policyFromContent, checkOfferCore, checkOfferTimes, decodeEnvelope, detailsHash, offerId, offerObj, offerPackageHash, openOfferPackage, unb64u, verifyOfferCore,
  type OfferBundle, type OfferCore, type OfferDetails,
} from '../../press-core/src/index.js';
import type { CardVerifier } from './card.js';
import { checkAttestation, checkCertificate } from './trust.js';
import { CardKeyResolver, CardOpener } from './ports.js';
import type { CardResult } from './types.js';

export interface OfferPackageWire { header: string; ciphertext: string; envelopes: { tag: string; sealed: string }[] }
export type OfferVerdict =
  | { ok: true; core: OfferCore; details: OfferDetails; bundle: OfferBundle; issuer: CardResult; obj: string; id: string }
  | { ok: false; code: string; issuer?: CardResult };

/**
 * Open the package with `k`, then check, in this order: the package opens (key commitment, AEAD); the core is well formed and not expired; its id is
 * the one the link named; the details match `details_hash`; the bundle names the issuer first and the policy; the issuer card verifies to the root with
 * only the key the bundle gives; the core is signed by the issuer's key named by `key_ref` in its DID log; and the offer's registry head is open,
 * certified and carries this package (a revoked or replaced offer is not shown as open).
 */
export async function verifyOfferPackage(vf: CardVerifier, input: { k: Uint8Array; pkg: OfferPackageWire; obj: string; offerId?: string; version?: number }): Promise<OfferVerdict> {
  const fail = (code: string, issuer?: CardResult): OfferVerdict => ({ ok: false, code, ...(issuer ? { issuer } : {}) });
  const version = input.version ?? 0, net = vf.cfg.net;
  let opened: { core: OfferCore; details: OfferDetails; bundle: OfferBundle };
  try {
    opened = openOfferPackage(input.k, net, input.obj, version, { headerBytes: unb64u(input.pkg.header), ciphertext: unb64u(input.pkg.ciphertext), envelopes: input.pkg.envelopes.map(decodeEnvelope) });
  } catch (e) { return fail(e instanceof FormatError ? e.code : 'OFFER_UNREADABLE'); }
  const { core, details, bundle } = opened;
  try { checkOfferCore(core); } catch { return fail('OFFER_MALFORMED'); }
  if (core.net !== net) return fail('OFFER_NET');
  const id = offerId(core);
  if (offerObj(id) !== input.obj || (input.offerId !== undefined && input.offerId !== id)) return fail('OFFER_ID_MISMATCH');
  if (detailsHash(details) !== core.details_hash) return fail('OFFER_DETAILS_MISMATCH');
  try { checkOfferTimes(core, vf.cfg.now()); } catch { return fail('OFFER_EXPIRED'); }
  const first = bundle.issuer_chain[0];
  if (!first || first.scid !== core.issuer.scid) return fail('BUNDLE_ISSUER_MISSING');
  if (!bundle.policy_chain.some((a) => a.scid === core.policy.scid && a.version === core.policy.version)) return fail('BUNDLE_POLICY_MISSING');
  const issuerCard = (await import('../../press-core/src/index.js')).cardIdHex(core.issuer.scid);
  const issuer = await vf.verifyCard(issuerCard, { key: unb64u(first.key) });
  if (issuer.result !== 'valid') return fail('ISSUER_' + issuer.result.toUpperCase(), issuer);
  const pk = await new CardKeyResolver(vf.cfg, vf.deps).signingKey(issuerCard, core.issuer.key_ref, { scid: core.issuer.scid });
  if (!pk || !verifyOfferCore(core, pk)) return fail('OFFER_SIGNATURE_INVALID', issuer);
  let head;
  try { head = await vf.deps.registry.subHead(input.obj); } catch { return fail('OFFER_HEAD_UNAVAILABLE', issuer); }
  if (!head || head.entry.kind !== ('offer' as string)) return fail('OFFER_NOT_REGISTERED', issuer);
  if (checkCertificate(head.certificate, vf.cfg, head.entry) || checkAttestation(head.attestation, head.entry, vf.cfg, vf.cfg.maxHeadAgeMs ?? 60_000)) return fail('OFFER_HEAD_INVALID', issuer);
  const e = head.entry as unknown as { state: string; blob: string };
  if (e.state !== 'open') return fail('OFFER_REVOKED', issuer);
  const pkgHash = Buffer.from(offerPackageHash(unb64u(input.pkg.header), unb64u(input.pkg.ciphertext))).toString('hex');
  if (e.blob !== pkgHash) return fail('OFFER_PACKAGE_STALE', issuer);
  return { ok: true, core, details, bundle, issuer, obj: input.obj, id };
}

export interface ClaimRecipients { sealTo: { card: string; kem_public_key: string }[]; issuerRecoveryReceivingKey: string | null }
const kemOf = (state: unknown): string | null => {
  const vm = (state as { verificationMethod?: { id: string; publicKeyMultibase: string }[] }).verificationMethod?.find((v) => v.id.startsWith('#kem-'));
  return vm && vm.publicKeyMultibase.startsWith('u') ? vm.publicKeyMultibase.slice(1) : null;
};

/**
 * Who a card claimed from this offer is sealed to (PCF 4.3; design 2.7 step 10), read with the keys the offer's bundle gives, as a claimant who holds only
 * the link can: the issuer, each `key_recipients` entry and each auditor of the policy (each with the receiving key of its DID log), and the issuer's
 * recovery receiving key from its proof part. The press recomputes the same list and refuses a header that lacks one of them.
 * `verdict` is a good `verifyOfferPackage` answer. Failures: POLICY_UNREADABLE, POLICY_DOCUMENT_INVALID, ISSUER_UNREADABLE, RECIPIENT_UNKNOWN.
 */
export async function openOfferClaimRecipients(vf: CardVerifier, verdict: Extract<OfferVerdict, { ok: true }>): Promise<({ ok: true } & ClaimRecipients) | { ok: false; code: string }> {
  const fail = (code: string) => ({ ok: false as const, code });
  const { core, bundle } = verdict;
  const issuerCard = cardIdOf(core.issuer.scid), first = bundle.issuer_chain[0];
  const policyRef = bundle.policy_chain.find((a) => a.scid === core.policy.scid && a.version === core.policy.version);
  if (!first || !policyRef) return fail('BUNDLE_INCOMPLETE');
  const opened = await new CardOpener(vf.cfg).open({ card: cardIdOf(policyRef.scid), key: unb64u(policyRef.key), deps: vf.deps });
  if ('code' in opened) return fail('POLICY_UNREADABLE');
  let doc;
  try { doc = policyFromContent({ fields: opened.fields }); } catch { return fail('POLICY_DOCUMENT_INVALID'); }
  const sink: { main?: { proof: { recovery_receiving_key: string | null } } } = {};
  try { await vf.verifyCard(issuerCard, { key: unb64u(first.key), sink: sink as never }); } catch { return fail('ISSUER_UNREADABLE'); }
  if (!sink.main) return fail('ISSUER_UNREADABLE');
  const parties = new Map<string, string>([[issuerCard, core.issuer.scid]]);
  for (const r of [...doc.key_recipients, ...(doc.auditors ?? [])]) parties.set(r.card, r.scid);
  const sealTo: ClaimRecipients['sealTo'] = [];
  for (const [card, scid] of [...parties].sort(([a], [b]) => (a < b ? -1 : 1))) {
    const l = await vf.didLogOf(card, scid);
    const last = 'log' in l ? l.log[l.log.length - 1] : undefined;
    const kem = last ? kemOf(last.state) : null;
    if (!kem) return fail('RECIPIENT_UNKNOWN');
    sealTo.push({ card, kem_public_key: kem });
  }
  return { ok: true, sealTo, issuerRecoveryReceivingKey: sink.main.proof.recovery_receiving_key ?? null };
}
