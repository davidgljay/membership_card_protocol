/**
 * Consent model (wallet_sdk.md §7b.3; notary_lifecycle.md step 25). Built **only** from the policy (at its
 * current head) and the job's signed fields. `requester_text` is carried in its own field and never merged
 * into any other.
 *
 * The SDK returns structured facts and codes; the wallet app writes every sentence the holder sees. Nothing
 * here is display copy: each {@link NotaryDisclosure} is a code plus the values the app needs to word it.
 */
import type { AllowlistedProgram, FieldDefinition, NotarySection } from "@membership-card-protocol/verifier/notary";
import type { NotaryJob } from "./types.js";
import { contributorPolicySet } from "@membership-card-protocol/verifier/notary";

/** What anyone who sees a derived card learns from it (propagation §8). */
export type DerivedCardRevealedItem = "source_policy" | "field_names_and_values" | "issuing_notary" | "expiry_date";

/**
 * One fact the holder must be told before consenting. A discriminated union on `code`; the wallet app words
 * each one. `sourcePolicy` is the job's `source_policy` parameter, or `null` when the job has none.
 */
export type NotaryDisclosure =
  /** The contributor predicate cannot be checked against a policy snapshot, so the operator learns that this card took part. */
  | { code: "participation_visible_to_operator" }
  /** L4: one operator runs enough of the job's notaries to close it alone; the count can include contributors that operator invents; the holder's own input stays private either way. */
  | { code: "single_operator_quorum" }
  /** `expiry_only`: the card lasts until the end of its period; if the source card is revoked, it is not renewed. */
  | { code: "derived_card_expiry_only"; sourcePolicy: string | null }
  /**
   * 6.5a: who can end the card. `fraudOnly: false`: the source issuer can end it by ending the source card.
   * `fraudOnly: true` (a `sealed_link` template that propagates 9xx codes only): it cannot end it by ending the
   * source card (leaving, being let go), only by revoking that card for fraud or compromise. Either way the
   * issuer can see that the job exists, but not who took part.
   */
  | { code: "who_can_end"; sourcePolicy: string | null; fraudOnly: boolean }
  /** `sealed_link`: the notary keeps a sealed link to the source card so it can revoke this card; held only in the enclave, lost if every replica fails; in small communities revocation timing may hint at the link. */
  | { code: "sealed_link"; sourcePolicy: string | null }
  /** Cards are issued in batches every `interval` (ISO 8601 duration), only once at least `minAnonymitySet` people share the same values; the holder's may take longer. */
  | { code: "batched_issuance"; interval: string; minAnonymitySet: number }
  /**
   * Anyone who sees the card learns the items in `reveals` (the source policy, the requested field names and values,
   * the issuing notary, the expiry date). `projectedFields` is the job's `projected_fields` (empty for a bare membership claim).
   */
  | { code: "derived_card_reveals"; sourcePolicy: string | null; projectedFields: string[]; reveals: DerivedCardRevealedItem[] };

export type NotaryDisclosureCode = NotaryDisclosure["code"];

export interface NotaryConsent {
  collects: FieldDefinition[];
  program: { allowlisted: true; name: string; version: string; auditReport: string } | { allowlisted: false };
  recipients: { public: boolean; jobRequester: boolean; cards: string[] };
  privacy: { kMin: number; transforms: Record<string, Record<string, unknown>> };
  notaries: { notaryCard: string; operatorCard: string; platform: string }[];
  closesAt?: string;
  endsAt?: string;
  /** Facts the contributor is told before consenting, as codes with parameters (the wallet app words them). Built from policy fields only. */
  disclosures: NotaryDisclosure[];
  /** L4: one operator's replicas reach the quorum (a disclosed bootstrap allowance). */
  singleOperatorQuorum: boolean;
  /** 6.0a: the policies whose cards can contribute (the closed set, parameters resolved); `null` if the policy's predicate is open, which an enclave refuses. */
  contributorPolicies: string[] | null;
  /** The requester's own words, as data: the app shows them only inside a box labelled as the requester's. */
  requesterText?: string;
}

const TRANSFORM_KEYS = ["clamp", "round_to", "buckets", "suppress_cell_below_k"] as const;

function hasSnapshotablePolicy(pred: unknown): boolean {
  if (typeof pred !== "object" || pred === null) return false;
  const p = pred as Record<string, unknown>;
  if ("issued_under_template" in p) return true;
  return Object.values(p).some((v) => (Array.isArray(v) ? v.some(hasSnapshotablePolicy) : hasSnapshotablePolicy(v)));
}

export function buildConsent(o: {
  job: NotaryJob;
  notary: NotarySection;
  allowlisted: AllowlistedProgram | undefined;
  notaries: { notaryCard: string }[];
  operatorCards: Record<string, string>;
  platform: string;
  singleOperatorQuorum: boolean;
}): NotaryConsent {
  const { job, notary } = o;
  const transforms: Record<string, Record<string, unknown>> = {};
  for (const f of notary.output_schema) {
    const t: Record<string, unknown> = {};
    for (const k of TRANSFORM_KEYS) if (f[k] !== undefined) t[k] = f[k];
    if (Object.keys(t).length > 0) transforms[f["name"] as string] = t;
  }
  const disclosures: NotaryDisclosure[] = [];
  if (!hasSnapshotablePolicy(notary.contributor_predicate)) disclosures.push({ code: "participation_visible_to_operator" });
  if (o.singleOperatorQuorum) disclosures.push({ code: "single_operator_quorum" });
  if (notary.output_action === "card" && notary.derived_card && notary.revocation_propagation) {
    const d = notary.derived_card, r = notary.revocation_propagation;
    const sp = (job.parameters ?? {})["source_policy"];
    const sourcePolicy = sp === undefined || sp === null ? null : String(sp);
    if (r.mode === "expiry_only") disclosures.push({ code: "derived_card_expiry_only", sourcePolicy });
    // 6.5a (propagation §8): who can end the card, and what the source issuer can see. A template that propagates 9xx only
    // (the "member as of date" kind) can be ended by the issuer only for fraud or compromise.
    const codes = r.propagated_codes;
    const fraudOnly = r.mode === "sealed_link" && Array.isArray(codes) && codes.length > 0 && codes.every((c) => /^9/.test(String(c)));
    disclosures.push({ code: "who_can_end", sourcePolicy, fraudOnly });
    if (r.mode === "sealed_link") disclosures.push({ code: "sealed_link", sourcePolicy });
    disclosures.push({ code: "batched_issuance", interval: d.issuance_batch_interval ?? "PT6H", minAnonymitySet: d.min_anonymity_set ?? 10 });
    const pf = (job.parameters ?? {})["projected_fields"];
    const projectedFields = Array.isArray(pf) ? pf.map(String) : [];
    disclosures.push({ code: "derived_card_reveals", sourcePolicy, projectedFields, reveals: ["source_policy", "field_names_and_values", "issuing_notary", "expiry_date"] });
  }
  const rec = notary.output_recipients ?? { cards: [], job_requester: false, public: false };
  return {
    collects: notary.input_schema,
    program: o.allowlisted
      ? { allowlisted: true, name: o.allowlisted.name, version: o.allowlisted.version, auditReport: o.allowlisted.audit_report_cid }
      : { allowlisted: false },
    recipients: { public: rec.public, jobRequester: rec.job_requester, cards: rec.cards },
    privacy: { kMin: notary.privacy.k_min, transforms },
    notaries: o.notaries.map((n) => ({ notaryCard: n.notaryCard, operatorCard: o.operatorCards[n.notaryCard] ?? "", platform: o.platform })),
    ...(job.closes_at ? { closesAt: job.closes_at } : {}),
    ...(job.ends_at ? { endsAt: job.ends_at } : {}),
    disclosures,
    singleOperatorQuorum: o.singleOperatorQuorum,
    contributorPolicies: contributorPolicySet(notary.contributor_predicate, (job.parameters ?? {}) as Record<string, unknown>),
    ...(job.requester_text !== undefined ? { requesterText: job.requester_text } : {}),
  };
}
