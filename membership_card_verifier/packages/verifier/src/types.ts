import type { AttestationVerifier } from "./notary/types.js";
import type { HolderDetailsResult } from "./holderDetails.js";

// ─── Provider Interfaces ────────────────────────────────────────────────────

export interface RpcProvider {
  getCardEntry(address: string): Promise<CardEntry | null>;
  isPolicyAuthorizer(address: string): Promise<boolean>;
  getPressAuthorization(
    policyAddress: string,
    pressAddress: string
  ): Promise<PressAuthEntry | null>;
  getSubCardEntry(subCardAddress: string): Promise<SubCardEntry | null>;
  /**
   * Replays the on-chain event log for a card address and returns the ground-truth,
   * oldest-first sequence of every IPFS object CID this card has ever pointed to,
   * each paired with the authoritative on-chain timestamp it became the head.
   *
   * The registry contract has no on-chain-enumerable per-entry log — `CardEntries`
   * stores only the current `log_head_cid` (`registry_contract.md §3.1`). This
   * method reconstructs the ground-truth CID sequence by filtering that card
   * address's `CardRegistered` (genesis, `initial_log_cid`) and `CardHeadUpdated`
   * (each subsequent entry, `new_log_cid`) events and ordering by block
   * (`registry_contract.md §7`). It returns CIDs and timestamps only — never
   * decrypted card content, which lives on IPFS and is fetched via `IpfsProvider`.
   */
  getCardEventLog(cardAddress: string): Promise<CardChainEvent[]>;
  getEasAnnotations(
    cardAddress: string,
    annotatorAddresses: string[]
  ): Promise<EasAttestation[]>;
  /**
   * card_verifier.md §4.1 — DomainRegistrations[domain] (dns_resolution.md §4.1).
   * Optional on the interface so existing providers keep compiling; required
   * by the card-login entry points, which throw MISSING_RPC_METHOD without it.
   */
  getDomainRegistration?(domain: string): Promise<DomainRegistration | null>;
  /**
   * Optional (added 2026-12-11, wallet plan 1.5). How many times an open offer
   * has been claimed: the registry's `getOpenOfferCount(offer_id)`, where
   * `offer_id = keccak256(canonicalize(signed offer))` (`open_offer_creation.md`
   * step 6). The wallet reads it to show slots left before a claim.
   */
  getOpenOfferUseCount?(offerId: string): Promise<number>;
  /**
   * card_verifier.md §4.1 (added 2026-11-12). The active GovernanceKeyset of a body
   * (registry_contract.md §5, GetGovernanceKeyset). Used only by the notary checks, to verify governance
   * list approvals with algorithm L. Optional so existing providers keep compiling; the notary checks
   * return NOTARY_CONFIG_MISSING without it.
   */
  getGovernanceKeyset?(bodyId: "PressRegistryBody"): Promise<GovernanceKeysetRead>;
  /**
   * card_verifier.md §4.1 (added 2026-11-12). EAS anchors under the notary job-log schema for one scope: a
   * job_hash (job log) or a notary card address (identity log), in chain order. `timestamp` is the block
   * timestamp in milliseconds. Used by algorithm N step 11 and algorithm E.
   */
  getNotaryLogAnchors?(scopeId: string): Promise<{ seq: number; record_cid: string; timestamp: number }[]>;
}

/** A governance body's keyset as read from the registry (registry_contract.md §3.6). */
export interface GovernanceKeysetRead {
  /** scheme 0: 64-byte x‖y secp256r1 keys; scheme 1: ML-DSA-44 keys. */
  keys: Uint8Array[];
  quorum: number;
  version: number;
  key_scheme: 0 | 1;
}

export interface DomainRegistration {
  admin_card_address: string;
  fraud_risk: 0 | 1 | 2;
  /** Unix seconds; 0 if not suspended. */
  suspension_expires_at: number;
}

export interface IpfsProvider {
  fetch(cid: string): Promise<Uint8Array>;
}

// ─── On-Chain Registry Types ─────────────────────────────────────────────────

export interface CardEntry {
  log_head_cid: string;
  policy_address: string;
  last_press_address: string;
  forward_to: string | null;
  exists: boolean;
}

export interface PressAuthEntry {
  press_public_key: string;
  mldsa44_key_hash: string;
  active: boolean;
  authorized_at: string;
  revoked_at: string | null;
}

export interface SubCardEntry {
  primary_card_address: string;
  registration_log_head: string;
  sub_card_doc_cid: string;
  active: boolean;
  registered_at: string;
  deregistered_at: string | null;
}

/**
 * One entry in the on-chain event-replay sequence for a card (see
 * `RpcProvider.getCardEventLog`). `cid` is the IPFS object that became the head
 * as of `timestamp` — the genesis `CardDocument` CID for the first entry, or a
 * post-genesis `LogEntry` CID for every subsequent entry. Does not carry
 * `update_code`/`entry_type` — those live only in the IPFS content itself, not
 * on chain; see `stages/stage4.ts` for how content and event-replay are combined.
 */
export interface CardChainEvent {
  cid: string;
  timestamp: string; // ISO 8601 — on-chain block timestamp
  /** bytes32 hex of the press that wrote this object (D24, card_verifier.md §4.1). */
  press_address?: string;
}

export interface EasAttestation {
  uid: string;
  attester: string;
  cid: string;
  update_code: number;
  effective_date: string;
}

// ─── IPFS Document Types ──────────────────────────────────────────────────────

export interface CardDocument {
  policy_id: string;
  issuer_card: string;
  press_card: string;
  press_signature: string;
  protocol_version: string;
  recipient_pubkey: string;
  issued_at: string;
  ancestry_pubkeys: string[];
  active_subcards?: string[];
  past_keys?: PastKey[];
  issuer_signature: string;
  holder_signature: string;
  [key: string]: unknown;
}

export interface PastKey {
  pubkey: string;
  valid_from: string;
  rotated_at: string;
}

export interface SubCardDocument {
  holder_primary_card: string;
  holder_primary_card_pubkey: string;
  app_card: string;
  app_card_pubkey: string;
  capabilities: string[];
  limitations?: SubCardLimitation[];
  recipient_pubkey: string;
  issued_at: string;
  valid_until?: string;
  attestation_level: "T1" | "T2" | "S1";
  attestation_proof?: string;
  app_signature: string;
  holder_signature: string;
}

export interface SubCardLimitation {
  applies_to?: string[];
  field_requirements?: FieldRequirement[];
}

export interface FieldRequirement {
  field: string;
  regex: string;
}

// ─── Configuration ────────────────────────────────────────────────────────────

/** What Stage 5 step 3a hands the injected notary check (card_verifier.md §5, §7.5). */
export interface NotaryStage5Context {
  cardDoc: Record<string, unknown>;
  cardAddress: string;
  rpc: RpcProvider;
  ipfs: IpfsProvider;
  nowMs: number;
  /** Stages 3–5 on a list card by address and pinned key (`CardVerifier.verifyCard`). */
  listCardTrusted(address: string, pubkey: Uint8Array): Promise<boolean>;
}
export type NotaryStage5Result =
  | { ok: true; warnings: string[]; derived: Record<string, string | undefined> }
  | { ok: false; code: string; detail: string };
export type NotaryStage5Hook = (ctx: NotaryStage5Context) => Promise<NotaryStage5Result | null>;

export interface VerifierConfig {
  rpc: RpcProvider;
  ipfs: IpfsProvider;
  /**
   * The on-chain address (bytes32 hex) of the governance authority's
   * app-certification policy root. Used by Stage 2 to independently re-walk
   * a sub-card's app_card ancestry_pubkeys chain at runtime. Optional —
   * required only for verifier instances that expect to verify signatures
   * from sub-cards. If a sub-card signature is encountered on a verifier
   * instance where this is not configured, Stage 2 hard-rejects with
   * APP_CERTIFICATION_ROOT_NOT_CONFIGURED rather than skipping the check.
   */
  appCertificationRoot?: string | undefined;
  /**
   * On-chain address of the login service branch node under the
   * app-certification root (card_verifier.md §5). Stage 2 step 16f uses it to
   * recognize login service cards and enforce the login service scope rule.
   * Required whenever a sub-card signature is verified with
   * appCertificationRoot set; missing → LOGIN_SERVICE_CERTIFICATION_ROOT_NOT_CONFIGURED.
   */
  loginServiceCertificationRoot?: string | undefined;
  trustedRoots?: string[];
  /**
   * Stage 2 step 14 (card_verifier.md §5): the sub-card attestation levels this verifier accepts.
   * Default ["T2"]. Verifiers that accept wallet-signed messages list ["T1", "T2"]: wallet device
   * sub-cards are T1 (D17). "S1" (server cards) is not configurable: step 16f decides it.
   */
  acceptedAttestationLevels?: ("T1" | "T2")[];
  /**
   * This verifier's own card address (bytes32 hex), for Stage 7's recipient-set check
   * (addressed_to_verifier). Omitted: addressed_to_verifier is false unless a per-call
   * verifierCardAddress is given.
   */
  verifierCardAddress?: string;
  revocationFreshnessWindowSeconds?: number;
  rejectStaleRevocation?: boolean;
  maxChainDepth?: number;
  registryEndpoint?: string;
  fetchAnnotations?: boolean;
  additionalAnnotators?: string[];
  returnChain?: boolean;
  conditions?: PolicyMatchConditions;
  /**
   * Added 2026-11-11 (notaries, ADR-013). Needed by verifyNotarization (§6.5) and by the notary-issued-card
   * checks in Stage 5 (§7.5). Absent: those checks return NOTARY_CONFIG_MISSING. Ordinary card verification
   * is unaffected. The modules come from `@membership-card-protocol/notary-attestation`; the core entry point
   * never imports the notary code (only this type).
   */
  notary?: {
    attestation: AttestationVerifier[];
    attestationRoots: Record<string, Uint8Array>;
    /** `false` in production. */
    allowSimulator: boolean;
    /** protocol-objects.md §34; both lists are checked with algorithm L before use. */
    acceptedRuntimesCard: string;
    programAllowlistCard: string;
    /** Each list card's ML-DSA-44 public key (base64url), pinned; `keccak256(pubkey)` must equal the address (card_verifier.md §5, F4a). */
    acceptedRuntimesCardPubkey: string;
    programAllowlistCardPubkey: string;
    /** NotaryCardPolicy CID. */
    notaryCardPolicy: string;
    /**
     * Added 2026-11-21 (Phase 7, F5). The Stage 5 step 3a implementation. The core never imports notary code, so it
     * is injected: build it with `notaryStage5Hook(config)` from `@membership-card-protocol/verifier/notary`. Absent:
     * a card that looks derived gets the warning `NOTARY_CONFIG_MISSING` and no notary checks.
     */
    stage5Hook?: NotaryStage5Hook;
  };
}

// ─── Chain Data & Policy Matching ─────────────────────────────────────────────

export interface ChainLink {
  card_address: string; // keccak256(pubkey) — same as chain_card_addresses today
  public_key: string; // base64url — the raw ML-DSA-44 public key ("public id")
  card_content: Record<string, unknown>; // the decrypted CardDocument's fields
}

export interface PolicyMatchConditions {
  policy_id: string; // CID — checked via issued_under_template semantics
  field_match?: Record<string, string | { regex: string }>; // plain string = exact-match shorthand; { regex } = full regex
}

export interface PolicyMatchResult {
  matched: boolean;
  reason?: "no_policy_match" | "field_mismatch"; // present only when matched === false
}

// ─── API Input Types ──────────────────────────────────────────────────────────

export interface SignedMessageEnvelope {
  payload: {
    message: string;
    protocol_version: string;
    timestamp: string;
    [key: string]: unknown;
  };
  signatures: SignatureEntry[];
  /** Optional holder-signed attachment outside the signed payload (protocol-objects.md §36). */
  holder_details?: unknown;
}

export interface SignatureEntry {
  key_scheme?: "mldsa44" | "secp256r1_phase1";
  public_key: string;
  signature: string;
}

export interface VerifyEnvelopeOptions {
  /** Overrides config.verifierCardAddress for this call (Stage 7, card_verifier.md §7.7). */
  verifierCardAddress?: string;
}

export interface VerifyCardOptions {
  asOf?: string;
  pubkey?: string; // base64url-encoded public key for cardAddress, if the caller has it —
  // enables real chain population the same way verifyEnvelope's signature-carried
  // pubkey does. Omit to keep today's chain: [] behavior.
}

// ─── Result Types ─────────────────────────────────────────────────────────────

export interface EnvelopeVerificationResult {
  envelope_id: string;
  verified_at: string;
  protocol_version: string;
  signatures: SignatureVerificationResult[];
  policy_match: PolicyMatchResult | null;
}

export interface SignatureVerificationResult {
  signer_card: string;
  signature_valid: boolean | null;
  scope_clean: boolean | "skipped";
  chain_reaches_trusted_root: boolean | "skipped";
  chain_card_addresses: string[]; // on-chain addresses resolved during the Stage 3 chain
  // walk, ordered from the card itself up to the trusted root. Exposed 2026-07-16
  // (Phase 3, Tier 1 item 6) — previously computed internally but not surfaced here.
  app_card_chain_valid: boolean | "skipped";
  /** card_verifier.md §8 — branch of the signing sub-card's app_card (Stage 2 step 16f). Absent when the signer is not a sub-card. */
  app_card_branch?: "login_service" | "other" | "skipped";
  revocation: RevocationStatus;
  was_valid_at_signing_time: boolean | "skipped";
  is_currently_valid: boolean | "skipped";
  log_updates: LogUpdate[];
  policy_compliant: boolean | null | "skipped";
  policy_match: PolicyMatchResult | null;
  press_subsequently_revoked: boolean;
  non_compliance_reported: boolean;
  addressed_to_verifier: boolean;
  errors: VerificationError[];
  annotations: EasAnnotation[];
  /**
   * card_protocol_spec.md §7 step 9: the signer's holder details attachment, checked after
   * the signature. Self-asserted; a bad attachment is `verified: false` and never fails the
   * message. Set by `verifyEnvelope` (absent from `verifyCard` results).
   */
  holder_details?: HolderDetailsResult;
  chain?: ChainLink[];
  /** Stage 5 step 3a (card_verifier.md §7.5): present for a notary-issued (derived) card, or a card that looks derived with no notary config (warning `NOTARY_CONFIG_MISSING`). `dup_tag` is returned, not checked. */
  notary?: { warnings: string[]; derived: Record<string, string | undefined> };
}

export interface CardVerificationResult
  extends Omit<SignatureVerificationResult, "signature_valid"> {
  signature_valid: null;
  protocol_version: string;
}

export interface RevocationStatus {
  status: "not_revoked" | "revoked" | "loud_revocation" | "unknown";
  code: number | null;
  /** `"expired"` when the card lapsed at its `expires_at` (card_verifier.md §7.4 step 5a). */
  reason?: "expired";
  effective_date: string | null;
  data_freshness_seconds: number;
}

export interface LogUpdate {
  card_address: string;
  update_code: number;
  cid: string;
  effective_date: string;
}

export interface VerificationError {
  stage: 1 | 2 | 3 | 4 | 5 | 6;
  code: string;
  message: string;
}

export interface EasAnnotation {
  eas_uid: string;
  annotator_card: string;
  annotator_chain_trusted: boolean;
  is_recommended_annotator: boolean;
  update_code: number;
  cid: string;
  content: Record<string, unknown>;
  effective_date: string;
}

// ─── Non-Compliance Reporting ─────────────────────────────────────────────────

export interface NonComplianceReport {
  card_address: string;
  press_address: string;
  ipfs_card_document: string;
  ipfs_cid: string;
  failed_checks: FailedCheck[];
  verified_at: string;
}

export interface FailedCheck {
  check:
    | "FIELD_POLICY_VIOLATION"
    | "NO_PRESS_AUTHORIZATION"
    | "NOTARY_GENESIS_INVALID"
    | "NOTARY_KEY_EXPOSED"
    | "NOTARY_LINEAGE_INCOMPLETE"
    | "NOTARY_DERIVED_SHAPE"
    | "NOTARY_CONFIG_MISSING";
  field?: string;
  detail: string;
}
