// SPDX-License-Identifier: Apache-2.0
import type { DidLog, GovRecord, PolicyParties, Recipient, SigKey, UpdateHeader } from '../../press-core/src/index.js';

export type Env = { tag: string; sealed: string; /** hint: the sequence of the sealing-key set the key was sealed to (Q-sealing-seq-hint) */ seq?: number };
/** A blob on the wire: header core bytes, ciphertext, envelopes (proof blob only), all base64url. */
export interface WireBlob { header: string; ciphertext: string; envelopes?: Env[]; envelopes_deleted?: boolean }
export type Fail = { ok: false; code: string; detail?: string; press_time?: string; debug_real?: string };
export type Res<T> = ({ ok: true } & T) | Fail;

export interface RegistryEntry { kind: 'card'; net: string; obj: string; version: number; blob: string; did_log: string; prev: string }
export type SubcardEntryT = import('../../press-core/src/index.js').SubcardEntry;
export type OfferEntryT = import('../../press-core/src/index.js').OfferEntry;
export interface DeletionEntry { kind: 'deletion' | 'envelope-deletion'; net: string; obj: string; order_hash: string; prev: string }

export interface UpdateRequest {
  entry: RegistryEntry; header: UpdateHeader; header_signature: string;
  proof_blob: WireBlob; content_blob: WireBlob | null;
  did_log: DidLog;
  fetch_public_key: string;
  allow_list: { nonce: string; entries: string[] };
  /** the content key of this version sealed to the press sealing key (random form), under the proof blob's nonce */
  sealed_key: Env;
  /** the content key of the CURRENT head, when it differs from this version's (Q-prev-key) */
  prev_sealed_key?: Env;
  client?: string;
}

export interface Certificate {
  v: 1; net: string; gov_version: number; kind: 'card' | 'subcard' | 'offer' | 'deletion' | 'envelope-deletion'; obj: string; version: number;
  entry: RegistryEntry | DeletionEntry | SubcardEntryT | OfferEntryT; entry_digest: string; round: 0;
  commits: { press: string; alg: 'ML-DSA-44'; clock: string; sig: string }[];
  approvals: { press: string; alg: 'ML-DSA-44'; sig: string }[];
  time: string; recertified: boolean; original_leaf: string | null;
  log: { press: string; tree_size: number; leaf_index: number; root: string; sig: string }[];
}
export interface HeadAttestation {
  v: 1; net: string; kind: 'card' | 'subcard' | 'offer'; obj: string; version: number; entry_digest: string; as_of: string; gov_version: number; press: string;
  tree_size: number; root: string; signature: string;
}
export interface PendingAnswer {
  v: 1; kind: 'revocation-pending'; net: string; card: string; pending: boolean; frozen_since: string | null; freeze_until: string | null;
  press: string; as_of: string; signature: string;
}
export interface Freeze { signer_card: string; signer_key_ref: string; order_id: string; since: number; until: number; renewals: number; order_hash: string; recovery_used?: boolean }
export interface CardState {
  revoked: boolean; issuing: boolean; freeze: Freeze | null;
  /** no new freeze on this card by anyone but the issuer before this time; per-signer for the issuer */
  cooldown_card: number; cooldown_by: Record<string, number>; notice_seq: number; deletions: number[];
  /** a recovery hold: until this time every other key change and ordinary update is refused (PCF 3.2) */
  hold?: { until: number; version: number; order_id: string; at: number } | null;
  /** the `valid_until` of the newest version, kept so a holder cannot extend it (Q2) and a new card is not certified under an expired issuer (Q3) */
  valid_until?: string | null;
  /** number of DID log entries signed by the recovery key */
  recoveries?: number;
  /** versions and dates used after the first revocation (PCF 4.6) */
  post_rev?: { versions: number; corrections: number; first_link_used: boolean };
  /** the `card_near_limit` notice was posted */
  near_notified?: boolean;
  /** per-queue item counts of the mailbox */
  queues?: Record<string, number>;
  /** the entry or card cannot be confirmed: `GAP` after a restore with a gap record, `RECERTIFICATION_PENDING` after a takeover (PR 8.2, 10.1) */
  unconfirmed?: string | null;
  /** the primary's current `subcard_epoch` (round 7): a deregistration lowers the active count only for a document of this epoch */
  epoch?: number;
}
export interface Head { version: number; entry_digest: string; blob: string; time: string; updater: string }

export interface RevocationOrder {
  v: 1; net: string; kind: 'revocation-order'; card: string; version: number; key_ref: string; signer_card: string;
  order_id: string; signed_at: string; expires_at: string;
  sealed_keys: { press: string; sealed: Env }[]; ancestor_keys: { press: string; sealed: Env }[]; signature: string;
}
export interface FreezeCancel { v: 1; kind: 'freeze-cancel'; net: string; card: string; order_id: string; key_ref: string; signed_at: string; expires_at: string; signature: string }
export interface DeletionOrder {
  v: 1; net: string; kind: 'deletion'; card: string; versions: number[]; order_id: string; requester: string; key_ref: string;
  reason: string; expires_at: string; signature: string;
}
export interface EnvelopeDeletionOrder {
  v: 1; kind: 'envelope-deletion'; net: string; card: string; versions: number[]; order_id: string; requester: string; key_ref: string;
  expires_at: string; issuer_agreement: { key_ref: string; signature: string } | null; signature: string;
}
export interface RecoveryHold { v: 1; kind: 'recovery-hold'; net: string; card: string; version: number; order_id: string; signed_at: string; expires_at: string; recovery_public_key: string; signature: string }
export interface FetchProofWire { proof: unknown; signature: string }
export interface HeaderChallengeWire { challenge: unknown; signature: string }

/** What the press needs from a policy. `null` from the injected provider means "no override": the press then reads the policy from the ancestor list (src/policy.ts) and fails closed if it cannot. */
export interface PolicyView extends PolicyView2 { policy: PolicyParties; auditors?: { card: string; scid: string }[]; deletion?: { holder_may?: boolean; named?: string[] } }
/** Policy members of the sub-card and open-offer design that a reader needs (design 1.13, 2.10). Tests inject them like the rest of the view (Q-policy-source). */
export interface PolicyOffers { allow_open_offers?: boolean; open_offer_limits?: Partial<import('../../press-core/src/index.js').OfferLimits>; field_definitions?: string[] }
export interface PolicyView2 { subcard?: import('../../press-core/src/index.js').SubcardPolicy; offers?: PolicyOffers; dns_admin?: boolean }
export type PolicyProvider = (policy: { scid: string; version: number }) => PolicyView | null | Promise<PolicyView | null>;

export interface Limits {
  max_freezes_per_signer: number; orders_per_signer_per_hour: number; header_per_card_per_hour: number; header_per_addr_per_hour: number;
  status_per_addr_per_hour: number; /** M8: a gateway address (OHTTP) is every caller behind it, so it gets this multiple of the per-address limits */ gateway_multiplier: number; freeze_days: number; freeze_max_days: number; cooldown_days: number;
  header_recovery_per_card_per_hour: number; holds_per_card_per_hour: number; hold_minutes: number;
  // PR 10.2, PCF 4.6 (the limit table; the record may set stricter values)
  proof_blob_bytes: number; proof_reserve_bytes: number; content_blob_bytes: number; content_reserve_bytes: number;
  versions_per_card: number; versions_reserved: number; post_revocation_versions: number; post_revocation_per_day: number; date_corrections: number;
  did_log_entries: number; did_log_recovery_reserved: number; recovery_entries_per_day: number; ordinary_after_recovery: number;
  envelopes_per_header: number; updates_per_card_per_day: number; new_cards_per_issuer_per_day: number; new_cards_alarm_pct: number;
  registrations_per_primary_per_day: number; active_subcards_per_primary: number; open_offers_per_issuer: number;
  successor_links_per_issuer_per_day: number; ancestors_per_card: number; allowed_recipients_per_version: number; head_attestation_max_age_seconds: number;
  mailbox_items_per_queue: number; community_storage_bytes: number; storage_alarm_pct: number; storage_reserve_pct: number; overall_storage_bytes: number;
  auditors_per_policy: number; near_limit_pct: number;
}
export const DEFAULT_LIMITS: Limits = {
  max_freezes_per_signer: 20, orders_per_signer_per_hour: 100, header_per_card_per_hour: 60, header_per_addr_per_hour: 600,
  status_per_addr_per_hour: 600, gateway_multiplier: 100, freeze_days: 7, freeze_max_days: 14, cooldown_days: 30,
  header_recovery_per_card_per_hour: 10, holds_per_card_per_hour: 1, hold_minutes: 10,
  proof_blob_bytes: 128 * 1024, proof_reserve_bytes: 16 * 1024, content_blob_bytes: 256 * 1024, content_reserve_bytes: 32 * 1024,
  versions_per_card: 1000, versions_reserved: 50, post_revocation_versions: 50, post_revocation_per_day: 5, date_corrections: 10,
  did_log_entries: 64, did_log_recovery_reserved: 8, recovery_entries_per_day: 5, ordinary_after_recovery: 16,
  envelopes_per_header: 12, updates_per_card_per_day: 20, new_cards_per_issuer_per_day: 200, new_cards_alarm_pct: 80,
  registrations_per_primary_per_day: 30, active_subcards_per_primary: 64, open_offers_per_issuer: 20,
  successor_links_per_issuer_per_day: 20, ancestors_per_card: 16, allowed_recipients_per_version: 12, head_attestation_max_age_seconds: 60,
  mailbox_items_per_queue: 4096, community_storage_bytes: 1024 ** 3, storage_alarm_pct: 80, storage_reserve_pct: 10, overall_storage_bytes: 0,
  auditors_per_policy: 3, near_limit_pct: 80,
};

/** Injected time: the press clock, and the outside time sources that only decide OPEN or DEGRADED (state.ts). */
export interface Hooks {
  now(): number; outside(): number[];
  /** C9: called outside the transaction after a trust-reducing action committed, so the operator ships the journal and hands the journal head to the holder at once */
  onTrustReducing?(): Promise<void> | void;
}

export interface PressConfig {
  net: string; pressId: string; govVersion: number;
  certKey: SigKey; attestKey: SigKey; sealing: Recipient; storageKey: Uint8Array;
  policies: PolicyProvider; limits?: Partial<Limits>; hooks: Hooks;
  /** the built-in version 1 of the governance record. Without it the press runs ungoverned (gov_version is the constant above). */
  genesis?: GovRecord;
  /** T2 attestation proof check (the platform formats are not defined here); fails closed when absent (Q-attest-proof) */
  attestVerify?: (doc: import('../../press-core/src/index.js').SubCardDocument) => boolean;
  /** tests only: called after the stateless checks of a claim and before its transaction (test 71) */
  afterPrecheck?: () => Promise<void>;
  /** M8: addresses of the OHTTP gateway (or any relay) in front of the press; each is allowed `gateway_multiplier` times the per-address limits */
  gatewayAddrs?: string[];
  /** the operator's public key: the only key whose signed `init` and `restore` commands leave CLOSED (state.ts). Required in production. */
  operatorKey?: Uint8Array;
  /** the independent holder's public key (its signed head is a restore input) */
  holderKey?: Uint8Array;
  /** production: the outside sources must agree with the press clock for the press to be OPEN (no answer is no agreement). Tests leave it off: no sources, no objection. */
  outsideRequired?: boolean;
  /** how many fresh outside answers the median needs (production: 2 of 3) */
  minSources?: number;
  /** production: a shipment with the holder's acknowledgement must have worked within SHIP_FRESH_MS for the press to be OPEN */
  shipRequired?: boolean;
  /** round 6 (G8): true when the off-site copy already holds a manifest. `init` is refused then (a signed init by mistake must not start a shorter history beside the copy); a guard that throws refuses too. */
  initGuard?: () => Promise<boolean>;
  /** tests only: refusals carry the real reason in `debug_real` (production: never) */
  debug?: boolean;
}

/** bookkeeping of the off-site shipper (not journaled) */
export interface BackupMeta { shipped: number; manifest: unknown; failing: { since: number } | null; /** sequence of the newest recorded manifest (manifests are only added) */ mseq?: number }
