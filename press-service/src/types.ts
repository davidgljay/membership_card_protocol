// SPDX-License-Identifier: Apache-2.0
import type { DidLog, GovRecord, PolicyParties, Recipient, SigKey, UpdateHeader } from '../../press-core/src/index.js';

export type Env = { tag: string; sealed: string };
/** A blob on the wire: header core bytes, ciphertext, envelopes (proof blob only), all base64url. */
export interface WireBlob { header: string; ciphertext: string; envelopes?: Env[]; envelopes_deleted?: boolean }
export type Fail = { ok: false; code: string; detail?: string; press_time?: string; debug_real?: string };
export type Res<T> = ({ ok: true } & T) | Fail;

export interface RegistryEntry { kind: 'card'; net: string; obj: string; version: number; blob: string; did_log: string; prev: string }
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
  v: 1; net: string; gov_version: number; kind: 'card' | 'deletion' | 'envelope-deletion'; obj: string; version: number;
  entry: RegistryEntry | DeletionEntry; entry_digest: string; round: 0;
  commits: { press: string; alg: 'ML-DSA-44'; clock: string; sig: string }[];
  approvals: { press: string; alg: 'ML-DSA-44'; sig: string }[];
  time: string; recertified: boolean; original_leaf: string | null;
  log: { press: string; tree_size: number; leaf_index: number; root: string; sig: string }[];
}
export interface HeadAttestation {
  v: 1; net: string; kind: 'card'; obj: string; version: number; entry_digest: string; as_of: string; gov_version: number; press: string;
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
  /** number of DID log entries signed by the recovery key */
  recoveries?: number;
  /** versions and dates used after the first revocation (PCF 4.6) */
  post_rev?: { versions: number; corrections: number; first_link_used: boolean };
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

/** What the press needs from a policy. `null` from the provider means unknown: fail closed. */
export interface PolicyView { policy: PolicyParties; auditors?: { card: string; scid: string }[]; deletion?: { holder_may?: boolean; named?: string[] } }
export type PolicyProvider = (policy: { scid: string; version: number }) => PolicyView | null | Promise<PolicyView | null>;

export interface Limits {
  max_freezes_per_signer: number; orders_per_signer_per_hour: number; header_per_card_per_hour: number; header_per_addr_per_hour: number;
  status_per_addr_per_hour: number; freeze_days: number; freeze_max_days: number; cooldown_days: number;
  header_recovery_per_card_per_hour: number; holds_per_card_per_hour: number; hold_minutes: number;
}
export const DEFAULT_LIMITS: Limits = {
  max_freezes_per_signer: 20, orders_per_signer_per_hour: 100, header_per_card_per_hour: 60, header_per_addr_per_hour: 600,
  status_per_addr_per_hour: 600, freeze_days: 7, freeze_max_days: 14, cooldown_days: 30,
  header_recovery_per_card_per_hour: 10, holds_per_card_per_hour: 1, hold_minutes: 10,
};

/** Injected time: the press clock, and the outside time sources used for the 5-minute rule (PR 10). */
export interface Hooks { now(): number; outside(): number[] }

export interface PressConfig {
  net: string; pressId: string; govVersion: number;
  certKey: SigKey; attestKey: SigKey; sealing: Recipient; storageKey: Uint8Array;
  policies: PolicyProvider; limits?: Partial<Limits>; hooks: Hooks;
  /** the built-in version 1 of the governance record. Without it the press runs ungoverned (gov_version is the constant above). */
  genesis?: GovRecord;
  /** tests only: refusals carry the real reason in `debug_real` (production: never) */
  debug?: boolean;
}
