// SPDX-License-Identifier: Apache-2.0
// Configuration, memory and result types. Results carry names and codes only: no sentence meant for a person (plan 6.2, rule of 2026-12-16).
import type { AppList, Recipient, Result, SubCardDocument } from '../../press-core/src/index.js';

export type { Result };

export interface PressTrust { id: string; cert: Uint8Array; attest: Uint8Array }
export interface GovWindow { from: number; until: number | null }

/** What a verifier remembers per card (PCF 7.1): the highest version seen and "seen revoked". */
export interface SeenStore {
  highest(card: string): number | undefined;
  seenRevoked(card: string): boolean;
  record(card: string, version: number, revoked: boolean): void;
}
/** Verifier nonces (PCF 2.2): issued by this verifier, used once. */
export interface NonceStore {
  issue(): string;
  /** true when the nonce was issued by this verifier and not used before; marks it used */
  consume(nonce: string): boolean;
}

export interface GovernanceState {
  /** certificate time must lie inside the window of the record named by `gov_version`; absent: any version is accepted (alpha, one press) */
  windows?: Record<number, GovWindow>;
  /** the governing record has expired (`press_registry.md` 8.5): only trust-reducing results are final */
  expired?: boolean;
  /** a record that changes who is trusted is not yet witnessed and the delay has not passed (`press_registry.md` 8.2) */
  unwitnessed?: boolean;
  /** per governance record: the presses whose commits count under it and the commits it needs (`q` from that record's `n` and `f`, PR 4). Absent: `presses` and `q` of the config apply to every version */
  rules?: Record<number, { presses: string[]; q: number }>;
  /** digests of entries re-certified after a swap and listed on a committee-signed recertified list */
  recertified?: Set<string>;
}

export interface VerifierConfig {
  net: string;
  /** the press that serves fetch proofs (its id is inside the proof) */
  pressId: string;
  /** alpha: the one press; beta: the presses of the governance record */
  presses: PressTrust[];
  /** commits needed from listed presses (alpha q = 1) */
  q?: number;
  /** card ids (hex) of trusted roots (governance `root_policies`) */
  trustedRoots: string[];
  /** roots removed by a record, with an effective date (`retired_roots`, test 252) */
  retiredRoots?: { card: string; effective_date: string }[];
  now(): number;
  /** the verifier's own identifier as shown in presentations (card id or origin) */
  verifierId?: string;
  /** a head attestation older than this is `unavailable` (default 60 s; login 5 min, message 1 h, sensitive 0 are per-call) */
  maxHeadAgeMs?: number;
  maxChainDepth?: number;
  /** allowed DID hosts (governance record); absent: any host */
  didHosts?: string[];
  /** a DID path segment must match this (no names in the path, PCF 3.3). Default: opaque segments `c`, or up to 64 hex digits with one letter prefix */
  didPathSegment?: RegExp;
  freshnessWindowMs?: number;
  /** the verifier's own key pair: opens the content keys sealed to it in presentations */
  recipient?: Recipient;
  governance?: GovernanceState | (() => GovernanceState);
  memory?: SeenStore;
  nonces?: NonceStore;
  /** T2 attestation proof check; absent: fails closed (Q-attest-proof) */
  attestVerify?: (doc: SubCardDocument) => boolean;
  /** committee signature check of the app list; absent: not checked here (delegated to the governance layer) */
  appListVerifier?: (l: AppList) => boolean;
  minAppListVersion?: number;
  maxAppListAgeDays?: number;
}

export type Check = { id: string; ok: boolean; code?: string };
export interface ChainNode {
  card: string; scid: string; version: number; role: 'card' | 'issuer' | 'policy' | 'ancestor';
  revoked?: { at: string; code: number } | null; frozen_since?: string | null; retired?: string | null;
}
export interface CardResult {
  result: Result;
  /** reason code inside the result (`CHAIN_NOT_TRUSTED`, `ISSUED_AFTER_ISSUER_REVOKED`, ...) */
  reason?: string;
  card: string; version?: number | undefined; as_of: string;
  revoked?: { at: string; code: number };
  /** informational: for example a frozen ancestor (`ANCESTOR_FROZEN_NOTE`), a press since removed */
  notes: string[];
  chain: ChainNode[];
  policy_compliant: boolean | null;
  non_compliance_reported: boolean | null;
  /** only when the caller gave the statement time: was the card valid then (revocation dates only, Stage 4) */
  was_valid_at?: boolean;
  checks: Check[];
}

export interface Presentation {
  v: 1; net: string; holder: string; sub_obj: string | null; verifier: string; nonce: string; purpose: string; issued_at: string;
  key_hash: string; statement_hash: string; signature: string;
}
export interface SubcardResult {
  result: Result; reason?: string; valid: boolean; scope_clean: boolean;
  holder?: string; sub_obj?: string; deregistered_at?: string; as_of: string; primary_version?: number;
  checks: Check[]; primary?: CardResult; notes: string[];
}
export interface PresentationResult { ok: boolean; code?: string; checks: Check[]; card: string; card_result?: CardResult }
export interface StatementInput { presentation: Presentation; statement: unknown; /** the DID identifier of the card */ scid: string; sealed: import('./presentation.js').SealedKey[]; maxAgeMs?: number; /** the purpose the verifier asked for; a presentation made for another is refused (L5) */ purpose?: string }
