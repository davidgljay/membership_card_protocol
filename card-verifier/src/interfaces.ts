// SPDX-License-Identifier: Apache-2.0
// The four interfaces the verifier reads and writes through (plan 6.1, 6.2). Runtime-neutral: no Node API, no fetch, no storage.
// Shapes follow what a press returns (`press_registry.md` 7, PCF 6.3); they are structural, so a press adapter, an HTTP client or a fake all fit.
import type { DidLog, AppList, SubcardEntry } from '../../press-core/src/index.js';

export interface WireBlob { header: string; ciphertext: string; envelopes?: { tag: string; sealed: string }[]; envelopes_deleted?: boolean }
export interface FetchProofWire { proof: unknown; signature: string }

export interface CardEntry { kind: 'card'; net: string; obj: string; version: number; blob: string; did_log: string; prev: string }
export interface Certificate {
  v: 1; net: string; gov_version: number; kind: string; obj: string; version: number; entry: unknown; entry_digest: string; round: 0;
  commits: { press: string; alg: string; clock: string; sig: string }[];
  approvals: { press: string; alg: string; sig: string }[];
  time: string; recertified: boolean; original_leaf: string | null;
  log: { press: string; tree_size: number; leaf_index: number; root: string; sig: string }[];
}
export interface HeadAttestation {
  v: 1; net: string; kind: string; obj: string; version: number; entry_digest: string; as_of: string; gov_version: number; press: string;
  tree_size: number; root: string; signature: string;
}
export interface PendingAnswer {
  v: 1; kind: 'revocation-pending'; net: string; card: string; pending: boolean; frozen_since: string | null; freeze_until: string | null;
  press: string; as_of: string; signature: string;
}
export interface HeadRecord { entry: CardEntry; certificate: Certificate; attestation: HeadAttestation }
export interface StatusResult { card: string; head: HeadRecord | null; pending: PendingAnswer | 'unavailable'; chain_unconfirmed?: string }
export interface EntryRecord { entry: CardEntry; certificate: Certificate }
export interface SubHeadRecord { entry: SubcardEntry; certificate: Certificate; attestation: HeadAttestation }

export type Fail = { ok: false; code: string };
export type Ok<T> = { ok: true } & T;

/** Public registry reads: heads with attestations, one entry, all entries of an object, sub-card heads, the app list. */
export interface RegistryReader {
  /** One combined request for many cards (PCF 2.3): proofs for the cards the caller holds a key for. */
  status(req: { cards: { card: string; proof?: FetchProofWire }[] }): Promise<Ok<{ results: StatusResult[] }> | Fail>;
  /** One certified entry (any version). */
  entry(card: string, version: number): Promise<EntryRecord | null>;
  /** All entries of an object in order (`GET /v1/obj/{id}/entries?from=n`), for dating keys and reading certificate times. */
  entries(obj: string, from?: number): Promise<EntryRecord[]>;
  /** The latest entry of a sub-card, with its certificate and a signed head attestation. */
  subHead(obj: string): Promise<SubHeadRecord | null>;
  /** The committee-signed app list of the governance record (`press_registry.md` 8.1). */
  appList(): Promise<AppList | null>;
}

export type DidAuth = { scid: string } | { proof: FetchProofWire };
/** Blobs and DID logs, served only against a fetch proof (PCF 6.3). */
export interface BlobReader {
  getBlob(req: { card: string; version?: number; proof: FetchProofWire }): Promise<Ok<{
    entry: CardEntry; certificate: Certificate; proof_blob: WireBlob; content_blob: WireBlob | null; content_status: string; did_log: DidLog;
  }> | Fail>;
  /**
   * The DID log is served against the DID itself (`scid`, whose hash is the card id) or a fetch proof for the card, never by card id alone (M1, PCF 6.3, 8).
   * Null when the card is unknown or the authorisation does not fit.
   */
  getDidLog(card: string, auth?: DidAuth): Promise<DidLog | null>;
}

/** Content keys the verifier holds: opened from sealed keys in a presentation, or collected (PCF 10.1, 10.2). Never fetched from a press. */
export interface ContentKeySource {
  /** The newest key held for a card, or null. */
  keyFor(card: string): Promise<Uint8Array | null>;
}

export interface NonComplianceReport {
  v: 1; net: string; verifier: string | null; entry: unknown; certificate: Certificate; attestation: HeadAttestation | null;
  policy: { scid: string; version: number }; failed: string[]; presses: string[];
}
/** Writes: the non-compliance report to the Press Registry Body. Carries no content key and no decrypted card. */
export interface PressClient {
  reportNonCompliance(report: NonComplianceReport): Promise<{ ok: boolean }>;
}
