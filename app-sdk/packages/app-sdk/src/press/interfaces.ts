// The press and verifier client interfaces (plan step 6.2; coupling table of review-3-code-coupling.md section 13).
// Structural copies of `card-verifier/src/interfaces.ts` (6.1), so the card-verifier's real implementations, an HTTP client or a fake all
// fit without this package depending on card-verifier or press-core. Runtime-neutral: no Node API, no network, no storage here.
// Every result is a structured value or a code: no sentence meant for a person and no UX decision (the 2026-12-16 rule).

export interface WireBlob { header: string; ciphertext: string; envelopes?: { tag: string; sealed: string }[]; envelopes_deleted?: boolean }
export interface FetchProofWire { proof: unknown; signature: string }

export interface RegistryCardEntry { kind: 'card'; net: string; obj: string; version: number; blob: string; did_log: string; prev: string }
/** Opaque to the SDKs: a certificate is checked by the verifier, never by an adapter. */
export type Certificate = { time: string; recertified: boolean; [member: string]: unknown };
export type HeadAttestation = { as_of: string; [member: string]: unknown };
export type PendingAnswer = { kind: 'revocation-pending'; pending: boolean; [member: string]: unknown };
export interface HeadRecord { entry: RegistryCardEntry; certificate: Certificate; attestation: HeadAttestation }
export interface StatusResult { card: string; head: HeadRecord | null; pending: PendingAnswer | 'unavailable'; chain_unconfirmed?: string }
export interface EntryRecord { entry: RegistryCardEntry; certificate: Certificate }
/** A sub-card registry entry: hash-only, `active` then `deregistered` (permanent). The document itself is never in the registry. */
export interface SubcardEntryWire { kind: 'subcard'; net: string; obj: string; version: 0 | 1; state: 'active' | 'deregistered'; doc: string; dereg: string | null; prev: string }
export interface SubHeadRecord { entry: SubcardEntryWire; certificate: Certificate; attestation: HeadAttestation }

export type PressFail = { ok: false; code: string };
export type PressOk<T> = { ok: true } & T;

/** Public registry reads. Replaces the chain `RpcProvider`. */
export interface RegistryReader {
  status(req: { cards: { card: string; proof?: FetchProofWire }[] }): Promise<PressOk<{ results: StatusResult[] }> | PressFail>;
  entry(card: string, version: number): Promise<EntryRecord | null>;
  entries(obj: string, from?: number): Promise<EntryRecord[]>;
  subHead(obj: string): Promise<SubHeadRecord | null>;
  appList(): Promise<unknown | null>;
}

/** Blobs and DID logs, served only against a fetch proof. Replaces the IPFS provider and every gateway fetch. */
export interface BlobReader {
  getBlob(req: { card: string; version?: number; proof: FetchProofWire }): Promise<PressOk<{
    entry: RegistryCardEntry; certificate: Certificate; proof_blob: WireBlob; content_blob: WireBlob | null; content_status: string; did_log: unknown;
  }> | PressFail>;
  /** M1: against the DID itself (`scid`) or a fetch proof, never by card id alone */
  getDidLog(card: string, auth?: { scid: string } | { proof: FetchProofWire }): Promise<unknown | null>;
}

/** Content keys the caller holds (opened from sealed keys or collected). Never fetched from a press. */
export interface ContentKeySource { keyFor(card: string): Promise<Uint8Array | null> }

export interface NonComplianceReport { v: 1; net: string; verifier: string | null; entry: unknown; certificate: Certificate; attestation: HeadAttestation | null; policy: { scid: string; version: number }; failed: string[]; presses: string[] }
/** Writes to a press. Results are `{ ok: true, ... }` or `{ ok: false, code }`. */
export interface PressClient { reportNonCompliance(report: NonComplianceReport): Promise<{ ok: boolean }> }

/** The verifier results an SDK reads (`private_card_format.md` 7.1). */
export const CARD_RESULTS = [
  'invalid', 'revoked', 'governance_expired', 'governance_unwitnessed', 'expired', 'unavailable', 'not_latest', 'unreadable',
  'content_missing', 'chain_unconfirmed', 'revocation_pending', 'issuance_policy_unavailable', 'valid',
] as const;
export type CardResultName = (typeof CARD_RESULTS)[number];
/** The part of a card-verifier `CardResult` an SDK reads; the card-verifier's `CardVerifier` satisfies it structurally. */
export interface CardCheck { result: CardResultName; reason?: string; card: string; version?: number; as_of: string; notes: string[] }
/** What an SDK calls to check a card. The card-verifier's `CardVerifier.verifyCard` fits. */
export interface CardVerifierPort { verifyCard(card: string, options?: Record<string, unknown>): Promise<CardCheck> }

/** The three read interfaces and the optional writer, passed together to whatever builds a verifier. */
export interface PressDeps { registry: RegistryReader; blobs: BlobReader; keys: ContentKeySource; press?: PressClient }

/**
 * Resolves a card's signing key from its DID log (read through `BlobReader.getDidLog`, checked against the registry head). The card-verifier
 * supplies the implementation: an SDK has no DID code of its own. Returns null when the card, the log or the key reference is unknown.
 */
export interface CardKeyResolver { signingKey(card: string, keyRef?: string, auth?: { scid: string }): Promise<Uint8Array | null> }

/** A reader of the card's own content (its face). The card-verifier supplies it; the SDK passes only the card id and the keys it holds. */
export interface CardOpener {
  open(args: { card: string; key: Uint8Array; deps: Pick<PressDeps, 'registry' | 'blobs'> }): Promise<{ fields: Record<string, unknown>; policy: { scid: string; version: number } | null; issuer: { scid: string } | null } | { code: string }>;
}

/** An ancestor named by DID identifier, with the content key a reader needs to open it (design 2.2; replaces `ancestry_pubkeys`). */
export interface AncestorRef { scid: string; version: number; blob: string; key: string }
export interface OfferBundle { issuer_chain: AncestorRef[]; policy_chain: AncestorRef[] }
