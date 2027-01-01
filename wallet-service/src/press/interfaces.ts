/**
 * The press and verifier client interfaces (plan step 6.2; coupling table of
 * plans/private-card-format/review-3-code-coupling.md section 13).
 *
 * Structural copies of `card-verifier/src/interfaces.ts` (6.1) and
 * `app-sdk/src/press/interfaces.ts`, so the card-verifier's own implementations,
 * an HTTP client or a fake all fit without this service depending on those
 * packages. Everything the wallet service learns about cards, sub-cards and
 * policies passes through these, never through a chain RPC or an IPFS gateway.
 *
 * Calls stay anonymous: whatever implements these reaches a press through the
 * OHTTP gateway or Tor, never a plaintext proxy (see `getPressReaders`).
 * Results are structured values or codes; no wording for a screen.
 */

export interface WireBlob { header: string; ciphertext: string; envelopes?: { tag: string; sealed: string }[]; envelopes_deleted?: boolean }
export interface FetchProofWire { proof: unknown; signature: string }
export interface RegistryCardEntry { kind: 'card'; net: string; obj: string; version: number; blob: string; did_log: string; prev: string }
export type Certificate = { time: string; recertified: boolean; [member: string]: unknown };
export type HeadAttestation = { as_of: string; [member: string]: unknown };
export interface HeadRecord { entry: RegistryCardEntry; certificate: Certificate; attestation: HeadAttestation }
export interface StatusResult { card: string; head: HeadRecord | null; pending: unknown; chain_unconfirmed?: string }
export interface EntryRecord { entry: RegistryCardEntry; certificate: Certificate }
/** A sub-card registry entry: hash-only, `active` then `deregistered` (permanent). The document is never in the registry. */
export interface SubcardEntryWire { kind: 'subcard'; net: string; obj: string; version: 0 | 1; state: 'active' | 'deregistered'; doc: string; dereg: string | null; prev: string }
export interface SubHeadRecord { entry: SubcardEntryWire; certificate: Certificate; attestation: HeadAttestation }
export type PressFail = { ok: false; code: string };
export type PressOk<T> = { ok: true } & T;

export interface RegistryReader {
  status(req: { cards: { card: string; proof?: FetchProofWire }[] }): Promise<PressOk<{ results: StatusResult[] }> | PressFail>;
  entry(card: string, version: number): Promise<EntryRecord | null>;
  entries(obj: string, from?: number): Promise<EntryRecord[]>;
  subHead(obj: string): Promise<SubHeadRecord | null>;
  appList(): Promise<unknown | null>;
}
export interface BlobReader {
  getBlob(req: { card: string; version?: number; proof: FetchProofWire }): Promise<PressOk<{
    entry: RegistryCardEntry; certificate: Certificate; proof_blob: WireBlob; content_blob: WireBlob | null; content_status: string; did_log: unknown;
  }> | PressFail>;
  /** M1: against the DID itself (`scid`) or a fetch proof, never by card id alone */
  getDidLog(card: string, auth?: { scid: string } | { proof: FetchProofWire }): Promise<unknown | null>;
}
export interface ContentKeySource { keyFor(card: string): Promise<Uint8Array | null> }
export interface PressClient { reportNonCompliance(report: unknown): Promise<{ ok: boolean }> }

/** Resolves a card's signing key from its DID log (read through `BlobReader.getDidLog`, checked against the registry head). Supplied by the card-verifier. */
export interface CardKeyResolver { signingKey(card: string, keyRef?: string, auth?: { scid: string }): Promise<Uint8Array | null> }
/** Opens a card the caller holds the key for (its fields). Supplied by the card-verifier. */
export interface CardOpener {
  open(args: { card: string; key: Uint8Array; deps: { registry: RegistryReader; blobs: BlobReader } }): Promise<{ fields: Record<string, unknown>; policy: { scid: string; version: number } | null; issuer: { scid: string } | null } | { code: string }>;
}

/** What the wallet service reads through. Not every call site needs every member, so a caller names the part it uses. */
export interface PressReaders { registry: RegistryReader; blobs: BlobReader; keys: ContentKeySource; opener?: CardOpener; cardKeys?: CardKeyResolver }
