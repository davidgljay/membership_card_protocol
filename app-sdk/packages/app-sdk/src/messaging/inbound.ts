import type { CardVerifier, EnvelopeVerificationResult } from '../verification/index.js';
import type { StorageProvider } from '../providers/StorageProvider.js';
import { decryptRoutingEnvelope } from './decrypt.js';
import { messageId } from './envelope.js';
import type { CardMessageEnvelope, MessagePayload, MessageType } from './envelope.js';
import type { RoutingEnvelope } from './fanout.js';
import { processHolderDetails, type HolderDetailsResult, type EnvelopeWithDetails } from './holderDetails.js';

/**
 * Inbound message verification and decryption (Step 5.2): decrypt a
 * `RoutingEnvelope` via ML-KEM (`decryptRoutingEnvelope`, Step 5.1), then
 * verify the inner `CardMessageEnvelope`'s signature(s) via the shared
 * `CardVerifier`'s `verifyEnvelope()` (`card_verifier.md §6.1`) — never a
 * hand-rolled signature check, matching this SDK's established pattern
 * (§6, `subcards/handleSubCardRequest.ts`).
 *
 * **Adapting to the verifier's generic envelope shape.** `verifyEnvelope`
 * expects `{ payload: { message, protocol_version, timestamp, [key]:
 * unknown }, signatures }` — a generic signed-document shape used for
 * every kind of envelope this protocol verifies, not specific to this
 * messaging module's typed `MessagePayload`. `verifyStage1` (the verifier
 * package's own signature stage) canonicalizes and verifies over
 * `payload` as received, without reading or requiring a `message` field
 * itself — so passing this module's `MessagePayload` object directly
 * (which already carries `protocol_version` and `timestamp`, satisfying
 * the verifier's structural requirement via its `[key: string]: unknown`
 * index signature) round-trips correctly. No `message` field is added or
 * needed; TypeScript's structural typing plus a targeted cast bridges the
 * two packages' otherwise-unrelated `SignedMessageEnvelope` interfaces
 * without silently duplicating verification logic locally.
 */

export type InboundRejectionCode = 'decryption_failed' | 'signature_invalid' | 'no_valid_signature';

/**
 * A trust problem with one signer of an accepted envelope (G4, `app_sdk.md`
 * §9.2). The signature itself verified; these say why the signer still isn't
 * fully trusted, so the host app can mark the message instead of showing it
 * as if it were.
 */
export type SignerTrustProblem =
  | 'chain_untrusted'
  | 'scope_violation'
  | 'app_card_untrusted'
  | 'revoked'
  | 'revocation_unknown'
  | 'not_currently_valid'
  | 'policy_noncompliant';

export interface SignerTrust {
  signer_card: string;
  problems: SignerTrustProblem[];
}

/** The per-signer trust problems in a verifier result. Empty `problems` means fully trusted. */
export function signerTrust(verification: EnvelopeVerificationResult): SignerTrust[] {
  return verification.signatures.map((sig) => {
    const problems: SignerTrustProblem[] = [];
    if (sig.chain_reaches_trusted_root !== true) problems.push('chain_untrusted');
    if (sig.scope_clean === false) problems.push('scope_violation');
    if (sig.app_card_chain_valid === false) problems.push('app_card_untrusted');
    if (sig.revocation.status === 'revoked' || sig.revocation.status === 'loud_revocation') problems.push('revoked');
    else if (sig.revocation.status === 'unknown') problems.push('revocation_unknown');
    if (sig.is_currently_valid === false) problems.push('not_currently_valid');
    if (sig.policy_compliant === false) problems.push('policy_noncompliant');
    return { signer_card: sig.signer_card, problems };
  });
}

export interface InboundRejection {
  accepted: false;
  code: InboundRejectionCode;
  reason: string;
}

export interface InboundMessage {
  accepted: true;
  envelope: CardMessageEnvelope;
  messageId: string;
  verification: EnvelopeVerificationResult;
  /**
   * `true` only when every signer is fully trusted: chain to a trusted root,
   * clean scope, not revoked, currently valid and policy-compliant. When
   * `false`, the host app may still show the message, but must mark it
   * (`signers` says why), never present it as fully trusted.
   */
  trusted: boolean;
  /** Per-signer trust problems, in `signatures` order. */
  signers: SignerTrust[];
  /**
   * Holder details the sender attached (`holder_details.md §9`), checked after
   * the envelope verified. A bad attachment is discarded (`verified: false`,
   * with a `reason`) and removed from `envelope`; the message stays valid.
   * Self-asserted: show as "said by the holder", never as card fields.
   */
  holderDetails: HolderDetailsResult;
  /** `true` if this exact message ID was already stored — a relay-retransmission duplicate, not a new message. */
  duplicate: boolean;
}

export type InboundResult = InboundMessage | InboundRejection;

export interface HandleInboundRoutingEnvelopeOptions {
  routingEnvelope: RoutingEnvelope;
  /** This device's sub-card ML-KEM-768 secret key — the one `routingEnvelope.subcard_hash` names. */
  mlKemSecretKey: Uint8Array;
  cardVerifier: CardVerifier;
  /**
   * Used for message-history deduplication (`message_routing.md §UUID
   * Re-registration and Retransmission` — "devices must deduplicate by
   * message ID"). Keyed under `messageHistoryKeyPrefix` (default
   * `'message-history:'`) plus the message ID.
   */
  storage: StorageProvider;
  messageHistoryKeyPrefix?: string;
}

const DEFAULT_HISTORY_PREFIX = 'message-history:';

/**
 * Decrypt and verify one inbound routing envelope end to end. Rejects (via
 * a typed result, never a throw) if decryption fails or any signature in
 * the recovered envelope does not validate (G4: every signer, not any) — an envelope with an invalid signature
 * must never be displayed to the user. On acceptance, persists the
 * message under its message-ID key via `StorageProvider` and reports
 * whether this exact ID had already been seen (a relay-retransmission
 * duplicate must be stored once, not twice — this function performs the
 * existence check and write atomically enough for that guarantee: it
 * checks-then-sets within one call, and a caller invoking this function
 * serially, not concurrently, per device is assumed, matching how a
 * single-threaded JS event loop already serializes calls from one
 * `RealtimeTransportProvider` delivery stream).
 */
export async function handleInboundRoutingEnvelope(
  options: HandleInboundRoutingEnvelopeOptions
): Promise<InboundResult> {
  const { routingEnvelope, mlKemSecretKey, cardVerifier, storage } = options;
  const historyPrefix = options.messageHistoryKeyPrefix ?? DEFAULT_HISTORY_PREFIX;

  let decrypted: CardMessageEnvelope;
  try {
    decrypted = decryptRoutingEnvelope(routingEnvelope, mlKemSecretKey);
  } catch (err) {
    return {
      accepted: false,
      code: 'decryption_failed',
      reason: `failed to decrypt routing envelope: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  let verification: EnvelopeVerificationResult;
  try {
    verification = await cardVerifier.verifyEnvelope(
      decrypted as unknown as Parameters<CardVerifier['verifyEnvelope']>[0]
    );
  } catch (err) {
    return {
      accepted: false,
      code: 'signature_invalid',
      reason: `verifyEnvelope threw: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  // G4: every signature must verify. One good co-signer must not carry a
  // forged one, so a single invalid signature rejects the whole envelope.
  if (verification.signatures.length === 0) {
    return {
      accepted: false,
      code: 'no_valid_signature',
      reason: 'the recovered envelope carries no signatures — envelope must not be displayed.',
    };
  }
  const invalid = verification.signatures.filter((sig) => sig.signature_valid !== true);
  if (invalid.length > 0) {
    return {
      accepted: false,
      code: invalid.length === verification.signatures.length ? 'no_valid_signature' : 'signature_invalid',
      reason: `${invalid.length} of ${verification.signatures.length} signatures did not verify (${invalid
        .map((sig) => sig.signer_card)
        .join(', ')}) — envelope must not be displayed.`,
    };
  }
  // Holder details (`holder_details.md §9`): only after every signature
  // verified, and only the attachment ever fails here, never the message.
  const { envelope, result: holderDetails } = processHolderDetails(decrypted as EnvelopeWithDetails);
  const signers = signerTrust(verification);
  const trusted = signers.every((signer) => signer.problems.length === 0);

  const id = messageId(envelope.payload);
  const historyKey = `${historyPrefix}${id}`;
  const existing = await storage.get(historyKey);
  const duplicate = existing !== undefined;
  if (!duplicate) {
    await storage.set(historyKey, new TextEncoder().encode(JSON.stringify(envelope)));
  }

  return { accepted: true, envelope: envelope as CardMessageEnvelope, messageId: id, verification, trusted, signers, holderDetails, duplicate };
}

/**
 * Message-type-specific handling helpers. Each returns the piece of
 * derived state the caller (a message-history/UI layer this SDK does not
 * own) needs to apply the spec's linking rules — none of these mutate
 * storage themselves; `handleInboundRoutingEnvelope` above owns the one
 * durable write (dedup) this module is responsible for.
 */

/** For `type: 'edit'` — the hash this edit replaces (its immediate predecessor, per `edit_of`). */
export function editTarget(payload: MessagePayload<'edit'>): string {
  if (payload.edit_of === undefined) {
    throw new Error('editTarget: payload.edit_of is required for type "edit".');
  }
  return payload.edit_of;
}

/** For any type carrying `retracts` — the hash of the payload being withdrawn. */
export function retractionTarget(payload: MessagePayload): string | undefined {
  return payload.retracts;
}

/** For `type: 'reaction'` — the hash of the message being reacted to. */
export function reactionTarget(payload: MessagePayload<'reaction'>): string {
  return payload.content.target;
}

/**
 * Follows `edit_of` pointers to derive the root (original, `edit_of`-less)
 * message hash for a conversation thread (`messaging_protocol.md §4 edit`
 * — "the root hash is stable across all edits and serves as the canonical
 * conversation-thread anchor"). `resolvePrior` looks up a prior payload by
 * its message ID from wherever the caller's edit-chain store lives (this
 * SDK does not own that store — only the traversal algorithm).
 */
export async function resolveEditRoot(
  payload: MessagePayload,
  resolvePrior: (hash: string) => Promise<MessagePayload | undefined>
): Promise<string> {
  let current = payload;
  let currentId = messageId(current);
  while (current.edit_of !== undefined) {
    const prior = await resolvePrior(current.edit_of);
    if (prior === undefined) {
      // Prior not available locally — the immediate edit_of hash is the
      // best available anchor; a fuller history sync could resolve further.
      return current.edit_of;
    }
    current = prior;
    currentId = messageId(current);
  }
  return currentId;
}

export type { MessageType };
