import {
  mlDsa44GenerateKeypair,
  mlDsa44GetPublicKey,
  mlDsa44Sign,
  canonicalize,
  keccak256,
  bytesToBase64Url,
  base64UrlToBytes,
} from '@membership-card-protocol/app-sdk';
import { computeKeyringId, decryptKeyring, encryptKeyring, type KeyringEntry } from '../wallet/keyring.js';
import {
  uploadKeyring,
  primaryKeyringEntry,
  keyringEntryIsConsistent,
  wipeEntries,
  KeyringSyncError,
  type KeyringSyncTarget,
} from '../wallet/keyringSync.js';
import type {
  StorageProvider,
  SignedOpenCardOffer,
  CountersignedTargetedOffer,
} from '@membership-card-protocol/app-sdk';
import type { ApprovedTargetedOffer, ApprovedOpenOffer } from './offerVerification.js';

/**
 * Countersigning with the "persist before sign" invariant — shared by all
 * three acceptance paths (targeted, open-offer-new-wallet, open-offer-
 * existing-wallet) — `card_offering_and_acceptance.md §Phase 5 Step 15`,
 * `open_offer_acceptance_new_wallet.md §Phase 3 Step 11`,
 * `open_offer_acceptance_existing_wallet.md §Phase 2 Step 6`.
 *
 * Fully owned by this package — `wallet_sdk.md §7.2` — not App SDK, per
 * `plans/sdk-split-strategic-plan.md`'s capability table.
 *
 * `plans/client-sdk/strategic-plan.md`'s own rationale: "the new card's
 * private key goes into the keyring *before* the client countersigns...
 * specifically so the key is recoverable via backup even if the device is
 * lost between signing and card receipt... the failure mode (an
 * unrecoverable, already-committed card) is not something a later patch
 * can fix." This has to be a designed-in invariant, not something left to
 * each call site to remember — enforced here structurally: the internal
 * `generateAndPersistCardKey` helper is not exported, so the only way any
 * code in this SDK can obtain the new card's secret key is by first
 * awaiting a successful keyring write. If that write throws, the function
 * exits via that exception — there is no code path after it that could
 * still reach a `mlDsa44Sign` call.
 *
 * The new card key is generated via the in-memory crypto core
 * (`mlDsa44GenerateKeypair`), not `SecureKeyProvider` — this key belongs in
 * the recoverable keyring, not hardware-bound, non-exportable storage
 * (every relevant spec is explicit that per-card keys must be
 * backup-recoverable; `SecureKeyProvider`'s whole contract is the opposite
 * — see `deviceSubCard.ts`'s use of it for the *device* sub-card, which is
 * deliberately not backed up this way).
 *
 * Custody (2026-12-16, fixing a review finding): "persisted" means stored by
 * the wallet service, not only in local storage. Before, the new key went
 * only into this device's cached keyring; the service kept the keyring
 * `setupWallet` uploaded (primary key only), so recovery, which sees only the
 * service's copy, lost every accepted card. Now the whole keyring, re-encrypted
 * under the same `decryption_key` the device wrappers and backups wrap, is
 * PUT to the wallet service as a keyring-only update naming the keyring it
 * replaces (`wallet/keyringSync.ts`), and only after the service confirms it
 * is the new keyring cached locally and the key handed out for signing.
 * The specs require exactly this: "do not allow the recipient to proceed to
 * claim until the keyring blob is stored and replicated"
 * (`open_offer_acceptance_new_wallet.md` error table), "wait for the wallet
 * service to confirm the updated keyring is stored before proceeding to claim
 * submission" (`open_offer_acceptance_existing_wallet.md` step 6).
 *
 * Failure and retry (deterministic reuse): before the upload, the new keyring
 * (ciphertext under `decryption_key`, like the cached keyring itself) is staged
 * locally under `<storageKey>:pending-card-key`, together with the cached
 * keyring it was built on. If the upload fails, nothing is signed, the cached
 * keyring is unchanged, and the staged record stays. The next acceptance on
 * this device, for this offer or any other, reuses that staged key and resends
 * the same keyring instead of generating another one, so a key that might
 * already have reached the service is never shadowed by a second one. The
 * staged key has never signed anything (signing happens only after the
 * upload is confirmed), so reusing it for a different offer is safe. If the
 * cached keyring changed since the record was staged, the record is dropped
 * and a fresh key generated; any copy of the dropped key the service already
 * held stays there (keys are only ever added) and is merged back in by the
 * stale-keyring path. If an earlier attempt's answer was lost after the
 * service stored the keyring, the retry gets `409 stale_keyring`, finds the
 * service already holds exactly this keyring, and proceeds.
 */

export interface KeyringWriteOptions extends KeyringSyncTarget {
  storageProvider: StorageProvider;
  /** The wallet's current `decryption_key` — caller-supplied, since neither `setupWallet` nor `recoverWallet` ever return it (see their own docs). */
  decryptionKey: Uint8Array;
  /** Defaults to `'keyring'`, matching `setupWallet.ts`/`recovery.ts`. */
  storageKey?: string;
}

/** Storage key suffix of the staged, not yet confirmed card key (see the module doc). */
export const PENDING_CARD_KEY_SUFFIX = ':pending-card-key';

interface StagedCardKey {
  v: 1;
  /** keccak256 of the cached keyring this record was built on. */
  local_keyring_id: string;
  /** The service keyring the staged keyring replaces (`expected_keyring_id`). */
  expected_keyring_id: string;
  /** The keyring to install, ciphertext under `decryption_key`. */
  blob: string;
  /** Address of the staged card key inside `blob`. */
  card_address: string;
}

interface GeneratedCardKey {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

async function loadStaged(storage: StorageProvider, key: string): Promise<StagedCardKey | null> {
  const raw = await storage.get(key);
  if (!raw) return null;
  try {
    const rec = JSON.parse(new TextDecoder().decode(raw)) as StagedCardKey;
    return rec.v === 1 ? rec : null;
  } catch {
    return null;
  }
}

async function saveStaged(storage: StorageProvider, key: string, rec: StagedCardKey): Promise<void> {
  await storage.set(key, new TextEncoder().encode(JSON.stringify(rec)));
}

/**
 * The staged key, if the record was built on the keyring cached now and still
 * holds every cached entry plus a valid key at `card_address`.
 */
function reusableStaged(rec: StagedCardKey | null, localId: string, local: KeyringEntry[], decryptionKey: Uint8Array): KeyringEntry | null {
  if (!rec || rec.local_keyring_id !== localId) return null;
  let staged: KeyringEntry[];
  try {
    staged = decryptKeyring(base64UrlToBytes(rec.blob), decryptionKey);
  } catch {
    return null;
  }
  const addresses = new Set(staged.map((e) => e.cardAddress));
  const entry = staged.find((e) => e.cardAddress === rec.card_address);
  const ok = !!entry && keyringEntryIsConsistent(entry) && local.every((e) => addresses.has(e.cardAddress));
  const out = ok ? { cardAddress: entry!.cardAddress, privateKey: entry!.privateKey.slice() } : null;
  wipeEntries(staged);
  return out;
}

/**
 * Not exported. The sole path to a fresh card keypair in this module:
 * decrypt the cached keyring, append the new entry (or reuse the staged one),
 * upload the whole keyring to the wallet service and `await` its
 * confirmation, cache it locally — only then return the keypair to the caller.
 */
async function generateAndPersistCardKey(options: KeyringWriteOptions): Promise<GeneratedCardKey> {
  const { storageProvider: storage, decryptionKey } = options;
  const storageKey = options.storageKey ?? 'keyring';
  const stagedKey = storageKey + PENDING_CARD_KEY_SUFFIX;
  const currentBlob = await storage.get(storageKey);
  if (!currentBlob) {
    throw new KeyringSyncError('no_keyring', 'generateAndPersistCardKey: no keyring found in storage; cannot append a new card key.');
  }
  let existingEntries: KeyringEntry[];
  try {
    existingEntries = decryptKeyring(currentBlob, decryptionKey);
  } catch {
    throw new KeyringSyncError('keyring_mismatch', 'generateAndPersistCardKey: the cached keyring does not open under decryption_key.');
  }
  let newEntry: KeyringEntry | null = null;
  try {
    primaryKeyringEntry(existingEntries, options.cardHash);
    const localId = computeKeyringId(currentBlob);
    const staged = await loadStaged(storage, stagedKey);
    newEntry = reusableStaged(staged, localId, existingEntries, decryptionKey);

    let blob: Uint8Array;
    let expectedKeyringId: string;
    if (newEntry && staged) {
      blob = base64UrlToBytes(staged.blob);
      expectedKeyringId = staged.expected_keyring_id;
    } else {
      if (staged) await storage.delete(stagedKey);
      const keypair = mlDsa44GenerateKeypair();
      newEntry = { cardAddress: keccak256(keypair.publicKey), privateKey: keypair.secretKey };
      blob = encryptKeyring([...existingEntries, newEntry], decryptionKey);
      expectedKeyringId = localId;
      await saveStaged(storage, stagedKey, {
        v: 1,
        local_keyring_id: localId,
        expected_keyring_id: expectedKeyringId,
        blob: bytesToBase64Url(blob),
        card_address: newEntry.cardAddress,
      });
    }

    const cardAddress = newEntry.cardAddress;
    // The upload this whole module exists to enforce happens-before signing.
    const uploaded = await uploadKeyring({
      target: { transport: options.transport, cardHash: options.cardHash, sessionToken: options.sessionToken },
      decryptionKey,
      blob,
      expectedKeyringId,
      onRestage: (restaged, expected) =>
        saveStaged(storage, stagedKey, {
          v: 1,
          local_keyring_id: localId,
          expected_keyring_id: expected,
          blob: bytesToBase64Url(restaged),
          card_address: cardAddress,
        }),
    });

    // Confirmed by the service: cache it (its keyring_id is keccak256 of the
    // blob), then forget the staged record.
    await storage.set(storageKey, uploaded.blob);
    await storage.delete(stagedKey);

    const secretKey = newEntry.privateKey.slice();
    return { publicKey: mlDsa44GetPublicKey(secretKey), secretKey };
  } finally {
    wipeEntries(existingEntries);
    newEntry?.privateKey.fill(0);
  }
}

export interface AcceptTargetedOfferResult {
  countersignedOffer: CountersignedTargetedOffer;
  newCardPublicKey: Uint8Array;
}

/**
 * `card_offering_and_acceptance.md §Phase 5 Step 15`: generate the new card
 * key and persist it (wallet service first, then the local cache), add `recipient_pubkey`, and sign the offer plus
 * `recipient_pubkey` (excluding `holder_signature`/`press_signature`) with
 * the new key → `holder_signature`.
 *
 * Takes the already-{@link reviewTargetedOffer}-approved result, not a raw
 * offer — structurally, there's no way to reach this function without
 * having gone through the verification gate first.
 */
export async function acceptTargetedOfferAndCountersign(
  approved: ApprovedTargetedOffer,
  keyringWrite: KeyringWriteOptions
): Promise<AcceptTargetedOfferResult> {
  const { publicKey, secretKey } = await generateAndPersistCardKey(keyringWrite);

  const withRecipient = { ...approved.offer, recipient_pubkey: bytesToBase64Url(publicKey) };
  let holderSignature: Uint8Array;
  try {
    holderSignature = mlDsa44Sign(secretKey, canonicalize(withRecipient));
  } finally {
    secretKey.fill(0);
  }

  return {
    countersignedOffer: { ...withRecipient, holder_signature: bytesToBase64Url(holderSignature) },
    newCardPublicKey: publicKey,
  };
}

export interface OpenOfferClaimPayload {
  offer: SignedOpenCardOffer;
  recipient_pubkey: string;
}

export interface OpenOfferClaimSubmission {
  claim_payload: OpenOfferClaimPayload;
  recipient_signature: string;
}

export interface AcceptOpenOfferResult {
  claimSubmission: OpenOfferClaimSubmission;
  newCardPublicKey: Uint8Array;
}

/**
 * `open_offer_acceptance_new_wallet.md §Phase 3 Step 11` /
 * `open_offer_acceptance_existing_wallet.md §Phase 2 Step 6`: generate the
 * new card key, store the keyring with the wallet service and wait for its
 * confirmation (see the module doc), then sign `claim_payload = { offer,
 * recipient_pubkey }` with it → `recipient_signature`
 * (`protocol-objects.md §7 OpenOfferClaimSubmission`).
 */
export async function acceptOpenOfferAndCountersign(
  approved: ApprovedOpenOffer,
  keyringWrite: KeyringWriteOptions
): Promise<AcceptOpenOfferResult> {
  const { publicKey, secretKey } = await generateAndPersistCardKey(keyringWrite);

  const claimPayload: OpenOfferClaimPayload = {
    offer: approved.offer,
    recipient_pubkey: bytesToBase64Url(publicKey),
  };
  let recipientSignature: Uint8Array;
  try {
    recipientSignature = mlDsa44Sign(secretKey, canonicalize(claimPayload));
  } finally {
    secretKey.fill(0);
  }

  return {
    claimSubmission: { claim_payload: claimPayload, recipient_signature: bytesToBase64Url(recipientSignature) },
    newCardPublicKey: publicKey,
  };
}
