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
  accountKeyringEntry,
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
 * Legacy open-offer flow only: its card id is still `keccak256(card public key)`, so a staged or issued entry is checked against its key.
 * The flows on the private card format (`cardCreation.ts`) name a card by the hash of its DID identifier, which no key determines.
 */
function legacyCardEntryMatchesKey(entry: KeyringEntry): boolean {
  try {
    return keccak256(mlDsa44GetPublicKey(entry.privateKey)) === entry.cardAddress;
  } catch {
    return false;
  }
}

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
 * Failure and retry (deterministic reuse, bound to the offer): before the
 * upload, the new keyring (ciphertext under `decryption_key`, like the cached
 * keyring itself) is staged locally under `<storageKey>:pending-card-key`,
 * together with the cached keyring it was built on and the offer it is for
 * (`offer_digest`, keccak256 of the canonicalized offer). If the upload fails,
 * nothing is signed, the cached keyring is unchanged, and the staged record
 * stays. The next acceptance of the SAME offer on this device reuses that
 * staged key and resends the same keyring, so a key that might already have
 * reached the service is not shadowed by a second one for that offer. An
 * acceptance of a DIFFERENT offer never gets the staged key: it uploads the
 * staged keyring (the staged key may already be at the service and is kept)
 * plus a fresh key, and signs with the fresh key only; the staged key never
 * signs anything. If the cached keyring changed since the record was staged,
 * the record is dropped and a fresh key generated; any copy of the dropped key
 * the service already held stays there (keys are only ever added) and is
 * merged back in by the stale-keyring path. If an earlier attempt's answer was
 * lost after the service stored the keyring, the retry gets `409
 * stale_keyring`, finds the service already holds exactly this keyring, and
 * proceeds.
 *
 * Once the service confirms, the keyring is cached, the offer is recorded as
 * issued (`<storageKey>:issued-card-keys`: offer digest and card address, both
 * public) and the staged record is consumed, all before the key is returned.
 * A later call for the same offer (a retry after the claim submission failed,
 * or a duplicate call) gets the same confirmed key again instead of a new one,
 * so one offer is never signed by two different card keys.
 *
 * Concurrency: calls are serialized per `storageKey`, in this JavaScript
 * context by an in-process queue, and across contexts sharing the storage
 * (tabs, workers) by Web Locks where the platform has them or by the
 * `lock` the host passes in `KeyringWriteOptions`. Without that, two calls
 * could read the same staged record and both use it.
 */

/**
 * A lock held across every JavaScript context that shares this storage (other
 * tabs, workers, processes): `lock(name, fn)` runs `fn` while holding `name`
 * and resolves to its result. Defaults to Web Locks (`navigator.locks`) where
 * the platform has them; React Native and Node have none, so a host whose
 * storage is shared between contexts there must supply one.
 */
export type KeyringLock = <T>(name: string, fn: () => Promise<T>) => Promise<T>;

export interface KeyringWriteOptions extends KeyringSyncTarget {
  storageProvider: StorageProvider;
  /** The wallet's current `decryption_key` — caller-supplied, since neither `setupWallet` nor `recoverWallet` ever return it (see their own docs). */
  decryptionKey: Uint8Array;
  /** Defaults to `'keyring'`, matching `setupWallet.ts`/`recovery.ts`. */
  storageKey?: string;
  /**
   * Serializes card-key generation with other JavaScript contexts sharing this
   * storage (see {@link KeyringLock}). Calls in this context are always
   * serialized per `storageKey`, with or without it.
   */
  lock?: KeyringLock;
}

/** Storage key suffix of the staged, not yet confirmed card key (see the module doc). */
export const PENDING_CARD_KEY_SUFFIX = ':pending-card-key';
/** Storage key suffix of the offers whose confirmed card key was handed out (offer digest → card address; public). */
export const ISSUED_CARD_KEYS_SUFFIX = ':issued-card-keys';
/** Name prefix of the cross-context lock (Web Locks or `KeyringWriteOptions.lock`). */
export const CARD_KEY_LOCK_PREFIX = 'membership-card-protocol/card-key/';

/** Issued records kept (newest last). */
const MAX_ISSUED = 32;

interface StagedCardKey {
  /** 2 since records are bound to an offer; a version-1 record is bound to none. */
  v: 1 | 2;
  /** {@link offerDigest} of the offer the staged key is for (absent in version 1). */
  offer_digest?: string;
  /** keccak256 of the cached keyring this record was built on. */
  local_keyring_id: string;
  /** The service keyring the staged keyring replaces (`expected_keyring_id`). */
  expected_keyring_id: string;
  /** The keyring to install, ciphertext under `decryption_key`. */
  blob: string;
  /** Address of the staged card key inside `blob`. */
  card_address: string;
}

interface IssuedCardKey {
  offer_digest: string;
  card_address: string;
}

interface GeneratedCardKey {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

/** keccak256 of the canonicalized offer: what a staged or issued card key is bound to. */
export function offerDigest(offer: unknown): string {
  return keccak256(canonicalize(offer));
}

async function loadJson<T>(storage: StorageProvider, key: string): Promise<T | null> {
  const raw = await storage.get(key);
  if (!raw) return null;
  try {
    return JSON.parse(new TextDecoder().decode(raw)) as T;
  } catch {
    return null;
  }
}

async function saveJson(storage: StorageProvider, key: string, value: unknown): Promise<void> {
  await storage.set(key, new TextEncoder().encode(JSON.stringify(value)));
}

async function loadStaged(storage: StorageProvider, key: string): Promise<StagedCardKey | null> {
  const rec = await loadJson<StagedCardKey>(storage, key);
  return rec && (rec.v === 1 || rec.v === 2) ? rec : null;
}

async function loadIssued(storage: StorageProvider, key: string): Promise<IssuedCardKey[]> {
  const list = await loadJson<IssuedCardKey[]>(storage, key);
  return Array.isArray(list) ? list.filter((r) => typeof r?.offer_digest === 'string' && typeof r?.card_address === 'string') : [];
}

/**
 * The staged keyring, if the record was built on the keyring cached now
 * (`local_keyring_id`), still holds every cached entry with the same private
 * key, and holds a valid key at `card_address`. The caller wipes `entries`.
 */
function usableStaged(
  rec: StagedCardKey | null,
  localId: string,
  local: KeyringEntry[],
  decryptionKey: Uint8Array
): { entries: KeyringEntry[]; entry: KeyringEntry } | null {
  if (!rec || rec.local_keyring_id !== localId) return null;
  let staged: KeyringEntry[];
  try {
    staged = decryptKeyring(base64UrlToBytes(rec.blob), decryptionKey);
  } catch {
    return null;
  }
  const byAddress = new Map(staged.map((e) => [e.cardAddress, e.privateKey]));
  const entry = staged.find((e) => e.cardAddress === rec.card_address);
  const superset = local.every((e) => {
    const k = byAddress.get(e.cardAddress);
    return k !== undefined && bytesEqual(k, e.privateKey);
  });
  if (!entry || !legacyCardEntryMatchesKey(entry) || !superset) {
    wipeEntries(staged);
    return null;
  }
  return { entries: staged, entry };
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

/** Tail of the queue of card-key generations per storage key, in this JavaScript context. */
const inProcessQueues = new Map<string, Promise<void>>();

async function withInProcessMutex<T>(key: string, fn: () => Promise<T>): Promise<T> {
  const previous = inProcessQueues.get(key) ?? Promise.resolve();
  let release!: () => void;
  const done = new Promise<void>((resolve) => {
    release = resolve;
  });
  const tail = previous.then(() => done);
  inProcessQueues.set(key, tail);
  await previous;
  try {
    return await fn();
  } finally {
    release();
    if (inProcessQueues.get(key) === tail) inProcessQueues.delete(key);
  }
}

interface LockManagerLike {
  request<T>(name: string, callback: () => Promise<T>): Promise<T>;
}

/** Web Locks, where the platform has them. */
function platformLock(): KeyringLock | undefined {
  const locks = (globalThis as { navigator?: { locks?: LockManagerLike } }).navigator?.locks;
  if (!locks || typeof locks.request !== 'function') return undefined;
  return <T>(name: string, fn: () => Promise<T>) => locks.request<T>(name, fn);
}

/**
 * Not exported from the package. The sole path to a card keypair in this
 * module, for the offer whose {@link offerDigest} is `digest`: one call at a
 * time per `storageKey` (in this context, and across contexts through the
 * lock), see the module doc.
 */
async function generateAndPersistCardKey(options: KeyringWriteOptions, digest: string): Promise<GeneratedCardKey> {
  const storageKey = options.storageKey ?? 'keyring';
  const crossContext = options.lock ?? platformLock();
  return withInProcessMutex(storageKey, () =>
    crossContext ? crossContext(CARD_KEY_LOCK_PREFIX + storageKey, () => persistCardKey(options, storageKey, digest)) : persistCardKey(options, storageKey, digest)
  );
}

/**
 * Decrypt the cached keyring; hand back the confirmed key already issued for
 * this offer, if any; else take the key staged for this offer or a fresh one
 * (a key staged for another offer stays in the keyring but is never handed
 * out), upload the whole keyring to the wallet service and `await` its
 * confirmation, cache it, record the offer as issued and consume the staged
 * record: only then return the keypair to the caller.
 */
async function persistCardKey(options: KeyringWriteOptions, storageKey: string, digest: string): Promise<GeneratedCardKey> {
  const { storageProvider: storage, decryptionKey } = options;
  const stagedKey = storageKey + PENDING_CARD_KEY_SUFFIX;
  const issuedKey = storageKey + ISSUED_CARD_KEYS_SUFFIX;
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
  let stagedEntries: KeyringEntry[] = [];
  try {
    accountKeyringEntry(existingEntries, options.walletId);
    const localId = computeKeyringId(currentBlob);

    // This offer already got a key the service confirmed (an earlier call, or
    // a concurrent one queued ahead of this): the same key again, so one offer
    // is never signed by two different card keys.
    const issued = await loadIssued(storage, issuedKey);
    const already = issued.find((r) => r.offer_digest === digest);
    const issuedEntry = already && existingEntries.find((e) => e.cardAddress === already.card_address);
    if (issuedEntry && legacyCardEntryMatchesKey(issuedEntry)) {
      const secretKey = issuedEntry.privateKey.slice();
      return { publicKey: mlDsa44GetPublicKey(secretKey), secretKey };
    }

    const staged = await loadStaged(storage, stagedKey);
    const usable = usableStaged(staged, localId, existingEntries, decryptionKey);
    if (usable) stagedEntries = usable.entries;

    let blob: Uint8Array;
    let expectedKeyringId: string;
    if (usable && staged && staged.offer_digest === digest) {
      // The key staged for this very offer by an attempt whose upload failed.
      newEntry = { cardAddress: usable.entry.cardAddress, privateKey: usable.entry.privateKey.slice() };
      blob = base64UrlToBytes(staged.blob);
      expectedKeyringId = staged.expected_keyring_id;
    } else {
      const keypair = mlDsa44GenerateKeypair();
      newEntry = { cardAddress: keccak256(keypair.publicKey), privateKey: keypair.secretKey };
      if (usable && staged) {
        // A key staged for another offer (or a version-1 record, bound to
        // none) may already be at the service: it stays in the keyring, but it
        // never signs anything. The fresh key is added next to it.
        blob = encryptKeyring([...usable.entries, newEntry], decryptionKey);
        expectedKeyringId = staged.expected_keyring_id;
      } else {
        blob = encryptKeyring([...existingEntries, newEntry], decryptionKey);
        expectedKeyringId = localId;
      }
      const record: StagedCardKey = {
        v: 2,
        offer_digest: digest,
        local_keyring_id: localId,
        expected_keyring_id: expectedKeyringId,
        blob: bytesToBase64Url(blob),
        card_address: newEntry.cardAddress,
      };
      await saveJson(storage, stagedKey, record);
    }

    const cardAddress = newEntry.cardAddress;
    // The upload this whole module exists to enforce happens-before signing.
    const uploaded = await uploadKeyring({
      target: { transport: options.transport, walletId: options.walletId, sessionToken: options.sessionToken },
      decryptionKey,
      blob,
      expectedKeyringId,
      onRestage: (restaged, expected) =>
        saveJson(storage, stagedKey, {
          v: 2,
          offer_digest: digest,
          local_keyring_id: localId,
          expected_keyring_id: expected,
          blob: bytesToBase64Url(restaged),
          card_address: cardAddress,
        } satisfies StagedCardKey),
    });

    // Confirmed by the service: cache it (its keyring_id is keccak256 of the
    // blob), record the offer as issued, and consume the staged record, all
    // before the key leaves this function.
    await storage.set(storageKey, uploaded.blob);
    await saveJson(storage, issuedKey, [...issued.filter((r) => r.offer_digest !== digest), { offer_digest: digest, card_address: cardAddress }].slice(-MAX_ISSUED));
    await storage.delete(stagedKey);

    const secretKey = newEntry.privateKey.slice();
    return { publicKey: mlDsa44GetPublicKey(secretKey), secretKey };
  } finally {
    wipeEntries(existingEntries);
    wipeEntries(stagedEntries);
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
  const { publicKey, secretKey } = await generateAndPersistCardKey(keyringWrite, offerDigest(approved.offer));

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
  const { publicKey, secretKey } = await generateAndPersistCardKey(keyringWrite, offerDigest(approved.offer));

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
