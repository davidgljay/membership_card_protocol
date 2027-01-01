import { base64UrlToBytes } from '@membership-card-protocol/app-sdk';
import { didCardKeysFromSecretsJson, secretsJsonFromDidCardKeys } from '../wallet/cardKeys.js';
import { computeKeyringId, decryptKeyring, encryptKeyring, type KeyringEntry } from '../wallet/keyring.js';
import { accountKeyringEntry, KeyringSyncError, uploadKeyring, wipeEntries } from '../wallet/keyringSync.js';
import { withKeyringWriteLock, type KeyringWriteOptions } from './countersign.js';


/**
 * The card an open-offer acceptance made, as far as it is needed to claim it again: the offer it is for, the DID identifier and log (so a retry names the
 * same card), and the card's secrets in the card code's JSON form (press-core `cardSecretsToJson`, version 1). Secret: keep it in the keyring only. In the keyring they become `DidCardKeys`
 * (`wallet/cardKeys.ts`), without the recovery secret keys.
 */
export interface StagedOfferCard {
  /** The offer's registry object id (the link's `o`). */
  offer: string;
  scid: string;
  /** The card id (`cardIdFromScid(scid)`). */
  card: string;
  did_log: unknown;
  holder_key_ref: string;
  secrets: unknown;
}

/**
 * Where the new card's secrets go before anything is signed with them (design 2.7 step 9: "writes all of them to the keyring and waits for the wallet
 * service to confirm"), and where a retry of the same offer finds them again, so that one offer is never claimed with two different cards by one wallet.
 */
export interface OfferCardStore {
  /** The card an earlier attempt made for this offer object on this wallet, or null. */
  find(offerObj: string): Promise<StagedOfferCard | null>;
  /** Stores the card. Resolves only once it is durable: the wallet service holds the keyring that has it. Rejects otherwise, and then nothing may be signed. */
  persist(staged: StagedOfferCard): Promise<void>;
}

/** What the holder must keep on paper: the card's recovery secret keys, which the keyring never holds (`private_card_format.md` 3.5, 8). */
export interface RecoverySecrets { card: string; signing: Uint8Array; receiving: Uint8Array }

export interface KeyringOfferCardStoreOptions {
  /**
   * Called with the card's recovery secret keys before the keyring is stored, so the wallet can show them for paper. The keyring does not keep them: if this
   * rejects, `persist` rejects and nothing is stored or signed. Without it they are not kept anywhere (acceptable for a member card, which may go without a
   * recovery key; not for an issuer, policy or root card).
   */
  onRecoverySecrets?: (secrets: RecoverySecrets) => Promise<void>;
}

/**
 * The store over the wallet's keyring. The entry holds the card's keys as `DidCardKeys` (its `privateKey` is the card's signing key, so recovery and the keyring merge read it
 * as any card key). The whole keyring, re-encrypted under the same `decryption_key`, is PUT to the wallet service as a keyring-only update naming the
 * keyring it replaces (`wallet/keyringSync.ts`, merging with the service's on a stale keyring), and only after the service confirms is it cached.
 * Writes are serialized per storage key with every other writer of the cached keyring.
 */
export function keyringOfferCardStore(options: KeyringWriteOptions, storeOptions: KeyringOfferCardStoreOptions = {}): OfferCardStore {
  const storageKey = options.storageKey ?? 'keyring';
  const open = async (): Promise<{ blob: Uint8Array; entries: KeyringEntry[] }> => {
    const blob = await options.storageProvider.get(storageKey);
    if (!blob) throw new KeyringSyncError('no_keyring', 'keyringOfferCardStore: no keyring found in storage; cannot add a card.');
    try {
      return { blob, entries: decryptKeyring(blob, options.decryptionKey) };
    } catch {
      throw new KeyringSyncError('keyring_mismatch', 'keyringOfferCardStore: the cached keyring does not open under decryption_key.');
    }
  };
  return {
    async find(offerObj) {
      const { entries } = await open();
      try {
        const e = entries.find((x) => x.card?.origin?.offer === offerObj);
        if (!e?.card?.origin) return null;
        const keys = e.card, origin = e.card.origin!;
        return { offer: origin.offer, scid: keys.scid, card: keys.card, did_log: origin.didLog, holder_key_ref: origin.holderKeyRef, secrets: secretsJsonFromDidCardKeys(keys) };
      } finally {
        wipeEntries(entries);
      }
    },
    persist(staged) {
      return withKeyringWriteLock(options, async () => {
        const { blob, entries } = await open();
        try {
          accountKeyringEntry(entries, options.walletId);
          const keys = didCardKeysFromSecretsJson(staged.secrets, { scid: staged.scid, card: staged.card }, { offer: staged.offer, didLog: staged.did_log, holderKeyRef: staged.holder_key_ref });
          const privateKey = keys.signing.secretKey.slice();
          const existing = entries.find((e) => e.cardAddress === staged.card);
          if (existing) {
            if (!sameBytes(existing.privateKey, privateKey)) {
              throw new KeyringSyncError('keyring_conflict', `The keyring already holds a different key for card ${staged.card}.`);
            }
            return; // the same card, stored by an earlier call that the service confirmed
          }
          if (storeOptions.onRecoverySecrets) {
            const j = staged.secrets as { recovery: { sk: string }; rec_kem: { sk: string } };
            await storeOptions.onRecoverySecrets({ card: staged.card, signing: base64UrlToBytes(j.recovery.sk), receiving: base64UrlToBytes(j.rec_kem.sk) });
          }
          const entry: KeyringEntry = { cardAddress: staged.card, privateKey, card: keys };
          const next = encryptKeyring([...entries, entry], options.decryptionKey);
          const uploaded = await uploadKeyring({
            target: { transport: options.transport, walletId: options.walletId, sessionToken: options.sessionToken },
            decryptionKey: options.decryptionKey,
            blob: next,
            expectedKeyringId: computeKeyringId(blob),
          });
          await options.storageProvider.set(storageKey, uploaded.blob);
        } finally {
          wipeEntries(entries);
        }
      });
    },
  };
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}
