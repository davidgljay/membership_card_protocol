import { computeKeyringId, decryptKeyring, encryptKeyring, type KeyringEntry } from '../wallet/keyring.js';
import { accountKeyringEntry, KeyringSyncError, uploadKeyring, wipeEntries } from '../wallet/keyringSync.js';
import { withKeyringWriteLock, type KeyringWriteOptions } from './countersign.js';


/**
 * The card an open-offer acceptance made, as far as it is needed to claim it again: the offer it is for, the DID identifier and log (so a retry names the
 * same card), and the card's secrets in the card code's JSON form (press-core `cardSecretsToJson`). Secret: keep it in the keyring only.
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

const KIND = 'open-offer-card';
interface EntrySecrets extends StagedOfferCard { v: 1; kind: typeof KIND }
const isEntrySecrets = (x: unknown): x is EntrySecrets =>
  !!x && typeof x === 'object' && (x as EntrySecrets).kind === KIND && (x as EntrySecrets).v === 1 && typeof (x as EntrySecrets).offer === 'string';

/**
 * The store over the wallet's keyring. `signingKeyOf` takes the card's signing secret key out of the card code's secrets (press-core
 * `openOfferHolderKit.cardSigningKey` after `cardSecretsFromJson`); the entry's `privateKey` is that key, so recovery and the keyring merge read it
 * as any card key. The whole keyring, re-encrypted under the same `decryption_key`, is PUT to the wallet service as a keyring-only update naming the
 * keyring it replaces (`wallet/keyringSync.ts`, merging with the service's on a stale keyring), and only after the service confirms is it cached.
 * Writes are serialized per storage key with every other writer of the cached keyring.
 */
export function keyringOfferCardStore(options: KeyringWriteOptions, signingKeyOf: (secrets: unknown) => Uint8Array): OfferCardStore {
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
        const e = entries.find((x) => isEntrySecrets(x.secrets) && x.secrets.offer === offerObj);
        if (!e) return null;
        const { offer, scid, card, did_log, holder_key_ref, secrets } = e.secrets as EntrySecrets;
        return { offer, scid, card, did_log, holder_key_ref, secrets };
      } finally {
        wipeEntries(entries);
      }
    },
    persist(staged) {
      return withKeyringWriteLock(options, async () => {
        const { blob, entries } = await open();
        try {
          accountKeyringEntry(entries, options.walletId);
          const privateKey = signingKeyOf(staged.secrets).slice();
          const existing = entries.find((e) => e.cardAddress === staged.card);
          if (existing) {
            if (!sameBytes(existing.privateKey, privateKey)) {
              throw new KeyringSyncError('keyring_conflict', `The keyring already holds a different key for card ${staged.card}.`);
            }
            return; // the same card, stored by an earlier call that the service confirmed
          }
          const entry: KeyringEntry = { cardAddress: staged.card, privateKey, secrets: { v: 1, kind: KIND, ...staged } satisfies EntrySecrets };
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
