import { withUnlockedWallet, type UnlockOptions } from './deviceSession.js';
import { syncKeyringWithService, type SyncKeyringResult } from './keyringSync.js';

/**
 * Unlocks the wallet with this device's passkey and brings the keyring the
 * wallet service holds up to date with this device's (`syncKeyringWithService`):
 * every card key this device holds ends up in the service's keyring, so every
 * backup can recover it (wallet_backup_and_recovery.md §Keyring Storage and
 * Replication, "Cards accepted after setup"; Process 4, "Cards another device
 * added").
 *
 * The host never sees key material: the unlock is scoped to this call and wiped
 * when it settles (README, "the primary card private key never leaves" the SDK).
 * The result is public: the outcome, the keyring id, and the card addresses the
 * keyring now holds. Throws `KeyringSyncError` or `DeviceAccessError`.
 */
export async function backUpKeyring(options: UnlockOptions): Promise<SyncKeyringResult> {
  return withUnlockedWallet(options, (wallet) =>
    syncKeyringWithService({
      transport: options.transport,
      cardHash: wallet.cardHash,
      sessionToken: wallet.sessionToken,
      storageProvider: options.storageProvider,
      decryptionKey: wallet.decryptionKey,
      ...(options.storageKey !== undefined ? { storageKey: options.storageKey } : {}),
    }),
  );
}
