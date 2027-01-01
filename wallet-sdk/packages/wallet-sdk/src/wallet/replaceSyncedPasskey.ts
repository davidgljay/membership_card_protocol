import type { StorageProvider } from '@membership-card-protocol/app-sdk';
import { addBackupsFromDevice, removeBackup, type BackupFactorsInput } from './devices.js';
import { withUnlockedWallet, type UnlockOptions } from './deviceSession.js';
import { requestOutcome } from './httpJson.js';

/**
 * After a recovery the wallet replaces the synced passkey itself
 * (`wallet_backup_and_recovery.md` Process 3 step 13, David 2026-12-31):
 * it registers a new synced passkey (a 72-hour delayed `backup_add`) and, only
 * once that registration is live, schedules removal of every older synced
 * passkey (a 72-hour delayed `backup_removal`). The old passkey is never
 * removed before the new one is active, so the holder always has a synced
 * recovery method. If the new registration disappears (cancelled or failed)
 * nothing is removed and the next call starts again.
 *
 * Call it on every unlock after a recovery until it answers `done`. It keeps
 * its progress in `storage`, makes no network call while the new passkey is
 * still waiting out its delay, and is safe to call again after a restart.
 */

export type ReplaceSyncedPasskeyOutcome =
  | { stage: 'registered'; newBackupId: string; activeFrom: string }
  | { stage: 'waiting'; newBackupId: string; activeFrom: string }
  | { stage: 'removal-scheduled'; newBackupId: string; removals: Array<{ backupId: string; ok: boolean; executeAt?: string; reason?: string }> }
  | { stage: 'new-backup-missing'; newBackupId: string };

interface State {
  newBackupId: string;
  activeFrom: string;
  oldBackupIds: string[];
}

const STORAGE_KEY = 'replace-synced-passkey';
/** How long after its due time a still-missing new registration is treated as cancelled or failed. */
const GRACE_MS = 24 * 60 * 60 * 1000;

export interface ReplaceSyncedPasskeyOptions extends UnlockOptions {
  /** The synced-passkey registrations that existed before the recovery (the thief may hold them). */
  oldSyncedBackupIds: string[];
  notificationChannels: BackupFactorsInput['notificationChannels'];
  syncedPasskeyProvider?: BackupFactorsInput['syncedPasskeyProvider'];
  storage?: StorageProvider;
  now?: () => number;
}

async function load(storage: StorageProvider): Promise<State | undefined> {
  const raw = await storage.get(STORAGE_KEY);
  return raw ? (JSON.parse(new TextDecoder().decode(raw)) as State) : undefined;
}

export async function replaceSyncedPasskeyAfterRecovery(options: ReplaceSyncedPasskeyOptions): Promise<ReplaceSyncedPasskeyOutcome> {
  const storage = options.storage ?? options.storageProvider;
  const now = options.now ?? Date.now;
  const state = await load(storage);

  if (!state) {
    const { oldSyncedBackupIds: _old, storage: _storage, now: _now, syncedPasskeyProvider, ...unlock } = options;
    const res = await addBackupsFromDevice({
      ...unlock,
      syncedPasskey: true,
      ...(syncedPasskeyProvider ? { syncedPasskeyProvider } : {}),
    });
    const newBackupId = res.syncedPasskeyBackupId;
    if (!newBackupId) throw new Error('replaceSyncedPasskeyAfterRecovery: no synced passkey was registered.');
    const pending = res.pendingBackups.find((p) => p.backupId === newBackupId);
    const activeFrom = pending?.executeAt ?? new Date(now()).toISOString();
    await storage.set(
      STORAGE_KEY,
      new TextEncoder().encode(JSON.stringify({ newBackupId, activeFrom, oldBackupIds: options.oldSyncedBackupIds.filter((id) => id !== newBackupId) } satisfies State))
    );
    return { stage: 'registered', newBackupId, activeFrom };
  }

  if (now() < Date.parse(state.activeFrom)) {
    return { stage: 'waiting', newBackupId: state.newBackupId, activeFrom: state.activeFrom };
  }

  return withUnlockedWallet(options, async (w) => {
    const view = await requestOutcome<{ backup_id: string }>(
      options.transport,
      'GET',
      `/accounts/${w.walletId}/backups/${encodeURIComponent(state.newBackupId)}`,
      undefined,
      { authorization: `Bearer ${w.sessionToken}` }
    );
    if (view.status === 404 && now() < Date.parse(state.activeFrom) + GRACE_MS) {
      // The service's sweep may not have executed the add yet: wait, never register a second one.
      return { stage: 'waiting' as const, newBackupId: state.newBackupId, activeFrom: state.activeFrom };
    }
    if (view.status === 404) {
      // Cancelled or failed: remove nothing, forget it, and start again on the next call.
      await storage.delete(STORAGE_KEY);
      return { stage: 'new-backup-missing' as const, newBackupId: state.newBackupId };
    }
    if (view.status < 200 || view.status >= 300) {
      return { stage: 'waiting' as const, newBackupId: state.newBackupId, activeFrom: state.activeFrom };
    }
    const removals: Array<{ backupId: string; ok: boolean; executeAt?: string; reason?: string }> = [];
    for (const backupId of state.oldBackupIds) {
      const { oldSyncedBackupIds: _o, storage: _s, now: _n, syncedPasskeyProvider: _p, notificationChannels: _c, ...unlock } = options;
      const r = await removeBackup({ ...unlock, backupId });
      removals.push(r.ok ? { backupId, ok: true, executeAt: r.executeAt } : { backupId, ok: false, reason: r.reason });
    }
    await storage.delete(STORAGE_KEY);
    return { stage: 'removal-scheduled' as const, newBackupId: state.newBackupId, removals };
  });
}
