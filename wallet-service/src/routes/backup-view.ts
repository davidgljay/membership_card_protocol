/**
 * The body of GET /accounts/{card_hash}/backups/{backup_id} (wallet.md §7):
 * every field except `wrapped_blob`, which is only ever returned to the
 * holder's own client at registration and to the recovering device at key
 * release (Step 3.5), never on lookup.
 */

import type { BackupRegistrationRow, BackupType, NotificationChannels } from '../../server/db/backups.js';

export interface BackupView {
  backup_id: string;
  type: BackupType;
  keyring_id: string;
  notification_channels: NotificationChannels;
  cancellation_pubkey: string;
  /**
   * Review 4 (L3): true when this backup can never start a recovery (a
   * synced_passkey or YubiKey backup registered before review 3 without its
   * own WebAuthn credential). The client warns the holder to register it again.
   */
  needs_reregistration: boolean;
  created_at: string;
}

export function backupView(backup: BackupRegistrationRow): BackupView {
  return {
    backup_id: backup.id,
    type: backup.type,
    keyring_id: backup.keyring_id,
    notification_channels: backup.notification_channels,
    cancellation_pubkey: backup.cancellation_pubkey,
    needs_reregistration: backup.needs_reregistration,
    created_at: backup.created_at.toISOString(),
  };
}
