/**
 * WHO MAY CANCEL A PENDING RECOVERY: the one place this decision lives.
 *
 * OQ-DEVICE-2 (wallet_backup_and_recovery.md), resolved 2026-12-13 by David:
 *  - a recovery started with a YubiKey can be cancelled only by a different
 *    backup factor's cancel_credential, never by the primary card key, so a
 *    thief holding an unlocked device can't block it;
 *  - a recovery started with the synced passkey or the paper code can still be
 *    cancelled by the primary card key (the holder's defence against a
 *    taken-over Apple/Google account or a stolen sheet), or by a different
 *    backup factor;
 *  - the registration that started a recovery can never cancel it with its
 *    own cancel credential.
 * Both cancel paths (src/routes/recovery-actions.ts) call this before acting.
 */

import type { BackupType } from '../../server/db/backups.js';

export type RecoveryCanceller =
  | { kind: 'primary_card_key' }
  | { kind: 'backup_cancel_credential'; backupId: string };

export interface RecoveryStartedWith {
  backupId: string;
  type: BackupType;
}

export function mayCancelRecovery(startedWith: RecoveryStartedWith, canceller: RecoveryCanceller): boolean {
  switch (canceller.kind) {
    case 'primary_card_key':
      return startedWith.type !== 'yubikey';
    case 'backup_cancel_credential':
      return canceller.backupId !== startedWith.backupId;
  }
}
