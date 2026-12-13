/**
 * WHO MAY CANCEL A PENDING RECOVERY: the one place this decision lives.
 *
 * OQ-DEVICE-2 (wallet_backup_and_recovery.md, still open): "The primary card key
 * can cancel any recovery, so a thief holding an unlocked device can block every
 * recovery attempt. Should a recovery started with a YubiKey be cancellable only
 * by a backup factor (or not by the primary card key alone)?"
 *
 * Until that is decided this keeps today's rule:
 *  - the primary card key cancels any recovery, whatever started it;
 *  - a backup factor's cancel_credential cancels a recovery started with a
 *    DIFFERENT backup registration (v0.5); the registration that started the
 *    recovery cannot cancel its own recovery with its cancel credential.
 *
 * If OQ-DEVICE-2 resolves to "a YubiKey-started recovery is not cancellable by
 * the primary key alone", change `mayCancelRecovery` only. Both cancel paths
 * (src/routes/recovery-actions.ts) call it before acting.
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
      return true;
    case 'backup_cancel_credential':
      return canceller.backupId !== startedWith.backupId;
  }
}
