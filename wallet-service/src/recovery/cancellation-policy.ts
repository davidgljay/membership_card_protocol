/**
 * WHO MAY CANCEL A PENDING RECOVERY, AND WHICH BACKUP FACTOR MAY UNDO WHAT
 * ANOTHER DID: the one place these decisions live.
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
 *
 * Review 4, part 2 (spec-change-1.10-review4.md, approved by David as
 * drafted, 2026-12-14): the synced passkey lives in the platform keychain of
 * the setup phone, so it is assumed present on every holder device a thief
 * might hold. It therefore never undoes or overrides what a YubiKey did:
 *  - it can't cancel a recovery started with a YubiKey;
 *  - it can't restore a device that a YubiKey restore suspended (the issuer
 *    of the removal the YubiKey undid, OQ-DEVICE-4);
 *  - it can't reverse a device that a YubiKey restored.
 * A YubiKey can still do all of these to the synced passkey's actions, and two
 * registrations of the same type are equals.
 *
 * Review 5 (spec-change-1.10-review5.md, approved by David as drafted,
 * 2026-12-14):
 *  - part 1: a pending recovery blocks removing its backup only for a
 *    YubiKey (`blocksRemovalWhileRecovering`). A synced-passkey or paper
 *    recovery can be cancelled by the primary card key anyway, so the block
 *    protected nothing, and it let a thief holding the old synced passkey keep
 *    the holder from removing it by starting recoveries;
 *  - part 3: a device a recovery added is weighed as that recovery's backup
 *    factor, so the synced passkey can't reverse a device a YubiKey recovery
 *    added (`mayOverrideBackupFactor`).
 *
 * Every path that acts on these (src/routes/recovery-actions.ts,
 * src/routes/devices.ts, src/security/execute.ts) calls this module before
 * acting.
 */

import type { BackupType } from '../../server/db/backups.js';

export type RecoveryCanceller =
  | { kind: 'primary_card_key' }
  | { kind: 'backup_cancel_credential'; backupId: string; type: BackupType };

export interface RecoveryStartedWith {
  backupId: string;
  type: BackupType;
}

/**
 * True when a backup factor of type `actor` may undo or override something a
 * factor of type `original` did or started. Only one pair is refused: the
 * synced passkey against the YubiKey (review 4, part 2).
 */
export function mayOverrideBackupFactor(actor: BackupType, original: BackupType): boolean {
  return !(actor === 'synced_passkey' && original === 'yubikey');
}

export function mayCancelRecovery(startedWith: RecoveryStartedWith, canceller: RecoveryCanceller): boolean {
  switch (canceller.kind) {
    case 'primary_card_key':
      return startedWith.type !== 'yubikey';
    case 'backup_cancel_credential':
      return canceller.backupId !== startedWith.backupId && mayOverrideBackupFactor(canceller.type, startedWith.type);
  }
}

/**
 * Whether a pending recovery started by a backup of this type blocks that
 * backup's removal (review 5, part 1): only a YubiKey's, the one recovery the
 * primary card key cannot cancel (OQ-DEVICE-2). Removing any other backup
 * cancels its pending recovery (`softRemoveBackupRegistration`).
 */
export function blocksRemovalWhileRecovering(type: BackupType): boolean {
  return type === 'yubikey';
}
