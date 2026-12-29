/**
 * Step 1.10 security fixes (spec change approved 2026-12-13,
 * plans/wallet-site/spec-change-1.10-security.md):
 *
 *  - pending_security_actions.kind gains 'backup_add': after the wallet's
 *    first setup, registering a backup factor waits 72 hours like a device add
 *    (wallet.md §7.4, wallet_backup_and_recovery.md Process 1). The
 *    registration itself is held in the action's payload and inserted only
 *    when the action executes.
 *  - recovery_windows.rotation_used_at: a `service_secret` rotation
 *    (`PUT /accounts/{card_hash}/keyring`, `rotate_service_secret: true`)
 *    names a released or approved recovery, and each recovery authorizes one
 *    rotation (wallet.md §7.3, Process 3).
 */

exports.shorthands = undefined;

const KINDS_BEFORE = "('device_add', 'device_removal_final', 'notification_channels_change', 'backup_removal')";
const KINDS_AFTER = "('device_add', 'device_removal_final', 'notification_channels_change', 'backup_removal', 'backup_add')";

exports.up = (pgm) => {
  pgm.sql('ALTER TABLE pending_security_actions DROP CONSTRAINT IF EXISTS pending_security_actions_kind_check');
  pgm.sql(`ALTER TABLE pending_security_actions ADD CONSTRAINT pending_security_actions_kind_check CHECK (kind IN ${KINDS_AFTER})`);
  pgm.addColumns('recovery_windows', { rotation_used_at: { type: 'timestamptz' } });
};

exports.down = (pgm) => {
  pgm.dropColumns('recovery_windows', ['rotation_used_at']);
  pgm.sql("DELETE FROM pending_security_actions WHERE kind = 'backup_add'");
  pgm.sql('ALTER TABLE pending_security_actions DROP CONSTRAINT IF EXISTS pending_security_actions_kind_check');
  pgm.sql(`ALTER TABLE pending_security_actions ADD CONSTRAINT pending_security_actions_kind_check CHECK (kind IN ${KINDS_BEFORE})`);
};
