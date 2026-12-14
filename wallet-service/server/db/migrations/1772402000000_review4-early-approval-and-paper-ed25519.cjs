/**
 * Step 1.10 review 4 (spec-change-1.10-review4.md, parts 1 and 5, approved
 * by David as drafted, 2026-12-14).
 *
 *  - holder_devices.added_via_recovery_id (part 1): a recovery approved early
 *    (Process 2d) no longer authorizes the evicting `service_secret`
 *    rotation. It only adds the recovering device, the same as an immediate
 *    device add (`POST /accounts/{card_hash}/devices` with `recovery_id`).
 *    The column records which recovery added the device, so the add can be
 *    reversed by a backup factor for 7 days like a transfer add.
 *    `recovery_windows.approved_at` is the flag that a window was approved
 *    early; the rotation refuses any window that has it.
 *  - FLAG_SQL (part 5): `paper_verifier` becomes an Ed25519 public key
 *    derived from the paper secret, and a paper proof a signature. A paper
 *    backup registered before this migration holds a symmetric MAC key, so
 *    its proofs can never verify again: it is flagged `needs_reregistration`,
 *    and `verifyRecoveryProof` refuses a flagged backup. Only development
 *    accounts hold paper backups, so there is no transition period.
 */

exports.shorthands = undefined;

const FLAG_SQL = `UPDATE backup_registrations
  SET needs_reregistration = true
  WHERE type = 'paper' AND removed_at IS NULL`;

exports.FLAG_SQL = FLAG_SQL;

exports.up = (pgm) => {
  pgm.addColumns('holder_devices', {
    added_via_recovery_id: { type: 'uuid', references: 'recovery_windows(id)', onDelete: 'SET NULL' },
  });
  pgm.sql(FLAG_SQL);
};

// The flag cannot be told apart from flags set for other reasons, so down
// only drops the column.
exports.down = (pgm) => {
  pgm.dropColumns('holder_devices', ['added_via_recovery_id']);
};
