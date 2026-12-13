/**
 * Step 1.10 review 4 (L3): clean up what the old no-proof recovery rule left
 * behind. Review 3 (1772401800000_recovery-backup-proof) made a recovery prove
 * the backup factor, but did not touch rows created before it.
 *
 *  - VOID_SQL: every recovery window opened under the old rule that is still
 *    open (pending, approved early, or released and never spent on a
 *    rotation) is cancelled. A window carries no proof marker, so "opened
 *    under the old rule" is "initiated before 1772401800000 ran" (its run_on
 *    in pgmigrations; when both run in one batch, now(), i.e. every existing
 *    window). A cancelled window can no longer be released or spend a
 *    rotation; a holder who really is recovering starts again with a proof.
 *  - backup_registrations.needs_reregistration, and FLAG_SQL: a live
 *    synced_passkey or YubiKey backup registered without a cancel_credential
 *    can never prove itself, so it can never start a recovery. It is flagged,
 *    and GET /accounts/{card_hash}/backups/{backup_id} returns the flag so the
 *    holder's client can warn them and register it again. New registrations
 *    always carry a cancel_credential (create-backup.ts), so the default is
 *    false.
 */

exports.shorthands = undefined;

const VOID_SQL = `UPDATE recovery_windows
  SET status = 'cancelled', cancelled_at = now()
  WHERE initiated_at < coalesce(
      (SELECT run_on FROM pgmigrations WHERE name = '1772401800000_recovery-backup-proof'),
      now()
    )
    AND (status = 'pending' OR (status = 'released' AND rotation_used_at IS NULL))`;

const FLAG_SQL = `UPDATE backup_registrations
  SET needs_reregistration = true
  WHERE type IN ('synced_passkey', 'yubikey') AND cancel_credential IS NULL AND removed_at IS NULL`;

exports.VOID_SQL = VOID_SQL;
exports.FLAG_SQL = FLAG_SQL;

exports.up = (pgm) => {
  pgm.addColumns('backup_registrations', {
    needs_reregistration: { type: 'boolean', notNull: true, default: false },
  });
  pgm.sql(FLAG_SQL);
  pgm.sql(VOID_SQL);
};

// The cancelled windows cannot be told apart from ones cancelled for other
// reasons, so down only drops the flag column.
exports.down = (pgm) => {
  pgm.dropColumns('backup_registrations', ['needs_reregistration']);
};
