/**
 * Step 1.10 review 3 (spec-change-1.10-review3.md, approved by David as
 * drafted, 2026-12-13): a recovery must prove the backup factor.
 *
 *  - backup_registrations.type gains 'paper'.
 *  - backup_registrations.paper_verifier: for a paper backup, the
 *    `recovery_mac_key` derived from the paper secret on the holder's device
 *    (wallet_backup_and_recovery.md §Byte Formats, Paper recovery proof). The
 *    service checks a recovery initiation's MAC against it; it never sees the
 *    paper secret or the wrap key. Required for type 'paper', refused
 *    otherwise.
 */

exports.shorthands = undefined;

exports.up = (pgm) => {
  pgm.addColumns('backup_registrations', { paper_verifier: { type: 'text' } });
  pgm.sql('ALTER TABLE backup_registrations DROP CONSTRAINT IF EXISTS backup_registrations_type_check');
  pgm.sql("ALTER TABLE backup_registrations ADD CONSTRAINT backup_registrations_type_check CHECK (type IN ('synced_passkey', 'yubikey', 'paper'))");
  pgm.sql(
    "ALTER TABLE backup_registrations ADD CONSTRAINT backup_registrations_paper_verifier_check CHECK ((type = 'paper') = (paper_verifier IS NOT NULL) OR removed_at IS NOT NULL)"
  );
};

exports.down = (pgm) => {
  pgm.sql('ALTER TABLE backup_registrations DROP CONSTRAINT IF EXISTS backup_registrations_paper_verifier_check');
  pgm.sql("DELETE FROM backup_registrations WHERE type = 'paper'");
  pgm.sql('ALTER TABLE backup_registrations DROP CONSTRAINT IF EXISTS backup_registrations_type_check');
  pgm.sql("ALTER TABLE backup_registrations ADD CONSTRAINT backup_registrations_type_check CHECK (type IN ('synced_passkey', 'yubikey'))");
  pgm.dropColumns('backup_registrations', ['paper_verifier']);
};
