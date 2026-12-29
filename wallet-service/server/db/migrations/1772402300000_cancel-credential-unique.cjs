/**
 * Step 1.10 review 7 (approved by David, 2026-12-14).
 *
 * A backup factor's assertion names its backup by its cancel credential
 * (`findBackupByCancelCredential`), which took the oldest match: nothing kept
 * one account from registering one credential on two backups. Now a
 * `cancel_credential` is unique per account, among its live registrations and
 * its pending `backup_add`s. The request path (src/routes/create-backup.ts)
 * checks under a lock and answers `409`; the executor refuses a `backup_add`
 * whose credential became live; these indexes back both up.
 *
 *  - REGISTRATION_DEDUPE_SQL: before the index can exist, a live registration
 *    sharing its credential with an older live registration of the same
 *    account (by `created_at`, then `id`) loses the credential and is flagged
 *    `needs_reregistration`: it can no longer prove itself, so it can't start
 *    a recovery or cancel anything, and the holder registers it again. The
 *    oldest keeps it. Which one a thief planted can't be told from the rows;
 *    flagging the newer ones fails closed without removing anything.
 *  - PENDING_DEDUPE_SQL: a pending `backup_add` whose credential is a live
 *    registration's of the same account, or an older pending add's, is
 *    cancelled (`cancelled_by = 'duplicate_cancel_credential'`).
 *  - Two partial unique indexes: one live registration, and one pending
 *    `backup_add`, per (account, `webauthn_credential_id`).
 */

exports.shorthands = undefined;

const REGISTRATION_DEDUPE_SQL = `UPDATE backup_registrations b
  SET cancel_credential = NULL, needs_reregistration = true
  WHERE b.removed_at IS NULL AND b.cancel_credential IS NOT NULL AND EXISTS (
    SELECT 1 FROM backup_registrations o
    WHERE o.holder_id = b.holder_id AND o.id <> b.id AND o.removed_at IS NULL
      AND o.cancel_credential ->> 'webauthn_credential_id' = b.cancel_credential ->> 'webauthn_credential_id'
      AND (o.created_at, o.id) < (b.created_at, b.id)
  )`;

const PENDING_DEDUPE_SQL = `UPDATE pending_security_actions p
  SET status = 'cancelled', cancelled_by = 'duplicate_cancel_credential', cancelled_at = now()
  WHERE p.kind = 'backup_add' AND p.status = 'pending'
    AND p.payload -> 'backup' -> 'cancel_credential' ->> 'webauthn_credential_id' IS NOT NULL
    AND (
      EXISTS (
        SELECT 1 FROM backup_registrations b
        WHERE b.holder_id = p.holder_id AND b.removed_at IS NULL
          AND b.cancel_credential ->> 'webauthn_credential_id' = p.payload -> 'backup' -> 'cancel_credential' ->> 'webauthn_credential_id'
      )
      OR EXISTS (
        SELECT 1 FROM pending_security_actions o
        WHERE o.kind = 'backup_add' AND o.status = 'pending' AND o.holder_id = p.holder_id AND o.id <> p.id
          AND o.payload -> 'backup' -> 'cancel_credential' ->> 'webauthn_credential_id'
            = p.payload -> 'backup' -> 'cancel_credential' ->> 'webauthn_credential_id'
          AND (o.created_at, o.id) < (p.created_at, p.id)
      )
    )`;

const REGISTRATION_INDEX = 'backup_registrations_cancel_credential_key';
const PENDING_INDEX = 'pending_security_actions_backup_add_cancel_credential_key';

const REGISTRATION_INDEX_SQL = `CREATE UNIQUE INDEX ${REGISTRATION_INDEX} ON backup_registrations (holder_id, (cancel_credential ->> 'webauthn_credential_id'))
  WHERE removed_at IS NULL AND cancel_credential IS NOT NULL`;
const PENDING_INDEX_SQL = `CREATE UNIQUE INDEX ${PENDING_INDEX} ON pending_security_actions (holder_id, ((payload -> 'backup' -> 'cancel_credential' ->> 'webauthn_credential_id')))
  WHERE kind = 'backup_add' AND status = 'pending'`;

exports.REGISTRATION_DEDUPE_SQL = REGISTRATION_DEDUPE_SQL;
exports.PENDING_DEDUPE_SQL = PENDING_DEDUPE_SQL;
exports.REGISTRATION_INDEX = REGISTRATION_INDEX;
exports.PENDING_INDEX = PENDING_INDEX;
exports.REGISTRATION_INDEX_SQL = REGISTRATION_INDEX_SQL;
exports.PENDING_INDEX_SQL = PENDING_INDEX_SQL;

exports.up = (pgm) => {
  pgm.sql(REGISTRATION_DEDUPE_SQL);
  pgm.sql(PENDING_DEDUPE_SQL);
  pgm.sql(REGISTRATION_INDEX_SQL);
  pgm.sql(PENDING_INDEX_SQL);
};

// The deduped rows cannot be told from others: down only drops the indexes.
exports.down = (pgm) => {
  pgm.sql(`DROP INDEX IF EXISTS ${PENDING_INDEX}`);
  pgm.sql(`DROP INDEX IF EXISTS ${REGISTRATION_INDEX}`);
};
