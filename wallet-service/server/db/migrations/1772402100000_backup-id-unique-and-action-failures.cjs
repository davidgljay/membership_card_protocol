/**
 * Step 1.10 review 5 (M1).
 *
 *  - A chosen `backup_id` was checked and then inserted with no lock, so two
 *    concurrent `POST /accounts/{card_hash}/backups` with one id could both
 *    queue a `backup_add`. When both came due, the second registration's
 *    primary-key violation rolled back every action claimed with it, for the
 *    holder and for the global sweep, on every run. A partial unique index now
 *    lets at most one live (not cancelled) `backup_add` hold a `ref`; the
 *    request path turns its 23505 into `409`. `backup_registrations.id` is
 *    already the primary key.
 *  - DEDUPE_SQL: before the index can exist, a duplicate already queued is
 *    cancelled (`cancelled_by = 'duplicate_backup_id'`): every pending
 *    `backup_add` whose ref another live `backup_add` holds that executed or
 *    was queued first, and every pending one whose ref is already a
 *    registration (it could only fail).
 *  - status 'failed', with failed_at and failure_reason: an action whose
 *    effect raised is marked failed under its own savepoint
 *    (src/security/execute.ts) instead of rolling back every other action
 *    claimed with it.
 */

exports.shorthands = undefined;

const DEDUPE_SQL = `UPDATE pending_security_actions p
  SET status = 'cancelled', cancelled_by = 'duplicate_backup_id', cancelled_at = now()
  WHERE p.kind = 'backup_add' AND p.status = 'pending' AND (
    EXISTS (
      SELECT 1 FROM pending_security_actions o
      WHERE o.kind = 'backup_add' AND o.ref = p.ref AND o.id <> p.id AND o.status <> 'cancelled'
        AND (o.status <> 'pending' OR (o.created_at, o.id) < (p.created_at, p.id))
    )
    OR EXISTS (SELECT 1 FROM backup_registrations b WHERE b.id::text = p.ref)
  )`;

const INDEX_NAME = 'pending_security_actions_backup_add_ref_key';

exports.DEDUPE_SQL = DEDUPE_SQL;
exports.INDEX_NAME = INDEX_NAME;

exports.up = (pgm) => {
  pgm.sql('ALTER TABLE pending_security_actions DROP CONSTRAINT IF EXISTS pending_security_actions_status_check');
  pgm.sql(
    "ALTER TABLE pending_security_actions ADD CONSTRAINT pending_security_actions_status_check CHECK (status IN ('pending', 'executed', 'cancelled', 'failed'))"
  );
  pgm.addColumns('pending_security_actions', {
    failed_at: { type: 'timestamptz' },
    failure_reason: { type: 'text' },
  });
  pgm.sql(DEDUPE_SQL);
  pgm.sql(`CREATE UNIQUE INDEX ${INDEX_NAME} ON pending_security_actions (ref) WHERE kind = 'backup_add' AND status <> 'cancelled'`);
};

// A failed action never took effect: down records it as cancelled.
exports.down = (pgm) => {
  pgm.sql(`DROP INDEX IF EXISTS ${INDEX_NAME}`);
  pgm.sql(
    "UPDATE pending_security_actions SET status = 'cancelled', cancelled_by = 'execution_failed', cancelled_at = coalesce(failed_at, now()) WHERE status = 'failed'"
  );
  pgm.dropColumns('pending_security_actions', ['failed_at', 'failure_reason']);
  pgm.sql('ALTER TABLE pending_security_actions DROP CONSTRAINT IF EXISTS pending_security_actions_status_check');
  pgm.sql(
    "ALTER TABLE pending_security_actions ADD CONSTRAINT pending_security_actions_status_check CHECK (status IN ('pending', 'executed', 'cancelled'))"
  );
};
