/**
 * Step 1.10 review 5 (L2).
 *
 * Migration 1772402000000's FLAG_SQL flagged every paper backup registered
 * under the old rule, whose `paper_verifier` is a symmetric MAC key (review 4,
 * part 5), but not a paper `backup_add` still queued then: it executes into a
 * registration that holds the MAC key, is not flagged, and can never verify a
 * recovery. A 32-byte MAC key cannot be told from an Ed25519 public key by its
 * bytes, so the cut is time: every paper add queued before 1772402000000 ran
 * (its `pgmigrations.run_on`) was validated under the MAC rule.
 *
 *  - QUEUED_FLAG_SQL: such an add still pending carries
 *    `needs_reregistration: true` in its payload; the executor
 *    (src/security/execute.ts) registers it flagged, and
 *    `verifyRecoveryProof` refuses a flagged backup.
 *  - EXECUTED_FLAG_SQL: one that already executed after 1772402000000 is
 *    flagged where it stands.
 */

exports.shorthands = undefined;

const REVIEW4_MIGRATION = '1772402000000_review4-early-approval-and-paper-ed25519';
const CUTOFF = `(SELECT run_on FROM pgmigrations WHERE name = '${REVIEW4_MIGRATION}')`;

const QUEUED_FLAG_SQL = `UPDATE pending_security_actions
  SET payload = jsonb_set(payload, '{backup,needs_reregistration}', 'true'::jsonb)
  WHERE kind = 'backup_add' AND status = 'pending' AND payload -> 'backup' ->> 'type' = 'paper'
    AND created_at < ${CUTOFF}`;

const EXECUTED_FLAG_SQL = `UPDATE backup_registrations b
  SET needs_reregistration = true
  FROM pending_security_actions s
  WHERE s.kind = 'backup_add' AND s.status = 'executed' AND s.payload -> 'backup' ->> 'type' = 'paper'
    AND s.created_at < ${CUTOFF}
    AND b.id::text = s.ref AND b.type = 'paper' AND b.removed_at IS NULL`;

exports.QUEUED_FLAG_SQL = QUEUED_FLAG_SQL;
exports.EXECUTED_FLAG_SQL = EXECUTED_FLAG_SQL;

exports.up = (pgm) => {
  pgm.sql(QUEUED_FLAG_SQL);
  pgm.sql(EXECUTED_FLAG_SQL);
};

// The flags cannot be told apart from flags set for other reasons: down is a no-op.
exports.down = () => {};
