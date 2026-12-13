/**
 * Step 1.10 security review 2 (M2): 1772401400000 added
 * recovery_windows.rotation_used_at but left every recovery released before
 * it NULL, so each of those old recoveries could still authorize one
 * `service_secret` rotation (`PUT /accounts/{card_hash}/keyring`,
 * `rotate_service_secret: true`; wallet.md §7.3, Process 3). A recovery
 * released before this release was completed under the old protocol, so it
 * is marked spent here. Approved-but-unreleased (status 'pending') windows
 * are left alone: they may be a recovery still in flight.
 *
 * A new migration rather than an amendment of 1772401400000, because
 * databases that already ran that one would never pick the backfill up.
 */

exports.shorthands = undefined;

const BACKFILL_SQL = `UPDATE recovery_windows
  SET rotation_used_at = coalesce(released_at, now())
  WHERE status = 'released' AND rotation_used_at IS NULL`;

exports.BACKFILL_SQL = BACKFILL_SQL;

exports.up = (pgm) => {
  pgm.sql(BACKFILL_SQL);
};

// The backfill cannot be told apart from rotations that really happened, so
// down leaves the data as it is.
exports.down = () => {};
