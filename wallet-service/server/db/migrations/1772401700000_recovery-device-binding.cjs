/**
 * Step 1.10 review 2 (spec-change-1.10-review2.md, approved by David
 * 2026-12-13):
 *
 *  - H1: recovery_windows.recovering_credential_id / recovering_public_key.
 *    `POST /accounts/{card_hash}/recovery` records the WebAuthn credential of
 *    the device that started the recovery, and the `service_secret` rotation
 *    that spends the recovery must keep exactly that device (wallet.md §7.3).
 *    Windows opened before this migration have none, so no rotation can spend
 *    them: the holder starts the recovery again.
 *  - H3: spent_security_challenges. Security challenges are stateless (an
 *    HMAC over card_hash, binding and expiry), so issuing one stores nothing;
 *    single use is enforced when an assertion spends one, by inserting its
 *    hash here. Rows are useless after `expires_at` and are pruned.
 */

exports.shorthands = undefined;

exports.up = (pgm) => {
  pgm.addColumns('recovery_windows', {
    recovering_credential_id: { type: 'text' },
    recovering_public_key: { type: 'text' },
  });
  pgm.createTable('spent_security_challenges', {
    challenge_hash: { type: 'text', primaryKey: true },
    expires_at: { type: 'timestamptz', notNull: true },
  });
  pgm.createIndex('spent_security_challenges', ['expires_at']);
};

exports.down = (pgm) => {
  pgm.dropTable('spent_security_challenges');
  pgm.dropColumns('recovery_windows', ['recovering_credential_id', 'recovering_public_key']);
};
