/**
 * Step 1.10 hardening (no spec change):
 *
 *  - auth_challenges.binding: a backup-factor security challenge is issued for
 *    one action on one object (`device:<id>` or `security_action:<id>`) and is
 *    only accepted by that action. NULL for every other purpose.
 *  - holder_accounts.superseded_keyring_id: the keyring a service_secret
 *    rotation replaced. Peers are told to delete it only when the rotation is
 *    finalized (the next `rotate_service_secret: false` PUT), so a client that
 *    stops between the provisional and the final PUT of a recovery can still
 *    start over from its backup.
 */

exports.shorthands = undefined;

exports.up = (pgm) => {
  pgm.addColumns('auth_challenges', { binding: { type: 'text' } });
  pgm.addColumns('holder_accounts', { superseded_keyring_id: { type: 'text' } });
};

exports.down = (pgm) => {
  pgm.dropColumns('holder_accounts', ['superseded_keyring_id']);
  pgm.dropColumns('auth_challenges', ['binding']);
};
