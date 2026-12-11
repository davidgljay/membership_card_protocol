/**
 * D22 (plans/wallet-site/spec-change-primary-rename.md): the holder_accounts
 * column that holds the holder's primary card public key is renamed from
 * `master_pubkey` to `primary_pubkey`, matching specs/object_specs/wallet.md.
 * Only dev data exists, so this is a plain column rename.
 */

exports.shorthands = undefined;

exports.up = (pgm) => {
  pgm.renameColumn('holder_accounts', 'master_pubkey', 'primary_pubkey');
};

exports.down = (pgm) => {
  pgm.renameColumn('holder_accounts', 'primary_pubkey', 'master_pubkey');
};
