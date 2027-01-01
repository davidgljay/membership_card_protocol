/**
 * The wallet has no primary card (wallet wallet.md 0.3 §4.1). The account's public key is the account key, not a card key.
 */
exports.up = (pgm) => {
  pgm.renameColumn('holder_accounts', 'primary_pubkey', 'account_pubkey');
};
exports.down = (pgm) => {
  pgm.renameColumn('holder_accounts', 'account_pubkey', 'primary_pubkey');
};
