/**
 * Account-scoped tables name their key `wallet_id`, not `card_hash` (wallet.md 0.3 §4.1, §5). The per-card tables
 * (message_queue, uuid_pools, routing_table) keep `card_hash`: a card id and a wallet id are different things.
 */
const tables = [
  ['holder_accounts', 'holder_accounts_card_hash_key', 'holder_accounts_wallet_id_key'],
  ['keyring_blobs', 'keyring_blobs_card_hash_index', 'keyring_blobs_wallet_id_index'],
  ['details_blobs', 'details_blobs_card_hash_index', 'details_blobs_wallet_id_index'],
  ['photo_blobs', 'photo_blobs_card_hash_index', 'photo_blobs_wallet_id_index'],
  ['auth_challenges', 'auth_challenges_card_hash_purpose_index', 'auth_challenges_wallet_id_purpose_index'],
  ['transfer_sessions', 'transfer_sessions_card_hash_index', 'transfer_sessions_wallet_id_index'],
];

exports.up = (pgm) => {
  for (const [table, oldIndex, newIndex] of tables) {
    pgm.renameColumn(table, 'card_hash', 'wallet_id');
    pgm.sql(`ALTER INDEX IF EXISTS ${oldIndex} RENAME TO ${newIndex}`);
  }
};

exports.down = (pgm) => {
  for (const [table, oldIndex, newIndex] of tables) {
    pgm.sql(`ALTER INDEX IF EXISTS ${newIndex} RENAME TO ${oldIndex}`);
    pgm.renameColumn(table, 'wallet_id', 'card_hash');
  }
};
