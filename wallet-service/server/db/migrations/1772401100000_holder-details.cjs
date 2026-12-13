/**
 * Holder details (specs/holder_details.md; object_specs/wallet.md §5, §7.11).
 *
 *  - details_blobs: one current ciphertext profile blob per account, replicated
 *    across the federation like keyring_blobs but mutable (each update
 *    supersedes the previous blob, whose replicas are deleted). Encrypted
 *    client-side under the keyring's decryption_key; opaque to this service.
 *    No FK to holder_accounts: a row may belong to a holder of any peer.
 *  - photo_blobs: ciphertext profile photos. blob_id is 256-bit random and MUST
 *    NOT encode or derive from card_hash. card_hash is used only for quota and
 *    deletion and is never exposed by any fetch route. Not federated. Rows are
 *    deleted with the owning account (FK cascade).
 */

exports.shorthands = undefined;

exports.up = (pgm) => {
  pgm.createTable('details_blobs', {
    details_blob_id: { type: 'text', primaryKey: true }, // keccak256(encrypted_blob), hex
    card_hash: { type: 'text', notNull: true },
    encrypted_blob: { type: 'text', notNull: true }, // opaque ciphertext, base64url
    received_at: { type: 'timestamptz', notNull: true, default: pgm.func('now()') },
  });
  pgm.createIndex('details_blobs', 'card_hash');

  pgm.createTable('photo_blobs', {
    blob_id: { type: 'text', primaryKey: true }, // 256-bit random, base64url
    card_hash: {
      type: 'text',
      notNull: true,
      references: 'holder_accounts(card_hash)',
      onDelete: 'CASCADE',
    },
    encrypted_blob: { type: 'bytea', notNull: true }, // AES-256-GCM ciphertext, <= 256 KB
    created_at: { type: 'timestamptz', notNull: true, default: pgm.func('now()') },
  });
  pgm.createIndex('photo_blobs', 'card_hash');
};

exports.down = (pgm) => {
  pgm.dropTable('photo_blobs');
  pgm.dropTable('details_blobs');
};
