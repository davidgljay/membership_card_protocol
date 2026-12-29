/**
 * Transfer mailbox read proof (spec change approved 2026-12-13, after step
 * 1.10; wallet.md §7.12, wallet_backup_and_recovery.md Process 4 and §Byte
 * Formats):
 *
 *  - transfer_sessions.mailbox_read_key: the verifier key the source device
 *    uploads with the hand-off (`PUT /transfer/{id}/payload`),
 *    HKDF-SHA3-256(transfer_secret, salt = transfer_id, info
 *    "card-protocol-transfer-mailbox-read-v1"). Every `GET
 *    /transfer/{id}/payload` must carry an HMAC under it. The service never
 *    learns `transfer_secret` itself. Cleared together with `mailbox_blob`.
 *
 * The mailbox is no longer deleted on first read: it stays readable (with a
 * proof) until the target registers as a device, or the transfer expires or
 * is cancelled. No schema change is needed for that.
 */

exports.shorthands = undefined;

exports.up = (pgm) => {
  pgm.addColumns('transfer_sessions', { mailbox_read_key: { type: 'text' } });
};

exports.down = (pgm) => {
  pgm.dropColumns('transfer_sessions', ['mailbox_read_key']);
};
