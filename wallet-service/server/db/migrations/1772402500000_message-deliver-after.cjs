/**
 * Held notices (wallet.md §7.6, `delay_class: "notice"`): a message whose `deliver_after` is in the future is
 * not sent to the relay until the sweep claims it, so a notice's push cannot be matched by time to its cause.
 */

exports.shorthands = undefined;

exports.up = (pgm) => {
  pgm.addColumns('message_queue', { deliver_after: { type: 'timestamptz' } });
  pgm.sql('CREATE INDEX message_queue_deliver_after_idx ON message_queue (deliver_after) WHERE deliver_after IS NOT NULL AND cleared = false');
};

exports.down = (pgm) => {
  pgm.sql('DROP INDEX IF EXISTS message_queue_deliver_after_idx');
  pgm.dropColumns('message_queue', ['deliver_after']);
};
