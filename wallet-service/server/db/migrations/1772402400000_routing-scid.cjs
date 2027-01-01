/**
 * N2 (security-review-code-2): a card_migration announcement signs the card's `scid` (M1). routing_table must keep it, or `GET /bindings` rebuilds a
 * message the signatures do not cover and a syncing peer refuses every migrated card.
 */

exports.shorthands = undefined;

exports.up = (pgm) => {
  pgm.addColumns('routing_table', { scid: { type: 'text' } });
};

exports.down = (pgm) => {
  pgm.dropColumns('routing_table', ['scid']);
};
