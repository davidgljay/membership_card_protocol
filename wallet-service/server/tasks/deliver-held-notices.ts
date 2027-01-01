/**
 * Sends held notices to the relay once their random delay has passed
 * (wallet.md §7.6, `delay_class: "notice"`). Runs every 5 minutes, so a notice arrives up to five
 * minutes after its drawn time; the delay is minutes to hours anyway.
 */

import { getPool } from '../db/client.js';
import { claimDueHeldMessages } from '../db/messages.js';
import { deliverMessage } from '../utils/message-delivery.js';

export default defineTask({
  meta: {
    name: 'deliver-held-notices',
    description: 'Delivers notice messages whose random hold time has passed.',
  },
  async run() {
    const pool = getPool();
    const due = await claimDueHeldMessages(pool);
    for (const message of due) {
      // A message with no UUID available stays queued and goes out when its sub-card next registers UUIDs.
      await deliverMessage(pool, message);
    }
    return { result: 'done', delivered: due.length };
  },
});
