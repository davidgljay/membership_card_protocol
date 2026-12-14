/**
 * Executes delayed security actions that reached their 72-hour mark (device
 * removal becoming final, notification-channel changes, backup removals) and
 * prunes the transfer mailbox. Handlers also execute due actions lazily for
 * the holder they serve (src/security/execute.ts), so correctness never
 * depends on this sweep running at a particular moment.
 */

import { getPool } from '../db/client.js';
import { executeDueActions } from '../../src/security/execute.js';
import { expireTransferSessions, pruneTerminalTransferSessions } from '../db/transfers.js';

export default defineTask({
  meta: {
    name: 'execute-security-actions',
    description: 'Executes due delayed security actions and prunes expired transfer mailboxes.',
  },
  async run() {
    const pool = getPool();
    const executed = await executeDueActions(pool, null);
    await expireTransferSessions(pool);
    const pruned = await pruneTerminalTransferSessions(pool);
    return { result: 'done', executed, pruned };
  },
});
