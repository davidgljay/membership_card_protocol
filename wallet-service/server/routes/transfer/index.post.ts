/** POST /transfer — wallet.md §7.12. The target opens a mailbox (no auth; 5 per hashed IP per hour). */
import { getPool } from '../../db/client.js';
import { handleTransferCreate } from '../../../src/routes/transfer.js';
import { throwIfFailed, stripOk } from '../../utils/http-outcome.js';
import { clientIp } from '../../utils/client-ip.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleTransferCreate({
    pool: getPool(),
    ip: clientIp(event),
    body: await readBody(event),
  });
  throwIfFailed(event, outcome);
  return stripOk(outcome);
});
