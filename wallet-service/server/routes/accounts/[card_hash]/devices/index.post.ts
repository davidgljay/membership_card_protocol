/**
 * POST /accounts/{card_hash}/devices — wallet.md §7.12. The target registers
 * itself after the add was released. Logic: src/routes/transfer.ts.
 */
import { getPool } from '../../../../db/client.js';
import { handleDeviceRegister } from '../../../../../src/routes/transfer.js';
import { throwIfFailed, stripOk } from '../../../../utils/http-outcome.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleDeviceRegister({
    pool: getPool(),
    cardHash: getRouterParam(event, 'card_hash'),
    body: await readBody(event),
  });
  throwIfFailed(event, outcome);
  return stripOk(outcome);
});
