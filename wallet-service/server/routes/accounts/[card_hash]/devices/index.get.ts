/** GET /accounts/{card_hash}/devices — wallet.md §7.12 (Settings → Devices). Never returns wrappers. */
import { getPool } from '../../../../db/client.js';
import { handleDevicesList } from '../../../../../src/routes/devices.js';
import { throwIfFailed, stripOk } from '../../../../utils/http-outcome.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleDevicesList({
    pool: getPool(),
    cardHash: getRouterParam(event, 'card_hash'),
    authorizationHeader: getHeader(event, 'authorization'),
  });
  throwIfFailed(event, outcome);
  return stripOk(outcome);
});
