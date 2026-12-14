/** DELETE /accounts/{card_hash}/devices/{device_id} — wallet.md §7.12, Process 5. */
import { getPool } from '../../../../db/client.js';
import { handleDeviceDelete } from '../../../../../src/routes/devices.js';
import { throwIfFailed, stripOk } from '../../../../utils/http-outcome.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleDeviceDelete({
    pool: getPool(),
    cardHash: getRouterParam(event, 'card_hash'),
    deviceId: getRouterParam(event, 'device_id'),
    authorizationHeader: getHeader(event, 'authorization'),
    body: await readBody(event),
  });
  throwIfFailed(event, outcome);
  return stripOk(outcome);
});
