/** DELETE /accounts/{wallet_id}/devices/{device_id} — wallet.md §7.12, Process 5. */
import { getPool } from '../../../../db/client.js';
import { handleDeviceDelete } from '../../../../../src/routes/devices.js';
import { throwIfFailed, stripOk } from '../../../../utils/http-outcome.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleDeviceDelete({
    pool: getPool(),
    cardHash: getRouterParam(event, 'wallet_id'),
    deviceId: getRouterParam(event, 'device_id'),
    authorizationHeader: getHeader(event, 'authorization'),
    body: await readBody(event),
  });
  throwIfFailed(event, outcome);
  return stripOk(outcome);
});
