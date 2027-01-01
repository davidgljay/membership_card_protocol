/** PUT /accounts/{wallet_id}/backups/{backup_id}/notification-channels — wallet.md §7.12. Delayed 72 hours. */
import { getPool } from '../../../../../db/client.js';
import { handleNotificationChannelsChange } from '../../../../../../src/routes/devices.js';
import { throwIfFailed, stripOk } from '../../../../../utils/http-outcome.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleNotificationChannelsChange({
    pool: getPool(),
    cardHash: getRouterParam(event, 'wallet_id'),
    backupId: getRouterParam(event, 'backup_id'),
    authorizationHeader: getHeader(event, 'authorization'),
    body: await readBody(event),
  });
  throwIfFailed(event, outcome);
  return stripOk(outcome);
});
