/** DELETE /accounts/{card_hash}/backups/{backup_id} — wallet.md §7.12. Delayed 72 hours. */
import { getPool } from '../../../../db/client.js';
import { handleBackupRemove } from '../../../../../src/routes/devices.js';
import { throwIfFailed, stripOk } from '../../../../utils/http-outcome.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleBackupRemove({
    pool: getPool(),
    cardHash: getRouterParam(event, 'card_hash'),
    backupId: getRouterParam(event, 'backup_id'),
    authorizationHeader: getHeader(event, 'authorization'),
    body: await readBody(event),
  });
  throwIfFailed(event, outcome);
  return stripOk(outcome);
});
