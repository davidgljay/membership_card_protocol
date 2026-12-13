/** POST /security-actions/{id}/cancel — wallet.md §7.12. Primary-card-key signature or backup-factor assertion. */
import { getPool } from '../../../db/client.js';
import { handleSecurityActionCancel } from '../../../../src/routes/devices.js';
import { throwIfFailed, stripOk } from '../../../utils/http-outcome.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleSecurityActionCancel({
    pool: getPool(),
    actionId: getRouterParam(event, 'id'),
    body: await readBody(event),
  });
  throwIfFailed(event, outcome);
  return stripOk(outcome);
});
