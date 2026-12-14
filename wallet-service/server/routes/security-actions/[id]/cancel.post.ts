/**
 * POST /security-actions/{id}/cancel — wallet.md §7.12. A backup-factor
 * assertion, or a primary-card-key signature with the session of an active
 * device (`Authorization: Bearer`, review 5).
 */
import { getPool } from '../../../db/client.js';
import { handleSecurityActionCancel } from '../../../../src/routes/devices.js';
import { throwIfFailed, stripOk } from '../../../utils/http-outcome.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleSecurityActionCancel({
    pool: getPool(),
    actionId: getRouterParam(event, 'id'),
    authorizationHeader: getHeader(event, 'authorization'),
    body: await readBody(event),
  });
  throwIfFailed(event, outcome);
  return stripOk(outcome);
});
