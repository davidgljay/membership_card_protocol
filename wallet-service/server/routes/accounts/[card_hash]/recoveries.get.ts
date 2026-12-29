/** GET /accounts/{card_hash}/recoveries — wallet.md §7.4 (review 5). The account's open recoveries, for an active device's session. */
import { getPool } from '../../../db/client.js';
import { handleRecoveriesList } from '../../../../src/routes/recovery-actions.js';
import { throwIfFailed, stripOk } from '../../../utils/http-outcome.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleRecoveriesList({
    pool: getPool(),
    cardHash: getRouterParam(event, 'card_hash'),
    authorizationHeader: getHeader(event, 'authorization'),
  });
  throwIfFailed(event, outcome);
  return stripOk(outcome);
});
