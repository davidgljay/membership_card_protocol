/** GET /transfer/{transfer_id}/target — wallet.md §7.12. No auth: possession of the transfer_id is the capability. */
import { getPool } from '../../../db/client.js';
import { handleTransferTargetGet } from '../../../../src/routes/transfer.js';
import { throwIfFailed, stripOk } from '../../../utils/http-outcome.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleTransferTargetGet({ pool: getPool(), transferId: getRouterParam(event, 'transfer_id') });
  throwIfFailed(event, outcome);
  return stripOk(outcome);
});
