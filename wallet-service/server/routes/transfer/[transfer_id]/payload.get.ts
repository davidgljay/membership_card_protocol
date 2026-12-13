/** GET /transfer/{transfer_id}/payload — wallet.md §7.12. 425 before releases_at; the blob is deleted on first read. */
import { getPool } from '../../../db/client.js';
import { handleTransferPayloadGet } from '../../../../src/routes/transfer.js';
import { throwIfFailed, stripOk } from '../../../utils/http-outcome.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleTransferPayloadGet({ pool: getPool(), transferId: getRouterParam(event, 'transfer_id') });
  throwIfFailed(event, outcome);
  return stripOk(outcome);
});
