/**
 * POST /accounts/{wallet_id}/transfer — wallet.md §7.12. The source device
 * authorizes a device add (immediate inside an open transfer window, else 72
 * hours). Logic: src/routes/transfer.ts.
 */
import { getPool } from '../../../db/client.js';
import { handleTransferAuthorize } from '../../../../src/routes/transfer.js';
import { throwIfFailed, stripOk } from '../../../utils/http-outcome.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleTransferAuthorize({
    pool: getPool(),
    cardHash: getRouterParam(event, 'wallet_id'),
    authorizationHeader: getHeader(event, 'authorization'),
    body: await readBody(event),
  });
  throwIfFailed(event, outcome);
  return stripOk(outcome);
});
