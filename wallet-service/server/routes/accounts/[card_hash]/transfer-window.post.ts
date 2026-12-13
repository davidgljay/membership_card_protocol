/**
 * POST /accounts/{card_hash}/transfer-window — wallet.md §7.12. Opens a
 * 15-minute, one-add transfer window (the "Transfer to a new device" card-use
 * check). Logic: src/routes/transfer.ts.
 */
import { getPool } from '../../../db/client.js';
import { handleTransferWindowOpen } from '../../../../src/routes/transfer.js';
import { throwIfFailed, stripOk } from '../../../utils/http-outcome.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleTransferWindowOpen({
    pool: getPool(),
    cardHash: getRouterParam(event, 'card_hash'),
    authorizationHeader: getHeader(event, 'authorization'),
    body: await readBody(event),
  });
  throwIfFailed(event, outcome);
  return stripOk(outcome);
});
