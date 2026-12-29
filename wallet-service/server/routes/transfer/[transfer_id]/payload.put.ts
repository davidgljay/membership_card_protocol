/** PUT /transfer/{transfer_id}/payload — wallet.md §7.12. The source uploads the ciphertext hand-off. */
import { getPool } from '../../../db/client.js';
import { handleTransferPayloadPut } from '../../../../src/routes/transfer.js';
import { throwIfFailed } from '../../../utils/http-outcome.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleTransferPayloadPut({
    pool: getPool(),
    transferId: getRouterParam(event, 'transfer_id'),
    authorizationHeader: getHeader(event, 'authorization'),
    body: await readBody(event),
  });
  throwIfFailed(event, outcome);
  return { ok: true };
});
