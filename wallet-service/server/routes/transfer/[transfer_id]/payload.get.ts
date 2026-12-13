/**
 * GET /transfer/{transfer_id}/payload — wallet.md §7.12. 425 before releases_at.
 * Every read carries a proof of knowing transfer_secret (Authorization:
 * TransferRead ...); the blob is kept until the target registers as a device.
 */
import { getPool } from '../../../db/client.js';
import { handleTransferPayloadGet } from '../../../../src/routes/transfer.js';
import { throwIfFailed, stripOk } from '../../../utils/http-outcome.js';
import { clientIp } from '../../../utils/client-ip.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleTransferPayloadGet({
    pool: getPool(),
    transferId: getRouterParam(event, 'transfer_id'),
    authorizationHeader: getHeader(event, 'authorization'),
    ip: clientIp(event),
  });
  throwIfFailed(event, outcome);
  return stripOk(outcome);
});
