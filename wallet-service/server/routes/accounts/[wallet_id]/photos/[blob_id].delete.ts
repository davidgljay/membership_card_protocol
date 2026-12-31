/** DELETE /accounts/{wallet_id}/photos/{blob_id} — object_specs/wallet.md §7.11. Thin H3 adapter. */

import { getPool } from '../../../../db/client.js';
import { handlePhotoDelete } from '../../../../../src/routes/holder-details.js';

export default defineEventHandler(async (event) => {
  const outcome = await handlePhotoDelete({
    pool: getPool(),
    cardHash: getRouterParam(event, 'wallet_id'),
    blobId: getRouterParam(event, 'blob_id'),
    authorizationHeader: getHeader(event, 'authorization'),
  });
  if (!outcome.ok) throw createError({ statusCode: outcome.statusCode, statusMessage: outcome.statusMessage });
  setResponseStatus(event, 204);
  return null;
});
