/** POST /accounts/{card_hash}/photos — object_specs/wallet.md §7.11. Thin H3 adapter. */

import { getPool } from '../../../../db/client.js';
import { handlePhotoPost } from '../../../../../src/routes/holder-details.js';

export default defineEventHandler(async (event) => {
  const outcome = await handlePhotoPost({
    pool: getPool(),
    cardHash: getRouterParam(event, 'card_hash'),
    authorizationHeader: getHeader(event, 'authorization'),
    body: await readBody(event),
  });
  if (!outcome.ok) throw createError({ statusCode: outcome.statusCode, statusMessage: outcome.statusMessage });
  return { blob_id: outcome.blob_id, url: outcome.url };
});
