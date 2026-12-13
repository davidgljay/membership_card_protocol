/**
 * PUT /accounts/{card_hash}/details — object_specs/wallet.md §7.11. Thin H3
 * adapter; logic in src/routes/holder-details.ts.
 */

import { getPool } from '../../../db/client.js';
import { handleDetailsPut } from '../../../../src/routes/holder-details.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleDetailsPut({
    pool: getPool(),
    cardHash: getRouterParam(event, 'card_hash'),
    authorizationHeader: getHeader(event, 'authorization'),
    body: await readBody(event),
  });
  if (!outcome.ok) throw createError({ statusCode: outcome.statusCode, statusMessage: outcome.statusMessage });
  return { details_blob_id: outcome.details_blob_id };
});
