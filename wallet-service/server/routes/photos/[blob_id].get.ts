/**
 * GET /photos/{blob_id} — object_specs/wallet.md §7.11. No auth; returns
 * ciphertext only. Deliberately reads no IP, header or session and logs
 * nothing: a fetch is never recorded against a requester. Thin H3 adapter.
 */

import { getPool } from '../../db/client.js';
import { handlePhotoGet } from '../../../src/routes/holder-details.js';

export default defineEventHandler(async (event) => {
  const outcome = await handlePhotoGet({ pool: getPool(), blobId: getRouterParam(event, 'blob_id') });
  if (!outcome.ok) throw createError({ statusCode: outcome.statusCode, statusMessage: outcome.statusMessage });
  setResponseHeader(event, 'Cache-Control', 'private');
  setResponseHeader(event, 'Content-Type', 'application/octet-stream');
  return outcome.ciphertext;
});
