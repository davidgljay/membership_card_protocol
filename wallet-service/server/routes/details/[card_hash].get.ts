/**
 * GET /details/{card_hash} — object_specs/wallet.md §7.11. No auth (mirrors
 * GET /keyrings/{keyring_id}); the blob is ciphertext under the keyring's
 * decryption_key. Thin H3 adapter.
 */

import { getPool } from '../../db/client.js';
import { handleDetailsGet } from '../../../src/routes/holder-details.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleDetailsGet({ pool: getPool(), cardHash: getRouterParam(event, 'card_hash') });
  if (!outcome.ok) throw createError({ statusCode: outcome.statusCode, statusMessage: outcome.statusMessage });
  return { details_blob_id: outcome.details_blob_id, encrypted_blob: outcome.encrypted_blob };
});
