/**
 * POST /federation/details/delete — object_specs/wallet.md §7.11. Receives a
 * signed delete instruction for a superseded details blob. Idempotent.
 */

import { loadConfig } from '../../../../src/config.js';
import { getPool } from '../../../db/client.js';
import { deleteDetailsBlob } from '../../../db/details.js';
import {
  verifySignedDetailsMessage,
  isConfiguredPeer,
  type SignedDetailsDeleteMessage,
} from '../../../../src/federation/details-sync.js';

export default defineEventHandler(async (event) => {
  const message = await readBody<SignedDetailsDeleteMessage>(event);
  if (!message?.payload?.details_blob_id) {
    throw createError({ statusCode: 400, statusMessage: 'payload.details_blob_id is required.' });
  }
  if (!verifySignedDetailsMessage(message)) {
    throw createError({ statusCode: 401, statusMessage: 'Invalid signature.' });
  }
  if (!isConfiguredPeer(message, loadConfig().PEER_LIST)) {
    throw createError({ statusCode: 403, statusMessage: 'Sender is not a configured peer.' });
  }
  await deleteDetailsBlob(getPool(), message.payload.details_blob_id);
  return { deleted: true };
});
