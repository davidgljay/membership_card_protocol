/**
 * POST /federation/details — object_specs/wallet.md §7.11. Receives a signed
 * details blob replica from a peer. Idempotent (insertDetailsBlob's ON
 * CONFLICT DO NOTHING).
 */

import { loadConfig } from '../../../../src/config.js';
import { getPool } from '../../../db/client.js';
import { insertDetailsBlob } from '../../../db/details.js';
import { verifySignedDetailsMessage, isConfiguredPeer, type SignedDetailsMessage } from '../../../../src/federation/details-sync.js';

export default defineEventHandler(async (event) => {
  const message = await readBody<SignedDetailsMessage>(event);
  if (!message?.payload?.details_blob_id || !message.payload.card_hash || !message.payload.encrypted_blob) {
    throw createError({
      statusCode: 400,
      statusMessage: 'payload.details_blob_id, card_hash, and encrypted_blob are required.',
    });
  }
  if (!verifySignedDetailsMessage(message)) {
    throw createError({ statusCode: 401, statusMessage: 'Invalid signature.' });
  }
  if (!isConfiguredPeer(message, loadConfig().PEER_LIST)) {
    throw createError({ statusCode: 403, statusMessage: 'Sender is not a configured peer.' });
  }
  await insertDetailsBlob(
    getPool(),
    message.payload.details_blob_id,
    message.payload.card_hash,
    message.payload.encrypted_blob
  );
  return { stored: true };
});
