/**
 * POST /accounts/{card_hash}/recovery — wallet.md §7.4. Starts a recovery of
 * one backup registration and records the recovering device's credential,
 * which the re-registration's rotation must keep (H1, review 2). The logic is
 * in src/routes/recovery-initiate.ts, shared with the OHTTP router. No session
 * token: this is called by someone who may not have their device.
 */

import { getPool } from '../../../db/client.js';
import { handleRecoveryInitiate, type InitiateRecoveryBody } from '../../../../src/routes/recovery-initiate.js';
import { throwIfFailed, stripOk } from '../../../utils/http-outcome.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleRecoveryInitiate({
    pool: getPool(),
    cardHash: getRouterParam(event, 'card_hash'),
    body: await readBody<InitiateRecoveryBody>(event).catch(() => undefined),
  });
  if (!outcome.ok && outcome.statusCode === 409 && outcome.extra) {
    // Unchanged wire shape: 409 with the pending window's id and expiry.
    setResponseStatus(event, 409);
    return outcome.extra as { recovery_id: string; expires_at: string };
  }
  throwIfFailed(event, outcome);
  return stripOk(outcome);
});
