/**
 * GET /accounts/{card_hash}/service-secret — implementation-plan.md §Step
 * 2.3, §Step 6.1. Session-token authenticated, bound to an ACTIVE device
 * (wallet.md §7.12): a suspended or removed device gets neither
 * `service_secret` nor its `device_wrapper`. Rate-limited to 10 calls per
 * session token lifetime. Logic: src/routes/devices.ts.
 */

import { requireSessionTokenRaw, AuthError } from '../../../utils/auth.js';
import { sessionTokenId } from '../../../../src/auth/session-token.js';
import { getPool } from '../../../db/client.js';
import { enforceRateLimit } from '../../../utils/enforce-rate-limit.js';
import { kvKeys } from '../../../../src/kv.js';
import { handleServiceSecretGet } from '../../../../src/routes/devices.js';
import { throwIfFailed, stripOk } from '../../../utils/http-outcome.js';

const SESSION_TTL_SECONDS = 15 * 60;
const CALLS_PER_SESSION = 10;

export default defineEventHandler(async (event) => {
  const cardHash = getRouterParam(event, 'card_hash');
  if (!cardHash) {
    throw createError({ statusCode: 400, statusMessage: 'card_hash is required.' });
  }

  let session;
  try {
    session = await requireSessionTokenRaw(event);
  } catch (err) {
    if (err instanceof AuthError) {
      throw createError({ statusCode: err.statusCode, statusMessage: err.message });
    }
    throw err;
  }
  if (session.payload.card_hash !== cardHash) {
    throw createError({ statusCode: 403, statusMessage: 'Session token does not authorize this card_hash.' });
  }

  await enforceRateLimit(
    event,
    kvKeys.serviceSecretCalls(sessionTokenId(session.token)),
    CALLS_PER_SESSION,
    SESSION_TTL_SECONDS
  );

  const outcome = await handleServiceSecretGet({
    pool: getPool(),
    cardHash,
    authorizationHeader: getHeader(event, 'authorization'),
  });
  throwIfFailed(event, outcome);
  return stripOk(outcome);
});
