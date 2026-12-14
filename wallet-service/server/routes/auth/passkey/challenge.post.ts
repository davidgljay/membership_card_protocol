/**
 * POST /auth/passkey/challenge — implementation-plan.md §Step 2.1.
 * Issues a WebAuthn assertion challenge for an existing-wallet login.
 * Unauthenticated (that's the point — this is how the device proves it's
 * authenticated), rate-limited by card_hash. Multi-device (v0.5): an optional
 * `credential_id` names the calling device's own credential. Logic lives in
 * src/routes/passkey-login.ts.
 */

import { getPool } from '../../../db/client.js';
import { handleLoginChallenge } from '../../../../src/routes/passkey-login.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleLoginChallenge({ pool: getPool(), body: await readBody(event) });
  if (!outcome.ok) {
    if (outcome.retryAfterSeconds !== undefined) setResponseHeader(event, 'Retry-After', outcome.retryAfterSeconds);
    throw createError({ statusCode: outcome.statusCode, statusMessage: outcome.statusMessage });
  }
  return { challenge: outcome.challenge, credential_id: outcome.credential_id, expires_at: outcome.expires_at };
});
