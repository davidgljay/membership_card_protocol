/**
 * GET /recovery/{recovery_id}/release — implementation-plan.md §Step 3.5.
 * Releases wrapped_blob + keyring_id once the 72-hour window has elapsed
 * with no cancellation, or at once if the recovery was approved early from
 * an existing device (Process 2d). Idempotent after release; 425 before;
 * 410 if cancelled. Timing is the persisted `expires_at`, never client-supplied.
 */

import { getPool } from '../../../db/client.js';
import { handleRecoveryRelease } from '../../../../src/routes/recovery-actions.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleRecoveryRelease({ pool: getPool(), recoveryId: getRouterParam(event, 'recovery_id') });
  if (!outcome.ok) {
    if (outcome.statusCode === 425) {
      setResponseHeader(event, 'Retry-After', outcome.retryAfterSeconds ?? 1);
      setResponseStatus(event, 425);
      return { error: outcome.statusMessage, retry_after: outcome.retryAfterSeconds ?? 1 };
    }
    throw createError({ statusCode: outcome.statusCode, statusMessage: outcome.statusMessage });
  }
  return {
    wrapped_blob: outcome.wrapped_blob,
    keyring_id: outcome.keyring_id,
    current_keyring_id: outcome.current_keyring_id,
    approved_early: outcome.approved_early,
  };
});
