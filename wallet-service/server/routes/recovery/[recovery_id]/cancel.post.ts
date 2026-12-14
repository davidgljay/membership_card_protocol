/**
 * POST /recovery/{recovery_id}/cancel — implementation-plan.md §Step 3.4,
 * extended by wallet_backup_and_recovery.md v0.5. Cancellation credentials:
 * the primary card key (`challenge` is the recovery_id's UTF-8 bytes,
 * base64url; `signature` an ML-DSA-44 signature over them), or a WebAuthn
 * assertion by a different backup registration's cancel_credential. Who may
 * cancel is decided in one function: src/recovery/cancellation-policy.ts.
 */

import { getPool } from '../../../db/client.js';
import { handleRecoveryCancel } from '../../../../src/routes/recovery-actions.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleRecoveryCancel({
    pool: getPool(),
    recoveryId: getRouterParam(event, 'recovery_id'),
    body: await readBody(event),
  });
  if (!outcome.ok) throw createError({ statusCode: outcome.statusCode, statusMessage: outcome.statusMessage });
  return { cancelled: true };
});
