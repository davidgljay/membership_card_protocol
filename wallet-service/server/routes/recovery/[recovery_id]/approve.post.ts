/**
 * POST /recovery/{recovery_id}/approve — wallet.md §7.4, Process 2d (early
 * approval from an existing device). Consumes an open transfer window.
 */

import { getPool } from '../../../db/client.js';
import { handleRecoveryApprove } from '../../../../src/routes/recovery-actions.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleRecoveryApprove({
    pool: getPool(),
    recoveryId: getRouterParam(event, 'recovery_id'),
    body: await readBody(event),
  });
  if (!outcome.ok) throw createError({ statusCode: outcome.statusCode, statusMessage: outcome.statusMessage });
  return { approved: true, approved_at: outcome.approved_at };
});
