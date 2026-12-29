/**
 * GET /accounts/{card_hash}/backups/{backup_id} — implementation-plan.md §Step 3.1.
 * Returns all fields except wrapped_blob (src/routes/backup-view.ts), and
 * `needs_reregistration` (review 4, L3).
 */

import { requireSessionTokenRaw, AuthError } from '../../../../utils/auth.js';
import { getPool } from '../../../../db/client.js';
import { findAccountByCardHash } from '../../../../db/accounts.js';
import { findBackupRegistrationById } from '../../../../db/backups.js';
import { backupView } from '../../../../../src/routes/backup-view.js';

export default defineEventHandler(async (event) => {
  const cardHash = getRouterParam(event, 'card_hash');
  const backupId = getRouterParam(event, 'backup_id');
  if (!cardHash || !backupId) {
    throw createError({ statusCode: 400, statusMessage: 'card_hash and backup_id are required.' });
  }

  let session;
  try {
    session = await requireSessionTokenRaw(event);
  } catch (err) {
    if (err instanceof AuthError) throw createError({ statusCode: err.statusCode, statusMessage: err.message });
    throw err;
  }
  if (session.payload.card_hash !== cardHash) {
    throw createError({ statusCode: 403, statusMessage: 'Session token does not authorize this card_hash.' });
  }

  const pool = getPool();
  const account = await findAccountByCardHash(pool, cardHash);
  if (!account) {
    throw createError({ statusCode: 404, statusMessage: 'No account found for this card_hash.' });
  }

  const backup = await findBackupRegistrationById(pool, backupId);
  if (!backup || backup.holder_id !== account.id) {
    throw createError({ statusCode: 404, statusMessage: 'No backup registration found.' });
  }

  return backupView(backup);
});
