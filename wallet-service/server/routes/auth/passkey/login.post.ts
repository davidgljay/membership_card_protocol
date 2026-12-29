/**
 * POST /auth/passkey/login — implementation-plan.md §Step 2.1.
 * Verifies a WebAuthn assertion against any active device credential of the
 * account and issues a device-bound session token. Logic lives in
 * src/routes/passkey-login.ts.
 */

import { getPool } from '../../../db/client.js';
import { handleLogin } from '../../../../src/routes/passkey-login.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleLogin({ pool: getPool(), body: await readBody(event) });
  if (!outcome.ok) throw createError({ statusCode: outcome.statusCode, statusMessage: outcome.statusMessage });
  return { session_token: outcome.session_token, expires_at: outcome.expires_at, keyring_id: outcome.keyring_id };
});
