/**
 * POST /accounts/{card_hash}/security-challenge — wallet.md §7.12. Challenge for a backup-factor WebAuthn assertion,
 * bound to the one action named in the body `{ kind: 'device' | 'security_action', target_id }`.
 */
import { getPool } from '../../../db/client.js';
import { handleSecurityChallenge } from '../../../../src/routes/devices.js';
import { throwIfFailed, stripOk } from '../../../utils/http-outcome.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleSecurityChallenge({
    pool: getPool(),
    cardHash: getRouterParam(event, 'card_hash'),
    ip: getRequestIP(event, { xForwardedFor: true }) ?? 'unknown',
    body: await readBody(event).catch(() => undefined),
  });
  throwIfFailed(event, outcome);
  return stripOk(outcome);
});
