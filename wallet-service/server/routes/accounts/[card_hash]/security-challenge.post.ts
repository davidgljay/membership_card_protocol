/**
 * POST /accounts/{card_hash}/security-challenge — wallet.md §7.12. Challenge for a backup-factor WebAuthn assertion,
 * bound to the one action named in the body `{ kind: 'device' | 'security_action' | 'recovery', target_id }` (a recovery
 * challenge also names the recovering device's `webauthn_credential_id`, review 3). Stateless and not
 * rate-limited (H3, review 2): only failed assertions are limited, per card.
 */
import { getPool } from '../../../db/client.js';
import { handleSecurityChallenge } from '../../../../src/routes/devices.js';
import { throwIfFailed, stripOk } from '../../../utils/http-outcome.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleSecurityChallenge({
    pool: getPool(),
    cardHash: getRouterParam(event, 'card_hash'),
    body: await readBody(event).catch(() => undefined),
  });
  throwIfFailed(event, outcome);
  return stripOk(outcome);
});
