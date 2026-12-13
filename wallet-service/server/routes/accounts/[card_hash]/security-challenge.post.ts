/** POST /accounts/{card_hash}/security-challenge — wallet.md §7.12. Challenge for a backup-factor WebAuthn assertion. */
import { getPool } from '../../../db/client.js';
import { handleSecurityChallenge } from '../../../../src/routes/devices.js';
import { throwIfFailed, stripOk } from '../../../utils/http-outcome.js';

export default defineEventHandler(async (event) => {
  const outcome = await handleSecurityChallenge({ pool: getPool(), cardHash: getRouterParam(event, 'card_hash') });
  throwIfFailed(event, outcome);
  return stripOk(outcome);
});
