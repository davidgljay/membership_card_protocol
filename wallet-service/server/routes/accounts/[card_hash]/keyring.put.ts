/**
 * PUT /accounts/{card_hash}/keyring — implementation-plan.md §Step 2.4,
 * wallet.md §7.3. Replaces the holder's keyring blob. The whole body is a
 * primary-card-key signed action (purpose `keyring-update`) over a challenge
 * from POST /accounts/{card_hash}/keyring/challenge. A `service_secret`
 * rotation (the default) also needs `recovery_id`, a released or approved
 * recovery of this account (single use), and invalidates every earlier
 * session token for this card_hash; a `rotate_service_secret: false` call
 * that installs a device wrapper needs that device's own session. See
 * src/routes/keyring-put.ts.
 *
 * `rotate_service_secret` (client-sdk implementation plan Step 2.4 fix,
 * default `true` — preserves this endpoint's original recovery-only
 * behavior for any caller that doesn't pass it): a client that already
 * encrypted `new_encrypted_keyring_blob` under `KDF(device_passkey_output,
 * <the account's CURRENT service_secret>)` needs to install that blob
 * *without* this call minting a different secret out from under it — since
 * this endpoint previously rotated unconditionally on every call, no
 * finite sequence of calls to it could ever leave the stored blob's true
 * encryption secret matching what `GET /accounts/{card_hash}/service-
 * secret` (the "daily-use decryption key derivation" endpoint) would
 * return. Passing `rotate_service_secret: false` replaces the keyring blob
 * and keyring_id as usual but leaves `service_secret_enc`/`_dek_enc`
 * untouched, and echoes back the *unchanged* current secret rather than
 * minting one.
 *
 * Both `client-sdk`'s `setupWallet` (finalizing the real, dual-factor-
 * encrypted blob right after `POST /accounts`) and `recoverWallet`
 * (finalizing after its own provisional rotation) use this: the call that
 * mints a genuinely new secret (`POST /accounts`, or recovery's first,
 * provisional `PUT`) is always followed by exactly one
 * `rotate_service_secret: false` call installing the blob actually
 * encrypted under that secret.
 *
 * Thin H3 adapter — all logic lives in ../../../../src/routes/keyring-put.ts,
 * callable identically from here and from the OHTTP gateway
 * (server/routes/ohttp/gateway.post.ts).
 */

import { getPool } from '../../../db/client.js';
import { handleKeyringUpdate, type KeyringUpdateBody } from '../../../../src/routes/keyring-put.js';

export default defineEventHandler(async (event) => {
  const cardHash = getRouterParam(event, 'card_hash');
  const body = await readBody<KeyringUpdateBody>(event);
  const outcome = await handleKeyringUpdate({
    pool: getPool(),
    cardHash,
    authorizationHeader: getHeader(event, 'authorization'),
    body,
  });

  if (!outcome.ok) {
    throw createError({ statusCode: outcome.statusCode, statusMessage: outcome.statusMessage });
  }

  const { ok: _ok, ...response } = outcome;
  return response;
});
