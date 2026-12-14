/**
 * POST /auth/passkey/challenge and POST /auth/passkey/login, multi-device
 * (wallet.md §7.2 / §7.12): a login is accepted for any `active` device
 * credential of the account. A `suspended` or `removed` device is refused
 * before its assertion is even checked. The signature counter is tracked per
 * device. The session token is bound to the device.
 */

import type { Pool } from 'pg';
import type { AuthenticationResponseJSON } from '@simplewebauthn/server';
import { findAccountByCardHash } from '../../server/db/accounts.js';
import { issueChallenge, consumeChallenge } from '../../server/db/challenges.js';
import { findDeviceByCredentialId, listActiveDevicesForHolder, recordDeviceLogin } from '../../server/db/devices.js';
import { executeDueActions } from '../security/execute.js';
import { verifyWebAuthnLogin } from '../auth/webauthn.js';
import { issueSessionToken } from '../auth/session-token.js';
import { loadConfig } from '../config.js';
import { kvKeys } from '../kv.js';
import { createKvStore } from '../../server/utils/kv-store.js';
import { checkSlidingWindow } from '../../server/utils/rate-limit.js';
import { fail, isSafeString, type Fail } from './outcome.js';

const CHALLENGE_RATE_LIMIT = 20;
const CHALLENGE_RATE_WINDOW_SECONDS = 60 * 60;

export type LoginChallengeOutcome =
  | { ok: true; challenge: string; credential_id: string; expires_at: string }
  | Fail<400 | 404 | 429>;

/** `credential_id` in the body picks the device's own credential; without it the oldest active device's is named. */
export async function handleLoginChallenge(params: {
  pool: Pool;
  body: { card_hash?: string; credential_id?: string } | undefined;
}): Promise<LoginChallengeOutcome> {
  const { pool, body } = params;
  const cardHash = body?.card_hash;
  if (!isSafeString(cardHash)) return fail(400, 'card_hash is required.');
  if (body?.credential_id !== undefined && !isSafeString(body.credential_id, 1024)) return fail(400, 'credential_id is malformed.');

  const rate = await checkSlidingWindow(
    createKvStore(),
    kvKeys.challengeRate('passkey_login', cardHash),
    CHALLENGE_RATE_LIMIT,
    CHALLENGE_RATE_WINDOW_SECONDS
  );
  if (!rate.allowed) return fail(429, 'Too Many Requests', rate.retryAfterSeconds);

  const account = await findAccountByCardHash(pool, cardHash);
  const devices = account ? await listActiveDevicesForHolder(pool, account.id) : [];
  const chosen = body?.credential_id ? devices.find((d) => d.webauthn_credential_id === body.credential_id) : devices[0];
  if (!account || !chosen) return fail(404, 'No account found for this card_hash.');

  const { challenge, expiresAt } = await issueChallenge(pool, 'passkey_login', cardHash);
  return { ok: true, challenge, credential_id: chosen.webauthn_credential_id, expires_at: expiresAt.toISOString() };
}

export type LoginOutcome =
  | { ok: true; session_token: string; expires_at: string; keyring_id: string }
  | Fail<400 | 401 | 403 | 404>;

export async function handleLogin(params: {
  pool: Pool;
  body: { card_hash?: string; challenge?: string; assertion?: AuthenticationResponseJSON } | undefined;
}): Promise<LoginOutcome> {
  const { pool, body } = params;
  const { card_hash: cardHash, challenge, assertion } = body ?? {};
  if (!isSafeString(cardHash) || !isSafeString(challenge) || !assertion || typeof assertion !== 'object' || !isSafeString(assertion.id, 1024)) {
    return fail(400, 'card_hash, challenge, and assertion are required.');
  }

  const account = await findAccountByCardHash(pool, cardHash);
  const device = account ? await findDeviceByCredentialId(pool, assertion.id) : null;
  if (!account || !device || device.holder_id !== account.id) {
    return fail(404, 'No account found for this card_hash.');
  }
  await executeDueActions(pool, account.id);
  if (device.status === 'suspended') return fail(403, 'This device is suspended.');
  if (device.status !== 'active') return fail(401, 'This device was removed.');

  if (!(await consumeChallenge(pool, 'passkey_login', cardHash, challenge))) {
    return fail(401, 'Invalid or expired challenge.');
  }

  const config = loadConfig();
  const result = await verifyWebAuthnLogin(assertion, challenge, config.WEBAUTHN_RP_ID, config.WEBAUTHN_ORIGIN, {
    id: device.webauthn_credential_id,
    publicKey: new Uint8Array(Buffer.from(device.webauthn_public_key, 'base64url')),
    counter: Number(device.webauthn_sign_count),
  });
  if (!result.ok) return fail(401, `WebAuthn verification failed: ${result.reason}.`);

  await recordDeviceLogin(pool, device.id, result.newCounter);
  const { token, payload } = issueSessionToken(cardHash, config.SESSION_TOKEN_SECRET, device.id);
  // keyring_id: the account's current keyring, which a keyring PUT names as expected_keyring_id (wallet.md §7.3).
  return { ok: true, session_token: token, expires_at: new Date(payload.expires_at).toISOString(), keyring_id: account.keyring_id };
}
