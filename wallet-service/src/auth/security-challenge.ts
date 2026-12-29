/**
 * Stateless security challenges (wallet.md §7.12, H3 of review 2, approved by
 * David 2026-12-13).
 *
 * `POST /accounts/{card_hash}/security-challenge` used to store every
 * challenge and was rate-limited per client IP. Under oblivious transport the
 * IP the service sees is the relay's, so ten calls an hour from anyone through
 * the relay blocked every holder's backup-factor reverse, restore and cancel.
 *
 * Now issuing a challenge stores nothing and is not limited:
 *
 *   payload   = 0x01 || expires_at (uint64 BE, ms since the epoch) || nonce (16 random bytes)
 *   mac       = HMAC-SHA256(key, payload || 0x00 || card_hash || 0x00 || binding)
 *   challenge = base64url(payload || mac)
 *
 * `binding` is the action it is for (`device:<action>:<id>` or
 * `security_action:<id>`, `securityChallengeBinding`), `key` is a service key
 * derived from SESSION_TOKEN_SECRET with its own HKDF label, and the TTL is 5
 * minutes. A challenge is checked against the card and the action the
 * assertion is used for; it is made single-use when an assertion spends it
 * (`spendSecurityChallenge`, a primary-key insert of its hash).
 *
 * Only failed assertions are rate-limited, per card
 * (`verifyBackupFactorWithSecurityChallenge`), and a valid one is always
 * verified first, so no counter can refuse the holder.
 */

import { createHash, createHmac, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto';
import type { Pool } from 'pg';
import { loadConfig } from '../config.js';

export const SECURITY_CHALLENGE_TTL_MS = 5 * 60 * 1000;
const VERSION = 0x01;
const PAYLOAD_BYTES = 1 + 8 + 16;
const MAC_BYTES = 32;
const KEY_INFO = 'wallet-service-security-challenge-v1';

let cachedKey: { secret: string; key: Buffer } | null = null;

function challengeKey(): Buffer {
  const secret = loadConfig().SESSION_TOKEN_SECRET;
  if (cachedKey?.secret !== secret) {
    cachedKey = { secret, key: Buffer.from(hkdfSync('sha256', Buffer.from(secret, 'utf8'), Buffer.alloc(0), KEY_INFO, 32)) };
  }
  return cachedKey.key;
}

function mac(payload: Buffer, cardHash: string, binding: string): Buffer {
  return createHmac('sha256', challengeKey())
    .update(payload)
    .update(Buffer.from([0]))
    .update(Buffer.from(cardHash, 'utf8'))
    .update(Buffer.from([0]))
    .update(Buffer.from(binding, 'utf8'))
    .digest();
}

export function issueSecurityChallenge(cardHash: string, binding: string, now = Date.now()): { challenge: string; expiresAt: Date } {
  const expiresAt = now + SECURITY_CHALLENGE_TTL_MS;
  const payload = Buffer.alloc(PAYLOAD_BYTES);
  payload[0] = VERSION;
  payload.writeBigUInt64BE(BigInt(expiresAt), 1);
  randomBytes(16).copy(payload, 9);
  return { challenge: Buffer.concat([payload, mac(payload, cardHash, binding)]).toString('base64url'), expiresAt: new Date(expiresAt) };
}

export type SecurityChallengeCheck = { ok: true; expiresAt: Date } | { ok: false; reason: 'malformed' | 'mac' | 'expired' };

/** Checks a challenge was issued by this service for `cardHash` and `binding` and has not expired. Stores nothing. */
export function checkSecurityChallenge(challenge: string, cardHash: string, binding: string, now = Date.now()): SecurityChallengeCheck {
  if (!/^[A-Za-z0-9_-]+$/.test(challenge)) return { ok: false, reason: 'malformed' };
  const raw = Buffer.from(challenge, 'base64url');
  if (raw.length !== PAYLOAD_BYTES + MAC_BYTES || raw.toString('base64url') !== challenge || raw[0] !== VERSION) {
    return { ok: false, reason: 'malformed' };
  }
  const payload = raw.subarray(0, PAYLOAD_BYTES);
  if (!timingSafeEqual(raw.subarray(PAYLOAD_BYTES), mac(payload, cardHash, binding))) return { ok: false, reason: 'mac' };
  const expiresAt = Number(payload.readBigUInt64BE(1));
  if (!(expiresAt > now)) return { ok: false, reason: 'expired' };
  return { ok: true, expiresAt: new Date(expiresAt) };
}

/**
 * How long a spent row outlives its challenge's expiry before it may be
 * pruned. Expiry is judged by the app clock (`checkSecurityChallenge`), and so
 * is pruning (never the database's `now()`), and this margin covers skew
 * between the clocks of the service's instances: a spent challenge is only
 * forgotten once no instance can still accept it.
 */
export const SPENT_CHALLENGE_RETENTION_MARGIN_MS = 60 * 60 * 1000;

/**
 * Makes a challenge single-use: true the first time it is spent, false ever
 * after. Atomic (primary-key insert), so of two concurrent assertions over one
 * challenge exactly one succeeds. Rows past their expiry plus
 * `SPENT_CHALLENGE_RETENTION_MARGIN_MS`, by the app clock, are pruned on the way.
 */
export async function spendSecurityChallenge(
  pool: Pick<Pool, 'query'>,
  challenge: string,
  expiresAt: Date,
  now = Date.now()
): Promise<boolean> {
  await pool.query('DELETE FROM spent_security_challenges WHERE expires_at < $1', [
    new Date(now - SPENT_CHALLENGE_RETENTION_MARGIN_MS),
  ]);
  const hash = createHash('sha256').update(challenge, 'utf8').digest('hex');
  const { rows } = await pool.query(
    `INSERT INTO spent_security_challenges (challenge_hash, expires_at) VALUES ($1, $2)
     ON CONFLICT (challenge_hash) DO NOTHING RETURNING challenge_hash`,
    [hash, expiresAt]
  );
  return rows.length > 0;
}
