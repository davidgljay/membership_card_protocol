/**
 * Primary-card-key authorization of a state-changing request (wallet.md §7.12).
 *
 * The spec says the key "signs a keyring challenge and <struct>". This pins the
 * byte format: one ML-DSA-44 signature over the RFC 8785 canonical form of
 *
 *     { purpose, challenge, payload }
 *
 * where `challenge` came from `POST /accounts/{card_hash}/keyring/challenge`
 * (single use, 5 minutes), `purpose` is a fixed per-endpoint label (domain
 * separation, so a signature for one action cannot be replayed as another), and
 * `payload` is the endpoint's signed struct (TransferWindow, DeviceAddAuthorization,
 * DeviceRemoval...). Consuming the challenge is what stops replay.
 *
 * Two purposes sign the request body itself rather than a separate struct:
 * `keyring-update` (PUT /accounts/{card_hash}/keyring) and `backup-add` (POST
 * /accounts/{card_hash}/backups after first setup). Their `payload` is the
 * JSON request body with the `challenge` and `signature` members removed and
 * every other member kept, exactly as sent (see `signedBodyPayload`).
 */

import type { Pool } from 'pg';
import { consumeChallenge } from '../../server/db/challenges.js';
import { canonicalize } from '../canonicalize.js';
import { verifyPrimaryCardSignature } from './primary-card-signature.js';
import { isSafeString } from '../routes/outcome.js';

export type SignedActionPurpose =
  | 'transfer-window'
  | 'device-add'
  | 'device-register'
  | 'recovery-device-register'
  | 'device-removal'
  | 'security-action-cancel'
  | 'notification-channels-change'
  | 'backup-removal'
  | 'backup-add'
  | 'keyring-update';

export function signedActionMessage(purpose: SignedActionPurpose, challenge: string, payload: unknown): Uint8Array {
  return canonicalize({ purpose, challenge, payload });
}

/** Consumes the challenge (even on a bad signature, so a failed attempt cannot be retried) and verifies the signature. */
export async function verifySignedAction(params: {
  pool: Pool;
  cardHash: string;
  primaryPubkey: string;
  purpose: SignedActionPurpose;
  challenge: string | undefined;
  signature: string | undefined;
  payload: unknown;
}): Promise<{ ok: true } | { ok: false; statusCode: 400 | 401; statusMessage: string }> {
  const { pool, cardHash, primaryPubkey, purpose, challenge, signature, payload } = params;
  if (!isSafeString(challenge, 512) || !isSafeString(signature, 8192) || payload === undefined || payload === null) {
    return { ok: false, statusCode: 400, statusMessage: 'challenge, signature and the signed payload are required.' };
  }
  if (!(await consumeChallenge(pool, 'keyring_rotation', cardHash, challenge))) {
    return { ok: false, statusCode: 401, statusMessage: 'Invalid or expired challenge.' };
  }
  let message: Uint8Array;
  try {
    message = signedActionMessage(purpose, challenge, payload);
  } catch {
    return { ok: false, statusCode: 400, statusMessage: 'The signed payload is not canonicalizable.' };
  }
  if (!verifyPrimaryCardSignature(message, signature, primaryPubkey)) {
    return { ok: false, statusCode: 401, statusMessage: 'Invalid primary card key signature.' };
  }
  return { ok: true };
}

/**
 * The payload a `keyring-update` or `backup-add` signature covers: the request
 * body minus `challenge` and `signature`. Every other member is signed, so no
 * field can be added, dropped or changed after signing. The challenge binds
 * the signature to the card (it is issued for and consumed against card_hash).
 */
export function signedBodyPayload(body: unknown): Record<string, unknown> | null {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return null;
  const { challenge: _c, signature: _s, ...rest } = body as Record<string, unknown>;
  return rest;
}

/** Parses an ISO-8601 string or epoch-milliseconds number to epoch ms; NaN on anything else. */
export function parseTimestamp(value: unknown): number {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T/.test(value)) return Date.parse(value);
  return NaN;
}

export const CLOCK_SKEW_MS = 5 * 60 * 1000;

export function withinSkew(ms: number, now = Date.now()): boolean {
  return Number.isFinite(ms) && Math.abs(ms - now) <= CLOCK_SKEW_MS;
}
