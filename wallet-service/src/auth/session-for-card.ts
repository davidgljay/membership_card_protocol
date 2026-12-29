/**
 * Bearer session-token check shared by routes that require a session matching
 * the {card_hash} path parameter (same logic create-backup.ts inlines).
 * Framework-agnostic so the OHTTP gateway can call it with the header it
 * extracts from the decapsulated envelope.
 *
 * Multi-device (v0.5): a session is issued to one device. When `pool` is given
 * and the token names a device, that device must still be `active`, so a
 * suspended or removed device's outstanding sessions stop working at once.
 * Tokens without a device (issued before multi-device) are still accepted
 * here, for the endpoints that never needed a device; the device-specific
 * endpoints use `requireDeviceSession` (device-session.ts) instead.
 */

import type { Pool } from 'pg';
import { verifySessionToken, type SessionTokenPayload } from './session-token.js';
import { createKvStore } from '../../server/utils/kv-store.js';
import { findDeviceById } from '../../server/db/devices.js';
import { loadConfig } from '../config.js';

export type SessionForCardResult =
  | { ok: true; payload: SessionTokenPayload }
  | { ok: false; statusCode: 401 | 403; statusMessage: string };

export async function requireSessionForCard(
  authorizationHeader: string | undefined,
  cardHash: string,
  pool?: Pool
): Promise<SessionForCardResult> {
  if (!authorizationHeader?.startsWith('Bearer ')) {
    return { ok: false, statusCode: 401, statusMessage: 'Missing bearer token.' };
  }
  const token = authorizationHeader.slice('Bearer '.length);
  const verified = await verifySessionToken(token, loadConfig().SESSION_TOKEN_SECRET, createKvStore());
  if (!verified.ok) {
    return { ok: false, statusCode: 401, statusMessage: `Invalid session token: ${verified.reason}.` };
  }
  if (verified.payload.card_hash !== cardHash) {
    return { ok: false, statusCode: 403, statusMessage: 'Session token does not authorize this card_hash.' };
  }
  if (pool) {
    const device = await checkSessionDevice(pool, verified.payload);
    if (!device.ok) return device;
  }
  return { ok: true, payload: verified.payload };
}

/**
 * A device-bound session is only good while its device is `active`: a suspended
 * device gets 403, a removed or unknown one 401. Sessions without a device
 * (issued before multi-device) pass. Shared by `requireSessionForCard` and the
 * H3 helper `requireSessionTokenRaw` (server/utils/auth.ts), so every
 * session-authenticated route refuses a suspended or removed device's
 * outstanding token at once.
 */
export async function checkSessionDevice(
  pool: Pool,
  payload: SessionTokenPayload
): Promise<{ ok: true } | { ok: false; statusCode: 401 | 403; statusMessage: string }> {
  if (!payload.device_id) return { ok: true };
  const device = await findDeviceById(pool, payload.device_id);
  if (!device) return { ok: false, statusCode: 401, statusMessage: 'Session device no longer exists.' };
  if (device.status === 'suspended') return { ok: false, statusCode: 403, statusMessage: 'This device is suspended.' };
  if (device.status !== 'active') return { ok: false, statusCode: 401, statusMessage: 'This device was removed.' };
  return { ok: true };
}
