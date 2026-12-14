/**
 * Session check for the device endpoints (wallet.md §7.12): the token must name
 * a device of this account, and that device must be `active`. Optionally the
 * session must be fresh: the client-side "card-use check" is a fresh passkey
 * login, so the service asks for a token issued within the last 5 minutes.
 */

import type { Pool } from 'pg';
import { findAccountByCardHash, type HolderAccountRow } from '../../server/db/accounts.js';
import type { HolderDeviceRow } from '../../server/db/devices.js';
import { findDeviceById } from '../../server/db/devices.js';
import { requireSessionForCard } from './session-for-card.js';

export const FRESH_SESSION_MS = 5 * 60 * 1000;

export type DeviceSessionResult =
  | { ok: true; account: HolderAccountRow; device: HolderDeviceRow; issuedAt: number; setup: boolean }
  | { ok: false; statusCode: 401 | 403 | 404; statusMessage: string };

export async function requireDeviceSession(params: {
  pool: Pool;
  authorizationHeader: string | undefined;
  cardHash: string;
  /** Require a token issued at most this long ago. */
  maxAgeMs?: number;
}): Promise<DeviceSessionResult> {
  const { pool, authorizationHeader, cardHash, maxAgeMs } = params;
  const session = await requireSessionForCard(authorizationHeader, cardHash, pool);
  if (!session.ok) return session;
  if (!session.payload.device_id) {
    return { ok: false, statusCode: 401, statusMessage: 'Session is not bound to a device; log in again.' };
  }
  if (maxAgeMs !== undefined && Date.now() - session.payload.issued_at > maxAgeMs) {
    return { ok: false, statusCode: 401, statusMessage: 'Session is not fresh enough; repeat the card-use check (passkey login).' };
  }
  const account = await findAccountByCardHash(pool, cardHash);
  if (!account) return { ok: false, statusCode: 404, statusMessage: 'No account found for this card_hash.' };
  const device = await findDeviceById(pool, session.payload.device_id);
  if (!device || device.holder_id !== account.id || device.status !== 'active') {
    return { ok: false, statusCode: 401, statusMessage: 'Session device is not active.' };
  }
  return { ok: true, account, device, issuedAt: session.payload.issued_at, setup: session.payload.setup === true };
}
