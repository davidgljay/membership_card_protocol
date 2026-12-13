/**
 * Bearer session-token check shared by routes that require a session matching
 * the {card_hash} path parameter (same logic create-backup.ts inlines).
 * Framework-agnostic so the OHTTP gateway can call it with the header it
 * extracts from the decapsulated envelope.
 */

import { verifySessionToken } from './session-token.js';
import { createKvStore } from '../../server/utils/kv-store.js';
import { loadConfig } from '../config.js';

export type SessionForCardResult =
  | { ok: true }
  | { ok: false; statusCode: 401 | 403; statusMessage: string };

export async function requireSessionForCard(
  authorizationHeader: string | undefined,
  cardHash: string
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
  return { ok: true };
}
