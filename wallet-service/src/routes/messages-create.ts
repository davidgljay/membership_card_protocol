/**
 * Request-orchestration logic for POST /messages (implementation-plan.md
 * §Step 4.2).
 *
 * Factored out of server/routes/messages/index.post.ts (client-sdk
 * implementation plan Step 1.4c) — see accounts-challenge.ts's doc for the
 * convention this follows. Two genuine non-error success statuses (202
 * accepted locally, 410 card_migrated to a peer) plus the usual
 * validation/lookup failures, all folded into one discriminated outcome.
 */

import type { Pool } from 'pg';
import { loadConfig, type WalletServiceConfig } from '../config.js';
import { findRoutingEntry } from '../../server/db/routing.js';
import { enqueueMessage } from '../../server/db/messages.js';
import { deliverMessage } from '../../server/utils/message-delivery.js';

export interface RawRoutingEnvelopeBody {
  to?: string;
  subcard_hash?: string;
  payload?: string;
  /** `notice`: hold for a random time before it goes to the relay (wallet.md §7.6). Set by a sender whose message must not be matched to its push by time, such as a press's sub-card registration notice. */
  delay_class?: string;
}

export type MessagesCreateOutcome =
  | { ok: true; status: 202; body: null }
  | {
      ok: true;
      status: 410;
      body: { error: 'card_migrated'; wallet_service_id: string; endpoint: string };
    }
  | { ok: false; statusCode: 400 | 404; statusMessage: string };

/** A uniformly random whole number of seconds in [min, max] (`random` in [0, 1)). */
export function noticeDelaySeconds(min: number, max: number, random: () => number = () => crypto.getRandomValues(new Uint32Array(1))[0]! / 2 ** 32): number {
  return min + Math.floor(random() * (max - min + 1));
}

export async function handleMessagesCreate(params: {
  pool: Pool;
  config?: WalletServiceConfig;
  rawBody: RawRoutingEnvelopeBody | null | undefined;
  now?: () => number;
  random?: () => number;
}): Promise<MessagesCreateOutcome> {
  const { pool, rawBody } = params;
  const config = params.config ?? loadConfig();

  const { to, subcard_hash: subcardHash, payload, delay_class: delayClass } = rawBody ?? {};
  if (!to || !subcardHash || !payload) {
    return { ok: false, statusCode: 400, statusMessage: 'to, subcard_hash, and payload are required.' };
  }

  if (delayClass !== undefined && delayClass !== 'notice') {
    return { ok: false, statusCode: 400, statusMessage: 'delay_class must be "notice" when present.' };
  }

  const routing = await findRoutingEntry(pool, to);
  if (!routing) {
    return { ok: false, statusCode: 404, statusMessage: 'Unknown card_hash.' };
  }

  if (routing.wallet_service_id !== config.WALLET_SERVICE_ID) {
    return {
      ok: true,
      status: 410,
      body: {
        error: 'card_migrated',
        wallet_service_id: routing.wallet_service_id,
        endpoint: routing.endpoint,
      },
    };
  }

  // A notice is held a random time (minutes to hours) before it reaches the relay, so the push that wakes the device cannot be matched by time to the event that caused it.
  const deliverAfter =
    delayClass === 'notice'
      ? new Date((params.now ?? Date.now)() + 1000 * noticeDelaySeconds(config.NOTICE_DELAY_MIN_SECONDS, config.NOTICE_DELAY_MAX_SECONDS, params.random))
      : undefined;
  const message = await enqueueMessage(pool, to, subcardHash, payload, deliverAfter);

  // No sender information is stored or logged — only the recipient card
  // hash, target subcard_hash, and an opaque message id (message_routing.md
  // §What Wallet Services Observe).
  console.info(`[wallet-service] message received card_hash=${to} message_id=${message.id}`);

  if (!deliverAfter) await deliverMessage(pool, message);

  return { ok: true, status: 202, body: null };
}
