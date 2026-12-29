/**
 * In-process dispatcher for the routes the client-sdk talks to through
 * the oblivious path (client-sdk implementation plan Step 1.4c). Maps a
 * decapsulated `OhttpEnvelope` ({ path, method, body }) to the same plain
 * handler function the corresponding plaintext route calls — a direct
 * function call, not a second HTTP round-trip.
 *
 * Only these endpoints are reachable through the gateway; anything else is
 * rejected (404-equivalent) rather than silently forwarded. The keyring
 * rotation endpoints (challenge + PUT) and backup registration are
 * included alongside account creation because `setupWallet`/`recoverWallet`
 * call them immediately after account creation over the same transport —
 * leaving them gateway-unreachable would make that one follow-up call
 * reveal the caller's IP correlated with `card_hash`, defeating the point
 * of routing the rest of account setup obliviously.
 *
 * Every handler returns a `{ ok: true, ... } | { ok: false, statusCode,
 * statusMessage }` outcome (see accounts-challenge.ts's doc for why —
 * these modules avoid Nitro's createError/enforceRateLimit, which aren't
 * available under plain vitest). This dispatcher folds every handler's
 * ok/fail outcome into one `OhttpResponseEnvelope` shape uniformly,
 * mirroring exactly what each plaintext route does with the same outcome
 * (translate ok:false into an HTTP error status).
 */

import type { Pool } from 'pg';
import { loadConfig } from './config.js';
import { handleAccountsChallenge } from './routes/accounts-challenge.js';
import { handleAccountsCreate, type RawCreateAccountBody } from './routes/accounts-create.js';
import { handleKeyringsGet } from './routes/keyrings-get.js';
import { handleKeyringChallenge } from './routes/keyring-challenge.js';
import { handleKeyringUpdate, type KeyringUpdateBody } from './routes/keyring-put.js';
import { handleCreateBackup, type CreateBackupBody } from './routes/create-backup.js';
import { handleMessagesCreate, type RawRoutingEnvelopeBody } from './routes/messages-create.js';
import {
  handleUuidRegistration,
  type RawUuidRegistrationBody,
} from './routes/subcard-uuid-registration.js';
import {
  handleSubcardDeregistration,
  type RawSubcardDeregistrationBody,
} from './routes/subcard-deregistration.js';
import {
  handleDetailsPut,
  handleDetailsGet,
  handlePhotoPost,
  handlePhotoGet,
  handlePhotoDelete,
} from './routes/holder-details.js';
import {
  handleTransferWindowOpen,
  handleTransferCreate,
  handleTransferTargetGet,
  handleTransferAuthorize,
  handleTransferPayloadPut,
  handleTransferPayloadGet,
  handleDeviceRegister,
} from './routes/transfer.js';
import {
  handleDevicesList,
  handleDeviceDelete,
  handleSecurityChallenge,
  handleSecurityActionCancel,
  handleNotificationChannelsChange,
  handleBackupRemove,
} from './routes/devices.js';
import { handleRecoveryApprove, handleRecoveryCancel, handleRecoveryRelease, handleRecoveriesList } from './routes/recovery-actions.js';
import { handleRecoveryInitiate } from './routes/recovery-initiate.js';
import type { OhttpEnvelope, OhttpResponseEnvelope } from './ohttp-gateway.js';
import { handleLoginChallenge, handleLogin } from './routes/passkey-login.js';
import { handleServiceSecretGet } from './routes/devices.js';
import { sessionTokenId } from './auth/session-token.js';
import { kvKeys } from './kv.js';
import { createKvStore } from '../server/utils/kv-store.js';
import { checkSlidingWindow } from '../server/utils/rate-limit.js';
import { getObliviousFetcher } from './oblivious-fetch/index.js';
import type { ObliviousFetcher } from './oblivious-fetch/fetcher.js';

export interface DispatchContext {
  pool: Pool;
  ip: string;
  /** Test-only: a fetcher with injected network deps for `GET /fetch`. */
  fetcher?: ObliviousFetcher;
}

/**
 * `GET /fetch` (wallet.md §7.9, 2026-12-15): the oblivious fetch of a login
 * site's `request_uri` or `/.well-known/membership-login`. Gateway-only: there
 * is no plaintext route. Takes `{ url }` and nothing else from the envelope (no
 * headers, no session); answers `{ status, content_type, body }` with `body`
 * base64url, or `{ error: FETCH_* }`.
 */
async function dispatchFetch(envelope: OhttpEnvelope, fetcher: ObliviousFetcher): Promise<OhttpResponseEnvelope> {
  let url: unknown;
  try {
    url = decodeBody<{ url?: unknown }>(envelope.body)?.url;
  } catch {
    url = undefined;
  }
  const o = await fetcher.fetch(url);
  if (!o.ok) {
    return fail(o.httpStatus, o.code, o.retryAfterSeconds, o.upstreamStatus === undefined ? undefined : { upstream_status: o.upstreamStatus });
  }
  return {
    status: 200,
    headers: { 'cache-control': 'no-store' },
    body: encodeBody({ status: o.status, content_type: o.content_type, body: Buffer.from(o.body).toString('base64url') })!,
  };
}

function decodeBody<T>(body: string | undefined): T | undefined {
  if (!body) return undefined;
  return JSON.parse(Buffer.from(body, 'base64url').toString('utf-8')) as T;
}

function encodeBody(body: unknown): string | undefined {
  if (body === null || body === undefined) return undefined;
  return Buffer.from(JSON.stringify(body), 'utf-8').toString('base64url');
}

function ok(status: number, body: unknown): OhttpResponseEnvelope {
  const encoded = encodeBody(body);
  return encoded === undefined ? { status, headers: {} } : { status, headers: {}, body: encoded };
}

function fail(statusCode: number, statusMessage: string, retryAfterSeconds?: number, extra?: Record<string, unknown>): OhttpResponseEnvelope {
  const res = ok(statusCode, { ...extra, error: statusMessage });
  return retryAfterSeconds === undefined ? res : { ...res, headers: { 'retry-after': String(retryAfterSeconds) } };
}

/** A handler failure, carrying Retry-After for 425/429 (wallet.md §7.12). */
function failOutcome(o: { statusCode: number; statusMessage: string; retryAfterSeconds?: number; extra?: Record<string, unknown> }): OhttpResponseEnvelope {
  return fail(o.statusCode, o.statusMessage, o.retryAfterSeconds, o.extra);
}

function okBody<T extends { ok: true }>(outcome: T): OhttpResponseEnvelope {
  const { ok: _ok, ...rest } = outcome;
  return ok(200, rest);
}

/** Matches `/cards/{card_hash}/subcards/{subcard_hash}(/uuids)?` and extracts the two hash params. */
function matchSubcardPath(path: string): { cardHash: string; subcardHash: string; uuids: boolean } | null {
  const match = /^\/cards\/([^/]+)\/subcards\/([^/]+)(\/uuids)?$/.exec(path);
  if (!match) return null;
  return { cardHash: match[1]!, subcardHash: match[2]!, uuids: !!match[3] };
}

function matchKeyringPath(path: string): { keyringId: string } | null {
  const match = /^\/keyrings\/([^/]+)$/.exec(path);
  if (!match) return null;
  return { keyringId: match[1]! };
}

/** Matches `/accounts/{card_hash}/keyring/challenge`. */
function matchKeyringChallengePath(path: string): { cardHash: string } | null {
  const match = /^\/accounts\/([^/]+)\/keyring\/challenge$/.exec(path);
  if (!match) return null;
  return { cardHash: match[1]! };
}

/** Matches `/accounts/{card_hash}/keyring`. */
function matchAccountKeyringPath(path: string): { cardHash: string } | null {
  const match = /^\/accounts\/([^/]+)\/keyring$/.exec(path);
  if (!match) return null;
  return { cardHash: match[1]! };
}

/** Matches `/accounts/{card_hash}/backups`. */
function matchBackupsPath(path: string): { cardHash: string } | null {
  const match = /^\/accounts\/([^/]+)\/backups$/.exec(path);
  if (!match) return null;
  return { cardHash: match[1]! };
}

/** Matches `/accounts/{card_hash}/details`. */
function matchAccountDetailsPath(path: string): { cardHash: string } | null {
  const match = /^\/accounts\/([^/]+)\/details$/.exec(path);
  return match ? { cardHash: match[1]! } : null;
}

/** Matches `/details/{card_hash}`. */
function matchDetailsGetPath(path: string): { cardHash: string } | null {
  const match = /^\/details\/([^/]+)$/.exec(path);
  return match ? { cardHash: match[1]! } : null;
}

/** Matches `/accounts/{card_hash}/photos` and `/accounts/{card_hash}/photos/{blob_id}`. */
function matchAccountPhotosPath(path: string): { cardHash: string; blobId?: string } | null {
  const match = /^\/accounts\/([^/]+)\/photos(?:\/([^/]+))?$/.exec(path);
  if (!match) return null;
  return match[2] ? { cardHash: match[1]!, blobId: match[2] } : { cardHash: match[1]! };
}

/** Matches `/photos/{blob_id}`. */
function matchPhotoGetPath(path: string): { blobId: string } | null {
  const match = /^\/photos\/([^/]+)$/.exec(path);
  return match ? { blobId: match[1]! } : null;
}

export async function dispatch(
  envelope: OhttpEnvelope,
  ctx: DispatchContext
): Promise<OhttpResponseEnvelope> {
  const { pool, ip } = ctx;

  if (envelope.path === '/fetch') {
    if (envelope.method !== 'GET') return fail(404, `Not reachable through the OHTTP gateway: ${envelope.method} /fetch`);
    return dispatchFetch(envelope, ctx.fetcher ?? getObliviousFetcher());
  }

  const config = loadConfig();

  if (envelope.method === 'POST' && envelope.path === '/accounts/challenge') {
    const outcome = await handleAccountsChallenge({ pool, ip });
    if (!outcome.ok) return fail(outcome.statusCode, outcome.statusMessage);
    return ok(200, { challenge: outcome.challenge, expires_at: outcome.expires_at });
  }

  if (envelope.method === 'POST' && envelope.path === '/accounts') {
    const rawBody = decodeBody<RawCreateAccountBody>(envelope.body);
    const outcome = await handleAccountsCreate({ pool, config, ip, rawBody });
    if (!outcome.ok) return fail(outcome.statusCode, outcome.statusMessage);
    const { ok: _ok, ...body } = outcome;
    return ok(200, body);
  }

  const keyringMatch = envelope.method === 'GET' ? matchKeyringPath(envelope.path) : null;
  if (keyringMatch) {
    const outcome = await handleKeyringsGet({ pool, keyringId: keyringMatch.keyringId });
    if (!outcome.ok) return fail(outcome.statusCode, outcome.statusMessage);
    return ok(200, { encrypted_blob: outcome.encrypted_blob });
  }

  const keyringChallengeMatch = envelope.method === 'POST' ? matchKeyringChallengePath(envelope.path) : null;
  if (keyringChallengeMatch) {
    const outcome = await handleKeyringChallenge({ pool, cardHash: keyringChallengeMatch.cardHash });
    if (!outcome.ok) return fail(outcome.statusCode, outcome.statusMessage);
    return ok(200, { challenge: outcome.challenge, expires_at: outcome.expires_at });
  }

  const accountKeyringMatch = envelope.method === 'PUT' ? matchAccountKeyringPath(envelope.path) : null;
  if (accountKeyringMatch) {
    const rawBody = decodeBody<KeyringUpdateBody>(envelope.body);
    const outcome = await handleKeyringUpdate({
      pool,
      cardHash: accountKeyringMatch.cardHash,
      authorizationHeader: envelope.headers?.authorization,
      body: rawBody,
    });
    if (!outcome.ok) return fail(outcome.statusCode, outcome.statusMessage);
    return okBody(outcome);
  }

  const backupsMatch = envelope.method === 'POST' ? matchBackupsPath(envelope.path) : null;
  if (backupsMatch) {
    const rawBody = decodeBody<CreateBackupBody>(envelope.body);
    const outcome = await handleCreateBackup({
      pool,
      cardHash: backupsMatch.cardHash,
      authorizationHeader: envelope.headers?.authorization,
      body: rawBody,
    });
    if (!outcome.ok) return fail(outcome.statusCode, outcome.statusMessage);
    return okBody(outcome);
  }

  const accountDetailsMatch = envelope.method === 'PUT' ? matchAccountDetailsPath(envelope.path) : null;
  if (accountDetailsMatch) {
    const outcome = await handleDetailsPut({
      pool,
      cardHash: accountDetailsMatch.cardHash,
      authorizationHeader: envelope.headers?.authorization,
      body: decodeBody<{ encrypted_details_blob?: string }>(envelope.body),
    });
    if (!outcome.ok) return fail(outcome.statusCode, outcome.statusMessage);
    return ok(200, { details_blob_id: outcome.details_blob_id });
  }

  const detailsGetMatch = envelope.method === 'GET' ? matchDetailsGetPath(envelope.path) : null;
  if (detailsGetMatch) {
    const outcome = await handleDetailsGet({ pool, cardHash: detailsGetMatch.cardHash });
    if (!outcome.ok) return fail(outcome.statusCode, outcome.statusMessage);
    return ok(200, { details_blob_id: outcome.details_blob_id, encrypted_blob: outcome.encrypted_blob });
  }

  const accountPhotosMatch = matchAccountPhotosPath(envelope.path);
  if (accountPhotosMatch && !accountPhotosMatch.blobId && envelope.method === 'POST') {
    const outcome = await handlePhotoPost({
      pool,
      cardHash: accountPhotosMatch.cardHash,
      authorizationHeader: envelope.headers?.authorization,
      body: decodeBody<{ encrypted_blob?: string }>(envelope.body),
    });
    if (!outcome.ok) return fail(outcome.statusCode, outcome.statusMessage);
    return ok(200, { blob_id: outcome.blob_id, url: outcome.url });
  }
  if (accountPhotosMatch && accountPhotosMatch.blobId && envelope.method === 'DELETE') {
    const outcome = await handlePhotoDelete({
      pool,
      cardHash: accountPhotosMatch.cardHash,
      blobId: accountPhotosMatch.blobId,
      authorizationHeader: envelope.headers?.authorization,
    });
    if (!outcome.ok) return fail(outcome.statusCode, outcome.statusMessage);
    return ok(204, null);
  }

  const photoGetMatch = envelope.method === 'GET' ? matchPhotoGetPath(envelope.path) : null;
  if (photoGetMatch) {
    const outcome = await handlePhotoGet({ pool, blobId: photoGetMatch.blobId });
    if (!outcome.ok) return fail(outcome.statusCode, outcome.statusMessage);
    // Raw ciphertext, base64url as every OHTTP body is; no requester is recorded.
    return {
      status: 200,
      headers: { 'content-type': 'application/octet-stream', 'cache-control': 'private' },
      body: outcome.ciphertext.toString('base64url'),
    };
  }

  if (envelope.method === 'POST' && envelope.path === '/messages') {
    const rawBody = decodeBody<RawRoutingEnvelopeBody>(envelope.body);
    const outcome = await handleMessagesCreate({ pool, config, rawBody });
    if (!outcome.ok) return fail(outcome.statusCode, outcome.statusMessage);
    return ok(outcome.status, outcome.body);
  }

  const subcardMatch = matchSubcardPath(envelope.path);
  if (subcardMatch && subcardMatch.uuids && envelope.method === 'POST') {
    const rawBody = decodeBody<RawUuidRegistrationBody>(envelope.body);
    const outcome = await handleUuidRegistration({
      pool,
      config,
      cardHashParam: subcardMatch.cardHash,
      subcardHashParam: subcardMatch.subcardHash,
      rawBody,
    });
    if (!outcome.ok) return fail(outcome.statusCode, outcome.statusMessage);
    return ok(204, null);
  }

  if (subcardMatch && !subcardMatch.uuids && envelope.method === 'DELETE') {
    const rawBody = decodeBody<RawSubcardDeregistrationBody>(envelope.body);
    const outcome = await handleSubcardDeregistration({
      pool,
      config,
      cardHashParam: subcardMatch.cardHash,
      subcardHashParam: subcardMatch.subcardHash,
      rawBody,
    });
    if (!outcome.ok) return fail(outcome.statusCode, outcome.statusMessage);
    return ok(204, null);
  }

  // ---- Passkey login and service_secret retrieval (wallet.md §7.1, §7.12; 2026-12-15).
  // A browser wallet has no direct path to this service (only the key config
  // has CORS), so the existing-wallet login and unlock must be reachable here.
  if (envelope.method === 'POST' && envelope.path === '/auth/passkey/challenge') {
    const o = await handleLoginChallenge({ pool, body: decodeBody(envelope.body) });
    return o.ok ? okBody(o) : failOutcome(o);
  }
  if (envelope.method === 'POST' && envelope.path === '/auth/passkey/login') {
    const o = await handleLogin({ pool, body: decodeBody(envelope.body) });
    return o.ok ? okBody(o) : failOutcome(o);
  }
  const serviceSecretMatch = envelope.method === 'GET' ? /^\/accounts\/([^/]+)\/service-secret$/.exec(envelope.path) : null;
  if (serviceSecretMatch) {
    // Same per-session-token limit as the plaintext route (10 per token lifetime), same KV counter.
    const authorization = envelope.headers?.authorization;
    if (authorization?.startsWith('Bearer ')) {
      const rate = await checkSlidingWindow(
        createKvStore(),
        kvKeys.serviceSecretCalls(sessionTokenId(authorization.slice('Bearer '.length))),
        10,
        15 * 60
      );
      if (!rate.allowed) return fail(429, 'Too Many Requests', rate.retryAfterSeconds);
    }
    const o = await handleServiceSecretGet({ pool, cardHash: serviceSecretMatch[1], authorizationHeader: authorization });
    return o.ok ? okBody(o) : failOutcome(o);
  }

  // ---- Devices, transfer mailbox, delayed security actions, early approval (wallet.md §7.12, §7.4)
  const authz = envelope.headers?.authorization;
  const seg = envelope.path.split('/').filter(Boolean);
  const m = envelope.method;

  if (seg[0] === 'accounts' && seg[1]) {
    const cardHash = seg[1];
    if (m === 'POST' && seg.length === 3 && seg[2] === 'transfer-window') {
      const o = await handleTransferWindowOpen({ pool, cardHash, authorizationHeader: authz, body: decodeBody(envelope.body) });
      return o.ok ? okBody(o) : failOutcome(o);
    }
    if (m === 'POST' && seg.length === 3 && seg[2] === 'transfer') {
      const o = await handleTransferAuthorize({ pool, cardHash, authorizationHeader: authz, body: decodeBody(envelope.body) });
      return o.ok ? okBody(o) : failOutcome(o);
    }
    if (m === 'POST' && seg.length === 3 && seg[2] === 'devices') {
      const o = await handleDeviceRegister({ pool, cardHash, body: decodeBody(envelope.body) });
      return o.ok ? okBody(o) : failOutcome(o);
    }
    if (m === 'GET' && seg.length === 3 && seg[2] === 'recoveries') {
      const o = await handleRecoveriesList({ pool, cardHash, authorizationHeader: authz });
      return o.ok ? okBody(o) : failOutcome(o);
    }
    if (m === 'GET' && seg.length === 3 && seg[2] === 'devices') {
      const o = await handleDevicesList({ pool, cardHash, authorizationHeader: authz });
      return o.ok ? okBody(o) : failOutcome(o);
    }
    if (m === 'DELETE' && seg.length === 4 && seg[2] === 'devices') {
      const o = await handleDeviceDelete({ pool, cardHash, deviceId: seg[3], authorizationHeader: authz, body: decodeBody(envelope.body) });
      return o.ok ? okBody(o) : failOutcome(o);
    }
    if (m === 'POST' && seg.length === 3 && seg[2] === 'security-challenge') {
      const o = await handleSecurityChallenge({ pool, cardHash, body: decodeBody(envelope.body) });
      return o.ok ? okBody(o) : failOutcome(o);
    }
    if (m === 'POST' && seg.length === 3 && seg[2] === 'recovery') {
      // Process 2b: started from the recovering device, which this records (H1).
      const o = await handleRecoveryInitiate({ pool, cardHash, body: decodeBody(envelope.body) });
      return o.ok ? okBody(o) : failOutcome(o);
    }
    if (m === 'PUT' && seg.length === 5 && seg[2] === 'backups' && seg[4] === 'notification-channels') {
      const o = await handleNotificationChannelsChange({ pool, cardHash, backupId: seg[3], authorizationHeader: authz, body: decodeBody(envelope.body) });
      return o.ok ? okBody(o) : failOutcome(o);
    }
    if (m === 'DELETE' && seg.length === 4 && seg[2] === 'backups') {
      const o = await handleBackupRemove({ pool, cardHash, backupId: seg[3], authorizationHeader: authz, body: decodeBody(envelope.body) });
      return o.ok ? okBody(o) : failOutcome(o);
    }
  }

  if (seg[0] === 'security-actions' && seg.length === 3 && seg[2] === 'cancel' && m === 'POST') {
    const o = await handleSecurityActionCancel({ pool, actionId: seg[1], authorizationHeader: authz, body: decodeBody(envelope.body) });
    return o.ok ? okBody(o) : failOutcome(o);
  }

  if (seg[0] === 'transfer') {
    if (m === 'POST' && seg.length === 1) {
      const o = await handleTransferCreate({ pool, ip, body: decodeBody(envelope.body) });
      return o.ok ? okBody(o) : failOutcome(o);
    }
    if (m === 'GET' && seg.length === 3 && seg[2] === 'target') {
      const o = await handleTransferTargetGet({ pool, transferId: seg[1] });
      return o.ok ? okBody(o) : failOutcome(o);
    }
    if (m === 'PUT' && seg.length === 3 && seg[2] === 'payload') {
      const o = await handleTransferPayloadPut({ pool, transferId: seg[1], authorizationHeader: authz, body: decodeBody(envelope.body) });
      return o.ok ? ok(200, { ok: true }) : failOutcome(o);
    }
    if (m === 'GET' && seg.length === 3 && seg[2] === 'payload') {
      const o = await handleTransferPayloadGet({ pool, transferId: seg[1], authorizationHeader: authz, ip });
      return o.ok ? okBody(o) : failOutcome(o);
    }
  }

  if (seg[0] === 'recovery' && seg.length === 3) {
    if (m === 'POST' && seg[2] === 'approve') {
      const o = await handleRecoveryApprove({ pool, recoveryId: seg[1], body: decodeBody(envelope.body) });
      return o.ok ? ok(200, { approved: true, approved_at: o.approved_at }) : failOutcome(o);
    }
    if (m === 'POST' && seg[2] === 'cancel') {
      const o = await handleRecoveryCancel({ pool, recoveryId: seg[1], body: decodeBody(envelope.body) });
      return o.ok ? ok(200, { cancelled: true }) : failOutcome(o);
    }
    if (m === 'GET' && seg[2] === 'release') {
      const o = await handleRecoveryRelease({ pool, recoveryId: seg[1] });
      return o.ok ? okBody(o) : failOutcome(o);
    }
  }

  return fail(404, `Not reachable through the OHTTP gateway: ${envelope.method} ${envelope.path}`);
}
