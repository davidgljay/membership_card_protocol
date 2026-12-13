/**
 * Request-orchestration logic for POST /accounts/{card_hash}/backups
 * (implementation-plan.md §Step 3.1). Factored out of
 * server/routes/accounts/[card_hash]/backups/index.post.ts so the OHTTP
 * gateway (server/routes/ohttp/gateway.post.ts) can call the exact same
 * logic the plaintext route calls — same convention as
 * accounts-challenge.ts / keyring-challenge.ts.
 *
 * `setupWallet` always registers a synced-passkey backup as part of the
 * same continuous account-setup flow (see wallet-sdk's setupWallet.ts),
 * over the same oblivious transport as account creation and keyring
 * install — reachable through the gateway for the same IP-hiding reason
 * those are.
 *
 * Session-token auth (`requireSessionTokenRaw`'s H3-`event`-based header
 * read) doesn't apply directly here — there's no H3 event inside the
 * gateway dispatcher — so this takes the raw bearer token string instead;
 * the gateway extracts it from `OhttpEnvelope.headers.authorization`.
 */

import type { Pool } from 'pg';
import { findAccountByCardHash } from '../../server/db/accounts.js';
import { createBackupRegistration, type BackupType, type NotificationChannels, type CancelCredential } from '../../server/db/backups.js';
import { requireSessionForCard } from '../auth/session-for-card.js';
import { isBase64url } from './outcome.js';
import { auditLog } from '../../server/utils/audit-log.js';

export interface CreateBackupBody {
  type?: BackupType;
  wrapped_blob?: string;
  keyring_id?: string;
  notification_channels?: NotificationChannels;
  cancellation_pubkey?: string;
  /** v0.5: the backup factor's WebAuthn credential for cancelling and reversing device adds. Optional: a backup without one cannot cancel or reverse. */
  cancel_credential?: { webauthn_credential_id?: unknown; webauthn_public_key?: unknown };
}

export type CreateBackupOutcome =
  | { ok: true; backup_id: string }
  | { ok: false; statusCode: 400 | 401 | 403 | 404; statusMessage: string };

export async function handleCreateBackup(params: {
  pool: Pool;
  cardHash: string | undefined;
  authorizationHeader: string | undefined;
  body: CreateBackupBody | undefined;
}): Promise<CreateBackupOutcome> {
  const { pool, cardHash, authorizationHeader, body } = params;
  if (!cardHash) {
    return { ok: false, statusCode: 400, statusMessage: 'card_hash is required.' };
  }

  const session = await requireSessionForCard(authorizationHeader, cardHash, pool);
  if (!session.ok) return session;

  const {
    type,
    wrapped_blob: wrappedBlob,
    keyring_id: keyringId,
    notification_channels: notificationChannels,
    cancellation_pubkey: cancellationPubkey,
    cancel_credential: rawCancelCredential,
  } = body ?? {};

  if (!type || (type !== 'synced_passkey' && type !== 'yubikey')) {
    return { ok: false, statusCode: 400, statusMessage: "type must be 'synced_passkey' or 'yubikey'." };
  }
  if (!wrappedBlob || !keyringId || !notificationChannels || !cancellationPubkey) {
    return {
      ok: false,
      statusCode: 400,
      statusMessage: 'wrapped_blob, keyring_id, notification_channels, and cancellation_pubkey are all required.',
    };
  }
  const hasChannel =
    !!notificationChannels.email ||
    !!notificationChannels.sms ||
    !!notificationChannels.webhook ||
    !!notificationChannels.secondary_contact;
  if (!hasChannel) {
    return { ok: false, statusCode: 400, statusMessage: 'At least one notification channel is required.' };
  }

  let cancelCredential: CancelCredential | null = null;
  if (rawCancelCredential !== undefined && rawCancelCredential !== null) {
    const { webauthn_credential_id: id, webauthn_public_key: key } = rawCancelCredential;
    if (!isBase64url(id, 1024) || !isBase64url(key, 4096)) {
      return {
        ok: false,
        statusCode: 400,
        statusMessage: 'cancel_credential needs base64url webauthn_credential_id and webauthn_public_key.',
      };
    }
    cancelCredential = { webauthn_credential_id: id, webauthn_public_key: key };
  }

  const account = await findAccountByCardHash(pool, cardHash);
  if (!account) {
    return { ok: false, statusCode: 404, statusMessage: 'No account found for this card_hash.' };
  }

  const backup = await createBackupRegistration(pool, {
    holderId: account.id,
    type,
    wrappedBlob,
    keyringId,
    notificationChannels,
    cancellationPubkey,
    cancelCredential,
  });

  auditLog('info', 'backup_registration_created', { card_hash: cardHash, type, backup_id: backup.id });

  return { ok: true, backup_id: backup.id };
}
