/**
 * Proof of knowing `transfer_secret` for a transfer mailbox read
 * (wallet.md §7.12 `GET /transfer/{transfer_id}/payload`;
 * wallet_backup_and_recovery.md §Byte Formats, "Mailbox read proof").
 *
 *   read_key = HKDF-SHA3-256(ikm = transfer_secret, salt = UTF-8(transfer_id),
 *                            info = "card-protocol-transfer-mailbox-read-v1", 32 bytes)
 *   mac      = HMAC-SHA3-256(read_key, canonicalize({ purpose: "transfer-mailbox-read",
 *                                                     transfer_id, issued_at }))
 *   header   Authorization: TransferRead <issued_at>.<base64url(mac)>
 *
 * `issued_at` is the reader's clock in integer milliseconds since the epoch and
 * must be within 5 minutes of the service's clock. The service holds only
 * `read_key` (uploaded by the source device with the hand-off), never
 * `transfer_secret`: it can check a proof, and could make one, but cannot
 * derive the entry-MAC key, the confirmation code or the hand-off key, which
 * use other HKDF labels.
 */

import { timingSafeEqual } from 'node:crypto';
import { canonicalize } from '../canonicalize.js';
import { hmacSha3_256 } from '../crypto.js';

export const MAILBOX_READ_SKEW_MS = 5 * 60 * 1000;
export const MAILBOX_READ_KEY_BYTES = 32;
const SCHEME = 'TransferRead ';

export type MailboxReadProofResult =
  | { ok: true }
  | { ok: false; reason: 'missing' | 'malformed' | 'mismatch' }
  /** `now`: the service clock (ms since the epoch) the proof was judged against. */
  | { ok: false; reason: 'stale'; now: number };

export function mailboxReadMessage(transferId: string, issuedAt: number): Uint8Array {
  return canonicalize({ purpose: 'transfer-mailbox-read', transfer_id: transferId, issued_at: issuedAt });
}

export function verifyMailboxReadProof(params: {
  authorizationHeader: string | undefined;
  transferId: string;
  readKeyB64: string;
  now?: number;
}): MailboxReadProofResult {
  const header = params.authorizationHeader;
  if (typeof header !== 'string' || !header.startsWith(SCHEME)) return { ok: false, reason: 'missing' };
  const m = /^(\d{1,15})\.([A-Za-z0-9_-]{43})$/.exec(header.slice(SCHEME.length).trim());
  if (!m) return { ok: false, reason: 'malformed' };
  const issuedAt = Number(m[1]);
  const now = params.now ?? Date.now();
  if (!Number.isSafeInteger(issuedAt) || Math.abs(now - issuedAt) > MAILBOX_READ_SKEW_MS) return { ok: false, reason: 'stale', now };
  const given = Buffer.from(m[2]!, 'base64url');
  const key = Buffer.from(params.readKeyB64, 'base64url');
  try {
    // Portable HMAC-SHA3-256: workerd's node:crypto has no SHA-3 (see crypto.ts).
    const expected = hmacSha3_256(key, mailboxReadMessage(params.transferId, issuedAt));
    if (given.length !== expected.length || !timingSafeEqual(given, expected)) return { ok: false, reason: 'mismatch' };
    return { ok: true };
  } finally {
    key.fill(0);
  }
}
