import { randomBytes } from '@noble/hashes/utils.js';
import { bytesToHex } from '@noble/hashes/utils.js';

/**
 * A new `wallet_id` (wallet.md 0.3 section 5, `holder_accounts.wallet_id`): 32 random bytes as 64 lowercase hex
 * digits. It is never derived from a key or a card and is never a card id. The holder never types or remembers
 * it: it travels in the synced passkey's user handle, the YubiKey credential and the paper sheet
 * (`recoveryIds.ts`), which carry it as 32 raw bytes.
 */
export function newWalletId(): string {
  return bytesToHex(randomBytes(32));
}

/** True for the text form of a wallet id: 64 lowercase hex digits, no prefix. */
export const isWalletId = (value: unknown): value is string => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
