/**
 * Checks on the `wallet_id` a new account is created under (wallet.md §4.1, §5).
 * The id must be 32 random bytes chosen by the wallet. It must never be derived
 * from a key: if it equalled keccak256 of the account key, it would be the
 * address of a card and the service could link the slot to that card.
 */
import { keccak_256 } from '@noble/hashes/sha3';

function decodeWalletId(id: string): Uint8Array | null {
  const hex = id.startsWith('0x') ? id.slice(2) : id;
  if (/^[0-9a-fA-F]{64}$/.test(hex)) return new Uint8Array(Buffer.from(hex, 'hex'));
  if (/^[A-Za-z0-9_-]{43}$/.test(id)) {
    const b = Buffer.from(id, 'base64url');
    if (b.length === 32) return new Uint8Array(b);
  }
  return null;
}

/** Returns an error message, or null if the id is acceptable. `accountPubkey` is base64url. */
export function checkWalletId(walletId: string, accountPubkey: string): string | null {
  const id = decodeWalletId(walletId);
  if (!id) return 'wallet_id must be 32 random bytes (hex or base64url).';
  const derived = keccak_256(new Uint8Array(Buffer.from(accountPubkey, 'base64url')));
  if (Buffer.from(derived).equals(Buffer.from(id))) {
    return 'wallet_id must be random, not derived from the account key.';
  }
  return null;
}
