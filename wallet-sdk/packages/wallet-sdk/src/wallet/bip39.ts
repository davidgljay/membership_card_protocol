import { sha256 } from '@noble/hashes/sha2.js';
import { BIP39_ENGLISH } from './bip39English.js';

/**
 * BIP-39 entropy <-> words (English list), without the seed derivation: the
 * words here are only a typeable encoding of random bytes, never a wallet seed.
 *
 * Used by the device-add pairing code (`transfer.ts`). The paper recovery code
 * (`wallet_backup_and_recovery.md §Recovery Code`) uses the same encoding.
 */

const INDEX = new Map(BIP39_ENGLISH.map((w, i) => [w, i]));

/** 16, 20, 24, 28 or 32 bytes of entropy → 12–24 words. */
export function entropyToWords(entropy: Uint8Array): string[] {
  if (entropy.length < 16 || entropy.length > 32 || entropy.length % 4 !== 0) {
    throw new Error('entropyToWords: entropy must be 16–32 bytes in steps of 4.');
  }
  const checksumBits = entropy.length / 4;
  const hash = sha256(entropy);
  let bits = '';
  for (const b of entropy) bits += b.toString(2).padStart(8, '0');
  bits += hash[0]!.toString(2).padStart(8, '0').slice(0, checksumBits);
  const words: string[] = [];
  for (let i = 0; i < bits.length; i += 11) words.push(BIP39_ENGLISH[parseInt(bits.slice(i, i + 11), 2)]!);
  return words;
}

export type WordsDecodeResult =
  | { ok: true; entropy: Uint8Array }
  | { ok: false; reason: 'word_count' | 'unknown_word' | 'checksum'; word?: string };

/** Inverse of {@link entropyToWords}. Case- and whitespace-tolerant; reports a failed checksum before anything is sent. */
export function wordsToEntropy(input: string | string[]): WordsDecodeResult {
  const words = (Array.isArray(input) ? input.join(' ') : input).trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (![12, 15, 18, 21, 24].includes(words.length)) return { ok: false, reason: 'word_count' };
  let bits = '';
  for (const w of words) {
    const i = INDEX.get(w);
    if (i === undefined) return { ok: false, reason: 'unknown_word', word: w };
    bits += i.toString(2).padStart(11, '0');
  }
  const checksumBits = words.length / 3;
  const entropyBits = bits.length - checksumBits;
  const entropy = new Uint8Array(entropyBits / 8);
  for (let i = 0; i < entropy.length; i++) entropy[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  const expected = sha256(entropy)[0]!.toString(2).padStart(8, '0').slice(0, checksumBits);
  if (expected !== bits.slice(entropyBits)) return { ok: false, reason: 'checksum' };
  return { ok: true, entropy };
}
