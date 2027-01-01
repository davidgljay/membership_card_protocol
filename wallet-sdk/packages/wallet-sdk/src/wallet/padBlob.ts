/**
 * Size-bucket padding for the blobs the wallet service stores (`wallet.md §4.1`
 * item 4). The plaintext (JSON) is padded with trailing spaces to the next
 * bucket (4 KiB, then doubling) before encryption, so the ciphertext length gives
 * the service only a coarse count of cards or profiles. `JSON.parse` ignores the
 * trailing whitespace, so decryption needs no change.
 */
export const PAD_MIN_BUCKET = 4096;

export function bucketSize(length: number): number {
  let size = PAD_MIN_BUCKET;
  while (size < length) size *= 2;
  return size;
}

export function padToBucket(plaintext: Uint8Array): Uint8Array {
  const size = bucketSize(plaintext.length);
  if (size === plaintext.length) return plaintext;
  const out = new Uint8Array(size).fill(0x20);
  out.set(plaintext, 0);
  return out;
}
