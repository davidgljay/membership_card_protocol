import { gcm } from '@noble/ciphers/aes.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  bytesToBase64Url,
  type HolderDetailsPhoto,
  type ObliviousProtocolTransport,
} from '@membership-card-protocol/app-sdk';
import { requestJson } from '../wallet/httpJson.js';
import type { PhotoProfileValue } from './profile.js';

/**
 * Profile photos (`holder_details.md §1`). The image never travels in an
 * envelope. The wallet encrypts it under a fresh AES-256-GCM key per photo
 * version and uploads only ciphertext to its own wallet service
 * (`POST /accounts/{card_hash}/photos`); the key reaches recipients only inside
 * the signed attachment, next to a SHA-256 of the plaintext so a swapped blob is
 * detected. Changing the photo is a new blob, a new key and a new URL.
 */

export type PhotoType = 'image/jpeg' | 'image/webp';

/** wallet.md §7.11: ciphertext at most 256 KB; AES-GCM adds a 12-byte nonce and 16-byte tag. */
export const MAX_PHOTO_CIPHERTEXT_BYTES = 256 * 1024;
export const MAX_PHOTO_PLAINTEXT_BYTES = MAX_PHOTO_CIPHERTEXT_BYTES - 12 - 16;

export interface EncryptedPhoto {
  /** `nonce(12) || AES-256-GCM ciphertext`: what the wallet service stores. */
  ciphertext: Uint8Array;
  /** The fresh 256-bit key for this photo version. */
  key: Uint8Array;
  /** SHA-256 of the plaintext image. */
  sha256: Uint8Array;
}

/** Detects the type from magic bytes; null if it is neither JPEG nor WebP. */
export function sniffPhotoType(image: Uint8Array): PhotoType | null {
  if (image.length > 3 && image[0] === 0xff && image[1] === 0xd8 && image[2] === 0xff) return 'image/jpeg';
  if (image.length > 12 && String.fromCharCode(...image.slice(0, 4)) === 'RIFF' && String.fromCharCode(...image.slice(8, 12)) === 'WEBP') return 'image/webp';
  return null;
}

/**
 * Removes EXIF/XMP/IPTC and comment segments from a JPEG, or EXIF/XMP chunks
 * from a WebP, keeping everything that draws the picture (and ICC colour
 * profiles). Scaling to 512x512 is the host's job; this is the privacy floor
 * that makes location data impossible to leak by forgetting a step. Throws on a
 * file it cannot parse rather than uploading something it did not clean.
 */
export function stripPhotoMetadata(image: Uint8Array): Uint8Array {
  const type = sniffPhotoType(image);
  if (type === 'image/jpeg') return stripJpeg(image);
  if (type === 'image/webp') return stripWebp(image);
  throw new Error('stripPhotoMetadata: not a JPEG or WebP image');
}

function stripJpeg(image: Uint8Array): Uint8Array {
  const out: number[] = [0xff, 0xd8];
  let i = 2;
  while (i < image.length) {
    if (image[i] !== 0xff) throw new Error('stripPhotoMetadata: malformed JPEG');
    while (image[i] === 0xff && i < image.length) i++; // fill bytes
    const marker = image[i]!;
    i++;
    if (marker === 0xd9) { out.push(0xff, 0xd9); return Uint8Array.from(out); } // EOI
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) { out.push(0xff, marker); continue; } // standalone
    if (i + 2 > image.length) throw new Error('stripPhotoMetadata: truncated JPEG');
    const len = (image[i]! << 8) | image[i + 1]!;
    if (len < 2 || i + len > image.length) throw new Error('stripPhotoMetadata: truncated JPEG segment');
    // Keep APP0 (JFIF), APP2 (ICC colour profile) and APP14 (Adobe colour transform: affects decoding).
    // Drop every other application segment (EXIF/XMP in APP1, IPTC in APP13, ...) and comments.
    const isMetadata = (marker >= 0xe1 && marker <= 0xef && marker !== 0xe2 && marker !== 0xee) || marker === 0xfe;
    if (marker === 0xda) {
      // Start of scan: entropy-coded data follows to the end of the file; copy it untouched.
      out.push(0xff, marker);
      for (let j = i; j < image.length; j++) out.push(image[j]!);
      return Uint8Array.from(out);
    }
    if (!isMetadata) {
      out.push(0xff, marker);
      for (let j = i; j < i + len; j++) out.push(image[j]!);
    }
    i += len;
  }
  throw new Error('stripPhotoMetadata: JPEG has no end of image');
}

function stripWebp(image: Uint8Array): Uint8Array {
  const view = new DataView(image.buffer, image.byteOffset, image.byteLength);
  const chunks: Uint8Array[] = [];
  let pos = 12;
  while (pos + 8 <= image.length) {
    const fourcc = String.fromCharCode(...image.slice(pos, pos + 4));
    const size = view.getUint32(pos + 4, true);
    const padded = size + (size % 2);
    if (pos + 8 + padded > image.length) throw new Error('stripPhotoMetadata: truncated WebP chunk');
    let chunk = image.slice(pos, pos + 8 + padded);
    pos += 8 + padded;
    if (fourcc === 'EXIF' || fourcc === 'XMP ') continue;
    if (fourcc === 'VP8X') {
      chunk = chunk.slice(); // clear the EXIF (0x08) and XMP (0x04) flags
      chunk[8] = chunk[8]! & ~0x0c;
    }
    chunks.push(chunk);
  }
  const total = chunks.reduce((n, c) => n + c.length, 4);
  const out = new Uint8Array(12 + total - 4);
  out.set([0x52, 0x49, 0x46, 0x46], 0);
  new DataView(out.buffer).setUint32(4, total, true);
  out.set([0x57, 0x45, 0x42, 0x50], 8);
  let p = 12;
  for (const c of chunks) { out.set(c, p); p += c.length; }
  return out;
}

/** Fresh key and nonce every call: a new photo version never reuses either. */
export function encryptPhoto(image: Uint8Array): EncryptedPhoto {
  if (image.length > MAX_PHOTO_PLAINTEXT_BYTES) {
    throw new Error(`encryptPhoto: image is ${image.length} bytes; the limit is ${MAX_PHOTO_PLAINTEXT_BYTES} after encryption overhead. Scale it down.`);
  }
  const key = randomBytes(32);
  const nonce = randomBytes(12);
  const sealed = gcm(key, nonce).encrypt(image);
  const ciphertext = new Uint8Array(nonce.length + sealed.length);
  ciphertext.set(nonce, 0);
  ciphertext.set(sealed, nonce.length);
  return { ciphertext, key, sha256: sha256(image) };
}

export interface UploadPhotoOptions {
  transport: ObliviousProtocolTransport;
  sessionToken: string;
  cardHash: string;
  /** The photo, already scaled to at most 512x512. Embedded metadata is stripped here regardless. */
  image: Uint8Array;
  /** The version this one replaces; its blob is deleted once the new one is safely uploaded. */
  previous?: PhotoProfileValue;
}

export interface UploadPhotoResult {
  /** Store this as the profile's `photo` value. */
  value: PhotoProfileValue;
  /** Whether the superseded blob was deleted (best effort; recipients who already decrypted it keep their copy). */
  previousDeleted: boolean | null;
}

export async function uploadPhoto(options: UploadPhotoOptions): Promise<UploadPhotoResult> {
  const clean = stripPhotoMetadata(options.image);
  const type = sniffPhotoType(clean)!;
  const encrypted = encryptPhoto(clean);
  const posted = await requestJson<{ blob_id: string; url: string }>(
    options.transport,
    'POST',
    `/accounts/${options.cardHash}/photos`,
    { encrypted_blob: bytesToBase64Url(encrypted.ciphertext) },
    { authorization: `Bearer ${options.sessionToken}` }
  );
  const reference: HolderDetailsPhoto = {
    url: posted.url,
    key: bytesToBase64Url(encrypted.key),
    sha256: bytesToBase64Url(encrypted.sha256),
    type,
  };
  const value: PhotoProfileValue = { image: bytesToBase64Url(clean), reference, blob_id: posted.blob_id };
  let previousDeleted: boolean | null = null;
  if (options.previous) {
    previousDeleted = await deletePhoto({ transport: options.transport, sessionToken: options.sessionToken, cardHash: options.cardHash, blobId: options.previous.blob_id });
  }
  return { value, previousDeleted };
}

/** `DELETE /accounts/{card_hash}/photos/{blob_id}`. Returns false (never throws) if the service refuses or is unreachable. */
export async function deletePhoto(options: {
  transport: ObliviousProtocolTransport;
  sessionToken: string;
  cardHash: string;
  blobId: string;
}): Promise<boolean> {
  try {
    const res = await options.transport.request(
      { kind: 'wallet_service' },
      { method: 'DELETE', path: `/accounts/${options.cardHash}/photos/${options.blobId}`, headers: { authorization: `Bearer ${options.sessionToken}` } }
    );
    return res.status >= 200 && res.status < 300;
  } catch {
    return false;
  }
}
