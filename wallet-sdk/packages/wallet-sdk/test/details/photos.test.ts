// holder_details.md §1 Photos: metadata stripped, fresh AES-256-GCM key per version,
// ciphertext only to the service, sha256 of plaintext, old blob deleted on replace.
import { describe, it, expect } from 'vitest';
import { sha256 } from '@noble/hashes/sha2.js';
import { base64UrlToBytes, bytesToBase64Url, decryptHolderPhoto, holderDetailsFieldsProblem } from '@membership-card-protocol/app-sdk';
import { stripPhotoMetadata, sniffPhotoType, encryptPhoto, uploadPhoto, deletePhoto, MAX_PHOTO_PLAINTEXT_BYTES } from '../../src/index.js';
import { stubDetailsService, OWN_CARD } from './helpers.js';

const bytes = (...n: number[]) => Uint8Array.from(n);
const ascii = (s: string) => Uint8Array.from([...s].map((c) => c.charCodeAt(0)));
const cat = (...parts: Uint8Array[]) => Uint8Array.from(parts.flatMap((p) => [...p]));
const seg = (marker: number, body: Uint8Array) => cat(bytes(0xff, marker, (body.length + 2) >> 8, (body.length + 2) & 0xff), body);

const SCAN = bytes(0x11, 0x22, 0xff, 0x00, 0x33); // entropy-coded data incl. an escaped 0xFF
function jpeg(): Uint8Array {
  return cat(
    bytes(0xff, 0xd8),
    seg(0xe0, ascii('JFIF\0\x01\x01')),
    seg(0xe1, ascii('Exif\0\0GPSLatitude=51.5')),
    seg(0xe1, ascii('http://ns.adobe.com/xap/1.0/\0<x:xmpmeta>owner</x:xmpmeta>')),
    seg(0xe2, ascii('ICC_PROFILE\0\0\x01')),
    seg(0xed, ascii('Photoshop 3.0\0IPTC-name')),
    seg(0xfe, ascii('shot on Ana\'s phone')),
    seg(0xdb, bytes(0, 1, 2, 3)),
    seg(0xda, bytes(1, 1, 0, 0, 63, 0)),
    SCAN,
    bytes(0xff, 0xd9)
  );
}

function le32(n: number) { return bytes(n & 255, (n >> 8) & 255, (n >> 16) & 255, (n >> 24) & 255); }
const chunk = (id: string, body: Uint8Array) => cat(ascii(id), le32(body.length), body, body.length % 2 ? bytes(0) : bytes());
function webp(): Uint8Array {
  const chunks = cat(
    chunk('VP8X', cat(bytes(0x2c /* ICC|EXIF|XMP */, 0, 0, 0), bytes(0, 0, 0, 0, 0, 0))),
    chunk('ICCP', ascii('icc!')),
    chunk('EXIF', ascii('GPSLongitude=-0.1')),
    chunk('XMP ', ascii('<xmp>owner</xmp>')),
    chunk('VP8 ', ascii('PIXELDATA!'))
  );
  return cat(ascii('RIFF'), le32(4 + chunks.length), ascii('WEBP'), chunks);
}
const text = (b: Uint8Array) => Buffer.from(b).toString('latin1');

describe('stripPhotoMetadata', () => {
  it('removes EXIF, XMP, IPTC and comments from a JPEG, keeps JFIF, ICC and the image data byte for byte', () => {
    const out = stripPhotoMetadata(jpeg());
    const t = text(out);
    for (const secret of ['GPSLatitude', 'xmpmeta', 'IPTC-name', "Ana's phone"]) expect(t).not.toContain(secret);
    for (const kept of ['JFIF', 'ICC_PROFILE']) expect(t).toContain(kept);
    expect(sniffPhotoType(out)).toBe('image/jpeg');
    expect([...out.slice(-SCAN.length - 2)]).toEqual([...SCAN, 0xff, 0xd9]);
    expect(text(out)).toContain(text(seg(0xdb, bytes(0, 1, 2, 3))));
  });

  it('removes EXIF and XMP chunks from a WebP, clears their VP8X flags and fixes the RIFF size', () => {
    const out = stripPhotoMetadata(webp());
    const t = text(out);
    expect(t).not.toContain('GPSLongitude');
    expect(t).not.toContain('owner');
    expect(t).toContain('PIXELDATA!');
    expect(t).toContain('icc!');
    expect(out[20]).toBe(0x20); // VP8X flags: only ICC left
    expect(new DataView(out.buffer, out.byteOffset).getUint32(4, true)).toBe(out.length - 8);
    expect(sniffPhotoType(out)).toBe('image/webp');
  });

  it('refuses anything it cannot parse instead of passing it through unclean', () => {
    expect(() => stripPhotoMetadata(ascii('GIF89a....'))).toThrow(/not a JPEG or WebP/);
    expect(() => stripPhotoMetadata(jpeg().slice(0, 30))).toThrow();
    expect(() => stripPhotoMetadata(webp().slice(0, 40))).toThrow();
    expect(() => stripPhotoMetadata(new Uint8Array(0))).toThrow();
  });
});

describe('encryptPhoto', () => {
  it('uses a fresh key and nonce every time, and the plaintext hash is of the plaintext', () => {
    const img = jpeg();
    const a = encryptPhoto(img);
    const b = encryptPhoto(img);
    expect(a.key).not.toEqual(b.key);
    expect(a.ciphertext).not.toEqual(b.ciphertext);
    expect(a.key).toHaveLength(32);
    expect(a.sha256).toEqual(sha256(img));
  });
  it('refuses an image that would exceed the 256 KB ciphertext cap', () => {
    expect(() => encryptPhoto(new Uint8Array(MAX_PHOTO_PLAINTEXT_BYTES))).not.toThrow();
    expect(() => encryptPhoto(new Uint8Array(MAX_PHOTO_PLAINTEXT_BYTES + 1))).toThrow(/Scale it down/);
  });
});

describe('uploadPhoto / deletePhoto', () => {
  it('uploads only ciphertext (no key, no metadata) and builds a reference a recipient can decrypt and verify', async () => {
    const { transport, state } = stubDetailsService();
    const { value } = await uploadPhoto({ transport, sessionToken: 'tok', cardHash: OWN_CARD, image: jpeg() });
    expect(state.seenAuth).toEqual(['Bearer tok']);
    const sentToService = JSON.stringify(state.requests);
    expect(sentToService).not.toContain(value.reference.key);
    expect(sentToService).not.toContain(value.reference.sha256);
    expect(value.reference).toMatchObject({ url: 'https://ws.example/photos/photo-1', type: 'image/jpeg' });
    expect(value.blob_id).toBe('photo-1');
    // The stored blob is not the plaintext, and a recipient can decrypt it with the reference.
    const ciphertext = base64UrlToBytes(state.photos.get('photo-1')!);
    expect(text(ciphertext)).not.toContain('JFIF');
    const image = decryptHolderPhoto(ciphertext, value.reference);
    expect(image).not.toBeNull();
    expect(text(image!)).not.toContain('GPSLatitude'); // metadata was stripped before encryption
    expect(base64UrlToBytes(value.image)).toEqual(image);
    // and the reference is a valid attachment photo field
    expect(holderDetailsFieldsProblem({ photo: value.reference })).toBeNull();
  });

  it('replacing the photo makes a new blob with a new key and deletes the old blob; the old key no longer opens the new blob', async () => {
    const { transport, state } = stubDetailsService();
    const first = await uploadPhoto({ transport, sessionToken: 't', cardHash: OWN_CARD, image: jpeg() });
    const second = await uploadPhoto({ transport, sessionToken: 't', cardHash: OWN_CARD, image: webp(), previous: first.value });
    expect(second.previousDeleted).toBe(true);
    expect(state.photos.has('photo-1')).toBe(false);
    expect(state.photos.has('photo-2')).toBe(true);
    expect(second.value.reference.key).not.toBe(first.value.reference.key);
    expect(second.value.reference.url).not.toBe(first.value.reference.url);
    expect(second.value.reference.type).toBe('image/webp');
    expect(decryptHolderPhoto(base64UrlToBytes(state.photos.get('photo-2')!), first.value.reference)).toBeNull();
  });

  it('a failed delete of the old blob is reported, not thrown, and the new photo stands', async () => {
    const { transport } = stubDetailsService();
    const first = await uploadPhoto({ transport, sessionToken: 't', cardHash: OWN_CARD, image: jpeg() });
    const flaky = { request: async (d: never, o: { method: string; path: string }) => { if (o.method === 'DELETE') throw new Error('offline'); return transport.request(d, o as never); } } as unknown as typeof transport;
    const r = await uploadPhoto({ transport: flaky, sessionToken: 't', cardHash: OWN_CARD, image: jpeg(), previous: first.value });
    expect(r.previousDeleted).toBe(false);
    expect(await deletePhoto({ transport: flaky, sessionToken: 't', cardHash: OWN_CARD, blobId: 'x' })).toBe(false);
  });

  it('rejects a non-image and uploads nothing', async () => {
    const { transport, state } = stubDetailsService();
    await expect(uploadPhoto({ transport, sessionToken: 't', cardHash: OWN_CARD, image: ascii('not an image at all') })).rejects.toThrow();
    expect(state.requests).toHaveLength(0);
  });

  it('a swapped blob is detected: the hash in the signed reference does not match', async () => {
    const { transport, state } = stubDetailsService();
    const { value } = await uploadPhoto({ transport, sessionToken: 't', cardHash: OWN_CARD, image: jpeg() });
    const other = encryptPhoto(webp());
    state.photos.set('photo-1', bytesToBase64Url(other.ciphertext));
    expect(decryptHolderPhoto(base64UrlToBytes(state.photos.get('photo-1')!), value.reference)).toBeNull();
  });
});
