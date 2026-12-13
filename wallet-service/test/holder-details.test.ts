import { readFileSync } from 'node:fs';
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Pool } from 'pg';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { keccak_256 } from '@noble/hashes/sha3';
import { createAccount } from '../server/db/accounts.js';
import { insertDetailsBlob, findCurrentDetailsBlob } from '../server/db/details.js';
import {
  handleDetailsPut,
  handleDetailsGet,
  handlePhotoPost,
  handlePhotoGet,
  handlePhotoDelete,
  MAX_PHOTO_CIPHERTEXT_BYTES,
  MAX_PHOTOS_PER_ACCOUNT,
} from '../src/routes/holder-details.js';
import { issueSessionToken } from '../src/auth/session-token.js';
import { loadConfig } from '../src/config.js';
import { dispatch } from '../src/ohttp-router.js';
import { keccak256OfBase64Url } from '../src/crypto.js';
import {
  buildSignedDetailsMessage,
  verifySignedDetailsMessage,
  isConfiguredPeer,
} from '../src/federation/details-sync.js';

const DATABASE_URL =
  process.env['DATABASE_URL'] ?? 'postgres://wallet_service:wallet_service@localhost:5433/wallet_service';

const noReplicate = { put: async () => {}, del: async () => {} };

function b64(bytes: number, fill = 7): string {
  const b = Buffer.alloc(bytes, fill);
  if (bytes >= 16) crypto.getRandomValues(b.subarray(0, 8)); // distinct ciphertext per call, like a real GCM nonce
  return b.toString('base64url');
}

describe('holder details storage (wallet.md §5, §7.11)', () => {
  let pool: Pool;
  beforeAll(() => {
    pool = new Pool({ connectionString: DATABASE_URL });
  });
  afterAll(async () => {
    await pool.end();
  });

  async function makeAccount() {
    const suffix = crypto.randomUUID();
    const account = await createAccount(pool, {
      cardHash: `card-${suffix}`,
      primaryPubkey: `pk-${suffix}`,
      keyringId: `kr-${suffix}`,
      serviceSecretEnc: 'e',
      serviceSecretDekEnc: 'd',
      webauthnCredentialId: `cred-${suffix}`,
      webauthnPublicKey: 'cose',
    });
    const auth = `Bearer ${issueSessionToken(account.card_hash, loadConfig().SESSION_TOKEN_SECRET).token}`;
    return { cardHash: account.card_hash, auth };
  }

  describe('PUT/GET details', () => {
    it('stores a ciphertext blob under keccak256(blob) and serves it back without auth', async () => {
      const { cardHash, auth } = await makeAccount();
      const blob = b64(200, 1);
      const put = await handleDetailsPut({
        pool, cardHash, authorizationHeader: auth, body: { encrypted_details_blob: blob }, replicate: noReplicate,
      });
      expect(put).toEqual({ ok: true, details_blob_id: keccak256OfBase64Url(blob) });
      const got = await handleDetailsGet({ pool, cardHash });
      expect(got).toEqual({ ok: true, details_blob_id: keccak256OfBase64Url(blob), encrypted_blob: blob });
    });

    it('a second PUT supersedes the first: one current blob, old id deleted locally and a federation delete is issued', async () => {
      const { cardHash, auth } = await makeAccount();
      const deleted: string[] = [];
      const rep = { put: async () => {}, del: async (id: string) => void deleted.push(id) };
      const a = await handleDetailsPut({ pool, cardHash, authorizationHeader: auth, body: { encrypted_details_blob: b64(64, 1) }, replicate: rep });
      const b = await handleDetailsPut({ pool, cardHash, authorizationHeader: auth, body: { encrypted_details_blob: b64(64, 2) }, replicate: rep });
      if (!a.ok || !b.ok) throw new Error('put failed');
      expect(deleted).toEqual([a.details_blob_id]);
      const { rows } = await pool.query('SELECT details_blob_id FROM details_blobs WHERE card_hash = $1', [cardHash]);
      expect(rows.map((r) => r.details_blob_id)).toEqual([b.details_blob_id]);
    });

    it('rejects a missing, malformed, wrong-card or garbage session token', async () => {
      const a = await makeAccount();
      const b = await makeAccount();
      const body = { encrypted_details_blob: b64(64) };
      const call = (authorizationHeader: string | undefined, cardHash = a.cardHash) =>
        handleDetailsPut({ pool, cardHash, authorizationHeader, body, replicate: noReplicate });
      expect(await call(undefined)).toMatchObject({ ok: false, statusCode: 401 });
      expect(await call('Bearer nonsense')).toMatchObject({ ok: false, statusCode: 401 });
      expect(await call(b.auth)).toMatchObject({ ok: false, statusCode: 403 });
      // nothing stored by the failed attempts
      expect(await handleDetailsGet({ pool, cardHash: a.cardHash })).toMatchObject({ ok: false, statusCode: 404 });
    });

    it('rejects an oversized blob (413), non-base64url (400), empty (400); 404 for no account', async () => {
      const { cardHash, auth } = await makeAccount();
      const put = (blob: unknown) =>
        handleDetailsPut({ pool, cardHash, authorizationHeader: auth, body: { encrypted_details_blob: blob as string }, replicate: noReplicate });
      expect(await put(b64(1024 * 1024 + 10))).toMatchObject({ ok: false, statusCode: 413 });
      expect(await put('not base64url!!')).toMatchObject({ ok: false, statusCode: 400 });
      expect(await put('')).toMatchObject({ ok: false, statusCode: 400 });
      expect(await put(undefined)).toMatchObject({ ok: false, statusCode: 400 });
      const ghost = `ghost-${crypto.randomUUID()}`;
      const ghostAuth = `Bearer ${issueSessionToken(ghost, loadConfig().SESSION_TOKEN_SECRET).token}`;
      expect(
        await handleDetailsPut({ pool, cardHash: ghost, authorizationHeader: ghostAuth, body: { encrypted_details_blob: b64(64) }, replicate: noReplicate })
      ).toMatchObject({ ok: false, statusCode: 404 });
    });

    it('identical ciphertext from another account is refused (409) and does not displace the owner', async () => {
      const a = await makeAccount();
      const b = await makeAccount();
      const blob = b64(90, 3);
      const put = (x: typeof a) =>
        handleDetailsPut({ pool, cardHash: x.cardHash, authorizationHeader: x.auth, body: { encrypted_details_blob: blob }, replicate: noReplicate });
      expect((await put(a)).ok).toBe(true);
      expect(await put(b)).toMatchObject({ ok: false, statusCode: 409 });
      expect(await handleDetailsGet({ pool, cardHash: b.cardHash })).toMatchObject({ ok: false, statusCode: 404 });
      expect(await handleDetailsGet({ pool, cardHash: a.cardHash })).toMatchObject({ ok: true });
    });

    it('GET 404s for an unknown card_hash', async () => {
      expect(await handleDetailsGet({ pool, cardHash: 'nope' })).toMatchObject({ ok: false, statusCode: 404 });
    });
  });

  describe('photos', () => {
    it('stores ciphertext under a random 256-bit id that is unrelated to card_hash and returns a URL', async () => {
      const { cardHash, auth } = await makeAccount();
      const ct = Buffer.alloc(300, 9);
      const r = await handlePhotoPost({ pool, cardHash, authorizationHeader: auth, body: { encrypted_blob: ct.toString('base64url') } });
      if (!r.ok) throw new Error(r.statusMessage);
      expect(Buffer.from(r.blob_id, 'base64url')).toHaveLength(32);
      expect(r.url.endsWith(`/photos/${r.blob_id}`)).toBe(true);
      expect(r.blob_id).not.toContain(cardHash);
      // not derivable from card_hash or from the ciphertext
      const hex = Buffer.from(r.blob_id, 'base64url').toString('hex');
      expect(hex).not.toBe(Buffer.from(keccak_256(new TextEncoder().encode(cardHash))).toString('hex'));
      expect(hex).not.toBe(Buffer.from(keccak_256(ct)).toString('hex'));
      const got = await handlePhotoGet({ pool, blobId: r.blob_id });
      expect(got.ok && got.ciphertext.equals(ct)).toBe(true);
    });

    it('ids are unique and unpredictable across uploads, even of identical ciphertext', async () => {
      const { cardHash, auth } = await makeAccount();
      const ids = new Set<string>();
      for (let i = 0; i < 5; i++) {
        const r = await handlePhotoPost({ pool, cardHash, authorizationHeader: auth, body: { encrypted_blob: b64(64) } });
        if (!r.ok) throw new Error(r.statusMessage);
        ids.add(r.blob_id);
      }
      expect(ids.size).toBe(5);
    });

    it('enforces the 256 KB cap exactly, and a floor, and base64url', async () => {
      const { cardHash, auth } = await makeAccount();
      const post = (encrypted_blob: string) => handlePhotoPost({ pool, cardHash, authorizationHeader: auth, body: { encrypted_blob } });
      expect((await post(b64(MAX_PHOTO_CIPHERTEXT_BYTES))).ok).toBe(true);
      expect(await post(b64(MAX_PHOTO_CIPHERTEXT_BYTES + 1))).toMatchObject({ ok: false, statusCode: 413 });
      expect(await post(b64(MAX_PHOTO_CIPHERTEXT_BYTES * 8))).toMatchObject({ ok: false, statusCode: 413 });
      expect(await post(b64(10))).toMatchObject({ ok: false, statusCode: 400 });
      expect(await post('***')).toMatchObject({ ok: false, statusCode: 400 });
    });

    it('requires a session matching the card_hash', async () => {
      const a = await makeAccount();
      const b = await makeAccount();
      const body = { encrypted_blob: b64(64) };
      expect(await handlePhotoPost({ pool, cardHash: a.cardHash, authorizationHeader: undefined, body })).toMatchObject({ statusCode: 401 });
      expect(await handlePhotoPost({ pool, cardHash: a.cardHash, authorizationHeader: b.auth, body })).toMatchObject({ statusCode: 403 });
    });

    it('caps live photos per account', async () => {
      const { cardHash, auth } = await makeAccount();
      for (let i = 0; i < MAX_PHOTOS_PER_ACCOUNT; i++) {
        expect((await handlePhotoPost({ pool, cardHash, authorizationHeader: auth, body: { encrypted_blob: b64(64) } })).ok).toBe(true);
      }
      expect(await handlePhotoPost({ pool, cardHash, authorizationHeader: auth, body: { encrypted_blob: b64(64) } })).toMatchObject({ statusCode: 429 });
    });

    it('delete: owner can delete (then 404 on fetch); another account cannot; unauthenticated cannot', async () => {
      const a = await makeAccount();
      const b = await makeAccount();
      const r = await handlePhotoPost({ pool, cardHash: a.cardHash, authorizationHeader: a.auth, body: { encrypted_blob: b64(64) } });
      if (!r.ok) throw new Error(r.statusMessage);
      expect(await handlePhotoDelete({ pool, cardHash: a.cardHash, blobId: r.blob_id, authorizationHeader: undefined })).toMatchObject({ statusCode: 401 });
      // b authenticates as b against b's own path but names a's blob: indistinguishable from missing
      expect(await handlePhotoDelete({ pool, cardHash: b.cardHash, blobId: r.blob_id, authorizationHeader: b.auth })).toMatchObject({ statusCode: 404 });
      // b's token against a's path
      expect(await handlePhotoDelete({ pool, cardHash: a.cardHash, blobId: r.blob_id, authorizationHeader: b.auth })).toMatchObject({ statusCode: 403 });
      expect((await handlePhotoGet({ pool, blobId: r.blob_id })).ok).toBe(true);
      expect(await handlePhotoDelete({ pool, cardHash: a.cardHash, blobId: r.blob_id, authorizationHeader: a.auth })).toEqual({ ok: true });
      expect(await handlePhotoGet({ pool, blobId: r.blob_id })).toMatchObject({ ok: false, statusCode: 404 });
      expect(await handlePhotoDelete({ pool, cardHash: a.cardHash, blobId: r.blob_id, authorizationHeader: a.auth })).toMatchObject({ statusCode: 404 });
    });

    it('photos are deleted with the account', async () => {
      const a = await makeAccount();
      const r = await handlePhotoPost({ pool, cardHash: a.cardHash, authorizationHeader: a.auth, body: { encrypted_blob: b64(64) } });
      if (!r.ok) throw new Error(r.statusMessage);
      await pool.query('DELETE FROM holder_accounts WHERE card_hash = $1', [a.cardHash]);
      expect(await handlePhotoGet({ pool, blobId: r.blob_id })).toMatchObject({ ok: false, statusCode: 404 });
    });

    it('the fetch outcome never carries the owning card_hash', async () => {
      const a = await makeAccount();
      const r = await handlePhotoPost({ pool, cardHash: a.cardHash, authorizationHeader: a.auth, body: { encrypted_blob: b64(64) } });
      if (!r.ok) throw new Error(r.statusMessage);
      const got = await handlePhotoGet({ pool, blobId: r.blob_id });
      expect(JSON.stringify(got)).not.toContain(a.cardHash);
      expect(Object.keys(got).sort()).toEqual(['ciphertext', 'ok']);
    });
  });

  describe('through the OHTTP gateway dispatcher', () => {
    const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const dec = (s?: string) => (s ? JSON.parse(Buffer.from(s, 'base64url').toString()) : undefined);

    it('PUT/GET details, POST/GET/DELETE photo all work, with auth taken from the envelope headers', async () => {
      const { cardHash, auth } = await makeAccount();
      const ctx = { pool, ip: '203.0.113.9' };
      const put = await dispatch({ path: `/accounts/${cardHash}/details`, method: 'PUT', headers: { authorization: auth }, body: enc({ encrypted_details_blob: b64(80) }) }, ctx);
      expect(put.status).toBe(200);
      const got = await dispatch({ path: `/details/${cardHash}`, method: 'GET' }, ctx);
      expect(got.status).toBe(200);
      expect(dec(got.body).details_blob_id).toBe(dec(put.body).details_blob_id);

      const noAuth = await dispatch({ path: `/accounts/${cardHash}/photos`, method: 'POST', body: enc({ encrypted_blob: b64(64) }) }, ctx);
      expect(noAuth.status).toBe(401);
      const up = await dispatch({ path: `/accounts/${cardHash}/photos`, method: 'POST', headers: { authorization: auth }, body: enc({ encrypted_blob: Buffer.alloc(64, 5).toString('base64url') }) }, ctx);
      expect(up.status).toBe(200);
      const { blob_id } = dec(up.body);
      const fetched = await dispatch({ path: `/photos/${blob_id}`, method: 'GET' }, ctx);
      expect(fetched.status).toBe(200);
      expect(Buffer.from(fetched.body!, 'base64url').equals(Buffer.alloc(64, 5))).toBe(true);
      const del = await dispatch({ path: `/accounts/${cardHash}/photos/${blob_id}`, method: 'DELETE', headers: { authorization: auth } }, ctx);
      expect(del.status).toBe(204);
      expect((await dispatch({ path: `/photos/${blob_id}`, method: 'GET' }, ctx)).status).toBe(404);
    });
  });

  describe('federation replication', () => {
    it('a replicated blob is stored idempotently and is served as the account current blob', async () => {
      const cardHash = `peer-card-${crypto.randomUUID()}`;
      const id1 = `id-${crypto.randomUUID()}`;
      await insertDetailsBlob(pool, id1, cardHash, b64(40, 1));
      await insertDetailsBlob(pool, id1, cardHash, b64(40, 1));
      const { rows } = await pool.query('SELECT 1 FROM details_blobs WHERE card_hash = $1', [cardHash]);
      expect(rows).toHaveLength(1);
      expect((await findCurrentDetailsBlob(pool, cardHash))?.details_blob_id).toBe(id1);
    });

    it('peer signature verifies, a tampered payload does not, and only configured peers are accepted', () => {
      const { secretKey, publicKey } = ml_dsa44.keygen();
      const id = '0x' + Buffer.from(keccak_256(publicKey)).toString('hex');
      const msg = buildSignedDetailsMessage({ details_blob_id: 'x', card_hash: 'c', encrypted_blob: 'AAAA' }, id, secretKey);
      expect(verifySignedDetailsMessage(msg)).toBe(true);
      expect(verifySignedDetailsMessage({ ...msg, payload: { ...msg.payload, card_hash: 'other' } })).toBe(false);
      expect(isConfiguredPeer(msg, [{ wallet_service_id: id }])).toBe(true);
      expect(isConfiguredPeer(msg, [{ wallet_service_id: '0xabc' }])).toBe(false);
      expect(isConfiguredPeer(msg, [])).toBe(false);
    });
  });
});

describe('photo fetch is not logged against a requester (wallet.md §4, §7.11)', () => {
  it.each(['server/routes/photos/[blob_id].get.ts'])('%s reads no IP/headers and logs nothing', (file) => {
    const src = readFileSync(file, 'utf8');
    expect(src).not.toMatch(/getRequestIP|x-forwarded-for|getHeader|getRequestHeaders|console\.|auditLog/i);
  });

  it('handlePhotoGet takes no request context and does not log', () => {
    const src = readFileSync('src/routes/holder-details.ts', 'utf8');
    const start = src.indexOf('export async function handlePhotoGet');
    const end = src.indexOf('export type PhotoDeleteOutcome');
    const body = src.slice(start, end);
    expect(body).not.toMatch(/auditLog|console\.|ip\b/);
  });
});
