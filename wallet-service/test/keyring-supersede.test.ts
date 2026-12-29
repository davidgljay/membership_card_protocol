/**
 * H3 (resumability), service side: a `rotate_service_secret: true` PUT (the
 * provisional step of a recovery re-registration) keeps the keyring it replaced
 * on the federation; the finalizing `false` PUT tells peers to delete both the
 * pre-rotation keyring and the provisional one. A client that stops between
 * the two PUTs can still start over from its released backup.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from 'vitest';
import { Pool } from 'pg';
import { randomBytes } from 'node:crypto';

const deletes: string[] = [];
vi.mock('../server/utils/federation-self.js', () => ({
  replicateKeyringBlob: vi.fn(async () => {}),
  replicateKeyringDelete: vi.fn(async (id: string) => {
    deletes.push(id);
  }),
  announceOwnCardRegistration: vi.fn(async () => {}),
}));

const { handleKeyringUpdate } = await import('../src/routes/keyring-put.js');
const { issueChallenge } = await import('../server/db/challenges.js');
const { findAccountByCardHash } = await import('../server/db/accounts.js');
const { keccak256OfBase64Url } = await import('../src/crypto.js');
const { signedActionMessage } = await import('../src/auth/signed-action.js');
const { DATABASE_URL, FakeAuthenticator, makeHolder, mlSign, releasedRecovery, currentKeyringId } = await import('./helpers/multi-device.js');
type Holder = Awaited<ReturnType<typeof makeHolder>>;

let pool: Pool;
beforeAll(() => {
  pool = new Pool({ connectionString: DATABASE_URL });
});
afterAll(async () => {
  await pool.end();
});
beforeEach(() => {
  deletes.length = 0;
  lastSession = undefined;
});

/** Signed `keyring-update` PUT (step 1.10). Rotations name a released recovery; a device's own wrapper needs its session. */
let lastSession: string | undefined;
async function put(h: Holder, body: Record<string, unknown>, auth?: string) {
  const { challenge } = await issueChallenge(pool, 'keyring_rotation', h.cardHash);
  const blob = randomBytes(96).toString('base64url');
  const rotate = body['rotate_service_secret'] !== false;
  // A rotation's recovery was started by the device it keeps (review 2, H1).
  const dev = body['device'] as { webauthn_credential_id: string; webauthn_public_key: string } | undefined;
  const by = dev ? { credentialId: dev.webauthn_credential_id, publicKeyCose: dev.webauthn_public_key } : undefined;
  const full = {
    new_encrypted_keyring_blob: blob,
    expected_keyring_id: await currentKeyringId(h),
    ...(rotate ? { recovery_id: await releasedRecovery(pool, h, 0, by) } : {}),
    ...body,
  };
  const r = await handleKeyringUpdate({
    pool,
    cardHash: h.cardHash,
    authorizationHeader: auth ?? (lastSession ? `Bearer ${lastSession}` : undefined),
    body: { ...full, challenge, signature: mlSign(h.sk, signedActionMessage('keyring-update', challenge, full)) } as never,
  });
  if (!r.ok) throw new Error(r.statusMessage);
  if (r.session_token) lastSession = r.session_token;
  return keccak256OfBase64Url(blob);
}

const wrapper = () => randomBytes(60).toString('base64url');

describe('PUT keyring: superseded keyrings are deleted from peers only when a rotation is finalized', () => {
  it('provisional (rotate) keeps the old keyring; the final PUT deletes the old and the provisional one', async () => {
    const h = await makeHolder(pool);
    const original = (await findAccountByCardHash(pool, h.cardHash))!.keyring_id;
    const dev = new FakeAuthenticator();
    const provisional = await put(h, { device: { webauthn_credential_id: dev.credentialId, webauthn_public_key: dev.publicKeyCose, device_wrapper: wrapper() } });
    expect(deletes).toEqual([]);

    const final = await put(h, { rotate_service_secret: false, device: { webauthn_credential_id: dev.credentialId, device_wrapper: wrapper() } });
    expect(new Set(deletes)).toEqual(new Set([original, provisional]));
    expect(deletes).not.toContain(final);
    const { rows } = await pool.query('SELECT superseded_keyring_id FROM holder_accounts WHERE card_hash = $1', [h.cardHash]);
    expect(rows[0].superseded_keyring_id).toBeNull();
  });

  it('a second provisional PUT (a recovery resumed under a new recovery_id) deletes the abandoned provisional blob at once and still keeps the original', async () => {
    const h = await makeHolder(pool);
    const original = (await findAccountByCardHash(pool, h.cardHash))!.keyring_id;
    const dev = new FakeAuthenticator();
    const device = { webauthn_credential_id: dev.credentialId, webauthn_public_key: dev.publicKeyCose, device_wrapper: wrapper() };
    const p1 = await put(h, { device });
    const p2 = await put(h, { device });
    expect(deletes).toEqual([p1]);
    deletes.length = 0;
    await put(h, { rotate_service_secret: false, device: { webauthn_credential_id: dev.credentialId, device_wrapper: wrapper() } });
    expect(new Set(deletes)).toEqual(new Set([original, p2]));
  });

  it('a plain finalize (setup, v0.4 migration: no rotation pending) deletes just the keyring it replaced, as before', async () => {
    const h = await makeHolder(pool);
    const original = (await findAccountByCardHash(pool, h.cardHash))!.keyring_id;
    await pool.query('UPDATE holder_devices SET device_wrapper = NULL WHERE id = $1', [h.devices[0]!.id]);
    await put(h, { rotate_service_secret: false, device: { webauthn_credential_id: h.devices[0]!.auth.credentialId, device_wrapper: wrapper() } }, h.bearer(0));
    expect(deletes).toEqual([original]);
  });
});
