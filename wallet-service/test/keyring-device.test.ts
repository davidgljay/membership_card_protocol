import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Pool } from 'pg';
import { randomBytes } from 'node:crypto';
import { handleKeyringUpdate } from '../src/routes/keyring-put.js';
import { handleServiceSecretGet, handleDevicesList } from '../src/routes/devices.js';
import { findAccountByCardHash } from '../server/db/accounts.js';
import { findDeviceById, findDeviceByCredentialId, listDevicesForHolder } from '../server/db/devices.js';
import { issueChallenge } from '../server/db/challenges.js';
import { signedActionMessage } from '../src/auth/signed-action.js';
import { DATABASE_URL, FakeAuthenticator, makeHolder, mlSign, releasedRecovery, currentKeyringId, type Holder } from './helpers/multi-device.js';

let pool: Pool;
beforeAll(() => {
  pool = new Pool({ connectionString: DATABASE_URL });
});
afterAll(async () => {
  await pool.end();
});

const blob = () => randomBytes(96).toString('base64url');
const wrapper = () => randomBytes(60).toString('base64url');

/** PUT keyring with the whole body signed as a `keyring-update` signed action (step 1.10). */
async function put(h: Holder, body: Record<string, unknown>, opts: { signWith?: Uint8Array; auth?: string } = {}) {
  const full = { new_encrypted_keyring_blob: blob(), expected_keyring_id: await currentKeyringId(h), ...body };
  const { challenge } = await issueChallenge(pool, 'keyring_rotation', h.cardHash);
  const signature = mlSign(opts.signWith ?? h.sk, signedActionMessage('keyring-update', challenge, full));
  return handleKeyringUpdate({ pool, cardHash: h.cardHash, authorizationHeader: opts.auth, body: { ...full, challenge, signature } as never });
}

describe('PUT /accounts/{card_hash}/keyring with a device wrapper (v0.5)', () => {
  it('rotate_service_secret:false installs the calling device\'s wrapper and leaves service_secret and other devices alone', async () => {
    const h = await makeHolder(pool, { extraDevices: 1 });
    const before = (await findAccountByCardHash(pool, h.cardHash))!;
    const otherWrapper = (await findDeviceById(pool, h.devices[1]!.id))!.device_wrapper;
    const w = wrapper();
    const r = await put(h, { rotate_service_secret: false, device: { webauthn_credential_id: h.devices[0]!.auth.credentialId, device_wrapper: w } }, { auth: h.bearer(0) });
    expect(r.ok).toBe(true);
    expect((await findDeviceById(pool, h.devices[0]!.id))!.device_wrapper).toBe(w);
    expect((await findDeviceById(pool, h.devices[1]!.id))!.device_wrapper).toBe(otherWrapper);
    const after = (await findAccountByCardHash(pool, h.cardHash))!;
    expect(after.service_secret_enc).toBe(before.service_secret_enc);
    expect(after.keyring_id).not.toBe(before.keyring_id);
    // v0.4 migration path: a device with no wrapper gets one on first unlock
    await pool.query('UPDATE holder_devices SET device_wrapper = NULL WHERE id = $1', [h.devices[0]!.id]);
    const w2 = wrapper();
    expect((await put(h, { rotate_service_secret: false, device: { webauthn_credential_id: h.devices[0]!.auth.credentialId, device_wrapper: w2 } }, { auth: h.bearer(0) })).ok).toBe(true);
    const got = await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0) });
    expect(got).toMatchObject({ ok: true, device_wrapper: w2 });
  });

  it('refuses (and leaves the keyring untouched) for an unknown, suspended, removed or foreign credential, and for malformed device fields', async () => {
    // Step 1.10: a device installs only its OWN wrapper, from its own session.
    // Naming any other credential from device 0's session is refused (403);
    // a suspended or removed device's own session is refused at the session.
    const h = await makeHolder(pool, { extraDevices: 2 });
    const o = await makeHolder(pool);
    await pool.query(`UPDATE holder_devices SET status = 'suspended' WHERE id = $1`, [h.devices[1]!.id]);
    await pool.query(`UPDATE holder_devices SET status = 'removed' WHERE id = $1`, [h.devices[2]!.id]);
    const keyringBefore = (await findAccountByCardHash(pool, h.cardHash))!.keyring_id;
    const attempt = (cred: string, extra: object = {}, auth = h.bearer(0)) =>
      put(h, { rotate_service_secret: false, device: { webauthn_credential_id: cred, device_wrapper: wrapper(), ...extra } }, { auth });
    expect(await attempt(new FakeAuthenticator().credentialId)).toMatchObject({ ok: false, statusCode: 403 });
    expect(await attempt(h.devices[1]!.auth.credentialId)).toMatchObject({ ok: false, statusCode: 403 });
    expect(await attempt(h.devices[2]!.auth.credentialId)).toMatchObject({ ok: false, statusCode: 403 });
    expect(await attempt(o.devices[0]!.auth.credentialId)).toMatchObject({ ok: false, statusCode: 403 });
    expect(await attempt(h.devices[1]!.auth.credentialId, {}, h.bearer(1))).toMatchObject({ ok: false, statusCode: 403 });
    expect(await attempt(h.devices[2]!.auth.credentialId, {}, h.bearer(2))).toMatchObject({ ok: false, statusCode: 401 });
    expect(await attempt(h.devices[0]!.auth.credentialId, {}, '')).toMatchObject({ ok: false, statusCode: 401 });
    expect(await attempt(h.devices[0]!.auth.credentialId, {}, o.bearer(0))).toMatchObject({ ok: false, statusCode: 403 });
    expect(await attempt('bad credential id!')).toMatchObject({ ok: false, statusCode: 400 });
    expect(await attempt(h.devices[0]!.auth.credentialId, { device_wrapper: '' })).toMatchObject({ ok: false, statusCode: 400 });
    expect(await put(h, { device: 'x' })).toMatchObject({ ok: false, statusCode: 400 });
    expect((await findAccountByCardHash(pool, h.cardHash))!.keyring_id).toBe(keyringBefore);
    expect((await findDeviceById(pool, o.devices[0]!.id))!.device_wrapper).not.toBeNull();
  });

  it('requires the primary card key: a signature from another key changes nothing', async () => {
    const h = await makeHolder(pool);
    const o = await makeHolder(pool);
    const w = wrapper();
    const r = await put(h, { rotate_service_secret: false, device: { webauthn_credential_id: h.devices[0]!.auth.credentialId, device_wrapper: w } }, { signWith: o.sk, auth: h.bearer(0) });
    expect(r).toMatchObject({ ok: false, statusCode: 401 });
    expect((await findDeviceById(pool, h.devices[0]!.id))!.device_wrapper).not.toBe(w);
  });

  it('rotate_service_secret:true with a device (recovery re-registration) leaves exactly that device, with a new credential and wrapper', async () => {
    const h = await makeHolder(pool, { extraDevices: 2 });
    const before = (await findAccountByCardHash(pool, h.cardHash))!;
    const fresh = new FakeAuthenticator();
    const w = wrapper();
    const r = await put(h, {
      recovery_id: await releasedRecovery(pool, h, 0, fresh),
      device: { webauthn_credential_id: fresh.credentialId, webauthn_public_key: fresh.publicKeyCose, device_wrapper: w, description: 'Recovered phone' },
    });
    expect(r.ok).toBe(true);
    // the rotation hands the recovering device a session (every earlier one is void)
    if (!r.ok || !r.session_token) throw new Error('no session for the recovering device');
    const live0 = await listDevicesForHolder(pool, h.holderId);
    expect(await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: `Bearer ${r.session_token}` })).toMatchObject({ ok: true, device_wrapper: w });
    expect(live0).toHaveLength(1);
    const after = (await findAccountByCardHash(pool, h.cardHash))!;
    expect(after.service_secret_enc).not.toBe(before.service_secret_enc);
    const live = await listDevicesForHolder(pool, h.holderId);
    expect(live).toHaveLength(1);
    expect(live[0]).toMatchObject({ webauthn_credential_id: fresh.credentialId, device_wrapper: w, description: 'Recovered phone', status: 'active' });
    for (const d of h.devices) expect((await findDeviceById(pool, d.id))!.device_wrapper).toBeNull();
    // the old devices' sessions are gone twice over: rotation voids sessions, and the devices are removed
    expect(await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1) })).toMatchObject({ ok: false, statusCode: 401 });
  });

  it('rotate_service_secret:true keeps only the device that started the recovery, may keep a known one, and never revives a removed one', async () => {
    // Step 1.10: "a removed device is never revived" (this test used to expect a revival).
    // Review 2 (H1): the recovery records its device; any other credential is 403
    // (this used to be a 400 for a new credential sent without its public key).
    const h = await makeHolder(pool, { extraDevices: 1 });
    const recoveryId = await releasedRecovery(pool, h, 0, h.devices[1]!.auth);
    expect(await put(h, { recovery_id: recoveryId, device: { webauthn_credential_id: new FakeAuthenticator().credentialId, device_wrapper: wrapper() } })).toMatchObject({ ok: false, statusCode: 403 });
    await pool.query(`UPDATE holder_devices SET status = 'removed', device_wrapper = NULL WHERE id = $1`, [h.devices[0]!.id]);
    expect(await put(h, { recovery_id: recoveryId, device: { webauthn_credential_id: h.devices[0]!.auth.credentialId, device_wrapper: wrapper() } })).toMatchObject({ ok: false, statusCode: 409 });
    const d0 = (await findDeviceByCredentialId(pool, h.devices[0]!.auth.credentialId))!;
    expect([d0.status, d0.device_wrapper]).toEqual(['removed', null]);
    // refusals spent nothing: the same recovery still authorizes keeping the known, live device 1
    const w = wrapper();
    expect((await put(h, { recovery_id: recoveryId, device: { webauthn_credential_id: h.devices[1]!.auth.credentialId, device_wrapper: w } })).ok).toBe(true);
    const d1 = (await findDeviceById(pool, h.devices[1]!.id))!;
    expect([d1.status, d1.device_wrapper]).toEqual(['active', w]);
    expect((await findDeviceById(pool, h.devices[0]!.id))!.status).toBe('removed');
  });

  it('rotate_service_secret:true without a device is refused and changes nothing (review 2, H2; it used to void every wrapper)', async () => {
    const h = await makeHolder(pool, { extraDevices: 1 });
    const before = (await findAccountByCardHash(pool, h.cardHash))!;
    const wrappers = await Promise.all(h.devices.map(async (d) => (await findDeviceById(pool, d.id))!.device_wrapper));
    expect(await put(h, { recovery_id: await releasedRecovery(pool, h, 0, h.devices[1]!.auth) })).toMatchObject({ ok: false, statusCode: 400 });
    expect((await findAccountByCardHash(pool, h.cardHash))!.service_secret_enc).toBe(before.service_secret_enc);
    for (const [i, d] of h.devices.entries()) {
      const row = (await findDeviceById(pool, d.id))!;
      expect([row.status, row.device_wrapper]).toEqual(['active', wrappers[i]]);
    }
    void handleDevicesList;
  });
});
