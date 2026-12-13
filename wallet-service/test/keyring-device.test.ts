import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Pool } from 'pg';
import { randomBytes } from 'node:crypto';
import { handleKeyringUpdate } from '../src/routes/keyring-put.js';
import { handleServiceSecretGet, handleDevicesList } from '../src/routes/devices.js';
import { findAccountByCardHash } from '../server/db/accounts.js';
import { findDeviceById, findDeviceByCredentialId, listDevicesForHolder } from '../server/db/devices.js';
import { issueChallenge } from '../server/db/challenges.js';
import { DATABASE_URL, FakeAuthenticator, makeHolder, mlSign, type Holder } from './helpers/multi-device.js';

let pool: Pool;
beforeAll(() => {
  pool = new Pool({ connectionString: DATABASE_URL });
});
afterAll(async () => {
  await pool.end();
});

const blob = () => randomBytes(96).toString('base64url');
const wrapper = () => randomBytes(60).toString('base64url');

async function put(h: Holder, body: Record<string, unknown>, signWith = h.sk) {
  const { challenge } = await issueChallenge(pool, 'keyring_rotation', h.cardHash);
  const signature = mlSign(signWith, new Uint8Array(Buffer.from(challenge, 'base64url')));
  return handleKeyringUpdate({ pool, cardHash: h.cardHash, body: { challenge, signature, new_encrypted_keyring_blob: blob(), ...body } as never });
}

describe('PUT /accounts/{card_hash}/keyring with a device wrapper (v0.5)', () => {
  it('rotate_service_secret:false installs the calling device\'s wrapper and leaves service_secret and other devices alone', async () => {
    const h = await makeHolder(pool, { extraDevices: 1 });
    const before = (await findAccountByCardHash(pool, h.cardHash))!;
    const otherWrapper = (await findDeviceById(pool, h.devices[1]!.id))!.device_wrapper;
    const w = wrapper();
    const r = await put(h, { rotate_service_secret: false, device: { webauthn_credential_id: h.devices[0]!.auth.credentialId, device_wrapper: w } });
    expect(r.ok).toBe(true);
    expect((await findDeviceById(pool, h.devices[0]!.id))!.device_wrapper).toBe(w);
    expect((await findDeviceById(pool, h.devices[1]!.id))!.device_wrapper).toBe(otherWrapper);
    const after = (await findAccountByCardHash(pool, h.cardHash))!;
    expect(after.service_secret_enc).toBe(before.service_secret_enc);
    expect(after.keyring_id).not.toBe(before.keyring_id);
    // v0.4 migration path: a device with no wrapper gets one on first unlock
    await pool.query('UPDATE holder_devices SET device_wrapper = NULL WHERE id = $1', [h.devices[0]!.id]);
    const w2 = wrapper();
    expect((await put(h, { rotate_service_secret: false, device: { webauthn_credential_id: h.devices[0]!.auth.credentialId, device_wrapper: w2 } })).ok).toBe(true);
    const got = await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0) });
    expect(got).toMatchObject({ ok: true, device_wrapper: w2 });
  });

  it('refuses (and leaves the keyring untouched) for an unknown, suspended, removed or foreign credential, and for malformed device fields', async () => {
    const h = await makeHolder(pool, { extraDevices: 2 });
    const o = await makeHolder(pool);
    await pool.query(`UPDATE holder_devices SET status = 'suspended' WHERE id = $1`, [h.devices[1]!.id]);
    await pool.query(`UPDATE holder_devices SET status = 'removed' WHERE id = $1`, [h.devices[2]!.id]);
    const keyringBefore = (await findAccountByCardHash(pool, h.cardHash))!.keyring_id;
    const attempt = (cred: string, extra: object = {}) =>
      put(h, { rotate_service_secret: false, device: { webauthn_credential_id: cred, device_wrapper: wrapper(), ...extra } });
    expect(await attempt(new FakeAuthenticator().credentialId)).toMatchObject({ ok: false, statusCode: 404 });
    expect(await attempt(h.devices[1]!.auth.credentialId)).toMatchObject({ ok: false, statusCode: 404 });
    expect(await attempt(h.devices[2]!.auth.credentialId)).toMatchObject({ ok: false, statusCode: 404 });
    expect(await attempt(o.devices[0]!.auth.credentialId)).toMatchObject({ ok: false, statusCode: 409 });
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
    const r = await put(h, { rotate_service_secret: false, device: { webauthn_credential_id: h.devices[0]!.auth.credentialId, device_wrapper: w } }, o.sk);
    expect(r).toMatchObject({ ok: false, statusCode: 401 });
    expect((await findDeviceById(pool, h.devices[0]!.id))!.device_wrapper).not.toBe(w);
  });

  it('rotate_service_secret:true with a device (recovery re-registration) leaves exactly that device, with a new credential and wrapper', async () => {
    const h = await makeHolder(pool, { extraDevices: 2 });
    const before = (await findAccountByCardHash(pool, h.cardHash))!;
    const fresh = new FakeAuthenticator();
    const w = wrapper();
    const r = await put(h, {
      device: { webauthn_credential_id: fresh.credentialId, webauthn_public_key: fresh.publicKeyCose, device_wrapper: w, description: 'Recovered phone' },
    });
    expect(r.ok).toBe(true);
    const after = (await findAccountByCardHash(pool, h.cardHash))!;
    expect(after.service_secret_enc).not.toBe(before.service_secret_enc);
    const live = await listDevicesForHolder(pool, h.holderId);
    expect(live).toHaveLength(1);
    expect(live[0]).toMatchObject({ webauthn_credential_id: fresh.credentialId, device_wrapper: w, description: 'Recovered phone', status: 'active' });
    for (const d of h.devices) expect((await findDeviceById(pool, d.id))!.device_wrapper).toBeNull();
    // the old devices' sessions are gone twice over: rotation voids sessions, and the devices are removed
    expect(await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1) })).toMatchObject({ ok: false, statusCode: 401 });
  });

  it('rotate_service_secret:true needs a public key for a credential that is not registered yet, and may keep (and revive) a known one', async () => {
    const h = await makeHolder(pool, { extraDevices: 1 });
    expect(await put(h, { device: { webauthn_credential_id: new FakeAuthenticator().credentialId, device_wrapper: wrapper() } })).toMatchObject({ ok: false, statusCode: 400 });
    await pool.query(`UPDATE holder_devices SET status = 'removed', device_wrapper = NULL WHERE id = $1`, [h.devices[0]!.id]);
    const w = wrapper();
    expect((await put(h, { device: { webauthn_credential_id: h.devices[0]!.auth.credentialId, device_wrapper: w } })).ok).toBe(true);
    const d = (await findDeviceByCredentialId(pool, h.devices[0]!.auth.credentialId))!;
    expect([d.status, d.device_wrapper]).toEqual(['active', w]);
    expect((await findDeviceById(pool, h.devices[1]!.id))!.status).toBe('removed');
  });

  it('rotate_service_secret:true without a device voids every wrapper but keeps the credentials so a device can install a new one', async () => {
    const h = await makeHolder(pool, { extraDevices: 1 });
    expect((await put(h, {})).ok).toBe(true);
    for (const d of h.devices) {
      const row = (await findDeviceById(pool, d.id))!;
      expect([row.status, row.device_wrapper]).toEqual(['active', null]);
    }
    const w = wrapper();
    // sessions were invalidated by the rotation: log in again is the way back (token cutoff), so go through the repo directly
    expect((await put(h, { rotate_service_secret: false, device: { webauthn_credential_id: h.devices[1]!.auth.credentialId, device_wrapper: w } })).ok).toBe(true);
    expect((await findDeviceById(pool, h.devices[1]!.id))!.device_wrapper).toBe(w);
    void handleDevicesList;
  });
});
