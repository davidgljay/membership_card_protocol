/**
 * Spec change approved 2026-12-13 (after step 1.10):
 *
 *  A. The transfer mailbox is no longer single-read. `GET /transfer/{id}/payload`
 *     needs a proof of knowing transfer_secret (an HMAC under a verifier key the
 *     source uploads with the blob); the blob stays readable until the target
 *     registers, or the transfer expires or is cancelled. Someone without the
 *     secret can neither read it nor burn it (wallet.md §7.12).
 *  B. `PUT /accounts/{card_hash}/keyring` names the keyring it replaces
 *     (`expected_keyring_id`, signed); a stale one is refused with 409 inside
 *     the transaction (wallet.md §7.3).
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Pool } from 'pg';
import { randomBytes } from 'node:crypto';
import {
  handleTransferCreate,
  handleTransferAuthorize,
  handleTransferPayloadPut,
  handleTransferPayloadGet,
  handleTransferWindowOpen,
  handleDeviceRegister,
  MAILBOX_READ_FAILURES_PER_TRANSFER,
} from '../src/routes/transfer.js';
import { handleKeyringUpdate } from '../src/routes/keyring-put.js';
import { handleServiceSecretGet } from '../src/routes/devices.js';
import { handleLogin, handleLoginChallenge } from '../src/routes/passkey-login.js';
import { handleRecoveryRelease } from '../src/routes/recovery-actions.js';
import { verifyMailboxReadProof } from '../src/auth/mailbox-read-proof.js';
import { dispatch } from '../src/ohttp-router.js';
import { findAccountByCardHash } from '../server/db/accounts.js';
import { findDeviceById } from '../server/db/devices.js';
import { findKeyringBlob } from '../server/db/keyrings.js';
import { findRecoveryWindowById } from '../server/db/recovery.js';
import { findTransferSession } from '../server/db/transfers.js';
import { keccak256OfBase64Url } from '../src/crypto.js';
import {
  DATABASE_URL,
  FakeAuthenticator,
  makeHolder,
  iso,
  releasedRecovery,
  signedKeyringBody,
  currentKeyringId,
  TEST_READ_KEY,
  readProof,
  type Holder,
} from './helpers/multi-device.js';

let pool: Pool;
beforeAll(() => {
  pool = new Pool({ connectionString: DATABASE_URL });
});
afterAll(async () => {
  await pool.end();
});

const MIN = 60_000;
const channels = { email: 'holder@example.com' };
const ip = () => `10.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`;
const blob = () => randomBytes(96).toString('base64url');
const wrapper = () => randomBytes(60).toString('base64url');

async function readyMailbox(h: Holder) {
  const target = new FakeAuthenticator();
  const created = await handleTransferCreate({ pool, ip: ip(), body: { target_entry: { kem_pk: 'x', mac: 'y' } } });
  if (!created.ok) throw new Error(created.statusMessage);
  const transferId = created.transfer_id;
  const tw = { card_hash: h.cardHash, opened_at: iso(), expires_at: iso(10 * MIN) };
  const win = await handleTransferWindowOpen({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...(await h.sign('transfer-window', tw)), transfer_window: tw } });
  if (!win.ok) throw new Error(win.statusMessage);
  const authorization = {
    card_hash: h.cardHash,
    transfer_id: transferId,
    target_kem_pk_hash: 'kemhash',
    target_webauthn_credential_id: target.credentialId,
    authorized_at: iso(),
    transfer_window_id: win.transfer_window_id,
  };
  const a = await handleTransferAuthorize({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...(await h.sign('device-add', authorization)), authorization } as never });
  if (!a.ok) throw new Error(a.statusMessage);
  const mailbox = randomBytes(200).toString('base64url');
  const put = await handleTransferPayloadPut({ pool, transferId, authorizationHeader: h.bearer(0), body: { mailbox_blob: mailbox, mailbox_read_key: TEST_READ_KEY } });
  if (!put.ok) throw new Error(put.statusMessage);
  return { transferId, target, mailbox };
}

async function register(h: Holder, transferId: string, target: FakeAuthenticator) {
  const payload = {
    card_hash: h.cardHash,
    transfer_id: transferId,
    webauthn_credential_id: target.credentialId,
    webauthn_public_key: target.publicKeyCose,
    device_wrapper: wrapper(),
    description: 'Laptop',
  };
  return handleDeviceRegister({ pool, cardHash: h.cardHash, body: { ...(await h.sign('device-register', payload)), ...payload } });
}

const get = (transferId: string, authorizationHeader: string | undefined, fromIp = ip()) => handleTransferPayloadGet({ pool, transferId, authorizationHeader, ip: fromIp });

// ===========================================================================

describe('A. mailbox read proof', () => {
  it('pinned vector (§Byte Formats): read_key = HKDF-SHA3-256(transfer_secret, salt = transfer_id, "card-protocol-transfer-mailbox-read-v1"), mac over canonical { issued_at, purpose, transfer_id }', () => {
    // transfer_secret = 00..0f, transfer_id = base64url(10..1f); computed independently with node:crypto and @noble/hashes.
    const transferId = 'EBESExQVFhcYGRobHB0eHw';
    const readKey = Buffer.from('6cfd1ac6625c5aecb8ee2c32ae8011b2c229d54d3f8f2e3c92fa7f45669ab077', 'hex').toString('base64url');
    const issuedAt = 1765584000000;
    const header = `TransferRead ${issuedAt}.eWlayqRU1KHLG5c6B4aV4zs2G4U3_FM7ZwZetHXZaOE`;
    expect(verifyMailboxReadProof({ authorizationHeader: header, transferId, readKeyB64: readKey, now: issuedAt })).toEqual({ ok: true });
    expect(verifyMailboxReadProof({ authorizationHeader: header, transferId, readKeyB64: readKey, now: issuedAt + 5 * MIN + 1 })).toMatchObject({ ok: false, reason: 'stale' });
    expect(verifyMailboxReadProof({ authorizationHeader: header, transferId: 'EBESExQVFhcYGRobHB0eHg', readKeyB64: readKey, now: issuedAt })).toMatchObject({ ok: false, reason: 'mismatch' });
    expect(readProof(transferId, readKey, issuedAt)).toBe(header);
  });

  it('a reader without the secret gets nothing and burns nothing; the holder reads as often as needed until registration, then it is gone', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const t = await readyMailbox(h);
    const wrongKey = Buffer.alloc(32, 1).toString('base64url');
    const strangers = [
      undefined,
      'Bearer x',
      'TransferRead',
      `TransferRead ${Date.now()}.short`,
      readProof(t.transferId, wrongKey),
      readProof(t.transferId, TEST_READ_KEY, Date.now() - 6 * MIN), // too old
      readProof(t.transferId, TEST_READ_KEY, Date.now() + 6 * MIN), // from the future
    ];
    for (const auth of strangers) expect(await get(t.transferId, auth), String(auth)).toMatchObject({ ok: false, statusCode: 401 });
    // a valid proof for ANOTHER transfer does not open this one
    const other = await readyMailbox(h);
    const forOther = readProof(other.transferId)!;
    expect(await get(t.transferId, forOther)).toMatchObject({ ok: false, statusCode: 401 });

    for (let i = 0; i < 3; i++) expect(await get(t.transferId, readProof(t.transferId))).toMatchObject({ ok: true, mailbox_blob: t.mailbox });
    const session = (await findTransferSession(pool, t.transferId))!;
    expect(session.status).toBe('released');
    expect(session.mailbox_blob).toBe(t.mailbox);

    expect((await register(h, t.transferId, t.target)).ok).toBe(true);
    expect(await get(t.transferId, readProof(t.transferId))).toMatchObject({ ok: false, statusCode: 410 });
    const done = (await findTransferSession(pool, t.transferId))!;
    expect([done.status, done.mailbox_blob, done.mailbox_read_key]).toEqual(['completed', null, null]);
  });

  it('a stale proof (reader clock off by more than 5 minutes) is answered 401 with the service clock as server_time; other failures carry none (review 2 L4)', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const t = await readyMailbox(h);
    const before = Date.now();
    const stale = await get(t.transferId, readProof(t.transferId, TEST_READ_KEY, Date.now() - 6 * MIN));
    expect(stale).toMatchObject({ ok: false, statusCode: 401, extra: { server_time: expect.any(Number) } });
    if (stale.ok) throw new Error('expected a refusal');
    const serverTime = stale.extra!['server_time'] as number;
    expect(serverTime).toBeGreaterThanOrEqual(before);
    expect(serverTime).toBeLessThanOrEqual(Date.now());
    const wrong = await get(t.transferId, readProof(t.transferId, Buffer.alloc(32, 1).toString('base64url')));
    expect(wrong).toMatchObject({ ok: false, statusCode: 401 });
    expect(wrong).not.toHaveProperty('extra');
    // and over the OHTTP router the body carries it beside `error`
    const res = await dispatch(
      { path: `/transfer/${t.transferId}/payload`, method: 'GET', headers: { authorization: readProof(t.transferId, TEST_READ_KEY, Date.now() + 6 * MIN)! } },
      { pool, ip: ip() }
    );
    expect(res.status).toBe(401);
    const body = JSON.parse(Buffer.from(res.body!, 'base64url').toString('utf-8')) as Record<string, unknown>;
    expect(body).toMatchObject({ error: expect.stringMatching(/too old or from the future/), server_time: expect.any(Number) });
  });

  it('failed proofs are rate limited per transfer (429), but a valid proof is still served: the limit cannot be used to deny the holder', async () => {
    const h = await makeHolder(pool);
    const t = await readyMailbox(h);
    const bad = readProof(t.transferId, Buffer.alloc(32, 2).toString('base64url'));
    const statuses: number[] = [];
    for (let i = 0; i < MAILBOX_READ_FAILURES_PER_TRANSFER + 3; i++) {
      const r = await get(t.transferId, bad);
      statuses.push(r.ok ? 200 : r.statusCode);
    }
    expect(statuses.slice(0, MAILBOX_READ_FAILURES_PER_TRANSFER).every((s) => s === 401)).toBe(true);
    expect(statuses.slice(MAILBOX_READ_FAILURES_PER_TRANSFER).every((s) => s === 429)).toBe(true);
    expect(await get(t.transferId, readProof(t.transferId))).toMatchObject({ ok: true, mailbox_blob: t.mailbox });
  });

  it('failed proofs are rate limited per client IP across transfers', async () => {
    const h = await makeHolder(pool);
    const from = ip();
    const codes: number[] = [];
    for (let i = 0; i < 7; i++) {
      const t = await readyMailbox(h);
      for (let j = 0; j < 4; j++) {
        const r = await get(t.transferId, undefined, from);
        codes.push(r.ok ? 200 : r.statusCode);
      }
    }
    expect(codes).toContain(429);
    expect(codes.indexOf(429)).toBe(20); // MAILBOX_READ_FAILURES_PER_IP
  });

  it('the upload must carry a 32-byte read key; a retried upload must repeat the same key', async () => {
    const h = await makeHolder(pool);
    const t = await readyMailbox(h);
    // already uploaded with TEST_READ_KEY: same blob + same key is fine, another key is not
    expect(await handleTransferPayloadPut({ pool, transferId: t.transferId, authorizationHeader: h.bearer(0), body: { mailbox_blob: t.mailbox, mailbox_read_key: TEST_READ_KEY } })).toMatchObject({ ok: true });
    expect(
      await handleTransferPayloadPut({ pool, transferId: t.transferId, authorizationHeader: h.bearer(0), body: { mailbox_blob: t.mailbox, mailbox_read_key: Buffer.alloc(32, 3).toString('base64url') } })
    ).toMatchObject({ ok: false, statusCode: 409 });
    for (const key of [undefined, '', 'not base64!', Buffer.alloc(31).toString('base64url'), Buffer.alloc(33).toString('base64url'), 7]) {
      expect(
        await handleTransferPayloadPut({ pool, transferId: t.transferId, authorizationHeader: h.bearer(0), body: { mailbox_blob: t.mailbox, mailbox_read_key: key } }),
        String(key)
      ).toMatchObject({ ok: false, statusCode: 400 });
    }
  });

  it('expiry and a service_secret rotation delete a read-but-unregistered mailbox', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const expiring = await readyMailbox(h);
    expect((await get(expiring.transferId, readProof(expiring.transferId))).ok).toBe(true);
    await pool.query(`UPDATE transfer_sessions SET expires_at = now() - interval '1 second' WHERE transfer_id = $1`, [expiring.transferId]);
    expect(await get(expiring.transferId, readProof(expiring.transferId))).toMatchObject({ ok: false, statusCode: 410 });
    expect((await findTransferSession(pool, expiring.transferId))!.mailbox_blob).toBeNull();

    const rotated = await readyMailbox(h);
    expect((await get(rotated.transferId, readProof(rotated.transferId))).ok).toBe(true);
    const fresh = new FakeAuthenticator();
    const r = await handleKeyringUpdate({
      pool,
      cardHash: h.cardHash,
      body: (await signedKeyringBody(h, {
        new_encrypted_keyring_blob: blob(),
        recovery_id: await releasedRecovery(pool, h, 0, fresh),
        device: { webauthn_credential_id: fresh.credentialId, webauthn_public_key: fresh.publicKeyCose, device_wrapper: wrapper() },
      })) as never,
    });
    expect(r.ok).toBe(true);
    expect(await get(rotated.transferId, readProof(rotated.transferId))).toMatchObject({ ok: false, statusCode: 410 });
    const s = (await findTransferSession(pool, rotated.transferId))!;
    expect([s.status, s.mailbox_blob, s.mailbox_read_key]).toEqual(['cancelled', null, null]);
  });
});

// ===========================================================================

describe('B. keyring updates name the keyring they replace (expected_keyring_id)', () => {
  const put = (h: Holder, body: Record<string, unknown>, auth?: string) =>
    signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), ...body }).then((b) => handleKeyringUpdate({ pool, cardHash: h.cardHash, authorizationHeader: auth, body: b as never }));
  const ownWrapper = (h: Holder, i = 0) => ({ rotate_service_secret: false, device: { webauthn_credential_id: h.devices[i]!.auth.credentialId, device_wrapper: wrapper() } });

  it('is required, and covered by the signature', async () => {
    const h = await makeHolder(pool);
    const { expected_keyring_id: _drop, ...noExpected } = await signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), ...ownWrapper(h) });
    void _drop;
    expect(await handleKeyringUpdate({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: noExpected as never })).toMatchObject({ ok: false, statusCode: 400 });
    // changing it after signing breaks the signature
    const signed = await signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), ...ownWrapper(h), expected_keyring_id: 'some-other-keyring' });
    expect(await handleKeyringUpdate({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...signed, expected_keyring_id: await currentKeyringId(h) } as never })).toMatchObject({
      ok: false,
      statusCode: 401,
    });
  });

  it('a stale expected_keyring_id is refused with 409 stale_keyring and changes nothing (no blob, no wrapper, recovery unspent)', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const before = (await findAccountByCardHash(pool, h.cardHash))!;
    const wrapperBefore = (await findDeviceById(pool, h.devices[0]!.id))!.device_wrapper;
    const b1 = blob();
    const stale = await put(h, { ...ownWrapper(h), new_encrypted_keyring_blob: b1, expected_keyring_id: 'an-older-keyring' }, h.bearer(0));
    expect(stale).toMatchObject({ ok: false, statusCode: 409 });
    expect(!stale.ok && stale.statusMessage).toMatch(/^stale_keyring/);
    expect(await findKeyringBlob(pool, keccak256OfBase64Url(b1))).toBeNull();
    expect((await findDeviceById(pool, h.devices[0]!.id))!.device_wrapper).toBe(wrapperBefore);

    const fresh = new FakeAuthenticator();
    const rid = await releasedRecovery(pool, h, 0, fresh);
    const staleRotation = await put(h, {
      recovery_id: rid,
      expected_keyring_id: 'an-older-keyring',
      device: { webauthn_credential_id: fresh.credentialId, webauthn_public_key: fresh.publicKeyCose, device_wrapper: wrapper() },
    });
    expect(staleRotation).toMatchObject({ ok: false, statusCode: 409 });
    const after = (await findAccountByCardHash(pool, h.cardHash))!;
    expect([after.keyring_id, after.service_secret_enc]).toEqual([before.keyring_id, before.service_secret_enc]);
    expect((await findRecoveryWindowById(pool, rid))!.rotation_used_at).toBeNull();
    expect((await findDeviceById(pool, h.devices[0]!.id))!.status).toBe('active');
  });

  it('stale resume: a recovery staged before a NEWER recovery completed is refused, and the newer keyring and device stay intact', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }, { type: 'yubikey', channels }] });
    const k0 = await currentKeyringId(h);
    // Recovery 1 is released; its device staged its rotation against k0 and then stopped.
    const d1 = new FakeAuthenticator();
    const r1 = await releasedRecovery(pool, h, 0, d1);
    // Recovery 2 completes on another device: rotation + final install.
    const d2 = new FakeAuthenticator();
    const r2 = await releasedRecovery(pool, h, 1, d2);
    const rot = await put(h, { recovery_id: r2, device: { webauthn_credential_id: d2.credentialId, webauthn_public_key: d2.publicKeyCose, device_wrapper: wrapper() } });
    if (!rot.ok) throw new Error(rot.statusMessage);
    const finalBlob = blob();
    const fin = await put(
      h,
      { new_encrypted_keyring_blob: finalBlob, rotate_service_secret: false, device: { webauthn_credential_id: d2.credentialId, device_wrapper: wrapper() } },
      `Bearer ${rot.session_token}`
    );
    expect(fin.ok).toBe(true);
    const k2 = keccak256OfBase64Url(finalBlob);
    expect(await currentKeyringId(h)).toBe(k2);
    const secretAfterR2 = (await findAccountByCardHash(pool, h.cardHash))!.service_secret_enc;

    // Device 1 resumes recovery 1: same recovery (never spent), names k0.
    const resumed = await put(h, {
      recovery_id: r1,
      expected_keyring_id: k0,
      device: { webauthn_credential_id: d1.credentialId, webauthn_public_key: d1.publicKeyCose, device_wrapper: wrapper() },
    });
    expect(resumed).toMatchObject({ ok: false, statusCode: 409 });
    expect(!resumed.ok && resumed.statusMessage).toMatch(/^stale_keyring/);
    const acct = (await findAccountByCardHash(pool, h.cardHash))!;
    expect(acct.keyring_id).toBe(k2);
    expect(acct.service_secret_enc).toBe(secretAfterR2);
    expect(await findKeyringBlob(pool, k2)).not.toBeNull();
    const active = await pool.query<{ webauthn_credential_id: string }>(`SELECT webauthn_credential_id FROM holder_devices WHERE holder_id = $1 AND status = 'active'`, [h.holderId]);
    expect(active.rows.map((r) => r.webauthn_credential_id)).toEqual([d2.credentialId]);
    expect((await findRecoveryWindowById(pool, r1))!.rotation_used_at).toBeNull();
  });

  it('concurrent PUTs naming the same keyring: exactly one wins, and the account holds the winner\'s blob', async () => {
    const h = await makeHolder(pool, { extraDevices: 2 });
    const expected = await currentKeyringId(h);
    const bodies = await Promise.all(
      [0, 1, 2].map(async (i) => {
        const b = blob();
        return { b, body: await signedKeyringBody(h, { new_encrypted_keyring_blob: b, expected_keyring_id: expected, ...ownWrapper(h, i) }), auth: h.bearer(i) };
      })
    );
    const rs = await Promise.all(bodies.map(({ body, auth }) => handleKeyringUpdate({ pool, cardHash: h.cardHash, authorizationHeader: auth, body: body as never })));
    const winners = rs.map((r, i) => (r.ok ? i : -1)).filter((i) => i >= 0);
    expect(winners).toHaveLength(1);
    for (const r of rs) if (!r.ok) expect(r).toMatchObject({ statusCode: 409 });
    expect(await currentKeyringId(h)).toBe(keccak256OfBase64Url(bodies[winners[0]!]!.b));
  });

  it('concurrent rotations under two different released recoveries naming the same keyring: exactly one happens', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }, { type: 'yubikey', channels }] });
    const expected = await currentKeyringId(h);
    const devs = [new FakeAuthenticator(), new FakeAuthenticator()];
    const rids = [await releasedRecovery(pool, h, 0, devs[0]), await releasedRecovery(pool, h, 1, devs[1])];
    const rs = await Promise.all(
      rids.map((rid, i) => {
        const d = devs[i]!;
        return put(h, { recovery_id: rid, expected_keyring_id: expected, device: { webauthn_credential_id: d.credentialId, webauthn_public_key: d.publicKeyCose, device_wrapper: wrapper() } });
      })
    );
    expect(rs.filter((r) => r.ok)).toHaveLength(1);
    const spent = await Promise.all(rids.map(async (rid) => (await findRecoveryWindowById(pool, rid))!.rotation_used_at !== null));
    expect(spent.filter(Boolean)).toHaveLength(1); // the loser's recovery is not spent
  });

  it('the current keyring_id is exposed where clients need it: login, GET service-secret, and recovery release', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const k = await currentKeyringId(h);
    const c = await handleLoginChallenge({ pool, body: { card_hash: h.cardHash, credential_id: h.devices[0]!.auth.credentialId } });
    if (!c.ok) throw new Error('challenge');
    expect(await handleLogin({ pool, body: { card_hash: h.cardHash, challenge: c.challenge, assertion: h.devices[0]!.auth.assert(c.challenge) } })).toMatchObject({ ok: true, keyring_id: k });
    expect(await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0) })).toMatchObject({ ok: true, keyring_id: k });
    const rid = await releasedRecovery(pool, h);
    expect(await handleRecoveryRelease({ pool, recoveryId: rid })).toMatchObject({ ok: true, current_keyring_id: k });
  });
});
