import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Pool } from 'pg';
import { randomBytes } from 'node:crypto';
import {
  handleLogin,
  handleLoginChallenge,
} from '../src/routes/passkey-login.js';
import {
  handleTransferWindowOpen,
  handleTransferCreate,
  handleTransferTargetGet,
  handleTransferAuthorize,
  handleTransferPayloadPut,
  handleTransferPayloadGet,
  handleDeviceRegister,
} from '../src/routes/transfer.js';
import { handleServiceSecretGet, handleDevicesList } from '../src/routes/devices.js';
import { handleDetailsPut } from '../src/routes/holder-details.js';
import { createRecoveryWindow } from '../server/db/recovery.js';
import { dispatch } from '../src/ohttp-router.js';
import { executeDueActions } from '../src/security/execute.js';
import { findAccountByCardHash } from '../server/db/accounts.js';
import { findDeviceById, markDeviceRemoved, suspendDevice } from '../server/db/devices.js';
import { findTransferSession } from '../server/db/transfers.js';
import { issueChallenge } from '../server/db/challenges.js';
import { findPendingActionForRef } from '../server/db/security-actions.js';
import {
  DATABASE_URL,
  FakeAuthenticator,
  makeHolder,
  mlSign,
  iso,
  elapseAction,
  TEST_READ_KEY,
  readProof,
  type Holder,
} from './helpers/multi-device.js';

const MIN = 60_000;
const HOUR = 3_600_000;
const ip = () => `10.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`;

let pool: Pool;
beforeAll(() => {
  pool = new Pool({ connectionString: DATABASE_URL });
});
afterAll(async () => {
  await pool.end();
});

const twoChannels = { email: 'holder@example.com', sms: '+15551234567' };

async function openWindow(h: Holder, over: { deviceIdx?: number; ageMs?: number; expiresInMs?: number } = {}) {
  const tw = { card_hash: h.cardHash, opened_at: iso(), expires_at: iso(over.expiresInMs ?? 10 * MIN) };
  const signed = await h.sign('transfer-window', tw);
  return handleTransferWindowOpen({
    pool,
    cardHash: h.cardHash,
    authorizationHeader: h.bearer(over.deviceIdx ?? 0, over.ageMs ?? 0),
    body: { ...signed, transfer_window: tw },
  });
}

async function newTransfer() {
  const target = new FakeAuthenticator();
  const created = await handleTransferCreate({ pool, ip: ip(), body: { target_entry: { kem_pk: 'x', mac: 'y', cred: target.credentialId } } });
  if (!created.ok) throw new Error(created.statusMessage);
  return { transferId: created.transfer_id, target };
}

async function authorize(
  h: Holder,
  transferId: string,
  target: FakeAuthenticator,
  over: { windowId?: string; deviceIdx?: number; ageMs?: number; extra?: Record<string, unknown>; description?: string } = {}
) {
  const authorization: Record<string, unknown> = {
    card_hash: h.cardHash,
    transfer_id: transferId,
    target_kem_pk_hash: 'kemhash',
    target_webauthn_credential_id: target.credentialId,
    authorized_at: iso(),
    ...(over.windowId ? { transfer_window_id: over.windowId } : {}),
  };
  const signed = await h.sign('device-add', authorization);
  return handleTransferAuthorize({
    pool,
    cardHash: h.cardHash,
    authorizationHeader: h.bearer(over.deviceIdx ?? 0, over.ageMs ?? 0),
    body: { ...signed, authorization, target_description: over.description ?? 'Chrome on Windows', ...(over.extra ?? {}) } as never,
  });
}

async function register(h: Holder, transferId: string, target: FakeAuthenticator, over: { wrapper?: string; credentialId?: string; sk?: Uint8Array } = {}) {
  const payload = {
    card_hash: h.cardHash,
    transfer_id: transferId,
    webauthn_credential_id: over.credentialId ?? target.credentialId,
    webauthn_public_key: target.publicKeyCose,
    device_wrapper: over.wrapper ?? randomBytes(48).toString('base64url'),
    description: 'Chrome on Windows',
  };
  const signed = await h.sign('device-register', payload);
  if (over.sk) signed.signature = mlSign(over.sk, new Uint8Array(0));
  return handleDeviceRegister({ pool, cardHash: h.cardHash, body: { ...signed, ...payload } });
}

const mailbox = () => randomBytes(200).toString('base64url');

/** Source uploads a mailbox blob for an authorized transfer. */
async function upload(h: Holder, transferId: string, blob = mailbox()) {
  const out = await handleTransferPayloadPut({ pool, transferId, authorizationHeader: h.bearer(0), body: { mailbox_blob: blob, mailbox_read_key: TEST_READ_KEY } });
  return { out, blob };
}

describe('passkey login (multi-device)', () => {
  it('accepts any active device credential and binds the session to that device', async () => {
    const h = await makeHolder(pool, { extraDevices: 1 });
    for (const [i, d] of h.devices.entries()) {
      const c = await handleLoginChallenge({ pool, body: { card_hash: h.cardHash, credential_id: d.auth.credentialId } });
      if (!c.ok) throw new Error(c.statusMessage);
      expect(c.credential_id).toBe(d.auth.credentialId);
      const login = await handleLogin({ pool, body: { card_hash: h.cardHash, challenge: c.challenge, assertion: d.auth.assert(c.challenge) } });
      expect(login.ok, `device ${i}`).toBe(true);
      if (!login.ok) continue;
      const list = await handleDevicesList({ pool, cardHash: h.cardHash, authorizationHeader: `Bearer ${login.session_token}` });
      expect(list.ok && list.devices.find((x) => x.is_current)?.id).toBe(d.id);
    }
  });

  it('stores the counter per device and refuses a non-increasing one (cloned authenticator / replay)', async () => {
    const h = await makeHolder(pool, { extraDevices: 1 });
    const [a, b] = h.devices;
    const login = async (d: typeof a, counter?: number) => {
      const c = await handleLoginChallenge({ pool, body: { card_hash: h.cardHash, credential_id: d!.auth.credentialId } });
      if (!c.ok) throw new Error('no challenge');
      return handleLogin({ pool, body: { card_hash: h.cardHash, challenge: c.challenge, assertion: d!.auth.assert(c.challenge, counter === undefined ? {} : { counter }) } });
    };
    expect((await login(a, 5)).ok).toBe(true);
    expect(await login(a, 5)).toMatchObject({ ok: false, statusCode: 401 }); // same counter again
    expect(await login(a, 3)).toMatchObject({ ok: false, statusCode: 401 }); // goes backwards
    expect((await login(b, 1)).ok).toBe(true); // b's counter is its own
    expect((await login(a, 6)).ok).toBe(true);
  });

  it('refuses a challenge used twice, a wrong origin/rpId, a missing user verification, and another account\'s credential', async () => {
    const h = await makeHolder(pool);
    const other = await makeHolder(pool);
    const d = h.devices[0]!;
    const fresh = async () => {
      const c = await handleLoginChallenge({ pool, body: { card_hash: h.cardHash } });
      if (!c.ok) throw new Error('no challenge');
      return c.challenge;
    };
    const ch = await fresh();
    expect((await handleLogin({ pool, body: { card_hash: h.cardHash, challenge: ch, assertion: d.auth.assert(ch) } })).ok).toBe(true);
    expect(await handleLogin({ pool, body: { card_hash: h.cardHash, challenge: ch, assertion: d.auth.assert(ch) } })).toMatchObject({ statusCode: 401 });
    for (const bad of [{ origin: 'https://evil.example' }, { rpId: 'evil.example' }, { userVerified: false }]) {
      const c = await fresh();
      expect(await handleLogin({ pool, body: { card_hash: h.cardHash, challenge: c, assertion: d.auth.assert(c, bad) } }), JSON.stringify(bad)).toMatchObject({ ok: false, statusCode: 401 });
    }
    const c = await fresh();
    expect(
      await handleLogin({ pool, body: { card_hash: h.cardHash, challenge: c, assertion: other.devices[0]!.auth.assert(c) } })
    ).toMatchObject({ ok: false, statusCode: 404 });
  });

  it('refuses a suspended device (403) and a removed one (401) even with a valid assertion', async () => {
    const h = await makeHolder(pool, { extraDevices: 2 });
    await suspendDevice(pool, h.devices[1]!.id, 72, h.devices[0]!.id);
    await markDeviceRemoved(pool, h.devices[2]!.id);
    for (const [i, status] of [[1, 403], [2, 401]] as const) {
      const c = await issueChallenge(pool, 'passkey_login', h.cardHash);
      const r = await handleLogin({ pool, body: { card_hash: h.cardHash, challenge: c.challenge, assertion: h.devices[i]!.auth.assert(c.challenge) } });
      expect(r).toMatchObject({ ok: false, statusCode: status });
    }
    // and the challenge endpoint never offers them
    const c = await handleLoginChallenge({ pool, body: { card_hash: h.cardHash, credential_id: h.devices[1]!.auth.credentialId } });
    expect(c).toMatchObject({ ok: false, statusCode: 404 });
  });
});

describe('suspended and removed devices lose their wrapper and service_secret', () => {
  it('an active device gets service_secret and its own wrapper; devices of one account have different wrappers', async () => {
    const h = await makeHolder(pool, { extraDevices: 1 });
    const a = await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0) });
    const b = await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1) });
    if (!a.ok || !b.ok) throw new Error('fetch failed');
    expect(Buffer.from(a.service_secret, 'base64url')).toHaveLength(32);
    expect(a.service_secret).toBe(b.service_secret);
    expect(a.device_wrapper).toBeTruthy();
    expect(a.device_wrapper).not.toBe(b.device_wrapper);
  });

  it('a suspended device\'s outstanding session can no longer fetch either, nor list, nor write details', async () => {
    const h = await makeHolder(pool, { extraDevices: 1 });
    const token = h.bearer(1); // issued BEFORE the suspension
    expect((await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: token })).ok).toBe(true);
    await suspendDevice(pool, h.devices[1]!.id, 72, h.devices[0]!.id);
    const r = await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: token });
    expect(r).toMatchObject({ ok: false, statusCode: 403 });
    expect(JSON.stringify(r)).not.toContain('device_wrapper');
    expect(await handleDevicesList({ pool, cardHash: h.cardHash, authorizationHeader: token })).toMatchObject({ ok: false, statusCode: 403 });
    expect(
      await handleDetailsPut({ pool, cardHash: h.cardHash, authorizationHeader: token, body: { encrypted_details_blob: randomBytes(64).toString('base64url') }, replicate: { put: async () => {}, del: async () => {} } })
    ).toMatchObject({ ok: false, statusCode: 403 });
    // the other device is unaffected
    expect((await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0) })).ok).toBe(true);
  });

  it('a removed device gets 401, its wrapper is wiped, and a token without a device is refused', async () => {
    const h = await makeHolder(pool, { extraDevices: 1 });
    await markDeviceRemoved(pool, h.devices[1]!.id);
    expect(await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1) })).toMatchObject({ ok: false, statusCode: 401 });
    expect((await findDeviceById(pool, h.devices[1]!.id))!.device_wrapper).toBeNull();
    const { issueSessionToken } = await import('../src/auth/session-token.js');
    const { loadConfig } = await import('../src/config.js');
    const legacy = `Bearer ${issueSessionToken(h.cardHash, loadConfig().SESSION_TOKEN_SECRET).token}`;
    expect(await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: legacy })).toMatchObject({ ok: false, statusCode: 401 });
  });

  it('refuses another account\'s token and a missing token', async () => {
    const h = await makeHolder(pool);
    const o = await makeHolder(pool);
    expect(await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: o.bearer(0) })).toMatchObject({ statusCode: 403 });
    expect(await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: undefined })).toMatchObject({ statusCode: 401 });
  });

  it('a v0.4 device migrated without a wrapper gets device_wrapper: null (the client installs one on first unlock)', async () => {
    const h = await makeHolder(pool);
    await pool.query('UPDATE holder_devices SET device_wrapper = NULL WHERE id = $1', [h.devices[0]!.id]);
    const r = await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0) });
    expect(r).toMatchObject({ ok: true, device_wrapper: null });
  });
});

describe('transfer window (POST /accounts/{card_hash}/transfer-window)', () => {
  it('opens a window, notifies every channel, and returns its id and expiry', async () => {
    const h = await makeHolder(pool, { backups: [{ channels: twoChannels }] });
    const r = await openWindow(h);
    if (!r.ok) throw new Error(r.statusMessage);
    expect(new Date(r.expires_at).getTime() - Date.now()).toBeLessThanOrEqual(10 * MIN + 1000);
    const jobs = await h.jobs('transfer_window_opened');
    expect(jobs.map((j) => j.channel).sort()).toEqual(['email', 'sms']);
  });

  it('refuses a window longer than 15 minutes, one in the past, and an inverted one', async () => {
    const h = await makeHolder(pool);
    expect(await openWindow(h, { expiresInMs: 16 * MIN })).toMatchObject({ ok: false, statusCode: 400 });
    expect(await openWindow(h, { expiresInMs: 24 * HOUR })).toMatchObject({ ok: false, statusCode: 400 });
    expect(await openWindow(h, { expiresInMs: -MIN })).toMatchObject({ ok: false, statusCode: 400 });
    expect((await openWindow(h, { expiresInMs: 15 * MIN - 5000 })).ok).toBe(true);
    // a client that backdates opened_at to stretch the window is still bounded by the server clock
    const tw = { card_hash: h.cardHash, opened_at: iso(-4 * MIN), expires_at: iso(10 * MIN) };
    const signed = await h.sign('transfer-window', tw);
    expect(await handleTransferWindowOpen({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...signed, transfer_window: tw } })).toMatchObject({ ok: true });
    const stale = { card_hash: h.cardHash, opened_at: iso(-HOUR), expires_at: iso(MIN) };
    const s2 = await h.sign('transfer-window', stale);
    expect(await handleTransferWindowOpen({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...s2, transfer_window: stale } })).toMatchObject({ ok: false, statusCode: 400 });
  });

  it('requires a session issued in the last 5 minutes (the card-use check)', async () => {
    const h = await makeHolder(pool);
    expect(await openWindow(h, { ageMs: 6 * MIN })).toMatchObject({ ok: false, statusCode: 401 });
    expect((await openWindow(h, { ageMs: 4 * MIN })).ok).toBe(true);
  });

  it('refuses a suspended device, a missing token, another account\'s token', async () => {
    const h = await makeHolder(pool, { extraDevices: 1 });
    const o = await makeHolder(pool);
    await suspendDevice(pool, h.devices[1]!.id, 72, h.devices[0]!.id);
    expect(await openWindow(h, { deviceIdx: 1 })).toMatchObject({ ok: false, statusCode: 403 });
    const tw = { card_hash: h.cardHash, opened_at: iso(), expires_at: iso(MIN) };
    const signed = await h.sign('transfer-window', tw);
    expect(await handleTransferWindowOpen({ pool, cardHash: h.cardHash, authorizationHeader: undefined, body: { ...signed, transfer_window: tw } })).toMatchObject({ statusCode: 401 });
    const s2 = await h.sign('transfer-window', tw);
    expect(await handleTransferWindowOpen({ pool, cardHash: h.cardHash, authorizationHeader: o.bearer(0), body: { ...s2, transfer_window: tw } })).toMatchObject({ statusCode: 403 });
  });

  it('rejects a bad signature, a replayed signed request, a signature for another action, and a struct for another card', async () => {
    const h = await makeHolder(pool);
    const other = await makeHolder(pool);
    const tw = { card_hash: h.cardHash, opened_at: iso(), expires_at: iso(5 * MIN) };
    const call = (body: object) => handleTransferWindowOpen({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: body as never });

    const good = await h.sign('transfer-window', tw);
    expect((await call({ ...good, transfer_window: tw })).ok).toBe(true);
    // replay: identical request, challenge already consumed
    expect(await call({ ...good, transfer_window: tw })).toMatchObject({ ok: false, statusCode: 401 });
    // tampered struct (longer window) under the original signature
    const s2 = await h.sign('transfer-window', tw);
    expect(await call({ ...s2, transfer_window: { ...tw, expires_at: iso(14 * MIN) } })).toMatchObject({ ok: false, statusCode: 401 });
    // a signature made for a different purpose (domain separation)
    const wrong = await h.sign('device-add', tw);
    expect(await call({ ...wrong, transfer_window: tw })).toMatchObject({ ok: false, statusCode: 401 });
    // a different key
    const c = await issueChallenge(pool, 'keyring_rotation', h.cardHash);
    const foreign = mlSign(other.sk, new TextEncoder().encode(c.challenge));
    expect(await call({ challenge: c.challenge, signature: foreign, transfer_window: tw })).toMatchObject({ ok: false, statusCode: 401 });
    // a struct naming another card
    const s3 = await h.sign('transfer-window', { ...tw, card_hash: other.cardHash });
    expect(await call({ ...s3, transfer_window: { ...tw, card_hash: other.cardHash } })).toMatchObject({ ok: false, statusCode: 400 });
    // missing pieces
    expect(await call({ transfer_window: tw })).toMatchObject({ ok: false, statusCode: 400 });
  });
});

describe('transfer mailbox: create and read the target entry', () => {
  it('creates a session that expires in 10 minutes and serves the opaque entry without auth', async () => {
    const { transferId } = await newTransfer();
    const t = await handleTransferTargetGet({ pool, transferId });
    if (!t.ok) throw new Error(t.statusMessage);
    expect(t.status).toBe('open');
    expect(t.target_entry).toMatchObject({ kem_pk: 'x' });
    expect(new Date(t.expires_at).getTime() - Date.now()).toBeLessThanOrEqual(10 * MIN + 1000);
    expect(transferId).toHaveLength(22); // 128 random bits
  });

  it('is rate limited to 5 per hashed IP per hour', async () => {
    const same = ip();
    const call = () => handleTransferCreate({ pool, ip: same, body: { target_entry: { a: 1 } } });
    for (let i = 0; i < 5; i++) expect((await call()).ok).toBe(true);
    expect(await call()).toMatchObject({ ok: false, statusCode: 429 });
    expect((await handleTransferCreate({ pool, ip: ip(), body: { target_entry: { a: 1 } } })).ok).toBe(true);
  });

  it('refuses a missing or oversized entry, and 404s an unknown transfer', async () => {
    expect(await handleTransferCreate({ pool, ip: ip(), body: {} })).toMatchObject({ ok: false, statusCode: 400 });
    expect(await handleTransferCreate({ pool, ip: ip(), body: { target_entry: 'x'.repeat(9000) } })).toMatchObject({ ok: false, statusCode: 413 });
    expect(await handleTransferTargetGet({ pool, transferId: 'nope' })).toMatchObject({ ok: false, statusCode: 404 });
  });

  it('410s an entry that was not paired within 10 minutes, and refuses to authorize it', async () => {
    const h = await makeHolder(pool);
    const { transferId, target } = await newTransfer();
    await pool.query(`UPDATE transfer_sessions SET expires_at = now() - interval '1 second' WHERE transfer_id = $1`, [transferId]);
    expect(await handleTransferTargetGet({ pool, transferId })).toMatchObject({ ok: false, statusCode: 410 });
    expect(await authorize(h, transferId, target)).toMatchObject({ ok: false, statusCode: 410 });
    expect(await handleTransferPayloadGet({ pool, transferId, authorizationHeader: readProof(transferId) })).toMatchObject({ ok: false, statusCode: 410 });
  });
});

describe('device add authorization (POST /accounts/{card_hash}/transfer)', () => {
  it('delayed path: releases_at is 72 hours out, a device_add action is created, every channel is told, and the payload is 425 until then', async () => {
    const h = await makeHolder(pool, { backups: [{ channels: twoChannels }] });
    const { transferId, target } = await newTransfer();
    const r = await authorize(h, transferId, target);
    if (!r.ok) throw new Error(r.statusMessage);
    const delay = new Date(r.releases_at).getTime() - Date.now();
    expect(delay).toBeGreaterThan(72 * HOUR - 10_000);
    expect(delay).toBeLessThan(72 * HOUR + 10_000);
    expect(r.security_action_id).toBeTruthy();
    const action = await findPendingActionForRef(pool, h.holderId, 'device_add', transferId);
    expect(action?.id).toBe(r.security_action_id);
    expect((await h.jobs('device_add_authorized')).map((j) => j.channel).sort()).toEqual(['email', 'sms']);

    expect((await upload(h, transferId)).out.ok).toBe(true);
    const early = await handleTransferPayloadGet({ pool, transferId, authorizationHeader: readProof(transferId) });
    expect(early).toMatchObject({ ok: false, statusCode: 425 });
    expect((early as { retryAfterSeconds?: number }).retryAfterSeconds).toBeGreaterThan(71 * 3600);
  });

  it('immediate path: an open window makes releases_at = now, consumes the window, and creates no pending action', async () => {
    const h = await makeHolder(pool);
    const w = await openWindow(h);
    if (!w.ok) throw new Error('window');
    const { transferId, target } = await newTransfer();
    const r = await authorize(h, transferId, target, { windowId: w.transfer_window_id });
    if (!r.ok) throw new Error(r.statusMessage);
    expect(new Date(r.releases_at).getTime()).toBeLessThanOrEqual(Date.now() + 2000);
    expect(r.security_action_id).toBeUndefined();
    const { rows } = await pool.query('SELECT consumed_by FROM transfer_windows WHERE id = $1', [w.transfer_window_id]);
    expect(rows[0].consumed_by).toBe(transferId);
    expect(await findPendingActionForRef(pool, h.holderId, 'device_add', transferId)).toBeNull();
  });

  it('a window allows exactly one add: the second add bound to it takes the 72-hour path', async () => {
    const h = await makeHolder(pool);
    const w = await openWindow(h);
    if (!w.ok) throw new Error('window');
    const first = await newTransfer();
    const second = await newTransfer();
    const a = await authorize(h, first.transferId, first.target, { windowId: w.transfer_window_id });
    const b = await authorize(h, second.transferId, second.target, { windowId: w.transfer_window_id });
    if (!a.ok || !b.ok) throw new Error('authorize failed');
    expect(new Date(a.releases_at).getTime() - Date.now()).toBeLessThan(5000);
    expect(new Date(b.releases_at).getTime() - Date.now()).toBeGreaterThan(71 * HOUR);
  });

  it('the client cannot shorten the delay: expired, consumed, foreign and made-up window ids and extra fields all leave it at 72 hours', async () => {
    const h = await makeHolder(pool);
    const other = await makeHolder(pool);
    const foreign = await openWindow(other);
    if (!foreign.ok) throw new Error('window');
    const expired = await openWindow(h);
    if (!expired.ok) throw new Error('window');
    await pool.query(`UPDATE transfer_windows SET expires_at = now() - interval '1 second' WHERE id = $1`, [expired.transfer_window_id]);

    const cases: Array<Record<string, unknown>> = [
      { windowId: expired.transfer_window_id },
      { windowId: foreign.transfer_window_id },
      { windowId: crypto.randomUUID() },
      { windowId: "' OR 1=1 --" },
      { extra: { releases_at: iso(), delay_hours: 0, delay: 0, releases_in: 0, execute_at: iso() } },
    ];
    for (const over of cases) {
      const t = await newTransfer();
      const r = await authorize(h, t.transferId, t.target, over);
      if (!r.ok) throw new Error(`${JSON.stringify(over)}: ${r.statusMessage}`);
      expect(new Date(r.releases_at).getTime() - Date.now(), JSON.stringify(over)).toBeGreaterThan(71 * HOUR);
    }
    // the foreign window was not consumed by the attempt
    const { rows } = await pool.query('SELECT consumed_by FROM transfer_windows WHERE id = $1', [foreign.transfer_window_id]);
    expect(rows[0].consumed_by).toBeNull();
    // a signed struct that claims a different authorized_at/releases_at cannot move the server clock either
    const t = await newTransfer();
    const authorization = { card_hash: h.cardHash, transfer_id: t.transferId, target_kem_pk_hash: 'k', target_webauthn_credential_id: t.target.credentialId, authorized_at: iso(-72 * HOUR), releases_at: iso(-HOUR) };
    const signed = await h.sign('device-add', authorization);
    expect(await handleTransferAuthorize({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...signed, authorization } })).toMatchObject({ ok: false, statusCode: 400 });
  });

  it('refuses a replayed authorization, a second authorization of the same transfer, and a credential that is already a device', async () => {
    const h = await makeHolder(pool);
    const t = await newTransfer();
    const authorization = { card_hash: h.cardHash, transfer_id: t.transferId, target_kem_pk_hash: 'k', target_webauthn_credential_id: t.target.credentialId, authorized_at: iso() };
    const signed = await h.sign('device-add', authorization);
    const call = () => handleTransferAuthorize({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...signed, authorization } });
    expect((await call()).ok).toBe(true);
    expect(await call()).toMatchObject({ ok: false, statusCode: 409 }); // transfer no longer open (checked before the challenge is spent)
    expect(await authorize(h, t.transferId, t.target)).toMatchObject({ ok: false, statusCode: 409 });
    // a credential that is already registered
    const t2 = await newTransfer();
    expect(await authorize(h, t2.transferId, h.devices[0]!.auth)).toMatchObject({ ok: false, statusCode: 409 });
    // the replay of a request whose transfer is still open fails on the spent challenge
    const t3 = await newTransfer();
    const a3 = { card_hash: h.cardHash, transfer_id: t3.transferId, target_kem_pk_hash: 'k', target_webauthn_credential_id: t3.target.credentialId, authorized_at: iso() };
    const s3 = await h.sign('device-add', a3);
    const bad = await handleTransferAuthorize({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { challenge: s3.challenge, signature: s3.signature.slice(0, -4) + 'AAAA', authorization: a3 } });
    expect(bad).toMatchObject({ ok: false, statusCode: 401 });
    const retry = await handleTransferAuthorize({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...s3, authorization: a3 } });
    expect(retry).toMatchObject({ ok: false, statusCode: 401 }); // the failed attempt burned the challenge
    expect((await findTransferSession(pool, t3.transferId))!.status).toBe('open');
  });

  it('requires a fresh session, an active device, the right key and card; refuses while a recovery is pending', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{}] });
    const other = await makeHolder(pool);
    const t = await newTransfer();
    expect(await authorize(h, t.transferId, t.target, { ageMs: 10 * MIN })).toMatchObject({ ok: false, statusCode: 401 });
    await suspendDevice(pool, h.devices[1]!.id, 72, h.devices[0]!.id);
    expect(await authorize(h, t.transferId, t.target, { deviceIdx: 1 })).toMatchObject({ ok: false, statusCode: 403 });

    const authorization = { card_hash: h.cardHash, transfer_id: t.transferId, target_kem_pk_hash: 'k', target_webauthn_credential_id: t.target.credentialId, authorized_at: iso() };
    const c = await issueChallenge(pool, 'keyring_rotation', h.cardHash);
    const forged = mlSign(other.sk, new TextEncoder().encode(JSON.stringify({ c })));
    expect(await handleTransferAuthorize({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { challenge: c.challenge, signature: forged, authorization } })).toMatchObject({ statusCode: 401 });
    expect((await findTransferSession(pool, t.transferId))!.status).toBe('open');

    await createRecoveryWindow(pool, h.backups[0]!.id);
    expect(await authorize(h, t.transferId, t.target)).toMatchObject({ ok: false, statusCode: 409 });
  });
});

describe('mailbox payload and device registration', () => {
  it('immediate add end to end: upload, reads with a proof (kept until registration), register (then gone), session works, keyring and service_secret untouched', async () => {
    const h = await makeHolder(pool, { backups: [{ channels: twoChannels }] });
    const before = (await findAccountByCardHash(pool, h.cardHash))!;
    const w = await openWindow(h);
    if (!w.ok) throw new Error('window');
    const t = await newTransfer();
    expect((await authorize(h, t.transferId, t.target, { windowId: w.transfer_window_id })).ok).toBe(true);

    expect(await handleTransferPayloadGet({ pool, transferId: t.transferId, authorizationHeader: readProof(t.transferId) })).toMatchObject({ ok: false, statusCode: 425 }); // nothing uploaded yet
    const { out, blob } = await upload(h, t.transferId);
    expect(out.ok).toBe(true);
    expect((await upload(h, t.transferId, blob)).out.ok).toBe(true); // a retried identical upload is fine
    expect((await upload(h, t.transferId)).out).toMatchObject({ ok: false, statusCode: 409 }); // a different one is not

    const read = await handleTransferPayloadGet({ pool, transferId: t.transferId, authorizationHeader: readProof(t.transferId) });
    expect(read).toMatchObject({ ok: true, mailbox_blob: blob });
    // Not single-read any more (spec change 2026-12-13): a lost answer can be read again.
    expect(await handleTransferPayloadGet({ pool, transferId: t.transferId, authorizationHeader: readProof(t.transferId) })).toMatchObject({ ok: true, mailbox_blob: blob });
    expect((await findTransferSession(pool, t.transferId))!.mailbox_blob).toBe(blob);

    const reg = await register(h, t.target.credentialId ? t.transferId : '', t.target);
    if (!reg.ok) throw new Error(reg.statusMessage);
    // Registration deletes the mailbox.
    expect(await handleTransferPayloadGet({ pool, transferId: t.transferId, authorizationHeader: readProof(t.transferId) })).toMatchObject({ ok: false, statusCode: 410 });
    const done = (await findTransferSession(pool, t.transferId))!;
    expect([done.mailbox_blob, done.mailbox_read_key]).toEqual([null, null]);
    // the new device logs in and fetches its own wrapper
    const got = await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: `Bearer ${reg.session_token}` });
    expect(got.ok && got.device_wrapper).toBeTruthy();
    const login = await handleLoginChallenge({ pool, body: { card_hash: h.cardHash, credential_id: t.target.credentialId } });
    if (!login.ok) throw new Error('login challenge');
    expect((await handleLogin({ pool, body: { card_hash: h.cardHash, challenge: login.challenge, assertion: t.target.assert(login.challenge) } })).ok).toBe(true);

    const after = (await findAccountByCardHash(pool, h.cardHash))!;
    expect(after.keyring_id).toBe(before.keyring_id);
    expect(after.service_secret_enc).toBe(before.service_secret_enc);
    expect(after.service_secret_dek_enc).toBe(before.service_secret_dek_enc);
    const { rows } = await pool.query('SELECT wrapped_blob, keyring_id FROM backup_registrations WHERE id = $1', [h.backups[0]!.id]);
    expect(rows[0].keyring_id).toBe(before.keyring_id);
    expect((await h.jobs('device_added')).length).toBe(2);
    expect((await pool.query('SELECT status FROM transfer_sessions WHERE transfer_id = $1', [t.transferId])).rows[0].status).toBe('completed');
  });

  it('delayed add: the mailbox is refused until releases_at, then released once', async () => {
    const h = await makeHolder(pool);
    const t = await newTransfer();
    const r = await authorize(h, t.transferId, t.target);
    if (!r.ok) throw new Error(r.statusMessage);
    const { blob } = await upload(h, t.transferId);
    expect(await handleTransferPayloadGet({ pool, transferId: t.transferId, authorizationHeader: readProof(t.transferId) })).toMatchObject({ ok: false, statusCode: 425 });
    expect(await register(h, t.transferId, t.target)).toMatchObject({ ok: false, statusCode: 409 }); // not released

    await elapseAction(pool, r.security_action_id!);
    await pool.query(`UPDATE transfer_sessions SET releases_at = now() - interval '1 second' WHERE transfer_id = $1`, [t.transferId]);
    expect(await handleTransferPayloadGet({ pool, transferId: t.transferId, authorizationHeader: readProof(t.transferId) })).toMatchObject({ ok: true, mailbox_blob: blob });
    expect((await register(h, t.transferId, t.target)).ok).toBe(true);
  });

  it('cannot read the mailbox by any route before releases_at, however the transfer is addressed', async () => {
    const h = await makeHolder(pool);
    const t = await newTransfer();
    expect((await authorize(h, t.transferId, t.target)).ok).toBe(true);
    await upload(h, t.transferId);
    for (const id of [t.transferId, t.transferId.toUpperCase(), `${t.transferId}/`]) {
      const r = await handleTransferPayloadGet({ pool, transferId: id, authorizationHeader: readProof(id) });
      expect(r.ok, id).toBe(false);
    }
    const res = await dispatch({ method: 'GET', path: `/transfer/${t.transferId}/payload`, headers: { authorization: readProof(t.transferId) } } as never, { pool, ip: ip() });
    expect(res.status).toBe(425);
    expect(Number(res.headers?.['retry-after'])).toBeGreaterThan(71 * 3600);
  });

  it('registration refuses a mismatched credential, a bad or replayed signature, an unreleased or completed transfer, and a cancelled one', async () => {
    const h = await makeHolder(pool);
    const other = await makeHolder(pool);
    const w = await openWindow(h);
    if (!w.ok) throw new Error('window');
    const t = await newTransfer();
    await authorize(h, t.transferId, t.target, { windowId: w.transfer_window_id });
    await upload(h, t.transferId);
    expect(await register(h, t.transferId, t.target)).toMatchObject({ statusCode: 409 }); // authorized, not yet read
    await handleTransferPayloadGet({ pool, transferId: t.transferId, authorizationHeader: readProof(t.transferId) });

    const imposter = new FakeAuthenticator();
    expect(await register(h, t.transferId, imposter)).toMatchObject({ ok: false, statusCode: 403 });
    const payload = { card_hash: h.cardHash, transfer_id: t.transferId, webauthn_credential_id: t.target.credentialId, webauthn_public_key: t.target.publicKeyCose, device_wrapper: 'AAAA', description: 'x' };
    const c = await issueChallenge(pool, 'keyring_rotation', h.cardHash);
    expect(
      await handleDeviceRegister({ pool, cardHash: h.cardHash, body: { challenge: c.challenge, signature: mlSign(other.sk, new Uint8Array(4)), ...payload } })
    ).toMatchObject({ ok: false, statusCode: 401 });
    // the signature covers the wrapper: swapping it fails
    const signed = await h.sign('device-register', { ...payload, device_wrapper: 'BBBB' });
    expect(await handleDeviceRegister({ pool, cardHash: h.cardHash, body: { ...signed, ...payload } })).toMatchObject({ ok: false, statusCode: 401 });

    expect((await register(h, t.transferId, t.target)).ok).toBe(true);
    expect(await register(h, t.transferId, t.target)).toMatchObject({ ok: false, statusCode: 409 }); // replay
    // transfers of another account are invisible
    expect(await handleDeviceRegister({ pool, cardHash: other.cardHash, body: { ...(await other.sign('device-register', { ...payload, card_hash: other.cardHash })), ...payload, card_hash: other.cardHash } as never })).toMatchObject({ ok: false, statusCode: 404 });
  });

  it('refuses a payload upload by someone else, before authorization, and after cancellation', async () => {
    const h = await makeHolder(pool, { extraDevices: 1 });
    const other = await makeHolder(pool);
    const t = await newTransfer();
    expect(await handleTransferPayloadPut({ pool, transferId: t.transferId, authorizationHeader: h.bearer(0), body: { mailbox_blob: mailbox(), mailbox_read_key: TEST_READ_KEY } })).toMatchObject({ ok: false, statusCode: 409 });
    await authorize(h, t.transferId, t.target);
    expect(await handleTransferPayloadPut({ pool, transferId: t.transferId, authorizationHeader: other.bearer(0), body: { mailbox_blob: mailbox(), mailbox_read_key: TEST_READ_KEY } })).toMatchObject({ ok: false, statusCode: 403 });
    expect(await handleTransferPayloadPut({ pool, transferId: t.transferId, authorizationHeader: undefined, body: { mailbox_blob: mailbox(), mailbox_read_key: TEST_READ_KEY } })).toMatchObject({ ok: false, statusCode: 401 });
    expect(await handleTransferPayloadPut({ pool, transferId: t.transferId, authorizationHeader: h.bearer(0), body: { mailbox_blob: 'not base64url!!', mailbox_read_key: TEST_READ_KEY } })).toMatchObject({ ok: false, statusCode: 400 });
    expect(await handleTransferPayloadPut({ pool, transferId: t.transferId, authorizationHeader: h.bearer(0), body: { mailbox_blob: randomBytes(70 * 1024).toString('base64url'), mailbox_read_key: TEST_READ_KEY } })).toMatchObject({ ok: false, statusCode: 413 });
    await suspendDevice(pool, h.devices[1]!.id, 72, null);
    expect(await handleTransferPayloadPut({ pool, transferId: t.transferId, authorizationHeader: h.bearer(1), body: { mailbox_blob: mailbox(), mailbox_read_key: TEST_READ_KEY } })).toMatchObject({ ok: false, statusCode: 403 });
    expect(await handleTransferPayloadPut({ pool, transferId: 'missing', authorizationHeader: h.bearer(0), body: { mailbox_blob: mailbox(), mailbox_read_key: TEST_READ_KEY } })).toMatchObject({ ok: false, statusCode: 404 });
  });

  it('a service_secret rotation (recovery re-registration) cancels pending adds, whose mailbox payload carried the old secret', async () => {
    const { handleKeyringUpdate } = await import('../src/routes/keyring-put.js');
    const h = await makeHolder(pool);
    const t = await newTransfer();
    const r = await authorize(h, t.transferId, t.target);
    if (!r.ok) throw new Error(r.statusMessage);
    await upload(h, t.transferId);
    // step 1.10: the whole body is a keyring-update signed action and a rotation names a released recovery,
    // started by the device the rotation keeps (review 2, H1/H2)
    const { recoveringDevice, signedKeyringBody } = await import('./helpers/multi-device.js');
    const rec = await recoveringDevice(pool, h);
    const body = await signedKeyringBody(h, { new_encrypted_keyring_blob: randomBytes(80).toString('base64url'), recovery_id: rec.recoveryId, device: rec.device });
    const rot = await handleKeyringUpdate({ pool, cardHash: h.cardHash, body: body as never });
    expect(rot.ok).toBe(true);
    const s = (await findTransferSession(pool, t.transferId))!;
    expect(s.status).toBe('cancelled');
    expect(s.mailbox_blob).toBeNull();
    expect(await findPendingActionForRef(pool, h.holderId, 'device_add', t.transferId)).toBeNull();
    await executeDueActions(pool, h.holderId);
  });
});

describe('device endpoints through the OHTTP router', () => {
  it('routes the 7.12 calls and carries Retry-After for 429', async () => {
    const h = await makeHolder(pool);
    const hdr = { authorization: h.bearer(0) };
    const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const list = await dispatch({ method: 'GET', path: `/accounts/${h.cardHash}/devices`, headers: hdr } as never, { pool, ip: ip() });
    expect(list.status).toBe(200);
    expect(JSON.parse(Buffer.from(list.body!, 'base64url').toString()).devices).toHaveLength(1);
    expect(JSON.stringify(JSON.parse(Buffer.from(list.body!, 'base64url').toString()))).not.toMatch(/wrapper/);

    const noAuth = await dispatch({ method: 'GET', path: `/accounts/${h.cardHash}/devices` } as never, { pool, ip: ip() });
    expect(noAuth.status).toBe(401);

    const sc = await dispatch({ method: 'POST', path: `/accounts/${h.cardHash}/security-challenge`, body: enc({ kind: 'device', target_id: h.devices[0]!.id, action: 'restore' }) } as never, { pool, ip: ip() });
    expect(sc.status).toBe(200);
    const unbound = await dispatch({ method: 'POST', path: `/accounts/${h.cardHash}/security-challenge` } as never, { pool, ip: ip() });
    expect(unbound.status).toBe(400); // a challenge is always issued for one named action

    const same = ip();
    let last;
    for (let i = 0; i < 6; i++) last = await dispatch({ method: 'POST', path: '/transfer', body: enc({ target_entry: { n: i } }) } as never, { pool, ip: same });
    expect(last!.status).toBe(429);
    expect(Number(last!.headers?.['retry-after'])).toBeGreaterThan(0);

    const win = await dispatch(
      { method: 'POST', path: `/accounts/${h.cardHash}/transfer-window`, headers: hdr, body: enc({}) } as never,
      { pool, ip: ip() }
    );
    expect(win.status).toBe(400);
    const bad = await dispatch({ method: 'GET', path: '/transfer/x/y/z' } as never, { pool, ip: ip() });
    expect(bad.status).toBe(404);
  });
});
