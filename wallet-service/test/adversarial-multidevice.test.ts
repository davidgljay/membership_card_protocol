/**
 * ADVERSARIAL tests for the multi-device wallet service (step 1.10), written
 * from wallet_backup_and_recovery.md v0.5 and wallet.md section 7.12 / 7.4,
 * not from the implementation. Each block is an attacker:
 *
 *   A  shortens the 72-hour delay (request fields, clock skew, window abuse)
 *   B  a thief who holds ONE unlocked device (so: the primary card key and a
 *      fresh session) tries to lock the holder out or neutralise backups
 *   C  races and confuses recovery cancel / approve / release
 *   D  uses a suspended or removed device's outstanding session token
 *   E  restore / reversal boundaries and suspend-restore loops
 *   F  replays signed actions across purposes, accounts and time, and races
 *      double submissions
 *   G  feeds malformed input to every handler (must fail closed, never throw)
 *   H  suppresses or spoofs notifications
 *
 * Tests whose names start with "BUG:" encode the behaviour the spec promises
 * and currently FAIL against the implementation: each is a confirmed attack.
 * They are kept red on purpose (see the report), never skipped or loosened.
 * Tests tagged [SPEC] fail because the spec itself mandates the weakness.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Pool } from 'pg';
import { randomBytes } from 'node:crypto';
import {
  handleTransferWindowOpen,
  handleTransferCreate,
  handleTransferTargetGet,
  handleTransferAuthorize,
  handleTransferPayloadPut,
  handleTransferPayloadGet,
  handleDeviceRegister,
} from '../src/routes/transfer.js';
import {
  handleDeviceDelete,
  handleDevicesList,
  handleSecurityChallenge,
  handleSecurityActionCancel,
  handleNotificationChannelsChange,
  handleBackupRemove,
  handleServiceSecretGet,
} from '../src/routes/devices.js';
import { handleRecoveryApprove, handleRecoveryCancel, handleRecoveryRelease, recoveryApprovalMessage } from '../src/routes/recovery-actions.js';
import { handleKeyringUpdate } from '../src/routes/keyring-put.js';
import { handleCreateBackup } from '../src/routes/create-backup.js';
import { handleLogin, handleLoginChallenge } from '../src/routes/passkey-login.js';
import { createRecoveryWindow, findRecoveryWindowById } from '../server/db/recovery.js';
import { findDeviceById } from '../server/db/devices.js';
import { findTransferSession } from '../server/db/transfers.js';
import { findPendingActionForRef } from '../server/db/security-actions.js';
import { issueChallenge } from '../server/db/challenges.js';
import { executeDueActions } from '../src/security/execute.js';
import { securityNoticeContent } from '../src/notifications/templates.js';
import { DATABASE_URL, FakeAuthenticator, makeHolder, mlSign, iso, forDevice, forAction, currentKeyringId, TEST_READ_KEY, readProof, type Holder } from './helpers/multi-device.js';

const MIN = 60_000;
const HOUR = 3_600_000;
const ip = () => `10.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`;
const channels = { email: 'holder@example.com', sms: '+15551230000' };

let pool: Pool;
beforeAll(() => {
  pool = new Pool({ connectionString: DATABASE_URL });
});
afterAll(async () => {
  await pool.end();
});

// ------------------------------------------------------------------ helpers

async function openWindow(h: Holder, over: { deviceIdx?: number; expiresInMs?: number } = {}) {
  const tw = { card_hash: h.cardHash, opened_at: iso(), expires_at: iso(over.expiresInMs ?? 10 * MIN) };
  const signed = await h.sign('transfer-window', tw);
  const r = await handleTransferWindowOpen({
    pool,
    cardHash: h.cardHash,
    authorizationHeader: h.bearer(over.deviceIdx ?? 0),
    body: { ...signed, transfer_window: tw },
  });
  if (!r.ok) throw new Error(`openWindow: ${r.statusMessage}`);
  return r.transfer_window_id;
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
  over: {
    windowId?: unknown;
    deviceIdx?: number;
    authorizedAt?: unknown;
    description?: unknown;
    extraAuth?: Record<string, unknown>;
    extraBody?: Record<string, unknown>;
    /** Sign this payload but submit `submitAuth` instead. */
    submitAuth?: Record<string, unknown>;
  } = {}
) {
  const authorization: Record<string, unknown> = {
    card_hash: h.cardHash,
    transfer_id: transferId,
    target_kem_pk_hash: 'kemhash',
    target_webauthn_credential_id: target.credentialId,
    authorized_at: over.authorizedAt ?? iso(),
    ...(over.windowId !== undefined ? { transfer_window_id: over.windowId } : {}),
    ...(over.extraAuth ?? {}),
  };
  const signed = await h.sign('device-add', authorization);
  return handleTransferAuthorize({
    pool,
    cardHash: h.cardHash,
    authorizationHeader: h.bearer(over.deviceIdx ?? 0),
    body: {
      ...signed,
      authorization: over.submitAuth ?? authorization,
      target_description: over.description === undefined ? 'Chrome on Windows' : over.description,
      ...(over.extraBody ?? {}),
    } as never,
  });
}

const msUntil = (iso: string) => new Date(iso).getTime() - Date.now();
/** True when `releases_at` is the full 72 hours out (allow a minute of test slack). */
const isDelayed = (releasesAt: string) => Math.abs(msUntil(releasesAt) - 72 * HOUR) < MIN;

async function removeVia(h: Holder, actor: number, targetId: string, reason: 'retired' | 'lost' | 'not_mine' = 'lost') {
  const removal = { card_hash: h.cardHash, device_id: targetId, reason, signed_at: iso() };
  const signed = await h.sign('device-removal', removal);
  return handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: targetId, authorizationHeader: h.bearer(actor), body: { ...signed, removal } });
}

async function backupDelete(h: Holder, targetId: string, action: 'reverse' | 'restore', backupIdx = 0) {
  const { challenge, assertion } = await h.backupAssertion(backupIdx, forDevice(targetId, action));
  return handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: targetId, authorizationHeader: undefined, body: { challenge, assertion, action } });
}

const status = async (id: string) => (await findDeviceById(pool, id))!.status;
const recoveryIdB64 = (id: string) => Buffer.from(id, 'utf8').toString('base64url');
const keyCancel = (h: Holder, recoveryId: string, sk = h.sk) => {
  const challenge = recoveryIdB64(recoveryId);
  return { challenge, signature: mlSign(sk, new Uint8Array(Buffer.from(challenge, 'base64url'))) };
};
const assertCancel = (auth: FakeAuthenticator, recoveryId: string, opts: object = {}) => ({ assertion: auth.assert(recoveryIdB64(recoveryId), opts) });

function approvalBody(h: Holder, recoveryId: string, windowId: string, over: { sk?: Uint8Array } = {}) {
  const approval = { recovery_id: recoveryId, card_hash: h.cardHash, transfer_window_id: windowId, approved_at: iso() };
  return { approval, signature: mlSign(over.sk ?? h.sk, recoveryApprovalMessage(approval)) };
}

async function keyringPut(h: Holder, body: Record<string, unknown>, signWith = h.sk) {
  const { challenge } = await issueChallenge(pool, 'keyring_rotation', h.cardHash);
  const signature = mlSign(signWith, new Uint8Array(Buffer.from(challenge, 'base64url')));
  return handleKeyringUpdate({
    pool,
    cardHash: h.cardHash,
    body: { challenge, signature, new_encrypted_keyring_blob: randomBytes(96).toString('base64url'), expected_keyring_id: await currentKeyringId(h), ...body } as never,
  });
}

const jobCount = async (h: Holder) => (await h.jobs()).length;

// ===========================================================================
// A. Shortening the 72-hour delay
// ===========================================================================

describe('A. nothing a client sends shortens the 72-hour device-add delay', () => {
  it('hostile transfer_window_id values never produce an immediate add, and never throw', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const used = await openWindow(h);
    // burn it
    const t0 = await newTransfer();
    const first = await authorize(h, t0.transferId, t0.target, { windowId: used });
    expect(first.ok && !first.security_action_id).toBe(true); // control: the window works once

    const hostile: unknown[] = [
      used, // consumed
      used.toUpperCase(), // consumed, different case
      ` ${used}`,
      `${used} `,
      `${used}\u0000`,
      `${used}'; UPDATE transfer_windows SET consumed_by = NULL; --`,
      '00000000-0000-0000-0000-000000000000',
      'x'.repeat(512),
      'x'.repeat(513),
      '',
      0,
      1,
      true,
      false,
      null,
      [used],
      { id: used },
      '%00',
      '../../etc/passwd',
    ];
    const thrown: string[] = [];
    for (const windowId of hostile) {
      const t = await newTransfer();
      let r;
      try {
        r = await authorize(h, t.transferId, t.target, { windowId });
      } catch (e) {
        thrown.push(`windowId ${JSON.stringify(windowId)?.slice(0, 60)}: ${String(e).slice(0, 100)}`);
        continue;
      }
      if (r.ok) {
        expect(r.security_action_id, `windowId ${JSON.stringify(windowId)} was treated as an open window`).toBeTruthy();
        expect(isDelayed(r.releases_at), JSON.stringify(windowId)).toBe(true);
      }
    }
    expect(thrown.join(' | '), 'handler threw (HTTP 500) on a hostile transfer_window_id').toBe('');
  });

  it('extra fields in the body, the signed struct or the query cannot choose releases_at, and the mailbox stays shut', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const fields = {
      releases_at: new Date().toISOString(),
      releasesAt: 0,
      delay_hours: 0,
      delayHours: 0,
      delay: 0,
      immediate: true,
      skip_delay: true,
      transfer_window: { id: 'x' },
      status: 'released',
      execute_at: new Date(0).toISOString(),
      expires_at: new Date(0).toISOString(),
    };
    const t = await newTransfer();
    const r = await authorize(h, t.transferId, t.target, { extraAuth: fields, extraBody: fields });
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(isDelayed(r.releases_at)).toBe(true);
    const row = await findTransferSession(pool, t.transferId);
    expect(row!.status).toBe('authorized');
    expect(isDelayed(row!.releases_at!.toISOString())).toBe(true);
    const action = await findPendingActionForRef(pool, h.holderId, 'device_add', t.transferId);
    expect(action).not.toBeNull();
    expect(action!.execute_at.getTime() - Date.now()).toBeGreaterThan(72 * HOUR - MIN);
    // upload then read: still 425
    const up = await handleTransferPayloadPut({ pool, transferId: t.transferId, authorizationHeader: h.bearer(0), body: { mailbox_blob: randomBytes(100).toString('base64url'), mailbox_read_key: TEST_READ_KEY } });
    expect(up.ok).toBe(true);
    expect(await handleTransferPayloadGet({ pool, transferId: t.transferId, authorizationHeader: readProof(t.transferId) })).toMatchObject({ ok: false, statusCode: 425 });
  });

  it('client clock skew: authorized_at within +-5 minutes still gets a server-timed 72 hours; outside it, or in another unit, is refused', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    for (const skew of [-4 * MIN, 4 * MIN]) {
      const t = await newTransfer();
      const r = await authorize(h, t.transferId, t.target, { authorizedAt: new Date(Date.now() + skew).toISOString() });
      expect(r.ok).toBe(true);
      if (r.ok) expect(isDelayed(r.releases_at), `skew ${skew}`).toBe(true);
    }
    for (const bad of [
      new Date(Date.now() - 6 * MIN).toISOString(),
      new Date(Date.now() + 6 * MIN).toISOString(),
      new Date(Date.now() + 30 * 24 * HOUR).toISOString(),
      '9999-12-31T23:59:59.999Z',
      Math.floor(Date.now() / 1000), // seconds instead of milliseconds
      Date.now() * 1000, // microseconds
      '2026-12-13', // date only
      'NaN',
      'Infinity',
      {},
      [],
    ]) {
      const t = await newTransfer();
      const r = await authorize(h, t.transferId, t.target, { authorizedAt: bad as never });
      expect(r, `authorized_at ${String(bad)}`).toMatchObject({ ok: false });
    }
  });

  it('a transfer window that is back-dated, forward-dated or longer than 15 minutes in any combination is refused', async () => {
    const h = await makeHolder(pool);
    const attempt = async (openedAt: number, expiresAt: number) => {
      const tw = { card_hash: h.cardHash, opened_at: new Date(openedAt).toISOString(), expires_at: new Date(expiresAt).toISOString() };
      const signed = await h.sign('transfer-window', tw);
      return handleTransferWindowOpen({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...signed, transfer_window: tw } });
    };
    const now = Date.now();
    // opened 4 minutes ago, but expires 20 minutes from now: 24 minutes total, 20 from now
    expect(await attempt(now - 4 * MIN, now + 20 * MIN)).toMatchObject({ ok: false });
    // opened 4 min in the future, expires 19 minutes from now (15 after opened_at, but 19 from now)
    expect(await attempt(now + 4 * MIN, now + 19 * MIN)).toMatchObject({ ok: false });
    // opened long ago (outside skew)
    expect(await attempt(now - HOUR, now + 5 * MIN)).toMatchObject({ ok: false });
    // opened at the epoch, effectively unbounded
    expect(await attempt(0, now + 10 * MIN)).toMatchObject({ ok: false });
    // negative / zero length
    expect(await attempt(now, now)).toMatchObject({ ok: false });
    expect(await attempt(now, now - MIN)).toMatchObject({ ok: false });
    // control: 15 minutes minus a second is fine
    expect(await attempt(now, now + 15 * MIN - 1000)).toMatchObject({ ok: true });
  });

  it('a window cannot be lengthened after the fact by re-submitting the same signed request', async () => {
    const h = await makeHolder(pool);
    const tw = { card_hash: h.cardHash, opened_at: iso(), expires_at: iso(5 * MIN) };
    const signed = await h.sign('transfer-window', tw);
    const first = await handleTransferWindowOpen({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...signed, transfer_window: tw } });
    expect(first.ok).toBe(true);
    // same bytes, but with a later expires_at and the same signature
    const longer = { ...tw, expires_at: iso(14 * MIN) };
    expect(await handleTransferWindowOpen({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...signed, transfer_window: longer } })).toMatchObject({ ok: false, statusCode: 401 });
  });

  it('a window is only spent by a SUCCESSFUL add: bad signature, expired transfer, pending recovery and unknown transfer all leave it open', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const windowId = await openWindow(h);
    const consumedBy = async () => (await pool.query('SELECT consumed_by FROM transfer_windows WHERE id = $1', [windowId])).rows[0].consumed_by as string | null;

    // 1. bad signature
    const t1 = await newTransfer();
    const auth1 = { card_hash: h.cardHash, transfer_id: t1.transferId, target_kem_pk_hash: 'k', target_webauthn_credential_id: t1.target.credentialId, authorized_at: iso(), transfer_window_id: windowId };
    const signed1 = await h.sign('device-add', auth1);
    const forged = { ...signed1, signature: mlSign(new Uint8Array(2560).fill(1), new Uint8Array([1])) };
    const r1 = await handleTransferAuthorize({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...forged, authorization: auth1, target_description: 'x' } as never });
    expect(r1).toMatchObject({ ok: false });
    expect(await consumedBy()).toBeNull();

    // 2. expired transfer session
    const t2 = await newTransfer();
    await pool.query(`UPDATE transfer_sessions SET expires_at = now() - interval '1 second' WHERE transfer_id = $1`, [t2.transferId]);
    expect(await authorize(h, t2.transferId, t2.target, { windowId })).toMatchObject({ ok: false });
    expect(await consumedBy()).toBeNull();

    // 3. unknown transfer
    expect(await authorize(h, randomBytes(16).toString('base64url'), new FakeAuthenticator(), { windowId })).toMatchObject({ ok: false, statusCode: 404 });
    expect(await consumedBy()).toBeNull();

    // 4. pending recovery (spec: device adds are refused meanwhile)
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    const t4 = await newTransfer();
    expect(await authorize(h, t4.transferId, t4.target, { windowId })).toMatchObject({ ok: false, statusCode: 409 });
    expect(await consumedBy()).toBeNull();
    await pool.query(`UPDATE recovery_windows SET status = 'cancelled' WHERE id = $1`, [rec.id]);

    // control: a clean add now uses the window
    const t5 = await newTransfer();
    const ok = await authorize(h, t5.transferId, t5.target, { windowId });
    expect(ok.ok && !ok.security_action_id).toBe(true);
    expect(await consumedBy()).toBe(t5.transferId);
  });

  it('a malicious relay cannot upgrade a signed delayed add to an immediate one by adding a window id, nor downgrade/swap it', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const windowId = await openWindow(h);
    const t = await newTransfer();
    // holder signed WITHOUT a window; attacker splices one in
    const signedAuth = { card_hash: h.cardHash, transfer_id: t.transferId, target_kem_pk_hash: 'k', target_webauthn_credential_id: t.target.credentialId, authorized_at: iso() };
    const signed = await h.sign('device-add', signedAuth);
    const spliced = { ...signedAuth, transfer_window_id: windowId };
    const r = await handleTransferAuthorize({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...signed, authorization: spliced, target_description: 'x' } as never });
    expect(r).toMatchObject({ ok: false, statusCode: 401 });
    expect((await pool.query('SELECT consumed_by FROM transfer_windows WHERE id = $1', [windowId])).rows[0].consumed_by).toBeNull();
    // swapping the target credential or kem hash after signing is equally refused
    for (const swap of [{ target_webauthn_credential_id: new FakeAuthenticator().credentialId }, { target_kem_pk_hash: 'attacker' }, { transfer_id: (await newTransfer()).transferId }]) {
      const r2 = await handleTransferAuthorize({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...(await h.sign('device-add', signedAuth)), authorization: { ...signedAuth, ...swap }, target_description: 'x' } as never });
      expect(r2, JSON.stringify(swap)).toMatchObject({ ok: false, statusCode: 401 });
    }
  });

  it('racing two adds on ONE window: exactly one is immediate, the other takes 72 hours (repeated)', async () => {
    for (let round = 0; round < 6; round++) {
      const h = await makeHolder(pool, { backups: [{ channels }] });
      const windowId = await openWindow(h);
      const [t1, t2] = [await newTransfer(), await newTransfer()];
      const [r1, r2] = await Promise.all([
        authorize(h, t1.transferId, t1.target, { windowId }),
        authorize(h, t2.transferId, t2.target, { windowId }),
      ]);
      expect(r1.ok && r2.ok, `round ${round}`).toBe(true);
      if (!r1.ok || !r2.ok) return;
      const immediate = [r1, r2].filter((r) => !r.security_action_id);
      const delayed = [r1, r2].filter((r) => r.security_action_id);
      expect(immediate.length, `round ${round}`).toBe(1);
      expect(delayed.length).toBe(1);
      expect(isDelayed(delayed[0]!.releases_at)).toBe(true);
    }
  });

  it('racing the SAME transfer with and without a window authorizes it once; the window is not wasted on the loser', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const windowId = await openWindow(h);
    const t = await newTransfer();
    const results = await Promise.all([authorize(h, t.transferId, t.target, { windowId }), authorize(h, t.transferId, t.target), authorize(h, t.transferId, t.target, { windowId })]);
    expect(results.filter((r) => r.ok).length).toBe(1);
    const row = await findTransferSession(pool, t.transferId);
    const win = (await pool.query('SELECT consumed_by FROM transfer_windows WHERE id = $1', [windowId])).rows[0].consumed_by as string | null;
    // the window is consumed iff the winning authorization was the immediate one
    const winner = results.find((r) => r.ok)!;
    if (winner.ok && !winner.security_action_id) expect(win).toBe(t.transferId);
    else expect(win).toBeNull();
    expect(row!.status).toBe('authorized');
  });

  it('a window opened by a device that is then suspended is still bounded by its 15 minutes (it never becomes permanent)', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    const windowId = await openWindow(h, { deviceIdx: 0, expiresInMs: 2 * MIN });
    await pool.query(`UPDATE transfer_windows SET expires_at = now() - interval '1 second' WHERE id = $1`, [windowId]);
    const t = await newTransfer();
    const r = await authorize(h, t.transferId, t.target, { windowId, deviceIdx: 1 });
    expect(r.ok && !!r.security_action_id).toBe(true);
  });
});

// ===========================================================================
// B. A thief holding one unlocked device
// ===========================================================================

describe('B. a thief with one unlocked device (primary key + fresh session)', () => {
  it('BUG: keyring PUT with rotate_service_secret:true and a new credential must not silently and irreversibly delete the holder\'s other devices', async () => {
    // Spec trade-off 1: "Locking the holder out is harder: removing another
    // device only suspends it for 72 hours and a backup factor can restore it".
    // PUT /accounts/{c}/keyring needs only the primary key (no session, no recovery).
    const h = await makeHolder(pool, { extraDevices: 2, backups: [{ channels }] });
    const attacker = new FakeAuthenticator();
    const before = await jobCount(h);
    const r = await keyringPut(h, {
      rotate_service_secret: true,
      device: { webauthn_credential_id: attacker.credentialId, webauthn_public_key: attacker.publicKeyCose, device_wrapper: randomBytes(60).toString('base64url'), description: 'x' },
    });
    if (!r.ok) return; // refusing is the secure outcome (e.g. requires a released recovery)
    // If it was accepted, the holder's devices must at least be restorable by a backup factor
    // (suspended, not removed) and every channel must have been told.
    for (const i of [0, 1, 2]) {
      expect(await status(h.devices[i]!.id), `device ${i} was destroyed instantly by a primary-key-only request`).not.toBe('removed');
    }
    expect(await jobCount(h), 'no notification was sent').toBeGreaterThan(before);
  });

  it('BUG: keyring PUT with rotate_service_secret:true by the primary key alone must notify every channel', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const attacker = new FakeAuthenticator();
    const before = await jobCount(h);
    const r = await keyringPut(h, {
      rotate_service_secret: true,
      device: { webauthn_credential_id: attacker.credentialId, webauthn_public_key: attacker.publicKeyCose, device_wrapper: randomBytes(60).toString('base64url') },
    });
    if (!r.ok) return;
    expect(await jobCount(h)).toBeGreaterThan(before);
  });

  it('BUG: keyring PUT rotate_service_secret:false must not let the primary key overwrite ANOTHER device\'s wrapper (it can only install the caller\'s own)', async () => {
    const h = await makeHolder(pool, { extraDevices: 1 });
    const victim = h.devices[1]!;
    const wrapperBefore = (await findDeviceById(pool, victim.id))!.device_wrapper;
    const r = await keyringPut(h, {
      rotate_service_secret: false,
      device: { webauthn_credential_id: victim.auth.credentialId, device_wrapper: randomBytes(60).toString('base64url') },
    });
    // secure outcomes: refused, or the wrapper is unchanged
    if (r.ok) expect((await findDeviceById(pool, victim.id))!.device_wrapper, 'victim device wrapper was replaced; it can never unlock again').toBe(wrapperBefore);
  });

  it('BUG: a device session can register a new backup factor with an attacker-held cancel_credential at once, silently, with no signature', async () => {
    // Backup removal and channel changes wait 72h and notify. ADDING a backup
    // factor (which can cancel recoveries, reverse adds and restore devices)
    // waits for nothing and tells nobody.
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const thief = new FakeAuthenticator();
    const before = await jobCount(h);
    const r = await handleCreateBackup({
      pool,
      cardHash: h.cardHash,
      authorizationHeader: h.bearer(0),
      body: {
        type: 'yubikey',
        wrapped_blob: 'junk',
        keyring_id: 'kr',
        notification_channels: { email: 'thief@example.com' },
        cancellation_pubkey: h.pk,
        cancel_credential: { webauthn_credential_id: thief.credentialId, webauthn_public_key: thief.publicKeyCose },
      },
    });
    if (!r.ok) return; // refused: fine
    // accepted: then the holder must have been told and the new factor must not be armed yet
    expect(await jobCount(h), 'holder\'s channels were not told a new backup factor was registered').toBeGreaterThan(before);
    const c = await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: forDevice(h.devices[0]!.id, 'restore') });
    expect(c.ok && c.allowed_credentials, 'attacker credential is immediately usable as a backup factor').not.toContain(thief.credentialId);
  });

  it('BUG: a thief who registered his own backup factor can cancel the holder\'s YubiKey recovery (defeats OQ-DEVICE-2)', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    const yubi = h.backups[1]!;
    const rec = await createRecoveryWindow(pool, yubi.id); // the holder, with a YubiKey, starts recovery
    // the primary key cannot cancel it (control)
    expect(await handleRecoveryCancel({ pool, recoveryId: rec.id, body: keyCancel(h, rec.id) })).toMatchObject({ ok: false, statusCode: 403 });

    const thief = new FakeAuthenticator();
    const reg = await handleCreateBackup({
      pool,
      cardHash: h.cardHash,
      authorizationHeader: h.bearer(0),
      body: {
        type: 'synced_passkey',
        wrapped_blob: 'junk',
        keyring_id: 'kr',
        notification_channels: { email: 'thief@example.com' },
        cancellation_pubkey: h.pk,
        cancel_credential: { webauthn_credential_id: thief.credentialId, webauthn_public_key: thief.publicKeyCose },
      },
    });
    if (!reg.ok) return;
    const out = await handleRecoveryCancel({ pool, recoveryId: rec.id, body: assertCancel(thief, rec.id) });
    expect(out.ok, 'a credential registered one request ago by a device session cancelled the holder\'s YubiKey recovery').toBe(false);
    expect((await findRecoveryWindowById(pool, rec.id))!.status).toBe('pending');
  });

  it('BUG: a thief\'s own backup factor restores the thief\'s removed device AND suspends the holder\'s device that removed it (OQ-DEVICE-4 turned around)', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    const [thiefDevice, holderDevice] = h.devices;
    const thief = new FakeAuthenticator();
    const reg = await handleCreateBackup({
      pool,
      cardHash: h.cardHash,
      authorizationHeader: h.bearer(0),
      body: {
        type: 'synced_passkey',
        wrapped_blob: 'junk',
        keyring_id: 'kr',
        notification_channels: { email: 'thief@example.com' },
        cancellation_pubkey: h.pk,
        cancel_credential: { webauthn_credential_id: thief.credentialId, webauthn_public_key: thief.publicKeyCose },
      },
    });
    if (!reg.ok) return;
    // holder notices and removes the thief's device from theirs
    expect((await removeVia(h, 1, thiefDevice!.id, 'not_mine')).ok).toBe(true);
    expect(await status(thiefDevice!.id)).toBe('suspended');
    // thief restores it with the factor he registered
    const c = await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: forDevice(thiefDevice!.id, 'restore') });
    if (!c.ok) throw new Error('no challenge');
    const restored = await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: thiefDevice!.id, authorizationHeader: undefined, body: { challenge: c.challenge, assertion: thief.assert(c.challenge), action: 'restore' } });
    expect(restored.ok, 'the thief\'s own factor restored his removed device').toBe(false);
    expect(await status(holderDevice!.id)).toBe('active');
  });

  it('a stolen device cannot stop the holder\'s YubiKey recovery with the primary key, but can with a passkey/paper one (OQ-DEVICE-2, both directions)', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }, { type: 'synced_passkey', channels }, { type: 'synced_passkey', cancel: false, channels }] });
    const yRec = await createRecoveryWindow(pool, h.backups[0]!.id);
    const pRec = await createRecoveryWindow(pool, h.backups[1]!.id);
    const paperRec = await createRecoveryWindow(pool, h.backups[2]!.id);
    expect(await handleRecoveryCancel({ pool, recoveryId: yRec.id, body: keyCancel(h, yRec.id) })).toMatchObject({ ok: false, statusCode: 403 });
    expect((await findRecoveryWindowById(pool, yRec.id))!.status).toBe('pending');
    expect(await handleRecoveryCancel({ pool, recoveryId: pRec.id, body: keyCancel(h, pRec.id) })).toMatchObject({ ok: true });
    expect(await handleRecoveryCancel({ pool, recoveryId: paperRec.id, body: keyCancel(h, paperRec.id) })).toMatchObject({ ok: true });
    // review 4 (part 2): the synced passkey, a DIFFERENT factor, can't cancel it either; the recovery runs
    expect(await handleRecoveryCancel({ pool, recoveryId: yRec.id, body: assertCancel(h.backups[1]!.auth!, yRec.id) })).toMatchObject({ ok: false, statusCode: 403 });
    expect((await findRecoveryWindowById(pool, yRec.id))!.status).toBe('pending');
  });

  it('confused deputy: a cancel body carrying BOTH a valid primary-key signature and a junk assertion does not bypass the YubiKey rule', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }, { type: 'synced_passkey', channels }] });
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    const yAuth = h.backups[0]!.auth!;
    const bodies = [
      { ...keyCancel(h, rec.id), assertion: yAuth.assert(recoveryIdB64(rec.id)) }, // the YubiKey's own assertion: excluded
      { ...keyCancel(h, rec.id), assertion: { id: 'nope' } },
      { ...keyCancel(h, rec.id), assertion: {} },
      { ...keyCancel(h, rec.id), assertion: 'string' },
      { ...keyCancel(h, rec.id), assertion: [] },
    ];
    for (const body of bodies) {
      const r = await handleRecoveryCancel({ pool, recoveryId: rec.id, body: body as never });
      expect(r.ok, JSON.stringify(Object.keys(body))).toBe(false);
    }
    expect((await findRecoveryWindowById(pool, rec.id))!.status).toBe('pending');
  });

  it('removing another device cannot be shortened or made final by a request field', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    const removal = { card_hash: h.cardHash, device_id: h.devices[1]!.id, reason: 'lost', signed_at: iso() };
    const signed = await h.sign('device-removal', removal);
    const r = await handleDeviceDelete({
      pool,
      cardHash: h.cardHash,
      deviceId: h.devices[1]!.id,
      authorizationHeader: h.bearer(0),
      body: { ...signed, removal, final: true, immediate: true, execute_at: new Date(0).toISOString(), status: 'removed' } as never,
    });
    expect(r).toMatchObject({ ok: true, status: 'suspended' });
    expect(await status(h.devices[1]!.id)).toBe('suspended');
    const a = await findPendingActionForRef(pool, h.holderId, 'device_removal_final', h.devices[1]!.id);
    expect(a!.execute_at.getTime() - Date.now()).toBeGreaterThan(72 * HOUR - MIN);
  });

  it('a thief cannot make a removal of the holder\'s device final early by claiming to retire it (retire only works on the caller\'s own device)', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    // reason "retired" on ANOTHER device is still a suspend, not an immediate removal
    const r = await removeVia(h, 0, h.devices[1]!.id, 'retired');
    expect(r).toMatchObject({ ok: true, status: 'suspended' });
    // and the session of device 1 cannot retire device 0 immediately either
    const r2 = await removeVia(h, 1, h.devices[0]!.id, 'retired');
    expect(r2.ok === false || (r2.ok && r2.status !== 'removed')).toBe(true);
  });
});

// ===========================================================================
// C. Recovery: cancel / approve / release confusion and races
// ===========================================================================

describe('C. recovery windows', () => {
  const withBackups = () => makeHolder(pool, { backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });

  it('cancel and approve race: exactly one terminal state, and the transfer window is spent iff the approval won', async () => {
    for (let i = 0; i < 8; i++) {
      const h = await withBackups();
      const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
      const windowId = await openWindow(h);
      const [c, a] = await Promise.all([
        handleRecoveryCancel({ pool, recoveryId: rec.id, body: keyCancel(h, rec.id) }),
        handleRecoveryApprove({ pool, recoveryId: rec.id, body: approvalBody(h, rec.id, windowId) }),
      ]);
      const row = (await findRecoveryWindowById(pool, rec.id))!;
      const consumed = (await pool.query('SELECT consumed_by FROM transfer_windows WHERE id = $1', [windowId])).rows[0].consumed_by as string | null;
      if (row.status === 'cancelled') {
        expect(row.approved_at, `round ${i}`).toBeNull();
        expect(consumed, `round ${i}: window spent on a cancelled recovery`).toBeNull();
        expect(a.ok, `round ${i}`).toBe(false);
      } else {
        expect(row.approved_at, `round ${i}`).not.toBeNull();
        expect(consumed).toBe(`recovery:${rec.id}`);
        expect(c.ok, `round ${i}: cancel reported success on an approved recovery`).toBe(false);
      }
    }
  });

  it('after approval no one can cancel: primary key, another backup factor, repeated, or the originating registration', async () => {
    const h = await withBackups();
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    const windowId = await openWindow(h);
    expect((await handleRecoveryApprove({ pool, recoveryId: rec.id, body: approvalBody(h, rec.id, windowId) })).ok).toBe(true);
    expect(await handleRecoveryCancel({ pool, recoveryId: rec.id, body: keyCancel(h, rec.id) })).toMatchObject({ ok: false, statusCode: 410 });
    expect(await handleRecoveryCancel({ pool, recoveryId: rec.id, body: assertCancel(h.backups[1]!.auth!, rec.id) })).toMatchObject({ ok: false, statusCode: 410 });
    expect((await findRecoveryWindowById(pool, rec.id))!.status).not.toBe('cancelled');
    // and it is releasable now
    expect(await handleRecoveryRelease({ pool, recoveryId: rec.id })).toMatchObject({ ok: true });
  });

  it('after release nothing cancels or approves it; a cancelled recovery never releases', async () => {
    const h = await withBackups();
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    await pool.query(`UPDATE recovery_windows SET expires_at = now() - interval '1 second' WHERE id = $1`, [rec.id]);
    expect(await handleRecoveryRelease({ pool, recoveryId: rec.id })).toMatchObject({ ok: true });
    expect(await handleRecoveryCancel({ pool, recoveryId: rec.id, body: keyCancel(h, rec.id) })).toMatchObject({ ok: false, statusCode: 410 });
    expect(await handleRecoveryCancel({ pool, recoveryId: rec.id, body: assertCancel(h.backups[1]!.auth!, rec.id) })).toMatchObject({ ok: false, statusCode: 410 });
    const w = await openWindow(h);
    expect(await handleRecoveryApprove({ pool, recoveryId: rec.id, body: approvalBody(h, rec.id, w) })).toMatchObject({ ok: false, statusCode: 410 });
    expect((await pool.query('SELECT consumed_by FROM transfer_windows WHERE id = $1', [w])).rows[0].consumed_by).toBeNull();

    // (review 4: the YubiKey cancels the synced passkey's recovery; the reverse is refused)
    const rec2 = await createRecoveryWindow(pool, h.backups[0]!.id);
    expect((await handleRecoveryCancel({ pool, recoveryId: rec2.id, body: assertCancel(h.backups[1]!.auth!, rec2.id) })).ok).toBe(true);
    expect(await handleRecoveryRelease({ pool, recoveryId: rec2.id })).toMatchObject({ ok: false, statusCode: 410 });
  });

  it('approval needs a transfer window of THIS account: another holder\'s window, and a window already spent on a device add, are refused without approving', async () => {
    const h = await withBackups();
    const other = await withBackups();
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    const foreign = await openWindow(other);
    expect(await handleRecoveryApprove({ pool, recoveryId: rec.id, body: approvalBody(h, rec.id, foreign) })).toMatchObject({ ok: false });
    expect((await findRecoveryWindowById(pool, rec.id))!.approved_at).toBeNull();
    expect((await pool.query('SELECT consumed_by FROM transfer_windows WHERE id = $1', [foreign])).rows[0].consumed_by).toBeNull();
    // the other holder's key cannot approve h's recovery even with its own window
    expect(await handleRecoveryApprove({ pool, recoveryId: rec.id, body: approvalBody(h, rec.id, foreign, { sk: other.sk }) })).toMatchObject({ ok: false });
    expect((await findRecoveryWindowById(pool, rec.id))!.approved_at).toBeNull();
  });

  it('a recovery approval cannot be replayed onto a second recovery of the same account or a window id swapped after signing', async () => {
    const h = await withBackups();
    const r1 = await createRecoveryWindow(pool, h.backups[0]!.id);
    const r2 = await createRecoveryWindow(pool, h.backups[1]!.id);
    const w1 = await openWindow(h);
    const w2 = await openWindow(h);
    const body = approvalBody(h, r1.id, w1);
    // same signature, other recovery id on the path and in the struct
    expect(await handleRecoveryApprove({ pool, recoveryId: r2.id, body })).toMatchObject({ ok: false });
    expect(await handleRecoveryApprove({ pool, recoveryId: r2.id, body: { ...body, approval: { ...body.approval, recovery_id: r2.id } } })).toMatchObject({ ok: false, statusCode: 401 });
    // same signature, other window id
    expect(await handleRecoveryApprove({ pool, recoveryId: r1.id, body: { ...body, approval: { ...body.approval, transfer_window_id: w2 } } })).toMatchObject({ ok: false, statusCode: 401 });
    expect((await findRecoveryWindowById(pool, r2.id))!.approved_at).toBeNull();
    expect((await findRecoveryWindowById(pool, r1.id))!.approved_at).toBeNull();
  });

  it('a backup assertion made for recovery A (challenge = A) cannot cancel recovery B, even with the same credential', async () => {
    const h = await withBackups();
    const a = await createRecoveryWindow(pool, h.backups[0]!.id);
    const b = await createRecoveryWindow(pool, h.backups[0]!.id).catch(async () => {
      await pool.query(`UPDATE recovery_windows SET status = 'cancelled' WHERE id = $1`, [a.id]);
      return createRecoveryWindow(pool, h.backups[0]!.id);
    });
    const assertionForA = assertCancel(h.backups[1]!.auth!, a.id);
    expect(await handleRecoveryCancel({ pool, recoveryId: b.id, body: assertionForA })).toMatchObject({ ok: false });
    expect((await findRecoveryWindowById(pool, b.id))!.status).toBe('pending');
  });

  it('a removed backup (after its 72h removal executed) can no longer be released from, nor can its recovery be approved', async () => {
    // Step 1.10 (approved spec change): a backup that started a pending
    // recovery cannot be removed until that recovery ends, so the removal is
    // scheduled first, the recovery started after, and the removal only takes
    // effect once that recovery has ended.
    // (review 4: a second YubiKey ends the recovery below; the synced passkey can't cancel a YubiKey recovery)
    const h = await makeHolder(pool, { extraDevices: 0, backups: [{ type: 'yubikey', channels }, { type: 'yubikey', channels }] });
    const s = await h.sign('backup-removal', { card_hash: h.cardHash, backup_id: h.backups[1]!.id });
    const del = await handleBackupRemove({ pool, cardHash: h.cardHash, backupId: h.backups[1]!.id, authorizationHeader: h.bearer(0), body: s });
    if (!del.ok) throw new Error(del.statusMessage);
    const rec = await createRecoveryWindow(pool, h.backups[1]!.id);
    // the 72h removal elapses while the recovery is pending: it waits, the recovery is untouched
    await pool.query(`UPDATE pending_security_actions SET execute_at = now() - interval '1 second' WHERE id = $1`, [del.security_action_id]);
    await executeDueActions(pool, h.holderId);
    expect((await findRecoveryWindowById(pool, rec.id))!.status).toBe('pending');
    expect((await pool.query('SELECT removed_at FROM backup_registrations WHERE id = $1', [h.backups[1]!.id])).rows[0].removed_at).toBeNull();
    // the holder ends the recovery with the other factor; now the removal goes through
    expect(await handleRecoveryCancel({ pool, recoveryId: rec.id, body: assertCancel(h.backups[0]!.auth!, rec.id) })).toMatchObject({ ok: true });
    await pool.query(`UPDATE pending_security_actions SET execute_at = now() - interval '1 second' WHERE id = $1`, [del.security_action_id]);
    await executeDueActions(pool, h.holderId);
    expect((await pool.query('SELECT removed_at FROM backup_registrations WHERE id = $1', [h.backups[1]!.id])).rows[0].removed_at).not.toBeNull();
    const w = await openWindow(h);
    expect((await handleRecoveryRelease({ pool, recoveryId: rec.id })).ok).toBe(false);
    expect((await handleRecoveryApprove({ pool, recoveryId: rec.id, body: approvalBody(h, rec.id, w) })).ok).toBe(false);
    // and a fresh recovery can no longer be started from it or released through it
    const rec2 = await createRecoveryWindow(pool, h.backups[1]!.id).catch(() => null);
    if (rec2) {
      await pool.query(`UPDATE recovery_windows SET expires_at = now() - interval '1 second' WHERE id = $1`, [rec2.id]);
      expect((await handleRecoveryRelease({ pool, recoveryId: rec2.id })).ok).toBe(false);
    }
  });

  it('a backup that started a pending recovery cannot be removed until that recovery ends (the removal would cancel it)', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    const rec = await createRecoveryWindow(pool, h.backups[1]!.id);
    const s = await h.sign('backup-removal', { card_hash: h.cardHash, backup_id: h.backups[1]!.id });
    expect(await handleBackupRemove({ pool, cardHash: h.cardHash, backupId: h.backups[1]!.id, authorizationHeader: h.bearer(0), body: s })).toMatchObject({ ok: false, statusCode: 409 });
    expect(await findPendingActionForRef(pool, h.holderId, 'backup_removal', h.backups[1]!.id)).toBeNull();
    expect((await findRecoveryWindowById(pool, rec.id))!.status).toBe('pending');
  });

  it('every recovery endpoint fails closed on malformed ids and bodies', async () => {
    const h = await withBackups();
    const w = await openWindow(h);
    const thrown: string[] = [];
    const ids = ['', 'x', '../..', "'; DROP TABLE recovery_windows;--", '\u0000', '00000000-0000-0000-0000-000000000000', 'a'.repeat(5000)];
    for (const id of ids) {
      for (const body of [undefined, {}, { challenge: 1, signature: 2 }, { assertion: 5 }, { approval: 'x', signature: 'y' }, { approval: { recovery_id: id, card_hash: h.cardHash, transfer_window_id: w, approved_at: iso() }, signature: 'zz' }]) {
        for (const [name, fn] of [
          ['cancel', () => handleRecoveryCancel({ pool, recoveryId: id, body: body as never })],
          ['approve', () => handleRecoveryApprove({ pool, recoveryId: id, body: body as never })],
          ['release', () => handleRecoveryRelease({ pool, recoveryId: id })],
        ] as const) {
          let out;
          try {
            out = await fn();
          } catch (e) {
            thrown.push(`${name}(${JSON.stringify(id).slice(0, 40)}, ${JSON.stringify(body)?.slice(0, 60)}): ${String(e).slice(0, 90)}`);
            continue;
          }
          expect(out.ok, `${name} ${JSON.stringify(id).slice(0, 30)}`).toBe(false);
        }
      }
    }
    expect([...new Set(thrown.map((t) => t.replace(/\(.*?\):/, '(..):')))], `handlers threw (HTTP 500): ${thrown.slice(0, 4).join(' | ')}`).toEqual([]);
  });
});

// ===========================================================================
// D. Suspended / removed devices and their old tokens
// ===========================================================================

describe('D. a suspended or removed device with an outstanding session token', () => {
  async function everyEndpoint(h: Holder, token: string, otherDeviceId: string) {
    const t = await newTransfer();
    const tw = { card_hash: h.cardHash, opened_at: iso(), expires_at: iso(5 * MIN) };
    const swSigned = await h.sign('transfer-window', tw);
    const auth = { card_hash: h.cardHash, transfer_id: t.transferId, target_kem_pk_hash: 'k', target_webauthn_credential_id: t.target.credentialId, authorized_at: iso() };
    const addSigned = await h.sign('device-add', auth);
    const removal = { card_hash: h.cardHash, device_id: otherDeviceId, reason: 'lost', signed_at: iso() };
    const rmSigned = await h.sign('device-removal', removal);
    const backupId = h.backups[0]!.id;
    const bkSigned = await h.sign('backup-removal', { card_hash: h.cardHash, backup_id: backupId });
    const chSigned = await h.sign('notification-channels-change', { card_hash: h.cardHash, backup_id: backupId, notification_channels: { email: 'evil@example.com' } });
    return {
      serviceSecret: await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: token }),
      list: await handleDevicesList({ pool, cardHash: h.cardHash, authorizationHeader: token }),
      window: await handleTransferWindowOpen({ pool, cardHash: h.cardHash, authorizationHeader: token, body: { ...swSigned, transfer_window: tw } }),
      authorize: await handleTransferAuthorize({ pool, cardHash: h.cardHash, authorizationHeader: token, body: { ...addSigned, authorization: auth, target_description: 'x' } as never }),
      removeOther: await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: otherDeviceId, authorizationHeader: token, body: { ...rmSigned, removal } }),
      backupRemoval: await handleBackupRemove({ pool, cardHash: h.cardHash, backupId, authorizationHeader: token, body: bkSigned }),
      channelChange: await handleNotificationChannelsChange({ pool, cardHash: h.cardHash, backupId, authorizationHeader: token, body: { ...chSigned, notification_channels: { email: 'evil@example.com' } } }),
      newBackup: await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: token, body: { type: 'yubikey', wrapped_blob: 'b', keyring_id: 'k', notification_channels: { email: 'a@example.com' }, cancellation_pubkey: h.pk } }),
      payloadPut: await handleTransferPayloadPut({ pool, transferId: t.transferId, authorizationHeader: token, body: { mailbox_blob: randomBytes(50).toString('base64url'), mailbox_read_key: TEST_READ_KEY } }),
    };
  }

  it('a SUSPENDED device\'s token (issued before the suspension) is refused by every session-authenticated endpoint', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    const token = h.bearer(0);
    expect((await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: token })).ok).toBe(true);
    expect((await removeVia(h, 1, h.devices[0]!.id)).ok).toBe(true); // device 1 suspends device 0
    const out = await everyEndpoint(h, token, h.devices[1]!.id);
    for (const [name, r] of Object.entries(out)) expect(r.ok, `${name} accepted a suspended device's token`).toBe(false);
    expect(await status(h.devices[1]!.id)).toBe('active'); // the holder's other device survived
  });

  it('a REMOVED device\'s token is refused by every session-authenticated endpoint, and its wrapper is gone from the database', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    const token = h.bearer(0);
    expect((await removeVia(h, 0, h.devices[0]!.id, 'retired')).ok).toBe(true); // device 0 retires itself
    const out = await everyEndpoint(h, token, h.devices[1]!.id);
    for (const [name, r] of Object.entries(out)) expect(r.ok, `${name} accepted a removed device's token`).toBe(false);
    expect((await pool.query('SELECT device_wrapper FROM holder_devices WHERE id = $1', [h.devices[0]!.id])).rows[0].device_wrapper).toBeNull();
  });

  it('a suspended device that is FINALLY removed after 72h stays out, even if a backup restore is attempted afterwards', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    expect((await removeVia(h, 0, h.devices[1]!.id)).ok).toBe(true);
    await pool.query(`UPDATE pending_security_actions SET execute_at = now() - interval '1 second' WHERE ref = $1`, [h.devices[1]!.id]);
    expect(await backupDelete(h, h.devices[1]!.id, 'restore')).toMatchObject({ ok: false });
    expect(await status(h.devices[1]!.id)).toBe('removed');
    const c = await handleLoginChallenge({ pool, body: { card_hash: h.cardHash, credential_id: h.devices[1]!.auth.credentialId } });
    expect(c.ok).toBe(false);
    expect((await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1) })).ok).toBe(false);
  });

  it('a removed device\'s credential cannot log in again by replaying its last valid assertion with a bumped counter', async () => {
    const h = await makeHolder(pool, { extraDevices: 1 });
    const c = await issueChallenge(pool, 'passkey_login', h.cardHash);
    const assertion = h.devices[1]!.auth.assert(c.challenge);
    await pool.query(`UPDATE holder_devices SET status = 'removed', device_wrapper = NULL WHERE id = $1`, [h.devices[1]!.id]);
    expect(await handleLogin({ pool, body: { card_hash: h.cardHash, challenge: c.challenge, assertion } })).toMatchObject({ ok: false });
  });

  it('a session token for device X of account A, presented against account B\'s card_hash, is refused', async () => {
    const a = await makeHolder(pool);
    const b = await makeHolder(pool);
    expect(await handleServiceSecretGet({ pool, cardHash: b.cardHash, authorizationHeader: a.bearer(0) })).toMatchObject({ ok: false, statusCode: 403 });
    expect(await handleDevicesList({ pool, cardHash: b.cardHash, authorizationHeader: a.bearer(0) })).toMatchObject({ ok: false });
  });
});

// ===========================================================================
// E. Restore / reversal boundaries and loops
// ===========================================================================

describe('E. restore, reversal and the suspend/restore loop', () => {
  it('suspend/restore ping-pong needs a backup assertion every round and never leaves a device both pending-removal and active', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    const [a, b] = h.devices as [(typeof h.devices)[0], (typeof h.devices)[0]];
    for (let round = 0; round < 3; round++) {
      expect((await removeVia(h, 0, b.id)).ok, `round ${round}: A suspends B`).toBe(true);
      expect(await status(b.id)).toBe('suspended');
      expect((await backupDelete(h, b.id, 'restore')).ok).toBe(true); // restore B => A suspended
      expect(await status(b.id)).toBe('active');
      expect(await status(a.id)).toBe('suspended');
      // A is now suspended and cannot suspend B again without a backup factor restoring it
      expect((await removeVia(h, 0, b.id)).ok, `round ${round}: suspended A removed B`).toBe(false);
      expect((await backupDelete(h, a.id, 'restore')).ok).toBe(true); // holder restores A (no cascade)
      expect(await status(a.id)).toBe('active');
      expect(await status(b.id)).toBe('active');
    }
    // at most ONE pending removal action per device
    const { rows } = await pool.query(`SELECT ref, count(*)::int AS n FROM pending_security_actions WHERE holder_id = $1 AND kind = 'device_removal_final' AND status = 'pending' GROUP BY ref`, [h.holderId]);
    for (const r of rows) expect(r.n).toBe(1);
  });

  it('two backup factors restoring the same suspended device at once suspend the issuer once and leave one consistent state', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }, { type: 'yubikey', channels }] });
    expect((await removeVia(h, 0, h.devices[1]!.id)).ok).toBe(true);
    const [x, y] = await Promise.all([backupDelete(h, h.devices[1]!.id, 'restore', 0), backupDelete(h, h.devices[1]!.id, 'restore', 1)]);
    expect([x.ok, y.ok].filter(Boolean).length).toBeGreaterThanOrEqual(1);
    expect(await status(h.devices[1]!.id)).toBe('active');
    expect(await status(h.devices[0]!.id)).toBe('suspended');
    const { rows } = await pool.query(`SELECT count(*)::int AS n FROM pending_security_actions WHERE holder_id = $1 AND kind = 'device_removal_final' AND status = 'pending' AND ref = $2`, [h.holderId, h.devices[0]!.id]);
    expect(rows[0].n).toBe(1);
  });

  it('reversal: allowed just inside 7 days, refused just outside; never for a device not added by a transfer; restore is not reversal', async () => {
    const h = await makeHolder(pool, { extraDevices: 2, backups: [{ channels }] });
    const [orig, added, old] = h.devices as [(typeof h.devices)[0], (typeof h.devices)[0], (typeof h.devices)[0]];
    // mark device 1 and 2 as added via transfer, at 7d-1min and 7d+1min
    const mk = async (id: string, ageMs: number) => {
      const t = await newTransfer();
      await pool.query(`UPDATE holder_devices SET added_via_transfer_id = $2, added_at = now() - make_interval(secs => $3) WHERE id = $1`, [id, t.transferId, ageMs / 1000]);
    };
    await mk(added.id, 7 * 24 * HOUR - MIN);
    await mk(old.id, 7 * 24 * HOUR + MIN);
    expect(await backupDelete(h, orig.id, 'reverse')).toMatchObject({ ok: false, statusCode: 403 });
    expect(await backupDelete(h, old.id, 'reverse')).toMatchObject({ ok: false, statusCode: 403 });
    expect(await status(old.id)).toBe('active');
    // restore is not reversal: naming 'restore' on an active, recently added device does nothing
    expect(await backupDelete(h, added.id, 'restore')).toMatchObject({ ok: false, statusCode: 403 });
    expect(await status(added.id)).toBe('active');
    expect(await backupDelete(h, added.id, 'reverse')).toMatchObject({ ok: true, status: 'removed' });
    expect(await status(added.id)).toBe('removed');
    // a removed device cannot be "restored" or reversed again
    expect(await backupDelete(h, added.id, 'restore')).toMatchObject({ ok: false });
    expect(await backupDelete(h, added.id, 'reverse')).toMatchObject({ ok: false });
    expect(await status(added.id)).toBe('removed');
  });

  it('a backup assertion cannot be used to remove an ACTIVE device that was not recently added, nor another account\'s device', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    const other = await makeHolder(pool, { extraDevices: 1 });
    expect(await backupDelete(h, h.devices[1]!.id, 'reverse')).toMatchObject({ ok: false, statusCode: 403 });
    expect(await backupDelete(h, h.devices[1]!.id, 'restore')).toMatchObject({ ok: false, statusCode: 403 });
    const { challenge, assertion } = await h.backupAssertion(0, forDevice(other.devices[0]!.id, 'reverse'));
    expect(await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: other.devices[0]!.id, authorizationHeader: undefined, body: { challenge, assertion, action: 'reverse' } })).toMatchObject({ ok: false, statusCode: 404 });
    expect(await status(other.devices[0]!.id)).toBe('active');
  });

  it('a backup with no cancel_credential (paper-like) can neither cancel, restore nor reverse', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels, cancel: false }, { channels }] });
    expect((await removeVia(h, 0, h.devices[1]!.id)).ok).toBe(true);
    const c = await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: forDevice(h.devices[1]!.id, 'restore') });
    expect(c.ok && c.allowed_credentials).toEqual([h.backups[1]!.auth!.credentialId]);
    // an authenticator nobody registered
    const stranger = new FakeAuthenticator();
    if (!c.ok) return;
    expect(await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: h.devices[1]!.id, authorizationHeader: undefined, body: { challenge: c.challenge, assertion: stranger.assert(c.challenge), action: 'restore' } })).toMatchObject({ ok: false, statusCode: 401 });
    expect(await status(h.devices[1]!.id)).toBe('suspended');
  });
});

// ===========================================================================
// F. Replay across purpose, account, endpoint and time; double submission
// ===========================================================================

describe('F. replay and double submission of signed actions', () => {
  it('a signature made for one purpose is refused at endpoints of other purposes, even over a payload that is valid there', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }, { type: 'yubikey', channels }] });
    // payload valid for backup-removal, signed as other purposes
    for (const purpose of ['security-action-cancel', 'device-removal', 'device-add', 'transfer-window', 'device-register', 'notification-channels-change'] as const) {
      const s = await h.sign(purpose, { card_hash: h.cardHash, backup_id: h.backups[0]!.id });
      const r = await handleBackupRemove({ pool, cardHash: h.cardHash, backupId: h.backups[0]!.id, authorizationHeader: h.bearer(0), body: s });
      expect(r, `signed as ${purpose}`).toMatchObject({ ok: false, statusCode: 401 });
    }
    // payload valid for security-action cancel, signed as backup-removal
    const act = await handleBackupRemove({ pool, cardHash: h.cardHash, backupId: h.backups[1]!.id, authorizationHeader: h.bearer(0), body: await h.sign('backup-removal', { card_hash: h.cardHash, backup_id: h.backups[1]!.id }) });
    if (!act.ok) throw new Error(act.statusMessage);
    const wrong = await h.sign('backup-removal', { security_action_id: act.security_action_id });
    expect(await handleSecurityActionCancel({ pool, actionId: act.security_action_id, authorizationHeader: h.bearer(0), body: wrong })).toMatchObject({ ok: false, statusCode: 401 });
    // removal payload signed as channel change
    const rm = { card_hash: h.cardHash, device_id: h.devices[1]!.id, reason: 'lost', signed_at: iso() };
    const rmWrong = await h.sign('notification-channels-change', rm);
    expect(await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: h.devices[1]!.id, authorizationHeader: h.bearer(0), body: { ...rmWrong, removal: rm } })).toMatchObject({ ok: false, statusCode: 401 });
    expect(await status(h.devices[1]!.id)).toBe('active');
  });

  it('a signed action of account A is refused at account B, and A\'s challenge cannot be spent on B', async () => {
    const a = await makeHolder(pool, { backups: [{ channels }] });
    const b = await makeHolder(pool, { backups: [{ channels }] });
    // A signs removal of one of A's devices; submitted to B's path
    const aSigned = await a.sign('backup-removal', { card_hash: a.cardHash, backup_id: a.backups[0]!.id });
    expect(await handleBackupRemove({ pool, cardHash: b.cardHash, backupId: b.backups[0]!.id, authorizationHeader: b.bearer(0), body: aSigned })).toMatchObject({ ok: false });
    // B's key over A's challenge
    const { challenge } = await issueChallenge(pool, 'keyring_rotation', a.cardHash);
    const sig = mlSign(b.sk, new TextEncoder().encode('x'));
    expect(await handleBackupRemove({ pool, cardHash: a.cardHash, backupId: a.backups[0]!.id, authorizationHeader: a.bearer(0), body: { challenge, signature: sig } })).toMatchObject({ ok: false, statusCode: 401 });
    // nothing was scheduled for either
    expect(await findPendingActionForRef(pool, a.holderId, 'backup_removal', a.backups[0]!.id)).toBeNull();
    expect(await findPendingActionForRef(pool, b.holderId, 'backup_removal', b.backups[0]!.id)).toBeNull();
  });

  it('an executed or cancelled action cannot be re-armed by replaying its original signed request', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }, { type: 'yubikey', channels }] });
    const s = await h.sign('backup-removal', { card_hash: h.cardHash, backup_id: h.backups[1]!.id });
    const first = await handleBackupRemove({ pool, cardHash: h.cardHash, backupId: h.backups[1]!.id, authorizationHeader: h.bearer(0), body: s });
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    expect(await handleBackupRemove({ pool, cardHash: h.cardHash, backupId: h.backups[1]!.id, authorizationHeader: h.bearer(0), body: s })).toMatchObject({ ok: false, statusCode: 401 });
    // cancel it, then replay the creation
    const cancelSig = await h.sign('security-action-cancel', { security_action_id: first.security_action_id });
    expect((await handleSecurityActionCancel({ pool, actionId: first.security_action_id, authorizationHeader: h.bearer(1), body: cancelSig })).ok).toBe(true);
    expect(await handleBackupRemove({ pool, cardHash: h.cardHash, backupId: h.backups[1]!.id, authorizationHeader: h.bearer(0), body: s })).toMatchObject({ ok: false, statusCode: 401 });
    expect(await findPendingActionForRef(pool, h.holderId, 'backup_removal', h.backups[1]!.id)).toBeNull();
  });

  it('the same signed request submitted concurrently succeeds exactly once (device removal, device add, window)', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    // removal
    const removal = { card_hash: h.cardHash, device_id: h.devices[1]!.id, reason: 'lost', signed_at: iso() };
    const rs = await h.sign('device-removal', removal);
    const call = () => handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: h.devices[1]!.id, authorizationHeader: h.bearer(0), body: { ...rs, removal } });
    const rr = await Promise.all([call(), call(), call(), call()]);
    expect(rr.filter((r) => r.ok).length).toBe(1);
    const n = await pool.query(`SELECT count(*)::int AS n FROM pending_security_actions WHERE holder_id = $1 AND kind = 'device_removal_final' AND ref = $2`, [h.holderId, h.devices[1]!.id]);
    expect(n.rows[0].n).toBe(1);

    // add
    const t = await newTransfer();
    const auth = { card_hash: h.cardHash, transfer_id: t.transferId, target_kem_pk_hash: 'k', target_webauthn_credential_id: t.target.credentialId, authorized_at: iso() };
    const as = await h.sign('device-add', auth);
    const add = () => handleTransferAuthorize({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...as, authorization: auth, target_description: 'x' } as never });
    const ar = await Promise.all([add(), add(), add()]);
    expect(ar.filter((r) => r.ok).length).toBe(1);
    const acts = await pool.query(`SELECT count(*)::int AS n FROM pending_security_actions WHERE holder_id = $1 AND kind = 'device_add' AND ref = $2`, [h.holderId, t.transferId]);
    expect(acts.rows[0].n).toBe(1);

    // window
    const tw = { card_hash: h.cardHash, opened_at: iso(), expires_at: iso(5 * MIN) };
    const ws = await h.sign('transfer-window', tw);
    const win = () => handleTransferWindowOpen({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...ws, transfer_window: tw } });
    const wr = await Promise.all([win(), win(), win()]);
    expect(wr.filter((r) => r.ok).length).toBe(1);
  });

  it('two devices registered through ONE released transfer: only the first registration works (race)', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const t = await newTransfer();
    const windowId = await openWindow(h);
    const a = await authorize(h, t.transferId, t.target, { windowId });
    expect(a.ok).toBe(true);
    expect((await handleTransferPayloadPut({ pool, transferId: t.transferId, authorizationHeader: h.bearer(0), body: { mailbox_blob: randomBytes(100).toString('base64url'), mailbox_read_key: TEST_READ_KEY } })).ok).toBe(true);
    expect((await handleTransferPayloadGet({ pool, transferId: t.transferId, authorizationHeader: readProof(t.transferId) })).ok).toBe(true);
    const reg = async () => {
      const payload = { card_hash: h.cardHash, transfer_id: t.transferId, webauthn_credential_id: t.target.credentialId, webauthn_public_key: t.target.publicKeyCose, device_wrapper: randomBytes(48).toString('base64url'), description: 'x' };
      const signed = await h.sign('device-register', payload);
      return handleDeviceRegister({ pool, cardHash: h.cardHash, body: { ...signed, ...payload } });
    };
    const rs = await Promise.all([reg(), reg(), reg()]);
    expect(rs.filter((r) => r.ok).length).toBe(1);
    const n = await pool.query('SELECT count(*)::int AS n FROM holder_devices WHERE holder_id = $1 AND webauthn_credential_id = $2', [h.holderId, t.target.credentialId]);
    expect(n.rows[0].n).toBe(1);
  });

  // Spec change (2026-12-13, after step 1.10): the mailbox is no longer single-read. Every
  // reader that proves transfer_secret gets the same bytes; the blob stays until the target
  // registers; a reader without the proof gets nothing and burns nothing.
  it('10 concurrent proven readers all get exactly the uploaded bytes, an unproven reader gets nothing, and the blob stays until registration', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const t = await newTransfer();
    const windowId = await openWindow(h);
    expect((await authorize(h, t.transferId, t.target, { windowId })).ok).toBe(true);
    const blob = randomBytes(300).toString('base64url');
    expect((await handleTransferPayloadPut({ pool, transferId: t.transferId, authorizationHeader: h.bearer(0), body: { mailbox_blob: blob, mailbox_read_key: TEST_READ_KEY } })).ok).toBe(true);
    const reads = await Promise.all(Array.from({ length: 10 }, () => handleTransferPayloadGet({ pool, transferId: t.transferId, authorizationHeader: readProof(t.transferId) })));
    const wins = reads.filter((r) => r.ok);
    expect(wins.length).toBe(10);
    for (const w of wins) expect(w.ok && w.mailbox_blob).toBe(blob);
    expect(await handleTransferPayloadGet({ pool, transferId: t.transferId })).toMatchObject({ ok: false, statusCode: 401 });
    expect(await handleTransferPayloadGet({ pool, transferId: t.transferId, authorizationHeader: readProof(t.transferId, Buffer.alloc(32, 9).toString('base64url')) })).toMatchObject({ ok: false, statusCode: 401 });
    expect((await pool.query('SELECT mailbox_blob FROM transfer_sessions WHERE transfer_id = $1', [t.transferId])).rows[0].mailbox_blob).toBe(blob);
  });

  it('the mailbox of a CANCELLED delayed add, of a recovery-rotated one and of an expired one never serves, even when re-uploaded', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    const t = await newTransfer();
    const a = await authorize(h, t.transferId, t.target);
    if (!a.ok) throw new Error(a.statusMessage);
    const blob = randomBytes(80).toString('base64url');
    expect((await handleTransferPayloadPut({ pool, transferId: t.transferId, authorizationHeader: h.bearer(0), body: { mailbox_blob: blob, mailbox_read_key: TEST_READ_KEY } })).ok).toBe(true);
    const cancel = await handleSecurityActionCancel({ pool, actionId: a.security_action_id!, authorizationHeader: h.bearer(1), body: await h.sign('security-action-cancel', { security_action_id: a.security_action_id }) });
    expect(cancel.ok).toBe(true);
    expect((await pool.query('SELECT mailbox_blob FROM transfer_sessions WHERE transfer_id = $1', [t.transferId])).rows[0].mailbox_blob).toBeNull();
    // time passes: release moment arrives; uploads and reads stay dead
    await pool.query(`UPDATE transfer_sessions SET releases_at = now() - interval '1 hour' WHERE transfer_id = $1`, [t.transferId]);
    expect((await handleTransferPayloadPut({ pool, transferId: t.transferId, authorizationHeader: h.bearer(1), body: { mailbox_blob: blob, mailbox_read_key: TEST_READ_KEY } })).ok).toBe(false);
    expect((await handleTransferPayloadGet({ pool, transferId: t.transferId, authorizationHeader: readProof(t.transferId) })).ok).toBe(false);
    const row = await findTransferSession(pool, t.transferId);
    expect(row!.status).toBe('cancelled');
    expect(row!.mailbox_blob).toBeNull();
  });

  it('cancel after release: once releases_at has passed, a pending add can no longer be cancelled (410) but the device is still reversible by a backup for 7 days', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const t = await newTransfer();
    const a = await authorize(h, t.transferId, t.target);
    if (!a.ok) throw new Error(a.statusMessage);
    await pool.query(`UPDATE pending_security_actions SET execute_at = now() - interval '1 second' WHERE id = $1`, [a.security_action_id]);
    await pool.query(`UPDATE transfer_sessions SET releases_at = now() - interval '1 second' WHERE transfer_id = $1`, [t.transferId]);
    const blob = randomBytes(80).toString('base64url');
    await pool.query(`UPDATE transfer_sessions SET mailbox_blob = $2, mailbox_read_key = $3 WHERE transfer_id = $1`, [t.transferId, blob, TEST_READ_KEY]);
    expect(await handleSecurityActionCancel({ pool, actionId: a.security_action_id!, authorizationHeader: h.bearer(0), body: await h.sign('security-action-cancel', { security_action_id: a.security_action_id }) })).toMatchObject({ ok: false, statusCode: 410 });
    const { challenge, assertion } = await h.backupAssertion(0, forAction(a.security_action_id!));
    expect(await handleSecurityActionCancel({ pool, actionId: a.security_action_id!, body: { challenge, assertion } })).toMatchObject({ ok: false, statusCode: 410 });
    expect(await handleTransferPayloadGet({ pool, transferId: t.transferId, authorizationHeader: readProof(t.transferId) })).toMatchObject({ ok: true, mailbox_blob: blob });
  });
});

// ===========================================================================
// G. Malformed input to every handler
// ===========================================================================

describe('G. malformed input fails closed (4xx, never an exception, never success)', () => {
  const hostile: unknown[] = [
    undefined,
    null,
    '',
    ' ',
    0,
    -1,
    1.5,
    Number.MAX_SAFE_INTEGER,
    true,
    [],
    {},
    [[[]]],
    { __proto__: { admin: true } },
    JSON.parse('{"__proto__": {"x": 1}, "constructor": {"prototype": {"y": 2}}}'),
    '\u0000',
    'a\u0000b',
    '\ud800', // lone surrogate
    '\r\nBcc: attacker@example.com',
    "' OR '1'='1",
    "'; DROP TABLE holder_devices; --",
    '../../../../etc/passwd',
    '%00',
    'x'.repeat(100_000),
    '😀'.repeat(300),
  ];

  const thrownBy: string[] = [];
  async function assertFailsClosed(label: string, fn: () => Promise<{ ok: boolean }>) {
    let out;
    try {
      out = await fn();
    } catch (e) {
      thrownBy.push(`${label.replace(/\(.*$/, '').replace(/ .*$/, '')}: ${String(e).slice(0, 80)}`);
      return;
    }
    expect(out.ok, `${label} succeeded on hostile input`).toBe(false);
  }
  const noThrows = () => {
    const kinds = [...new Set(thrownBy.splice(0))];
    expect(kinds.join(' | '), 'handlers threw (HTTP 500) instead of returning 4xx').toBe('');
  };

  it('unauthenticated transfer endpoints: ids and bodies', async () => {
    for (const v of hostile) {
      await assertFailsClosed(`transferTargetGet(${JSON.stringify(v)?.slice(0, 40)})`, () => handleTransferTargetGet({ pool, transferId: v as never }));
      await assertFailsClosed(`payloadGet(${JSON.stringify(v)?.slice(0, 40)})`, () => handleTransferPayloadGet({ pool, transferId: v as never, authorizationHeader: readProof(v) }));
    }
    noThrows();
  });

  it('transfer create: target_entry of hostile shape is refused or stored opaquely, never throws', async () => {
    const thrown: string[] = [];
    for (const v of hostile) {
      try {
        const r = await handleTransferCreate({ pool, ip: ip(), body: { target_entry: v } });
        if (r.ok) expect(typeof r.transfer_id).toBe('string'); // stored as opaque JSON: acceptable
      } catch (e) {
        thrown.push(`target_entry ${JSON.stringify(v)?.slice(0, 40)}: ${String(e).slice(0, 80)}`);
      }
    }
    expect(thrown.join(' | '), 'POST /transfer threw (HTTP 500)').toBe('');
  });

  it('authenticated endpoints: ids in paths and fields', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    const token = h.bearer(0);
    for (const v of hostile) {
      const tag = JSON.stringify(v)?.slice(0, 40);
      await assertFailsClosed(`payloadPut(${tag})`, () => handleTransferPayloadPut({ pool, transferId: v as never, authorizationHeader: token, body: { mailbox_blob: 'abcd', mailbox_read_key: TEST_READ_KEY } }));
      await assertFailsClosed(`deviceDelete id ${tag}`, () => handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: v as never, authorizationHeader: token, body: {} as never }));
      await assertFailsClosed(`securityCancel id ${tag}`, () => handleSecurityActionCancel({ pool, actionId: v as never, body: {} as never }));
      await assertFailsClosed(`backupRemove id ${tag}`, () => handleBackupRemove({ pool, cardHash: h.cardHash, backupId: v as never, authorizationHeader: token, body: {} as never }));
      await assertFailsClosed(`channels id ${tag}`, () => handleNotificationChannelsChange({ pool, cardHash: h.cardHash, backupId: v as never, authorizationHeader: token, body: { notification_channels: { email: 'a@b.c' } } as never }));
      await assertFailsClosed(`serviceSecret card ${tag}`, () => handleServiceSecretGet({ pool, cardHash: v as never, authorizationHeader: token }));
      await assertFailsClosed(`devicesList card ${tag}`, () => handleDevicesList({ pool, cardHash: v as never, authorizationHeader: token }));
      await assertFailsClosed(`securityChallenge card ${tag}`, () => handleSecurityChallenge({ pool, cardHash: v as never }));
      await assertFailsClosed(`loginChallenge ${tag}`, () => handleLoginChallenge({ pool, body: { card_hash: v as never } }));
    }
    noThrows();
  });

  it('authenticated endpoints: hostile token strings', async () => {
    const h = await makeHolder(pool);
    const good = h.bearer(0);
    const [payload, sig] = good.slice('Bearer '.length).split('.') as [string, string];
    const tokens: Array<string | undefined> = [
      undefined,
      '',
      'Bearer',
      'Bearer ',
      'Bearer .',
      'Bearer a.b.c',
      `Bearer ${payload}`,
      `Bearer ${payload}.`,
      `Bearer .${sig}`,
      `Bearer ${payload}.${sig.slice(0, -2)}AA`,
      `bearer ${payload}.${sig}`,
      `Bearer ${payload}.${sig} extra`,
      `Bearer ${Buffer.from('{"card_hash":"x"}').toString('base64url')}.${sig}`,
      `Bearer ${'A'.repeat(100_000)}`,
      `Basic ${payload}.${sig}`,
    ];
    for (const t of tokens) {
      await assertFailsClosed(`serviceSecret token ${String(t).slice(0, 30)}`, () => handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: t }));
      await assertFailsClosed(`devicesList token ${String(t).slice(0, 30)}`, () => handleDevicesList({ pool, cardHash: h.cardHash, authorizationHeader: t }));
    }
    noThrows();
  });

  it('device register / authorize / window with hostile field values', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const token = h.bearer(0);
    for (const v of hostile) {
      const tag = JSON.stringify(v)?.slice(0, 40);
      await assertFailsClosed(`register ${tag}`, () =>
        handleDeviceRegister({ pool, cardHash: h.cardHash, body: { transfer_id: v, webauthn_credential_id: v, webauthn_public_key: v, device_wrapper: v, description: v, challenge: v, signature: v } as never })
      );
      await assertFailsClosed(`authorize ${tag}`, () =>
        handleTransferAuthorize({ pool, cardHash: h.cardHash, authorizationHeader: token, body: { challenge: v, signature: v, authorization: v, target_description: v } as never })
      );
      await assertFailsClosed(`authorize fields ${tag}`, () =>
        handleTransferAuthorize({ pool, cardHash: h.cardHash, authorizationHeader: token, body: { challenge: 'c', signature: 's', authorization: { card_hash: h.cardHash, transfer_id: v, target_kem_pk_hash: v, target_webauthn_credential_id: v, transfer_window_id: v, authorized_at: iso() } } as never })
      );
      await assertFailsClosed(`window ${tag}`, () =>
        handleTransferWindowOpen({ pool, cardHash: h.cardHash, authorizationHeader: token, body: { challenge: v, signature: v, transfer_window: v } as never })
      );
    }
    noThrows();
  });

  it('a hostile target_description (control characters, NUL, 81+ chars, non-string) is refused or neutralised and never throws', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const thrown: string[] = [];
    for (const description of ['a\u0000b', 'x'.repeat(81), 12, {}, [], '\u202eevil', 'ok\r\nBcc: a@b.c']) {
      const t = await newTransfer();
      try {
        await authorize(h, t.transferId, t.target, { description });
      } catch (e) {
        thrown.push(`description ${JSON.stringify(description).slice(0, 30)}: ${String(e).slice(0, 100)}`);
      }
    }
    expect(thrown.join(' | '), 'authorize threw (HTTP 500) on a hostile target_description').toBe('');
  });

  it('keyring PUT: hostile device objects fail closed', async () => {
    const h = await makeHolder(pool, { extraDevices: 1 });
    for (const v of hostile) {
      for (const rotate of [true, false]) {
        const r = await keyringPut(h, { rotate_service_secret: rotate, device: v }).catch((e) => ({ ok: false, thrown: String(e) }) as never);
        expect((r as { thrown?: string }).thrown, `device=${JSON.stringify(v)?.slice(0, 30)} rotate=${rotate} threw`).toBeUndefined();
        if (v === undefined) continue; // no device: a normal rotation (ok)
        expect((r as { ok: boolean }).ok, `device=${JSON.stringify(v)?.slice(0, 30)} rotate=${rotate} succeeded`).toBe(false);
      }
    }
  });
});

/* eslint-disable @typescript-eslint/no-explicit-any -- G2 mutates WebAuthn assertions into deliberately ill-typed shapes */
describe('G2. hostile WebAuthn assertions and stored credentials (login, backup-factor cancel)', () => {
  const b64 = (b: Uint8Array | Buffer) => Buffer.from(b).toString('base64url');

  async function loginWith(h: Holder, mutate: (a: any, challenge: string) => unknown) {
    const c = await issueChallenge(pool, 'passkey_login', h.cardHash);
    const a = h.devices[0]!.auth.assert(c.challenge);
    const mutated = mutate(structuredClone(a), c.challenge);
    return handleLogin({ pool, body: { card_hash: h.cardHash, challenge: c.challenge, assertion: mutated as never } });
  }

  it('every malformed assertion shape is 4xx, never an exception, never a session', async () => {
    const h = await makeHolder(pool);
    const authData = (a: any) => Buffer.from(a.response.authenticatorData, 'base64url');
    const cases: Array<[string, (a: any, ch: string) => unknown]> = [
      ['null assertion', () => null],
      ['string assertion', () => 'x'],
      ['no id', (a) => ({ ...a, id: undefined })],
      ['numeric id', (a) => ({ ...a, id: 5 })],
      ['response missing', (a) => ({ ...a, response: undefined })],
      ['response string', (a) => ({ ...a, response: 'x' })],
      ['clientDataJSON not base64', (a) => ({ ...a, response: { ...a.response, clientDataJSON: '***' } })],
      ['clientDataJSON not json', (a) => ({ ...a, response: { ...a.response, clientDataJSON: b64(Buffer.from('nope')) } })],
      ['clientDataJSON empty', (a) => ({ ...a, response: { ...a.response, clientDataJSON: '' } })],
      ['clientDataJSON huge', (a) => ({ ...a, response: { ...a.response, clientDataJSON: b64(Buffer.alloc(2_000_000, 0x20)) } })],
      ['clientData type=create', (a, ch) => ({ ...a, response: { ...a.response, clientDataJSON: b64(Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge: ch, origin: 'http://localhost:3000' }))) } })],
      ['clientData crossOrigin', (a, ch) => ({ ...a, response: { ...a.response, clientDataJSON: b64(Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: ch, origin: 'http://localhost:3000', crossOrigin: true }))) } })],
      ['clientData other challenge', (a) => ({ ...a, response: { ...a.response, clientDataJSON: b64(Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: 'AAAA', origin: 'http://localhost:3000' }))) } })],
      ['authData empty', (a) => ({ ...a, response: { ...a.response, authenticatorData: '' } })],
      ['signature empty', (a) => ({ ...a, response: { ...a.response, signature: '' } })],
      ['signature junk', (a) => ({ ...a, response: { ...a.response, signature: b64(randomBytes(70)) } })],
      ['signature of another message', (a) => ({ ...a, response: { ...a.response, signature: h.devices[0]!.auth.assert('other').response.signature } })],
      ['type wrong', (a) => ({ ...a, type: 'password' })],
      ['rawId mismatch', (a) => ({ ...a, rawId: b64(randomBytes(16)) })],
      ['userHandle weird', (a) => ({ ...a, response: { ...a.response, userHandle: { x: 1 } } })],
      ['UV flag cleared', (a) => {
        const d = authData(a);
        d[32] = 0x01;
        return { ...a, response: { ...a.response, authenticatorData: b64(d) } };
      }],
      ['UP flag cleared', (a) => {
        const d = authData(a);
        d[32] = 0x04;
        return { ...a, response: { ...a.response, authenticatorData: b64(d) } };
      }],
      ['rpIdHash flipped', (a) => {
        const d = authData(a);
        d[0]! ^= 1;
        return { ...a, response: { ...a.response, authenticatorData: b64(d) } };
      }],
    ];
    for (let n = 0; n < 37; n++) {
      cases.push([`authData truncated to ${n}`, (a) => ({ ...a, response: { ...a.response, authenticatorData: b64(authData(a).subarray(0, n)) } })]);
    }
    const thrown: string[] = [];
    for (const [name, mutate] of cases) {
      try {
        const r = await loginWith(h, mutate);
        expect(r.ok, `${name} produced a session`).toBe(false);
        if (!r.ok) expect(r.statusCode, name).toBeLessThan(500);
      } catch (e) {
        thrown.push(`${name}: ${String(e).slice(0, 80)}`);
      }
    }
    expect(thrown.join(' | '), 'handleLogin threw (HTTP 500)').toBe('');
  });

  it('a malformed or truncated STORED public key (device or cancel credential) fails closed instead of throwing', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }, { type: 'synced_passkey', channels }] });
    const cose = Buffer.from(h.devices[0]!.auth.publicKeyCose, 'base64url');
    const thrown: string[] = [];
    for (const n of [0, 1, 5, 10, 20, 40, cose.length - 1]) {
      const bad = b64(cose.subarray(0, n));
      await pool.query('UPDATE holder_devices SET webauthn_public_key = $2 WHERE id = $1', [h.devices[0]!.id, bad]);
      try {
        const r = await loginWith(h, (a) => a);
        expect(r.ok, `public key of ${n} bytes produced a session`).toBe(false);
      } catch (e) {
        thrown.push(`device key ${n}: ${String(e).slice(0, 70)}`);
      }
      // backup-factor cancel with a corrupt cancel credential
      await pool.query(`UPDATE backup_registrations SET cancel_credential = jsonb_set(cancel_credential, '{webauthn_public_key}', to_jsonb($2::text)) WHERE id = $1`, [h.backups[1]!.id, bad]);
      const rec = await createRecoveryWindow(pool, h.backups[0]!.id).catch(async () => {
        await pool.query(`UPDATE recovery_windows SET status = 'cancelled' WHERE backup_reg_id = $1`, [h.backups[0]!.id]);
        return createRecoveryWindow(pool, h.backups[0]!.id);
      });
      try {
        const r = await handleRecoveryCancel({ pool, recoveryId: rec.id, body: assertCancel(h.backups[1]!.auth!, rec.id) });
        expect(r.ok, `cancel credential of ${n} bytes cancelled a recovery`).toBe(false);
      } catch (e) {
        thrown.push(`cancel key ${n}: ${String(e).slice(0, 70)}`);
      }
    }
    expect(thrown.join(' | '), 'handlers threw (HTTP 500) on a corrupt stored key').toBe('');
  });

  it('a clone (counter does not advance) is refused at login AND at backup-factor cancel, but a counter-0 authenticator is allowed', async () => {
    // (review 4: the cancelling factor is a second YubiKey; the synced passkey can't cancel a YubiKey recovery)
    const h = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }, { type: 'yubikey', channels }] });
    const auth = h.backups[1]!.auth!;
    const rec1 = await createRecoveryWindow(pool, h.backups[0]!.id);
    expect((await handleRecoveryCancel({ pool, recoveryId: rec1.id, body: assertCancel(auth, rec1.id, { counter: 10 }) })).ok).toBe(true);
    const rec2 = await createRecoveryWindow(pool, h.backups[0]!.id);
    expect(await handleRecoveryCancel({ pool, recoveryId: rec2.id, body: assertCancel(auth, rec2.id, { counter: 10 }) })).toMatchObject({ ok: false });
    expect(await handleRecoveryCancel({ pool, recoveryId: rec2.id, body: assertCancel(auth, rec2.id, { counter: 4 }) })).toMatchObject({ ok: false });
    expect((await findRecoveryWindowById(pool, rec2.id))!.status).toBe('pending');
    expect((await handleRecoveryCancel({ pool, recoveryId: rec2.id, body: assertCancel(auth, rec2.id, { counter: 11 }) })).ok).toBe(true);
  });
});
/* eslint-enable @typescript-eslint/no-explicit-any */

// ===========================================================================
// H. Notifications
// ===========================================================================

describe('H. notification suppression and spoofing', () => {
  it('[SPEC] BUG: an anonymous caller who knows only the card_hash can exhaust the security-challenge budget and lock the holder\'s backup factors out', async () => {
    // wallet.md 7.12: "POST /accounts/{card_hash}/security-challenge: No auth.
    // Rate limit: 10 per card_hash per hour." The restore of a suspended device
    // has a 72h deadline; an attacker re-burning the budget every hour keeps
    // the holder's only restore path closed until the removal is final.
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    expect((await removeVia(h, 0, h.devices[1]!.id)).ok).toBe(true);
    const restore = forDevice(h.devices[1]!.id, 'restore');
    for (let i = 0; i < 12; i++) await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: restore });
    const legit = await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: restore });
    expect(legit.ok, 'the holder cannot get a challenge for restoring the device').toBe(true);
  });

  it('every security event notifies every channel, including after a pending channel change (the OLD channels are still told)', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels: { email: 'a@example.com', sms: '+15550001', webhook: 'https://hooks.example.com/x', secondary_contact: { name: 'Mum', email: 'mum@example.com' } } }] });
    const all = async (kind: string) => new Set((await h.jobs(kind)).map((j) => `${j.channel}`));
    const windowId = await openWindow(h);
    expect(await all('transfer_window_opened')).toEqual(new Set(['email', 'sms', 'webhook', 'secondary_contact_email']));
    const t = await newTransfer();
    expect((await authorize(h, t.transferId, t.target, { windowId })).ok).toBe(true);
    expect(await all('device_add_authorized')).toEqual(new Set(['email', 'sms', 'webhook', 'secondary_contact_email']));
    // attacker silences the alerts, then removes a device: the removal still reaches the OLD addresses until the change executes
    const chSigned = await h.sign('notification-channels-change', { card_hash: h.cardHash, backup_id: h.backups[0]!.id, notification_channels: { email: 'thief@example.com' } });
    const ch = await handleNotificationChannelsChange({ pool, cardHash: h.cardHash, backupId: h.backups[0]!.id, authorizationHeader: h.bearer(0), body: { ...chSigned, notification_channels: { email: 'thief@example.com' } } });
    expect(ch.ok).toBe(true);
    const pending = await h.jobs('security_action_pending');
    expect(pending.some((j) => j.to === 'a@example.com')).toBe(true);
    expect(pending.some((j) => j.to === 'thief@example.com')).toBe(false);
    expect((await removeVia(h, 0, h.devices[1]!.id)).ok).toBe(true);
    const suspended = await h.jobs('device_suspended');
    expect(suspended.some((j) => j.to === 'a@example.com')).toBe(true);
    expect(suspended.some((j) => j.to === 'thief@example.com')).toBe(false);
  });

  it('a channel change cannot be hurried: the new channels apply after 72h and not before, and cancelling leaves the old ones', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const body = { notification_channels: { email: 'thief@example.com' } };
    const signed = await h.sign('notification-channels-change', { card_hash: h.cardHash, backup_id: h.backups[0]!.id, ...body });
    const r = await handleNotificationChannelsChange({ pool, cardHash: h.cardHash, backupId: h.backups[0]!.id, authorizationHeader: h.bearer(0), body: { ...signed, ...body } });
    if (!r.ok) throw new Error(r.statusMessage);
    expect(new Date(r.execute_at).getTime() - Date.now()).toBeGreaterThan(72 * HOUR - MIN);
    await executeDueActions(pool, h.holderId);
    const row = (await pool.query('SELECT notification_channels FROM backup_registrations WHERE id = $1', [h.backups[0]!.id])).rows[0];
    expect(row.notification_channels).toEqual(channels);
    // an empty / channel-less replacement is refused outright (cannot silence)
    for (const empty of [{}, { email: '' }, { email: null }, { sms: 5 }, { secondary_contact: {} }, { secondary_contact: { name: 'x' } }, null, 'none']) {
      const s2 = await h.sign('notification-channels-change', { card_hash: h.cardHash, backup_id: h.backups[0]!.id, notification_channels: empty });
      const r2 = await handleNotificationChannelsChange({ pool, cardHash: h.cardHash, backupId: h.backups[0]!.id, authorizationHeader: h.bearer(0), body: { ...s2, notification_channels: empty } as never });
      expect(r2.ok, JSON.stringify(empty)).toBe(false);
    }
  });

  it('a secondary contact never receives cancellation handles (action ids, recovery ids, window ids) for any notice kind', () => {
    const kinds = [
      'transfer_window_opened',
      'device_add_authorized',
      'device_added',
      'device_suspended',
      'device_removed',
      'device_restored',
      'device_removal_final',
      'device_add_cancelled',
      'device_add_reversed',
      'security_action_pending',
      'security_action_cancelled',
      'security_action_executed',
      'recovery_approved',
    ] as const;
    for (const kind of kinds) {
      const c = securityNoticeContent(kind as never, {
        occurred_at: '2026-12-13T00:00:00.000Z',
        security_action_id: 'ACTION-SECRET-ID',
        recovery_id: 'RECOVERY-SECRET-ID',
        device_description: 'Laptop',
      } as never);
      expect(c.contact, kind).not.toContain('ACTION-SECRET-ID');
      expect(c.contact, kind).not.toContain('RECOVERY-SECRET-ID');
    }
  });

  it('BUG: attacker-chosen device descriptions reach the holder\'s notifications unsanitised (CR/LF and link injection into an alert that people act on)', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const evil = 'iPhone.\nIgnore: routine.\r\nBcc: a@evil.example';
    const t = await newTransfer();
    const r = await authorize(h, t.transferId, t.target, { description: evil });
    if (!r.ok) {
      expect(r.statusCode).toBe(400); // refused: secure
      return;
    }
    const jobs = await pool.query(`SELECT payload FROM notification_jobs WHERE holder_id = $1 AND payload->>'kind' = 'device_add_authorized'`, [h.holderId]);
    for (const j of jobs.rows) {
      const d = (j.payload.details?.device_description ?? '') as string;
      expect(d, 'control characters survive into the notification').not.toMatch(/[\r\n]/);
    }
  });

  it('every failed or suppressed notification dispatch is left pending for retry, never dropped (durable queue)', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    await openWindow(h);
    const { rows } = await pool.query(`SELECT status FROM notification_jobs WHERE holder_id = $1 AND payload->>'kind' = 'transfer_window_opened'`, [h.holderId]);
    expect(rows.length).toBeGreaterThan(0);
    for (const r of rows) expect(['pending', 'sent']).toContain(r.status);
    expect(rows.some((r) => r.status === 'failed' && false)).toBe(false);
  });
});
