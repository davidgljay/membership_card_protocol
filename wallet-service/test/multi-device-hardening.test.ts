/**
 * Step 1.10 hardening that needs no spec change (fixes for the adversarial
 * findings that are not waiting on the owner):
 *
 *   - one shared input validator: NUL, lone surrogates and non-strings are 4xx, never a 500
 *   - device descriptions are neutralised before they reach a notice, and stored neutralised
 *   - M2: cancelling a pending add and reading its mailbox are strictly ordered
 *   - M3: an elapsed (releasable) recovery window does not block device adds
 *   - M4: a backup-factor security challenge works only for the action it was issued for
 *   - L1: every session route refuses a suspended or removed device's token
 *   - L4: the recovery approval signature carries a purpose label
 */
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { Pool } from 'pg';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import {
  handleTransferWindowOpen,
  handleTransferCreate,
  handleTransferAuthorize,
  handleTransferPayloadPut,
  handleTransferPayloadGet,
  handleTransferTargetGet,
  handleDeviceRegister,
} from '../src/routes/transfer.js';
import { handleDeviceDelete, handleSecurityActionCancel, handleSecurityChallenge } from '../src/routes/devices.js';
import { handleRecoveryApprove, handleRecoveryCancel, recoveryApprovalMessage } from '../src/routes/recovery-actions.js';
import { handleLogin, handleLoginChallenge } from '../src/routes/passkey-login.js';
import { createRecoveryWindow, findRecoveryWindowById, holderHasPendingRecovery } from '../server/db/recovery.js';
import { findDeviceById } from '../server/db/devices.js';
import { findTransferSession, readMailbox } from '../server/db/transfers.js';
import { findSecurityAction } from '../server/db/security-actions.js';
import { issueSessionToken } from '../src/auth/session-token.js';
import { loadConfig } from '../src/config.js';
import { canonicalize } from '../src/canonicalize.js';
import { isSafeString, isStorableJson, sanitizeDescription, cleanDescription, isTransferId } from '../src/routes/outcome.js';
import { DATABASE_URL, FakeAuthenticator, makeHolder, mlSign, iso, forDevice, forAction, TEST_READ_KEY, readProof, type Holder } from './helpers/multi-device.js';

const MIN = 60_000;
const ip = () => `10.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`;
const channels = { email: 'holder@example.com' };

let pool: Pool;
beforeAll(() => {
  pool = new Pool({ connectionString: DATABASE_URL });
});
afterAll(async () => {
  await pool.end();
});

async function newTransfer() {
  const target = new FakeAuthenticator();
  const created = await handleTransferCreate({ pool, ip: ip(), body: { target_entry: { kem_pk: 'x', mac: 'y', cred: target.credentialId } } });
  if (!created.ok) throw new Error(created.statusMessage);
  return { transferId: created.transfer_id, target };
}

async function authorize(h: Holder, transferId: string, target: FakeAuthenticator, over: { windowId?: string; description?: unknown } = {}) {
  const authorization = {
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
    authorizationHeader: h.bearer(0),
    body: { ...signed, authorization, target_description: over.description === undefined ? 'Chrome on Windows' : over.description } as never,
  });
}

async function pendingAdd(h: Holder) {
  const t = await newTransfer();
  const a = await authorize(h, t.transferId, t.target);
  if (!a.ok || !a.security_action_id) throw new Error('expected a delayed add');
  await handleTransferPayloadPut({ pool, transferId: t.transferId, authorizationHeader: h.bearer(0), body: { mailbox_blob: randomBytes(64).toString('base64url'), mailbox_read_key: TEST_READ_KEY } });
  return { ...t, actionId: a.security_action_id };
}

const keyCancelAction = (h: Holder, actionId: string) => h.sign('security-action-cancel', { security_action_id: actionId });

// ===========================================================================

describe('shared input validator', () => {
  it('isSafeString: strings only, bounded, no NUL, no lone surrogate (a valid pair is fine)', () => {
    expect(isSafeString('abc')).toBe(true);
    expect(isSafeString('😀')).toBe(true);
    for (const v of ['', 'a\u0000b', '\ud800', 'x\udc00', 'x'.repeat(513), 1, null, undefined, {}, [], true]) expect(isSafeString(v)).toBe(false);
    expect(isSafeString('x'.repeat(600), 1000)).toBe(true);
  });

  it('isStorableJson: walks values and keys, refuses non-JSON', () => {
    expect(isStorableJson({ a: [1, 'b', { c: null, d: true }] })).toBe(true);
    expect(isStorableJson({ a: ['\u0000'] })).toBe(false);
    expect(isStorableJson({ ['k\u0000']: 1 })).toBe(false);
    expect(isStorableJson('\ud800')).toBe(false);
    expect(isStorableJson(Number.NaN)).toBe(false);
    expect(isStorableJson(() => 1)).toBe(false);
    let deep: unknown = 1;
    for (let i = 0; i < 40; i++) deep = [deep];
    expect(isStorableJson(deep)).toBe(false);
  });

  it('isTransferId accepts what POST /transfer mints and nothing with NUL, spaces or slashes', async () => {
    const t = await newTransfer();
    expect(isTransferId(t.transferId)).toBe(true);
    for (const v of [`${t.transferId}\u0000`, ' x', '../x', '', 5, null]) expect(isTransferId(v)).toBe(false);
  });

  it('every transfer endpoint answers 400 (not a 500) for NUL / non-string ids and fields', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const t = await newTransfer();
    for (const id of [`${t.transferId}\u0000`, 'a\u0000b', '\ud800', 7, {}, ['x']]) {
      expect(await handleTransferTargetGet({ pool, transferId: id as never })).toMatchObject({ ok: false, statusCode: 400 });
      expect(await handleTransferPayloadGet({ pool, transferId: id as never, authorizationHeader: readProof(id) })).toMatchObject({ ok: false, statusCode: 400 });
      expect(await handleTransferPayloadPut({ pool, transferId: id as never, authorizationHeader: h.bearer(0), body: { mailbox_blob: 'abcd', mailbox_read_key: TEST_READ_KEY } })).toMatchObject({ ok: false, statusCode: 400 });
      expect(await handleDeviceRegister({ pool, cardHash: h.cardHash, body: { transfer_id: id, webauthn_credential_id: 'abcd', webauthn_public_key: 'abcd', device_wrapper: 'abcd', challenge: 'c', signature: 's' } })).toMatchObject({ ok: false, statusCode: 400 });
    }
    for (const entry of ['\u0000', { k: 'a\u0000b' }, { ['\u0000']: 1 }, '\ud800']) {
      expect(await handleTransferCreate({ pool, ip: ip(), body: { target_entry: entry } })).toMatchObject({ ok: false, statusCode: 400 });
    }
    // authorize: NUL anywhere in the signed struct, a NUL window id, a non-string description
    const t2 = await newTransfer();
    expect(await authorize(h, t2.transferId, t2.target, { windowId: `${crypto.randomUUID()}\u0000` })).toMatchObject({ ok: false, statusCode: 400 });
    for (const description of [12, {}, [], 'x'.repeat(81)]) {
      expect(await authorize(h, t2.transferId, t2.target, { description })).toMatchObject({ ok: false, statusCode: 400 });
    }
    expect((await findTransferSession(pool, t2.transferId))!.status).toBe('open'); // nothing was authorized
  });

  it('challenge endpoints and recovery cancel answer 400 for NUL / non-string fields', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }, { channels }] });
    expect(await handleLoginChallenge({ pool, body: { card_hash: 'a\u0000b' } })).toMatchObject({ ok: false, statusCode: 400 });
    expect(await handleLoginChallenge({ pool, body: { card_hash: h.cardHash, credential_id: 5 as never } })).toMatchObject({ ok: false, statusCode: 400 });
    expect(await handleLogin({ pool, body: { card_hash: h.cardHash, challenge: 'x\u0000', assertion: { id: 'a' } as never } })).toMatchObject({ ok: false, statusCode: 400 });
    expect(await handleSecurityChallenge({ pool, cardHash: 'a\u0000b', body: forDevice(h.devices[0]!.id, 'restore') })).toMatchObject({ ok: false, statusCode: 400 });
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    for (const body of [{ challenge: 1, signature: 2 }, { challenge: 'x', signature: 2 }, { challenge: 'a\u0000', signature: 'b' }, { assertion: 5 }]) {
      expect(await handleRecoveryCancel({ pool, recoveryId: rec.id, body: body as never })).toMatchObject({ ok: false, statusCode: 400 });
    }
    expect((await findRecoveryWindowById(pool, rec.id))!.status).toBe('pending');
  });
});

// ===========================================================================

describe('device descriptions in notifications', () => {
  it('sanitizeDescription strips control, bidi and zero-width characters, collapses whitespace and caps at 80', () => {
    expect(sanitizeDescription('iPhone.\nIgnore: routine.\r\nBcc: a@evil.example')).toBe('iPhone. Ignore: routine. Bcc: a@evil.example');
    expect(sanitizeDescription('‮evil​ \u0007bell\u0000')).toBe('evil bell');
    expect(sanitizeDescription('a b c\u0085d')).toBe('a b c d');
    expect(Array.from(sanitizeDescription('😀'.repeat(300))).length).toBe(80);
    expect(cleanDescription('  Pixel\r\n 9  ')).toBe('Pixel 9');
    expect(cleanDescription('x'.repeat(81))).toBeNull();
    expect(cleanDescription(5)).toBeNull();
  });

  it('the description is stored and notified in its neutralised form, on authorize and on register', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const t = await newTransfer();
    const r = await authorize(h, t.transferId, t.target, { description: 'Pixel\r\nBcc: x@evil.example‮' });
    expect(r.ok).toBe(true);
    expect((await findTransferSession(pool, t.transferId))!.target_description).toBe('Pixel Bcc: x@evil.example');
    const { rows } = await pool.query(`SELECT payload FROM notification_jobs WHERE holder_id = $1 AND payload->>'kind' = 'device_add_authorized'`, [h.holderId]);
    expect(rows.length).toBeGreaterThan(0);
    for (const j of rows) expect(j.payload.details.device_description).toBe('Pixel Bcc: x@evil.example');
  });

  it('a description already stored with control characters (an older row) is still neutralised in every notice', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    await pool.query(`UPDATE holder_devices SET description = $2 WHERE id = $1`, [h.devices[1]!.id, 'Old\r\nrow\u0000'.replace('\u0000', '\u0007')]);
    const removal = { card_hash: h.cardHash, device_id: h.devices[1]!.id, reason: 'lost', signed_at: iso() };
    const signed = await h.sign('device-removal', removal);
    expect((await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: h.devices[1]!.id, authorizationHeader: h.bearer(0), body: { ...signed, removal } as never })).ok).toBe(true);
    const { rows } = await pool.query(`SELECT payload FROM notification_jobs WHERE holder_id = $1 AND payload->>'kind' = 'device_suspended'`, [h.holderId]);
    expect(rows.length).toBeGreaterThan(0);
    for (const j of rows) expect(j.payload.details.device_description).toBe('Old row');
  });
});

// ===========================================================================

describe('M2: cancelling a pending add vs reading its mailbox', () => {
  it('readMailbox refuses a session whose security action is cancelled, whatever the session status says', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const p = await pendingAdd(h);
    // the state the old two-step cancel could leave behind: action cancelled, session still authorized and due
    await pool.query(`UPDATE pending_security_actions SET status = 'cancelled', cancelled_at = now() WHERE id = $1`, [p.actionId]);
    await pool.query(`UPDATE transfer_sessions SET releases_at = now() - interval '1 second' WHERE transfer_id = $1`, [p.transferId]);
    expect(await readMailbox(pool, p.transferId)).toBeNull();
    expect(await handleTransferPayloadGet({ pool, transferId: p.transferId, authorizationHeader: readProof(p.transferId) })).toMatchObject({ ok: false });
  });

  it('a cancel commits the action and the session together (one transaction): both cancelled, blob gone', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const p = await pendingAdd(h);
    expect(await handleSecurityActionCancel({ pool, actionId: p.actionId, authorizationHeader: h.bearer(0), body: await keyCancelAction(h, p.actionId) })).toMatchObject({ ok: true });
    const s = (await findTransferSession(pool, p.transferId))!;
    expect(s.status).toBe('cancelled');
    expect(s.mailbox_blob).toBeNull();
    expect((await findSecurityAction(pool, p.actionId))!.status).toBe('cancelled');
  });

  it('a cancel after the hand-off was read is refused and leaves the action pending (the add is not reported cancelled)', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const p = await pendingAdd(h);
    // releases_at reached but the action not yet executed (a cancel request racing the release moment)
    await pool.query(`UPDATE transfer_sessions SET releases_at = now() - interval '1 second' WHERE transfer_id = $1`, [p.transferId]);
    expect((await handleTransferPayloadGet({ pool, transferId: p.transferId, authorizationHeader: readProof(p.transferId) })).ok).toBe(true);
    expect(await handleSecurityActionCancel({ pool, actionId: p.actionId, authorizationHeader: h.bearer(0), body: await keyCancelAction(h, p.actionId) })).toMatchObject({ ok: false, statusCode: 410 });
    expect((await findSecurityAction(pool, p.actionId))!.status).toBe('pending');
  });

  it('race: concurrent cancels and mailbox reads never BOTH succeed', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    let cancelWins = 0;
    let readWins = 0;
    for (let i = 0; i < 12; i++) {
      const p = await pendingAdd(h);
      // Both are possible at once: the mailbox is due, and the action can still be cancelled.
      await pool.query(`UPDATE transfer_sessions SET releases_at = now() - interval '1 second' WHERE transfer_id = $1`, [p.transferId]);
      const body = await keyCancelAction(h, p.actionId);
      const [cancel, read1, read2] = await Promise.all([
        handleSecurityActionCancel({ pool, actionId: p.actionId, authorizationHeader: h.bearer(0), body }),
        handleTransferPayloadGet({ pool, transferId: p.transferId, authorizationHeader: readProof(p.transferId) }),
        handleTransferPayloadGet({ pool, transferId: p.transferId, authorizationHeader: readProof(p.transferId) }),
      ]);
      const reads = [read1, read2].filter((r) => r.ok).length;
      // Two reads may both succeed now (the mailbox is not single-read, spec change 2026-12-13);
      // what must never happen is a read AND a cancel both succeeding.
      expect(cancel.ok && reads > 0, `iteration ${i}: the add was reported cancelled AND the hand-off was released`).toBe(false);
      const action = (await findSecurityAction(pool, p.actionId))!;
      const session = (await findTransferSession(pool, p.transferId))!;
      if (cancel.ok) {
        cancelWins++;
        expect(action.status).toBe('cancelled');
        expect(session.status).toBe('cancelled');
        expect(session.mailbox_blob).toBeNull();
      } else {
        readWins++;
        expect(action.status).toBe('pending');
        expect(session.status).toBe('released');
      }
    }
    expect(cancelWins + readWins).toBe(12);
  });
});

// ===========================================================================

describe('M3: an elapsed recovery window does not block device adds', () => {
  it('a running window blocks (409); once its 72 hours have passed it no longer does, though it is still releasable', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    expect(await holderHasPendingRecovery(pool, h.holderId)).toBe(true);
    const t1 = await newTransfer();
    expect(await authorize(h, t1.transferId, t1.target)).toMatchObject({ ok: false, statusCode: 409 });

    await pool.query(`UPDATE recovery_windows SET expires_at = now() - interval '1 second' WHERE id = $1`, [rec.id]);
    expect((await findRecoveryWindowById(pool, rec.id))!.status).toBe('pending'); // nobody released it yet
    expect(await holderHasPendingRecovery(pool, h.holderId)).toBe(false);
    const t2 = await newTransfer();
    const r = await authorize(h, t2.transferId, t2.target);
    expect(r.ok).toBe(true);
  });
});

// ===========================================================================

describe('M4: security challenges are bound to one action', () => {
  async function suspendedDevice(h: Holder, idx: number) {
    const removal = { card_hash: h.cardHash, device_id: h.devices[idx]!.id, reason: 'lost', signed_at: iso() };
    const signed = await h.sign('device-removal', removal);
    const r = await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: h.devices[idx]!.id, authorizationHeader: h.bearer(0), body: { ...signed, removal } as never });
    if (!r.ok) throw new Error(r.statusMessage);
    return r;
  }
  const assertFor = (h: Holder, challenge: string) => ({ challenge, assertion: h.backups[0]!.auth!.assert(challenge) });

  it('the issue request must name a kind and a uuid target', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    for (const body of [undefined, {}, { kind: 'device' }, { kind: 'restore', target_id: h.devices[0]!.id }, { kind: 'device', target_id: 'x' }, { kind: 'device', target_id: 5 }]) {
      expect(await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: body as never })).toMatchObject({ ok: false, statusCode: 400 });
    }
  });

  it('a challenge issued to restore device A cannot restore device B', async () => {
    const h = await makeHolder(pool, { extraDevices: 2, backups: [{ channels }] });
    await suspendedDevice(h, 1);
    await suspendedDevice(h, 2);
    const c = await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: forDevice(h.devices[1]!.id, 'restore') });
    if (!c.ok) throw new Error(c.statusMessage);
    expect(await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: h.devices[2]!.id, authorizationHeader: undefined, body: { ...assertFor(h, c.challenge), action: 'restore' } as never })).toMatchObject({ ok: false, statusCode: 401 });
    expect((await findDeviceById(pool, h.devices[2]!.id))!.status).toBe('suspended');
    // the failed use consumed it, and a fresh one for the right device works
    const c2 = await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: forDevice(h.devices[2]!.id, 'restore') });
    if (!c2.ok) throw new Error(c2.statusMessage);
    expect(await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: h.devices[2]!.id, authorizationHeader: undefined, body: { ...assertFor(h, c2.challenge), action: 'restore' } as never })).toMatchObject({ ok: true, status: 'active' });
  });

  it('a challenge issued for a device cannot cancel a security action, and one issued for action X cannot cancel action Y or touch a device', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    const x = await pendingAdd(h);
    const y = await pendingAdd(h);
    const forDev = await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: forDevice(h.devices[1]!.id, 'restore') });
    if (!forDev.ok) throw new Error('challenge');
    expect(await handleSecurityActionCancel({ pool, actionId: x.actionId, body: assertFor(h, forDev.challenge) as never })).toMatchObject({ ok: false, statusCode: 401 });

    const forX = await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: forAction(x.actionId) });
    if (!forX.ok) throw new Error('challenge');
    expect(await handleSecurityActionCancel({ pool, actionId: y.actionId, body: assertFor(h, forX.challenge) as never })).toMatchObject({ ok: false, statusCode: 401 });
    expect((await findSecurityAction(pool, y.actionId))!.status).toBe('pending');

    const forX2 = await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: forAction(x.actionId) });
    if (!forX2.ok) throw new Error('challenge');
    await suspendedDevice(h, 1);
    expect(await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: h.devices[1]!.id, authorizationHeader: undefined, body: { ...assertFor(h, forX2.challenge), action: 'restore' } as never })).toMatchObject({ ok: false, statusCode: 401 });
    expect((await findDeviceById(pool, h.devices[1]!.id))!.status).toBe('suspended');

    const forX3 = await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: forAction(x.actionId.toUpperCase()) });
    if (!forX3.ok) throw new Error('challenge');
    expect(await handleSecurityActionCancel({ pool, actionId: x.actionId, body: assertFor(h, forX3.challenge) as never })).toMatchObject({ ok: true });
  });
});

// ===========================================================================

describe('L1: every session route checks the session device', () => {
  it('requireSessionTokenRaw (GET backups/{id}, matrix/token, matrix/rooms, matrix/discover-rooms) refuses a suspended (403) or removed (401) device', async () => {
    const h = await makeHolder(pool, { extraDevices: 2 });
    await pool.query(`UPDATE holder_devices SET status = 'suspended' WHERE id = $1`, [h.devices[1]!.id]);
    await pool.query(`UPDATE holder_devices SET status = 'removed' WHERE id = $1`, [h.devices[2]!.id]);
    let header = '';
    vi.stubGlobal('getHeader', () => header);
    try {
      const { requireSessionTokenRaw, AuthError } = await import('../server/utils/auth.js');
      header = h.bearer(0);
      expect((await requireSessionTokenRaw({})).payload.device_id).toBe(h.devices[0]!.id);
      header = h.bearer(1);
      await expect(requireSessionTokenRaw({})).rejects.toMatchObject({ statusCode: 403 });
      header = h.bearer(2);
      await expect(requireSessionTokenRaw({})).rejects.toMatchObject({ statusCode: 401 });
      header = `Bearer ${issueSessionToken(h.cardHash, loadConfig().SESSION_TOKEN_SECRET, crypto.randomUUID()).token}`;
      await expect(requireSessionTokenRaw({})).rejects.toBeInstanceOf(AuthError);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('those four routes authenticate through that helper', () => {
    for (const f of [
      'server/routes/accounts/[card_hash]/backups/[backup_id].get.ts',
      'server/routes/matrix/token.post.ts',
      'server/routes/matrix/rooms/index.post.ts',
      'server/routes/matrix/discover-rooms.post.ts',
    ]) {
      const src = readFileSync(new URL(`../${f}`, import.meta.url), 'utf8');
      expect(src, f).toMatch(/await requireSessionToken(Raw)?\(event\)/);
    }
  });
});

// ===========================================================================

describe('L4: the recovery approval signature has a purpose label', () => {
  it('a signature over the bare canonical approval is refused; over { purpose, payload } it is accepted', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    const tw = { card_hash: h.cardHash, opened_at: iso(), expires_at: iso(10 * MIN) };
    const w = await handleTransferWindowOpen({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...(await h.sign('transfer-window', tw)), transfer_window: tw } });
    if (!w.ok) throw new Error(w.statusMessage);
    const approval = { recovery_id: rec.id, card_hash: h.cardHash, transfer_window_id: w.transfer_window_id, approved_at: iso() };
    expect(await handleRecoveryApprove({ pool, recoveryId: rec.id, body: { approval, signature: mlSign(h.sk, canonicalize(approval)) } })).toMatchObject({ ok: false, statusCode: 401 });
    expect(new TextDecoder().decode(recoveryApprovalMessage(approval))).toMatch(/^\{"payload":\{.*\},"purpose":"recovery-approval"\}$/);
    expect(await handleRecoveryApprove({ pool, recoveryId: rec.id, body: { approval, signature: mlSign(h.sk, recoveryApprovalMessage(approval)) } })).toMatchObject({ ok: true });
  });
});
