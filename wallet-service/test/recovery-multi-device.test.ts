import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Pool } from 'pg';
import {
  handleRecoveryCancel,
  handleRecoveryApprove,
  handleRecoveryRelease,
  recoveryApprovalMessage,
} from '../src/routes/recovery-actions.js';
import { handleTransferWindowOpen, handleTransferCreate, handleTransferAuthorize } from '../src/routes/transfer.js';
import { mayCancelRecovery } from '../src/recovery/cancellation-policy.js';
import { createRecoveryWindow, findRecoveryWindowById } from '../server/db/recovery.js';
import { findJobsForRecovery } from '../server/db/notification-jobs.js';
import { dispatch } from '../src/ohttp-router.js';
import { DATABASE_URL, FakeAuthenticator, makeHolder, mlSign, iso, type Holder } from './helpers/multi-device.js';

const MIN = 60_000;
const HOUR = 3_600_000;
let pool: Pool;
beforeAll(() => {
  pool = new Pool({ connectionString: DATABASE_URL });
});
afterAll(async () => {
  await pool.end();
});

const channels = { email: 'holder@example.com', sms: '+15559998888' };

/** Holder with: [0] synced passkey (cancel cred), [1] yubikey (cancel cred), [2] paper-like (no cancel cred). */
const holderWithBackups = () =>
  makeHolder(pool, {
    backups: [
      { type: 'synced_passkey', channels },
      { type: 'yubikey', channels },
      { type: 'yubikey', cancel: false, channels },
    ],
  });

const keyCancel = (h: Holder, recoveryId: string, sk = h.sk) => {
  const challenge = Buffer.from(recoveryId, 'utf8').toString('base64url');
  return { challenge, signature: mlSign(sk, new Uint8Array(Buffer.from(challenge, 'base64url'))) };
};
const webauthnCancel = (auth: FakeAuthenticator, recoveryId: string, opts: object = {}) => ({
  assertion: auth.assert(Buffer.from(recoveryId, 'utf8').toString('base64url'), opts),
});

async function openWindow(h: Holder, expiresInMs = 10 * MIN) {
  const tw = { card_hash: h.cardHash, opened_at: iso(), expires_at: iso(expiresInMs) };
  const signed = await h.sign('transfer-window', tw);
  const r = await handleTransferWindowOpen({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...signed, transfer_window: tw } });
  if (!r.ok) throw new Error(r.statusMessage);
  return r.transfer_window_id;
}

function approvalBody(h: Holder, recoveryId: string, windowId: string, over: { sk?: Uint8Array; approved_at?: string; card_hash?: string; recovery_id?: string } = {}) {
  const approval = { recovery_id: over.recovery_id ?? recoveryId, card_hash: over.card_hash ?? h.cardHash, transfer_window_id: windowId, approved_at: over.approved_at ?? iso() };
  return { approval, signature: mlSign(over.sk ?? h.sk, recoveryApprovalMessage(approval)) };
}

const approve = (h: Holder, recoveryId: string, windowId: string, over = {}) =>
  handleRecoveryApprove({ pool, recoveryId, body: approvalBody(h, recoveryId, windowId, over) });

const windowConsumedBy = async (id: string) => (await pool.query('SELECT consumed_by FROM transfer_windows WHERE id = $1', [id])).rows[0].consumed_by as string | null;

describe('who may cancel a recovery: the single decision function (OQ-DEVICE-2, resolved 2026-12-13)', () => {
  it('the primary key cancels a passkey or paper recovery but never a YubiKey one; a backup credential cancels only a DIFFERENT registration\'s recovery', () => {
    expect(mayCancelRecovery({ backupId: 'a', type: 'synced_passkey' }, { kind: 'primary_card_key' })).toBe(true);
    expect(mayCancelRecovery({ backupId: 'a', type: 'yubikey' }, { kind: 'primary_card_key' })).toBe(false);
    for (const type of ['synced_passkey', 'yubikey', 'paper'] as const) {
      // A YubiKey cancels anything another registration started.
      expect(mayCancelRecovery({ backupId: 'a', type }, { kind: 'backup_cancel_credential', backupId: 'b', type: 'yubikey' })).toBe(true);
      expect(mayCancelRecovery({ backupId: 'a', type }, { kind: 'backup_cancel_credential', backupId: 'a', type })).toBe(false);
    }
    // Review 4 (part 2): the synced passkey cancels a synced-passkey or paper recovery of another registration, never a YubiKey one.
    expect(mayCancelRecovery({ backupId: 'a', type: 'synced_passkey' }, { kind: 'backup_cancel_credential', backupId: 'b', type: 'synced_passkey' })).toBe(true);
    expect(mayCancelRecovery({ backupId: 'a', type: 'paper' }, { kind: 'backup_cancel_credential', backupId: 'b', type: 'synced_passkey' })).toBe(true);
    expect(mayCancelRecovery({ backupId: 'a', type: 'yubikey' }, { kind: 'backup_cancel_credential', backupId: 'b', type: 'synced_passkey' })).toBe(false);
  });
});

describe('POST /recovery/{id}/cancel', () => {
  it('the primary card key cannot cancel a YubiKey-started recovery (OQ-DEVICE-2): 403, and the window stays pending', async () => {
    const h = await holderWithBackups();
    const rec = await createRecoveryWindow(pool, h.backups[1]!.id); // yubikey
    expect(await handleRecoveryCancel({ pool, recoveryId: rec.id, body: keyCancel(h, rec.id) })).toMatchObject({ ok: false, statusCode: 403 });
    expect((await findRecoveryWindowById(pool, rec.id))!.status).toBe('pending');
  });

  it('the primary card key cancels a passkey-started recovery, notifies every channel, and a repeat is 200', async () => {
    const h = await holderWithBackups();
    for (const idx of [0]) {
      const rec = await createRecoveryWindow(pool, h.backups[idx]!.id);
      expect(await handleRecoveryCancel({ pool, recoveryId: rec.id, body: keyCancel(h, rec.id) })).toEqual({ ok: true, cancelled: true });
      expect((await findRecoveryWindowById(pool, rec.id))!.status).toBe('cancelled');
      expect(await handleRecoveryCancel({ pool, recoveryId: rec.id, body: keyCancel(h, rec.id) })).toEqual({ ok: true, cancelled: true });
      const jobs = await findJobsForRecovery(pool, rec.id);
      expect(jobs.map((j) => j.channel).sort()).toEqual(['email', 'sms']); // the registration's own channels, once (the repeat sent nothing)
      expect(jobs.every((j) => (j.payload as { kind: string }).kind === 'cancellation_confirmed')).toBe(true);
    }
  });

  it('refuses a wrong key, a signature for another recovery, a bad challenge, missing fields; 404 for unknown and non-uuid ids', async () => {
    const h = await holderWithBackups();
    const o = await holderWithBackups();
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    const other = await createRecoveryWindow(pool, h.backups[1]!.id);
    expect(await handleRecoveryCancel({ pool, recoveryId: rec.id, body: keyCancel(h, rec.id, o.sk) })).toMatchObject({ statusCode: 401 });
    expect(await handleRecoveryCancel({ pool, recoveryId: rec.id, body: keyCancel(h, other.id) })).toMatchObject({ statusCode: 401 });
    expect(await handleRecoveryCancel({ pool, recoveryId: rec.id, body: { challenge: '!!', signature: 'x' } })).toMatchObject({ statusCode: 401 });
    expect(await handleRecoveryCancel({ pool, recoveryId: rec.id, body: {} })).toMatchObject({ statusCode: 400 });
    expect(await handleRecoveryCancel({ pool, recoveryId: crypto.randomUUID(), body: keyCancel(h, crypto.randomUUID()) })).toMatchObject({ statusCode: 401 });
    const ghost = crypto.randomUUID();
    expect(await handleRecoveryCancel({ pool, recoveryId: ghost, body: keyCancel(h, ghost) })).toMatchObject({ statusCode: 404 });
    expect(await handleRecoveryCancel({ pool, recoveryId: 'nope', body: keyCancel(h, 'nope') })).toMatchObject({ statusCode: 404 });
    expect((await findRecoveryWindowById(pool, rec.id))!.status).toBe('pending');
  });

  it('is 410 once the window has elapsed or been released (cancel after release)', async () => {
    const h = await holderWithBackups();
    const elapsed = await createRecoveryWindow(pool, h.backups[0]!.id);
    await pool.query(`UPDATE recovery_windows SET expires_at = now() - interval '1 second' WHERE id = $1`, [elapsed.id]);
    expect(await handleRecoveryCancel({ pool, recoveryId: elapsed.id, body: keyCancel(h, elapsed.id) })).toMatchObject({ ok: false, statusCode: 410 });
    expect(await handleRecoveryRelease({ pool, recoveryId: elapsed.id })).toMatchObject({ ok: true });
    expect(await handleRecoveryCancel({ pool, recoveryId: elapsed.id, body: keyCancel(h, elapsed.id) })).toMatchObject({ ok: false, statusCode: 410 });
    const c = await holderWithBackups();
    const rec = await createRecoveryWindow(pool, c.backups[0]!.id);
    await handleRecoveryCancel({ pool, recoveryId: rec.id, body: keyCancel(c, rec.id) });
    expect(await handleRecoveryRelease({ pool, recoveryId: rec.id })).toMatchObject({ ok: false, statusCode: 410 });
  });

  it('a DIFFERENT backup factor cancels with a WebAuthn assertion (the YubiKey cancels a synced-passkey recovery); the synced passkey cannot cancel a YubiKey one (review 4, part 2)', async () => {
    const h = await holderWithBackups();
    const fromPasskey = await createRecoveryWindow(pool, h.backups[0]!.id);
    expect(await handleRecoveryCancel({ pool, recoveryId: fromPasskey.id, body: webauthnCancel(h.backups[1]!.auth!, fromPasskey.id) })).toEqual({ ok: true, cancelled: true });
    expect((await findRecoveryWindowById(pool, fromPasskey.id))!.status).toBe('cancelled');
    const fromYubi = await createRecoveryWindow(pool, h.backups[1]!.id);
    expect(await handleRecoveryCancel({ pool, recoveryId: fromYubi.id, body: webauthnCancel(h.backups[0]!.auth!, fromYubi.id) })).toMatchObject({ ok: false, statusCode: 403 });
    expect((await findRecoveryWindowById(pool, fromYubi.id))!.status).toBe('pending');
  });

  it('the registration that started the recovery cannot cancel it with its own credential, and an unregistered credential or a no-credential backup cannot cancel at all', async () => {
    const h = await holderWithBackups();
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    expect(await handleRecoveryCancel({ pool, recoveryId: rec.id, body: webauthnCancel(h.backups[0]!.auth!, rec.id) })).toMatchObject({ ok: false, statusCode: 403 });
    expect(await handleRecoveryCancel({ pool, recoveryId: rec.id, body: webauthnCancel(new FakeAuthenticator(), rec.id) })).toMatchObject({ ok: false, statusCode: 401 });
    // a paper-like backup has no credential, so nothing of its can be offered; and it can start a recovery others can cancel
    // (its type is yubikey, so since review 4 another YubiKey, not the synced passkey, cancels it)
    const paperRec = await createRecoveryWindow(pool, h.backups[2]!.id);
    expect((await handleRecoveryCancel({ pool, recoveryId: paperRec.id, body: webauthnCancel(h.backups[1]!.auth!, paperRec.id) })).ok).toBe(true);
    expect((await findRecoveryWindowById(pool, rec.id))!.status).toBe('pending');
  });

  it('the assertion is bound to the recovery id, the origin and rpId, user verification and the counter; another account\'s credential does nothing', async () => {
    const h = await holderWithBackups();
    const o = await holderWithBackups();
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    const other = await createRecoveryWindow(pool, h.backups[2]!.id);
    const yubi = h.backups[1]!.auth!;
    const cancel = (body: object) => handleRecoveryCancel({ pool, recoveryId: rec.id, body: body as never });
    // an assertion made for a different recovery
    expect(await cancel(webauthnCancel(yubi, other.id))).toMatchObject({ ok: false, statusCode: 401 });
    expect(await cancel(webauthnCancel(yubi, rec.id, { origin: 'https://evil.example' }))).toMatchObject({ ok: false, statusCode: 401 });
    expect(await cancel(webauthnCancel(yubi, rec.id, { rpId: 'evil.example' }))).toMatchObject({ ok: false, statusCode: 401 });
    expect(await cancel(webauthnCancel(yubi, rec.id, { userVerified: false }))).toMatchObject({ ok: false, statusCode: 401 });
    expect(await cancel(webauthnCancel(o.backups[1]!.auth!, rec.id))).toMatchObject({ ok: false, statusCode: 401 });
    expect((await findRecoveryWindowById(pool, rec.id))!.status).toBe('pending');
    // counter: accepted at 9, then a captured copy of an older assertion (counter 9 again) is refused
    expect(await handleRecoveryCancel({ pool, recoveryId: other.id, body: webauthnCancel(yubi, other.id, { counter: 9 }) })).toMatchObject({ ok: true });
    expect(await cancel(webauthnCancel(yubi, rec.id, { counter: 9 }))).toMatchObject({ ok: false, statusCode: 401 });
    expect((await cancel(webauthnCancel(yubi, rec.id, { counter: 10 }))).ok).toBe(true);
  });

  it('a backup removed by a completed backup_removal can no longer cancel or be cancelled through', async () => {
    const h = await holderWithBackups();
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    await pool.query(`UPDATE backup_registrations SET removed_at = now(), cancel_credential = NULL WHERE id = $1`, [h.backups[1]!.id]);
    expect(await handleRecoveryCancel({ pool, recoveryId: rec.id, body: webauthnCancel(h.backups[1]!.auth!, rec.id) })).toMatchObject({ ok: false, statusCode: 401 });
  });
});

describe('GET /recovery/{id}/release', () => {
  it('425 with Retry-After until the 72 hours elapse, then releases once-and-again idempotently', async () => {
    const h = await holderWithBackups();
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    const early = await handleRecoveryRelease({ pool, recoveryId: rec.id });
    expect(early).toMatchObject({ ok: false, statusCode: 425 });
    expect((early as { retryAfterSeconds: number }).retryAfterSeconds).toBeGreaterThan(71 * 3600);
    await pool.query(`UPDATE recovery_windows SET expires_at = now() - interval '1 second' WHERE id = $1`, [rec.id]);
    const a = await handleRecoveryRelease({ pool, recoveryId: rec.id });
    const b = await handleRecoveryRelease({ pool, recoveryId: rec.id });
    expect(a).toMatchObject({ ok: true, keyring_id: expect.any(String) });
    expect(b).toEqual(a);
    expect(await handleRecoveryRelease({ pool, recoveryId: 'nope' })).toMatchObject({ statusCode: 404 });
  });
});

describe('POST /recovery/{id}/approve (Process 2d)', () => {
  it('consumes an open transfer window, makes the recovery releasable at once, notifies every channel and bars later cancellation', async () => {
    const h = await holderWithBackups();
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    expect(await handleRecoveryRelease({ pool, recoveryId: rec.id })).toMatchObject({ ok: false, statusCode: 425 });
    const win = await openWindow(h);
    const r = await approve(h, rec.id, win);
    expect(r).toMatchObject({ ok: true, approved: true });
    expect(await windowConsumedBy(win)).toBe(`recovery:${rec.id}`);
    const released = await handleRecoveryRelease({ pool, recoveryId: rec.id });
    expect(released).toMatchObject({ ok: true, wrapped_blob: expect.any(String), keyring_id: expect.any(String) });
    // every channel was told (the account's channels, deduplicated)
    const jobs = (await h.jobs('recovery_approved')).map((j) => j.channel).sort();
    expect(jobs).toEqual(['email', 'sms']);
    // an approved window can no longer be cancelled
    expect(await handleRecoveryCancel({ pool, recoveryId: rec.id, body: keyCancel(h, rec.id) })).toMatchObject({ ok: false, statusCode: 410 });
    expect(await handleRecoveryCancel({ pool, recoveryId: rec.id, body: webauthnCancel(h.backups[1]!.auth!, rec.id) })).toMatchObject({ ok: false, statusCode: 410 });
    expect((await findRecoveryWindowById(pool, rec.id))!.status).not.toBe('cancelled');
  });

  it('is idempotent: a repeat (even with another window, or after release) returns 200 and spends nothing more', async () => {
    const h = await holderWithBackups();
    const rec = await createRecoveryWindow(pool, h.backups[1]!.id);
    const w1 = await openWindow(h);
    const w2 = await openWindow(h);
    const first = await approve(h, rec.id, w1);
    if (!first.ok) throw new Error(first.statusMessage);
    expect(await approve(h, rec.id, w1)).toEqual(first);
    expect(await approve(h, rec.id, w2)).toEqual(first);
    expect(await windowConsumedBy(w2)).toBeNull();
    await handleRecoveryRelease({ pool, recoveryId: rec.id }); // status -> released
    expect(await approve(h, rec.id, w1)).toEqual(first);
    expect((await h.jobs('recovery_approved')).length).toBe(2); // notified once
  });

  it('is refused after a cancel (410) and leaves the window unspent', async () => {
    const h = await holderWithBackups();
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    await handleRecoveryCancel({ pool, recoveryId: rec.id, body: keyCancel(h, rec.id) });
    const win = await openWindow(h);
    expect(await approve(h, rec.id, win)).toMatchObject({ ok: false, statusCode: 410 });
    expect(await windowConsumedBy(win)).toBeNull();
    expect(await handleRecoveryRelease({ pool, recoveryId: rec.id })).toMatchObject({ ok: false, statusCode: 410 });
  });

  it('is refused once the 72 hours have elapsed or the window was released', async () => {
    const h = await holderWithBackups();
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    await pool.query(`UPDATE recovery_windows SET expires_at = now() - interval '1 second' WHERE id = $1`, [rec.id]);
    const win = await openWindow(h);
    expect(await approve(h, rec.id, win)).toMatchObject({ ok: false, statusCode: 410 });
    await handleRecoveryRelease({ pool, recoveryId: rec.id });
    expect(await approve(h, rec.id, win)).toMatchObject({ ok: false, statusCode: 410 });
    expect(await windowConsumedBy(win)).toBeNull();
  });

  it('needs an open window of the same account: expired, already consumed, foreign, unknown and malformed ids are all refused and nothing is spent', async () => {
    const h = await holderWithBackups();
    const other = await holderWithBackups();
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    const expired = await openWindow(h);
    await pool.query(`UPDATE transfer_windows SET expires_at = now() - interval '1 second' WHERE id = $1`, [expired]);
    const foreign = await openWindow(other);
    const spent = await openWindow(h);
    await pool.query(`UPDATE transfer_windows SET consumed_by = 'tr', consumed_at = now() WHERE id = $1`, [spent]);
    for (const id of [expired, foreign, spent, crypto.randomUUID(), 'not-a-uuid', "1' OR '1'='1"]) {
      expect(await approve(h, rec.id, id), id).toMatchObject({ ok: false, statusCode: 403 });
    }
    expect(await windowConsumedBy(foreign)).toBeNull();
    expect((await findRecoveryWindowById(pool, rec.id))!.approved_at).toBeNull();
    expect(await handleRecoveryRelease({ pool, recoveryId: rec.id })).toMatchObject({ ok: false, statusCode: 425 });
  });

  it('a window spent by an approval cannot also authorize an immediate device add (one add per window)', async () => {
    const h = await holderWithBackups();
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    const win = await openWindow(h);
    expect((await approve(h, rec.id, win)).ok).toBe(true);
    await pool.query(`UPDATE recovery_windows SET status = 'released' WHERE id = $1`, [rec.id]); // no recovery pending any more
    const created = await handleTransferCreate({ pool, ip: `10.7.${Math.floor(Math.random() * 250)}.1`, body: { target_entry: { a: 1 } } });
    if (!created.ok) throw new Error('create');
    const target = new FakeAuthenticator();
    const authorization = { card_hash: h.cardHash, transfer_id: created.transfer_id, target_kem_pk_hash: 'k', target_webauthn_credential_id: target.credentialId, transfer_window_id: win, authorized_at: iso() };
    const signed = await h.sign('device-add', authorization);
    const r = await handleTransferAuthorize({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...signed, authorization } });
    expect(r.ok && new Date(r.releases_at).getTime() - Date.now()).toBeGreaterThan(71 * HOUR);
  });

  it('authenticates the approval: wrong key, tampered fields, a signature over other fields, wrong card, mismatched path id', async () => {
    const h = await holderWithBackups();
    const o = await holderWithBackups();
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    const otherRec = await createRecoveryWindow(pool, h.backups[1]!.id);
    const win = await openWindow(h);
    expect(await approve(h, rec.id, win, { sk: o.sk })).toMatchObject({ ok: false, statusCode: 401 });
    const good = approvalBody(h, rec.id, win);
    const call = (body: object) => handleRecoveryApprove({ pool, recoveryId: rec.id, body: body as never });
    expect(await call({ ...good, approval: { ...good.approval, transfer_window_id: await openWindow(h) } })).toMatchObject({ statusCode: 401 }); // signed for another window
    expect(await call({ ...good, approval: { ...good.approval, approved_at: iso(5) } })).toMatchObject({ statusCode: 401 });
    expect(await call({ approval: good.approval })).toMatchObject({ statusCode: 400 });
    expect(await call({ signature: good.signature })).toMatchObject({ statusCode: 400 });
    expect(await approve(h, rec.id, win, { card_hash: o.cardHash })).toMatchObject({ ok: false, statusCode: 404 });
    expect(await approve(h, rec.id, win, { recovery_id: otherRec.id })).toMatchObject({ ok: false, statusCode: 400 });
    expect(await handleRecoveryApprove({ pool, recoveryId: otherRec.id, body: good })).toMatchObject({ ok: false, statusCode: 400 });
    expect(await approve(h, rec.id, win, { approved_at: iso(-HOUR) })).toMatchObject({ ok: false, statusCode: 400 });
    expect(await handleRecoveryApprove({ pool, recoveryId: 'nope', body: good })).toMatchObject({ ok: false });
    expect(await windowConsumedBy(win)).toBeNull();
    expect((await findRecoveryWindowById(pool, rec.id))!.approved_at).toBeNull();
    // and finally the genuine one goes through
    expect((await call(good)).ok).toBe(true);
  });

  it('two racing approvals consume one window each at most and leave one approved recovery', async () => {
    const h = await holderWithBackups();
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    const w1 = await openWindow(h);
    const w2 = await openWindow(h);
    const [a, b] = await Promise.all([approve(h, rec.id, w1), approve(h, rec.id, w2)]);
    expect(a.ok && b.ok).toBe(true);
    const consumed = [await windowConsumedBy(w1), await windowConsumedBy(w2)].filter(Boolean);
    expect(consumed).toHaveLength(1);
  });

  it('is reachable through the OHTTP router, with the same outcomes', async () => {
    const h = await holderWithBackups();
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    const win = await openWindow(h);
    const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const res = await dispatch({ method: 'POST', path: `/recovery/${rec.id}/approve`, body: enc(approvalBody(h, rec.id, win)) } as never, { pool, ip: '10.1.1.1' });
    expect(res.status).toBe(200);
    const bad = await dispatch({ method: 'POST', path: `/recovery/${rec.id}/cancel`, body: enc(keyCancel(h, rec.id)) } as never, { pool, ip: '10.1.1.1' });
    expect(bad.status).toBe(410);
    const rel = await dispatch({ method: 'GET', path: `/recovery/${rec.id}/release` } as never, { pool, ip: '10.1.1.1' });
    expect(rel.status).toBe(200);
  });
});
