/**
 * Regression tests for the third 1.10 review, parts 1-4
 * (plans/wallet-site/spec-change-1.10-review3.md, approved by David as
 * drafted, 2026-12-13). Each exploit the reviewer demonstrated (scratch
 * tests X1-X4 and finding 4) is replayed here and shown to be blocked:
 *
 *  X1  a thief holding the primary card key and a session starts a recovery
 *      of the holder's YubiKey backup with his own credential, approves it
 *      from a transfer window (Process 2d), releases and rotates;
 *  X2  the same thief waits out the 72 hours instead of approving;
 *  X3  a stranger knowing only card_hash burns the 3-a-day limit;
 *  X4  a window bound to another device, or one past its 72 hours, blocks
 *      the holder's own recovery;
 *  F4  a rotation leaves another pending recovery window open.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { Pool } from 'pg';
import { randomBytes } from 'node:crypto';
import { handleRecoveryInitiate, RECOVERY_RATE_LIMIT, RECOVERY_PROOF_FAILURES_PER_CARD } from '../src/routes/recovery-initiate.js';
import { handleRecoveryApprove, handleRecoveryRelease, recoveryApprovalMessage } from '../src/routes/recovery-actions.js';
import { handleTransferWindowOpen } from '../src/routes/transfer.js';
import { handleKeyringUpdate } from '../src/routes/keyring-put.js';
import { handleCreateBackup } from '../src/routes/create-backup.js';
import { handleSecurityChallenge } from '../src/routes/devices.js';
import { dispatch } from '../src/ohttp-router.js';
import { findDeviceById } from '../server/db/devices.js';
import { createRecoveryWindow, findActiveRecoveryWindow, findRecoveryWindowById } from '../server/db/recovery.js';
import { kvKeys } from '../src/kv.js';
import {
  DATABASE_URL,
  FakeAuthenticator,
  forDevice,
  iso,
  makeHolder,
  mlSign,
  paperProof,
  paperVerifierOf,
  signedKeyringBody,
  type Holder,
} from './helpers/multi-device.js';

let pool: Pool;
beforeAll(() => {
  pool = new Pool({ connectionString: DATABASE_URL });
});
afterAll(async () => {
  await pool.end();
});

const blob = () => randomBytes(96).toString('base64url');
const channels = { email: 'holder@example.com', sms: '+15550003333', webhook: 'https://hooks.example.com/r3' };
const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
const dec = (b: string | undefined) => JSON.parse(Buffer.from(b ?? '', 'base64url').toString() || '{}');
const devBody = (a: FakeAuthenticator) => ({
  webauthn_credential_id: a.credentialId,
  webauthn_public_key: a.publicKeyCose,
  device_wrapper: randomBytes(60).toString('base64url'),
  description: 'recovered',
});
const initiate = (h: Holder, body: Record<string, unknown>) => handleRecoveryInitiate({ pool, cardHash: h.cardHash, body });
const bare = (h: Holder, a: FakeAuthenticator, i = 0) => ({
  backup_id: h.backups[i]!.id,
  webauthn_credential_id: a.credentialId,
  webauthn_public_key: a.publicKeyCose,
});
const windowsOf = async (h: Holder) =>
  (
    await pool.query<{ id: string; status: string }>(
      `SELECT r.id, r.status FROM recovery_windows r JOIN backup_registrations b ON b.id = r.backup_reg_id WHERE b.holder_id = $1`,
      [h.holderId]
    )
  ).rows;
/** A fresh card for every test, so no counter is shared; still clear this card's counters explicitly where a test depends on them. */
const clearRate = async (h: Holder) =>
  pool.query(`DELETE FROM kv_store WHERE key LIKE $1 OR key LIKE $2`, [
    `${kvKeys.recoveryInitiationRate(h.cardHash, '')}%`, // every backup of the card
    `${kvKeys.recoveryProofFailureRate(h.cardHash)}%`,
  ]);

// ===========================================================================

describe('part 1 (X1, X2): a recovery must prove the backup factor', () => {
  let h: Holder;
  beforeEach(async () => {
    h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'yubikey', channels }] });
  });

  it('X1: the thief (primary key + session, no YubiKey) cannot open a window, so has nothing to approve, release or rotate', async () => {
    const thief = new FakeAuthenticator();
    // No proof at all: 401, no window.
    const none = await initiate(h, bare(h, thief));
    expect(none).toMatchObject({ ok: false, statusCode: 401 });
    if (none.ok) throw new Error('unreachable');
    expect(none.statusMessage).toMatch(/^backup_proof_rejected/);
    // A genuine recovery challenge, answered by the thief's own authenticator.
    const c = await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: { kind: 'recovery', target_id: h.backups[0]!.id, webauthn_credential_id: thief.credentialId } });
    if (!c.ok) throw new Error(c.statusMessage);
    expect(c.allowed_credentials).toEqual([h.backups[0]!.auth!.credentialId]);
    expect(await initiate(h, { ...bare(h, thief), challenge: c.challenge, assertion: thief.assert(c.challenge) })).toMatchObject({ ok: false, statusCode: 401 });
    // Primary-key material in place of the assertion is not a proof either.
    const c2 = await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: { kind: 'recovery', target_id: h.backups[0]!.id, webauthn_credential_id: thief.credentialId } });
    if (!c2.ok) throw new Error(c2.statusMessage);
    expect(
      await initiate(h, { ...bare(h, thief), challenge: c2.challenge, assertion: { id: h.backups[0]!.auth!.credentialId, signature: mlSign(h.sk, Buffer.from(c2.challenge)) } })
    ).toMatchObject({ ok: false, statusCode: 401 });
    expect(await windowsOf(h)).toEqual([]);

    // The rest of the X1 chain has nothing to act on: a transfer window can be
    // opened with the primary key, but no recovery exists to approve or rotate with.
    const tw = { card_hash: h.cardHash, opened_at: iso(), expires_at: iso(10 * 60_000) };
    const win = await handleTransferWindowOpen({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...(await h.sign('transfer-window', tw)), transfer_window: tw } });
    expect(win.ok).toBe(true);
    const made = randomBytes(16).toString('hex').replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5');
    const approval = { recovery_id: made, card_hash: h.cardHash, transfer_window_id: (win as { transfer_window_id: string }).transfer_window_id, approved_at: iso() };
    expect((await handleRecoveryApprove({ pool, recoveryId: made, body: { approval, signature: mlSign(h.sk, recoveryApprovalMessage(approval)) } })).ok).toBe(false);
    const r = await handleKeyringUpdate({ pool, cardHash: h.cardHash, body: (await signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), recovery_id: made, device: devBody(thief) })) as never });
    expect(r).toMatchObject({ ok: false, statusCode: 403 });
    expect((await findDeviceById(pool, h.devices[1]!.id))!.status).toBe('active');
  });

  it('X2: no window to wait out; a captured proof cannot be replayed, redirected to another device, or moved to another card', async () => {
    const holderNew = new FakeAuthenticator();
    const thief = new FakeAuthenticator();
    const proof = await h.recoveryProof(0, holderNew);
    // Bound to the recovering credential: the thief cannot put his own device on
    // it, and his attempt does not spend the holder's challenge.
    expect(await initiate(h, { ...bare(h, thief), ...proof })).toMatchObject({ ok: false, statusCode: 401 });
    // Bound to the card: a proof for another account's backup does not open this one.
    const o = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }] });
    expect(await initiate(h, { ...bare(h, holderNew), ...(await o.recoveryProof(0, holderNew)) })).toMatchObject({ ok: false, statusCode: 401 });
    // Bound to the backup: a proof for backup A does not start backup B.
    const two = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }, { type: 'synced_passkey', channels }] });
    expect(await initiate(two, { ...bare(two, holderNew, 1), ...(await two.recoveryProof(0, holderNew)) })).toMatchObject({ ok: false, statusCode: 401 });
    expect(await windowsOf(h)).toEqual([]);
    expect(await windowsOf(two)).toEqual([]);

    // The holder's own proof still works, once: a replay of it (for example by
    // someone who captured the request) is refused, as its challenge is spent.
    const ok = await initiate(h, { ...bare(h, holderNew), ...proof });
    expect(ok).toMatchObject({ ok: true });
    expect(await initiate(h, { ...bare(h, holderNew), ...proof })).toMatchObject({ ok: false, statusCode: 401 });
    // So after 72 hours there is only the holder's window, bound to the holder's device.
    const ws = await windowsOf(h);
    expect(ws).toHaveLength(1);
    expect((await findRecoveryWindowById(pool, ws[0]!.id))!.recovering_credential_id).toBe(holderNew.credentialId);
  });

  it('the signature counter is checked: a cloned authenticator replaying an old counter is refused', async () => {
    const dev = new FakeAuthenticator();
    expect((await initiate(h, await h.recoveryBody(0, dev))).ok).toBe(true);
    const yk = h.backups[0]!.auth!;
    const c = await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: { kind: 'recovery', target_id: h.backups[0]!.id, webauthn_credential_id: dev.credentialId } });
    if (!c.ok) throw new Error(c.statusMessage);
    const stale = yk.assert(c.challenge, { counter: 1 });
    expect(await initiate(h, { ...bare(h, dev), challenge: c.challenge, assertion: stale })).toMatchObject({ ok: false, statusCode: 401 });
  });

  it('synced passkey and paper backups start a recovery through the same route with the same kind of proof', async () => {
    const p = await makeHolder(pool, { backups: [{ type: 'synced_passkey', channels }, { type: 'paper', channels }] });
    const a = new FakeAuthenticator();
    const synced = await initiate(p, await p.recoveryBody(0, a));
    expect(synced).toMatchObject({ ok: true });

    const b = new FakeAuthenticator();
    // Paper: the right MAC opens it; a MAC under another key, or no MAC, is 401.
    const c = await handleSecurityChallenge({ pool, cardHash: p.cardHash, body: { kind: 'recovery', target_id: p.backups[1]!.id, webauthn_credential_id: b.credentialId } });
    if (!c.ok) throw new Error(c.statusMessage);
    expect(c.allowed_credentials).toEqual([]);
    const wrong = paperProof(randomBytes(32), p.cardHash, p.backups[1]!.id, b.credentialId, c.challenge);
    expect(await initiate(p, { ...bare(p, b, 1), challenge: c.challenge, paper_proof: wrong })).toMatchObject({ ok: false, statusCode: 401 });
    expect(await initiate(p, { ...bare(p, b, 1), ...(await p.recoveryProof(0, b)) })).toMatchObject({ ok: false, statusCode: 401 });
    const paper = await initiate(p, await p.recoveryBody(1, b));
    expect(paper).toMatchObject({ ok: true });
    if (!paper.ok) throw new Error('unreachable');
    const jobs = await pool.query(`SELECT payload->>'method' AS method FROM notification_jobs WHERE recovery_id = $1`, [paper.recovery_id]);
    expect(jobs.rows.length).toBeGreaterThan(0);
    expect(new Set(jobs.rows.map((r) => r.method))).toEqual(new Set(['paper']));
  });

  it('works through the OHTTP router, and a missing proof is a 401 there too', async () => {
    const dev = new FakeAuthenticator();
    const no = await dispatch({ method: 'POST', path: `/accounts/${h.cardHash}/recovery`, body: enc(bare(h, dev)) } as never, { pool, ip: '192.0.2.9' });
    expect(no.status).toBe(401);
    expect(dec(no.body).error).toMatch(/^backup_proof_rejected/);
    const yes = await dispatch({ method: 'POST', path: `/accounts/${h.cardHash}/recovery`, body: enc(await h.recoveryBody(0, dev)) } as never, { pool, ip: '192.0.2.9' });
    expect(yes.status).toBe(200);
  });
});

describe('Byte Formats: Paper recovery proof test vector (wallet_backup_and_recovery.md; review 4, part 5: Ed25519)', () => {
  it('the pinned signature over the pinned message verifies under the pinned verifier, through the service code', async () => {
    const { paperRecoveryProofMessage, verifyPaperSignature } = await import('../src/auth/recovery-proof.js');
    const { createPublicKey, verify } = await import('node:crypto');
    const msg = paperRecoveryProofMessage({
      cardHash: '0x' + '11'.repeat(32),
      backupId: '00000000-0000-4000-8000-000000000001',
      credentialId: 'AQIDBA',
      challenge: 'Y2hhbGxlbmdl',
    });
    expect(Buffer.from(msg).toString('utf8')).toBe(
      '{"backup_id":"00000000-0000-4000-8000-000000000001","card_hash":"0x1111111111111111111111111111111111111111111111111111111111111111","challenge":"Y2hhbGxlbmdl","purpose":"paper-recovery","webauthn_credential_id":"AQIDBA"}'
    );
    const verifier = 'hE2KLYlo4Tdkt6yW1e8laBvYN0O4T_Jnt5JqCO8yRd4';
    const proof = 'aDjxzDdSvXQcPW_XC0YDet7NNIHb7ZwRIhjDF9xQgBCy4i9HJ3g3VV4rRgpr5TUSX4vk8Sh1WM7BWeq4nxAcDg';
    expect(Buffer.from(verifier, 'base64url').toString('hex')).toBe('844d8a2d8968e13764b7ac96d5ef25681bd83743b84ff267b7926a08ef3245de');
    // Independently, with node:crypto's Ed25519.
    const pub = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: verifier }, format: 'jwk' });
    expect(verify(null, msg, pub, Buffer.from(proof, 'base64url'))).toBe(true);
    // And the service's own check, which refuses one flipped bit of signature or message, and another verifier.
    expect(verifyPaperSignature(verifier, msg, proof)).toBe(true);
    const flipped = Buffer.from(proof, 'base64url');
    flipped[0] = flipped[0]! ^ 1;
    expect(verifyPaperSignature(verifier, msg, flipped.toString('base64url'))).toBe(false);
    const msg2 = Buffer.from(msg);
    msg2[msg2.length - 3] = msg2[msg2.length - 3]! ^ 1;
    expect(verifyPaperSignature(verifier, msg2, proof)).toBe(false);
    expect(verifyPaperSignature(paperVerifierOf(Buffer.alloc(32, 1)), msg, proof)).toBe(false);
  });
});

describe('part 1: registering a backup that can prove itself', () => {
  const reg = (over: object) => ({
    wrapped_blob: blob(),
    keyring_id: 'kr',
    notification_channels: { email: 'factor@example.com' },
    cancellation_pubkey: 'pk',
    ...over,
  });

  it('a paper backup needs a 32-byte paper_verifier and takes no cancel_credential; other types refuse paper_verifier', async () => {
    const h = await makeHolder(pool);
    const create = (body: object) => handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.setupBearer(0), body: body as never });
    expect(await create(reg({ type: 'paper' }))).toMatchObject({ ok: false, statusCode: 400 });
    expect(await create(reg({ type: 'paper', paper_verifier: randomBytes(16).toString('base64url') }))).toMatchObject({ ok: false, statusCode: 400 });
    const a = new FakeAuthenticator();
    const cred = { webauthn_credential_id: a.credentialId, webauthn_public_key: a.publicKeyCose };
    const verifier = paperVerifierOf(Buffer.alloc(32, 9));
    expect(await create(reg({ type: 'paper', paper_verifier: verifier, cancel_credential: cred }))).toMatchObject({ ok: false, statusCode: 400 });
    expect(await create(reg({ type: 'yubikey', cancel_credential: cred, paper_verifier: verifier }))).toMatchObject({ ok: false, statusCode: 400 });
    const ok = await create(reg({ type: 'paper', paper_verifier: verifier }));
    expect(ok).toMatchObject({ ok: true, status: 'active' });
  });

  it('a synced passkey or YubiKey backup without its own credential is refused: it could never start a recovery', async () => {
    const h = await makeHolder(pool);
    for (const type of ['synced_passkey', 'yubikey']) {
      expect(await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.setupBearer(0), body: reg({ type }) as never })).toMatchObject({
        ok: false,
        statusCode: 400,
      });
    }
  });

  it('a recovery challenge must name the recovering credential, and only a recovery challenge may', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }] });
    expect(await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: { kind: 'recovery', target_id: h.backups[0]!.id } })).toMatchObject({ ok: false, statusCode: 400 });
    expect(
      await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: { ...forDevice(h.devices[0]!.id, 'reverse'), webauthn_credential_id: 'abc' } })
    ).toMatchObject({ ok: false, statusCode: 400 });
  });
});

// ===========================================================================

describe('part 2 (X3): strangers cannot use up the recovery limit', () => {
  it('X3: bogus calls (unknown backup, no proof, bad proof) never count toward the daily limit; the holder still starts', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }] });
    await clearRate(h);
    const stranger = new FakeAuthenticator();
    for (let i = 0; i < RECOVERY_RATE_LIMIT + 2; i++) {
      expect(await initiate(h, { ...bare(h, stranger), backup_id: 'not-a-real-backup' })).toMatchObject({ ok: false, statusCode: 404 });
      expect(await initiate(h, bare(h, stranger))).toMatchObject({ ok: false, statusCode: 401 });
    }
    expect(await initiate(h, await h.recoveryBody(0, new FakeAuthenticator()))).toMatchObject({ ok: true });
  });

  it('failed attempts are limited per card (429 past the limit) but never block a valid proof', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }] });
    await clearRate(h);
    const stranger = new FakeAuthenticator();
    for (let i = 0; i < RECOVERY_PROOF_FAILURES_PER_CARD; i++) {
      expect(await initiate(h, bare(h, stranger))).toMatchObject({ ok: false, statusCode: 401 });
    }
    expect(await initiate(h, bare(h, stranger))).toMatchObject({ ok: false, statusCode: 429 });
    expect(await initiate(h, { ...bare(h, stranger), backup_id: 'nope' })).toMatchObject({ ok: false, statusCode: 429 });
    // The holder, with the factor, is not refused by that count.
    expect(await initiate(h, await h.recoveryBody(0, new FakeAuthenticator()))).toMatchObject({ ok: true });
    // And another card is untouched by this one's failures.
    const o = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }] });
    expect(await initiate(o, bare(o, stranger))).toMatchObject({ ok: false, statusCode: 401 });
  });

  it('valid proofs count toward 3 a day: the fourth is 429 (review 4: from distinct devices, since a same-device retry uses no slot)', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }] });
    await clearRate(h);
    for (let i = 0; i < RECOVERY_RATE_LIMIT; i++) expect((await initiate(h, await h.recoveryBody(0, new FakeAuthenticator()))).ok).toBe(true);
    expect(await initiate(h, await h.recoveryBody(0, new FakeAuthenticator()))).toMatchObject({ ok: false, statusCode: 429 });
  });
});

// ===========================================================================

describe('part 3 (X4): a stuck window never blocks the holder', () => {
  it('X4: a window bound to another device, running, is replaced by the holder\'s fresh proof; every channel hears of it', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }, { type: 'synced_passkey', channels: { email: 'second@example.com' } }] });
    const lostPhone = new FakeAuthenticator();
    const first = await initiate(h, await h.recoveryBody(0, lostPhone));
    if (!first.ok) throw new Error(first.statusMessage);
    const newPhone = new FakeAuthenticator();
    const second = await initiate(h, await h.recoveryBody(0, newPhone));
    if (!second.ok) throw new Error(second.statusMessage);
    expect(second.recovery_id).not.toBe(first.recovery_id);
    expect(second.replaced_recovery_ids).toEqual([first.recovery_id]);
    expect((await findRecoveryWindowById(pool, first.recovery_id))!.status).toBe('cancelled');
    const now = (await findRecoveryWindowById(pool, second.recovery_id))!;
    expect(now.recovering_credential_id).toBe(newPhone.credentialId);
    // The 72 hours start again.
    expect(now.expires_at.getTime() - Date.now()).toBeGreaterThan(71.9 * 3_600_000);
    // Every channel of the account (both backups'), not only this backup's.
    const replaced = await h.jobs('recovery_replaced');
    expect(new Set(replaced.map((j) => j.to))).toEqual(new Set(['holder@example.com', '+15550003333', 'https://hooks.example.com/r3', 'second@example.com']));
    // The window that was replaced can no longer be released or spent.
    expect((await handleRecoveryRelease({ pool, recoveryId: first.recovery_id })).ok).toBe(false);
  });

  it('X4: a window past its 72 hours and never released counts as ended (findActiveRecoveryWindow too) and is replaced', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }] });
    const old = await createRecoveryWindow(pool, h.backups[0]!.id, { credentialId: new FakeAuthenticator().credentialId, publicKey: 'k' });
    await pool.query(`UPDATE recovery_windows SET expires_at = now() - interval '1 hour' WHERE id = $1`, [old.id]);
    expect(await findActiveRecoveryWindow(pool, h.backups[0]!.id)).toBeNull();
    const dev = new FakeAuthenticator();
    const r = await initiate(h, await h.recoveryBody(0, dev));
    if (!r.ok) throw new Error(r.statusMessage);
    expect(r.replaced_recovery_ids).toEqual([old.id]);
    expect((await findRecoveryWindowById(pool, old.id))!.status).toBe('cancelled');
    expect((await findActiveRecoveryWindow(pool, h.backups[0]!.id))!.id).toBe(r.recovery_id);
  });

  it('two initiations of one backup at once leave exactly one pending window', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }] });
    const a = new FakeAuthenticator();
    const b = new FakeAuthenticator();
    const [ra, rb] = await Promise.all([initiate(h, await h.recoveryBody(0, a)), initiate(h, await h.recoveryBody(0, b))]);
    expect(ra.ok && rb.ok).toBe(true);
    expect((await windowsOf(h)).filter((w) => w.status === 'pending')).toHaveLength(1);
  });
});

// ===========================================================================

describe('part 4 (finding 4): a rotation closes every other recovery window', () => {
  it('the rotation cancels the pending window on another backup and notifies every channel', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'yubikey', channels }, { type: 'synced_passkey', channels }] });
    const dev = new FakeAuthenticator();
    const mine = await initiate(h, await h.recoveryBody(0, dev));
    if (!mine.ok) throw new Error(mine.statusMessage);
    const otherDev = new FakeAuthenticator();
    const other = await initiate(h, await h.recoveryBody(1, otherDev));
    if (!other.ok) throw new Error(other.statusMessage);
    // The holder's own recovery completes its 72 hours and is released.
    await pool.query(`UPDATE recovery_windows SET expires_at = now() - interval '1 second' WHERE id = $1`, [mine.recovery_id]);
    expect((await handleRecoveryRelease({ pool, recoveryId: mine.recovery_id })).ok).toBe(true);

    const r = await handleKeyringUpdate({
      pool,
      cardHash: h.cardHash,
      body: (await signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), recovery_id: mine.recovery_id, device: devBody(dev) })) as never,
    });
    expect(r.ok).toBe(true);
    expect((await findRecoveryWindowById(pool, other.recovery_id))!.status).toBe('cancelled');
    expect((await handleRecoveryRelease({ pool, recoveryId: other.recovery_id })).ok).toBe(false);
    const cancelled = await h.jobs('recovery_cancelled');
    expect(new Set(cancelled.map((j) => j.to))).toEqual(new Set(['holder@example.com', '+15550003333', 'https://hooks.example.com/r3']));
    // The spent recovery itself is untouched by the sweep.
    expect((await findRecoveryWindowById(pool, mine.recovery_id))!.status).toBe('released');
  });
});
