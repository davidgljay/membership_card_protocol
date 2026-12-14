/**
 * Step 1.10 (D23) end to end against the REAL wallet-service handlers,
 * in-process, on Postgres (`source /tmp/wsenv.sh`; skipped without
 * `DATABASE_URL`). Every request the SDK makes is routed exactly as production
 * routes it (see `test/helpers/inProcessService.ts`), so these tests pin the
 * wire formats: signed-action messages, the device-add authorization, the
 * keyring PUT `device` object, WebAuthn assertions, the mailbox, and the
 * security-challenge / recovery-cancel assertions.
 *
 * Custody invariants checked here (wallet_backup_and_recovery.md v0.5):
 *  - no request the service receives carries the decryption_key, the primary
 *    card key, a device passkey output / PRF output, the target's ML-KEM
 *    private key or the transfer secret;
 *  - a wrong confirmation code, or a target entry the service swapped, stops
 *    the source before it unlocks anything;
 *  - an expired or already-used transfer window, or none, means the 72-hour path;
 *  - a suspended or removed device cannot unlock.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { randomBytes } from 'node:crypto';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { gcm } from '@noble/ciphers/aes.js';
import { base64UrlToBytes, bytesToBase64Url } from '@membership-card-protocol/app-sdk';
import { startInProcessService, type InProcessService } from '../helpers/inProcessService.js';
import { FakeAuthenticator } from '../helpers/webauthn.js';
import {
  makeStorage,
  makeSecureKeyProvider,
  makeWalletAppCard,
  makeRegisterSubCard,
  makeTrustingCardVerifier,
  recording,
  textContainsSecret,
} from '../helpers/walletFixtures.js';
import { setupWallet } from '../../src/wallet/setupWallet.js';
import { generatePaperSecret, paperVerifier, derivePaperWrapKey } from '../../src/wallet/paperRecovery.js';
import { initiateRecovery, releaseRecoveryKey, recoverWallet, shouldPromptCardMigration } from '../../src/wallet/recovery.js';
import { recoveryIdsFromUserHandle, findRecoveryIdsWithPasskey, findRecoveryIdsWithYubiKey } from '../../src/wallet/recoveryIds.js';
import { passkeyOutputFromPrf, deriveDecryptionKey } from '../../src/wallet/kdf.js';
import { encryptKeyring, decryptKeyring, computeKeyringId } from '../../src/wallet/keyring.js';
import {
  passkeyLogin,
  withUnlockedWallet,
  signedRequestBody,
  DeviceAccessError,
  WalletMigrationRequiredError,
  loadDeviceCredentialId,
} from '../../src/wallet/deviceSession.js';
import {
  beginDeviceAddAsTarget,
  previewDeviceAdd,
  openTransferWindow,
  authorizeDeviceAdd,
  completeDeviceAddAsTarget,
  getPendingDeviceAdd,
} from '../../src/wallet/transfer.js';
import {
  listDevices,
  listRecoveries,
  removeDevice,
  cancelSecurityAction,
  approveRecovery,
  cancelRecoveryFromDevice,
  cancelRecoveryWithBackupFactor,
  addBackupsFromDevice,
  removeBackup,
  migrateToDeviceWrappers,
} from '../../src/wallet/devices.js';
import { encryptDetailsProfiles, uploadEncryptedDetailsBlob, restoreDetailsBackup } from '../../src/details/backup.js';
import { DetailsProfileStore, type DetailsProfileSet } from '../../src/details/profile.js';
import type { KeyringEntry } from '../../src/wallet/keyring.js';

const SERVICE_URL = 'http://localhost:3000';
const NOTIFY = { email: 'holder@example.com' };
const utf8 = (s: string) => new TextEncoder().encode(s);

let svc: InProcessService;

type Recorded = ReturnType<typeof recording>;

interface Wallet {
  transport: Recorded;
  auth: FakeAuthenticator;
  storage: ReturnType<typeof makeStorage>;
  cardHash: string;
  deviceCredentialId: Uint8Array;
  syncedCredentialId: Uint8Array;
  syncedBackupId: string;
  unlock: { transport: Recorded; passkeyProvider: FakeAuthenticator; cardHash: string; storageProvider: ReturnType<typeof makeStorage> };
}

async function newWallet(): Promise<Wallet> {
  const transport = recording(svc.transport);
  const auth = new FakeAuthenticator();
  const storage = makeStorage();
  const r = await setupWallet({
    passkeyProvider: auth,
    storageProvider: storage,
    transport,
    secureKeyProvider: makeSecureKeyProvider(),
    walletAppCard: makeWalletAppCard(),
    registerSubCard: makeRegisterSubCard().fn,
    cardVerifier: makeTrustingCardVerifier(),
    capabilities: ['auth_response'],
    notificationChannels: NOTIFY,
  });
  return {
    transport,
    auth,
    storage,
    cardHash: r.cardHash,
    deviceCredentialId: r.passkeyCredentialId,
    syncedCredentialId: auth.credentials[1]!.id,
    syncedBackupId: r.syncedPasskeyBackupId,
    unlock: { transport, passkeyProvider: auth, cardHash: r.cardHash, storageProvider: storage },
  };
}

interface Target {
  transport: Recorded;
  auth: FakeAuthenticator;
  storage: ReturnType<typeof makeStorage>;
  secureKeyProvider: ReturnType<typeof makeSecureKeyProvider>;
  registerSubCard: ReturnType<typeof makeRegisterSubCard>;
}

function newTarget(): Target {
  return {
    transport: recording(svc.transport),
    auth: new FakeAuthenticator(),
    storage: makeStorage(),
    secureKeyProvider: makeSecureKeyProvider(),
    registerSubCard: makeRegisterSubCard(),
  };
}

const begin = (t: Target, description = 'Laptop (Chrome on Windows)') =>
  beginDeviceAddAsTarget({
    transport: t.transport,
    passkeyProvider: t.auth,
    storageProvider: t.storage,
    serviceUrl: SERVICE_URL,
    deviceDescription: description,
    hardwareBackedKeyStorage: true,
  });

const complete = (t: Target) =>
  completeDeviceAddAsTarget({
    transport: t.transport,
    passkeyProvider: t.auth,
    storageProvider: t.storage,
    secureKeyProvider: t.secureKeyProvider,
    walletAppCard: makeWalletAppCard(),
    registerSubCard: t.registerSubCard.fn,
    cardVerifier: makeTrustingCardVerifier(),
    capabilities: ['auth_response'],
  });

const targetUnlock = (t: Target, cardHash: string) => ({ transport: t.transport, passkeyProvider: t.auth, cardHash, storageProvider: t.storage });

/** Copies of the wallet's secrets, through the SDK's own unlock (for the custody checks). */
async function secretsOf(unlock: Wallet['unlock']) {
  return withUnlockedWallet(unlock, async (w) => ({
    decryptionKey: w.decryptionKey.slice(),
    primarySecretKey: w.primarySecretKey.slice(),
    serviceSecret: w.serviceSecret.slice(),
    devicePasskeyOutput: w.devicePasskeyOutput.slice(),
    keyringId: w.keyringId,
    sessionToken: w.sessionToken,
  }));
}

/** Opens the target's pending state the way the SDK does (PRF-sealed), to get the KEM private key and transfer secret for the custody checks. */
async function pendingSecrets(t: Target): Promise<{ kemSk: Uint8Array; transferSecret: Uint8Array }> {
  const rec = JSON.parse(new TextDecoder().decode((await t.storage.get('device-add-pending'))!)) as { credential_id: string; sealed: string };
  const prf = t.auth.prfFor(base64UrlToBytes(rec.credential_id));
  const key = hkdf(sha3_256, passkeyOutputFromPrf(prf), utf8(rec.credential_id), utf8('card-protocol-transfer-pending-v1'), 32);
  const sealed = base64UrlToBytes(rec.sealed);
  const state = JSON.parse(new TextDecoder().decode(gcm(key, sealed.slice(0, 12), utf8(rec.credential_id)).decrypt(sealed.slice(12)))) as {
    kem_sk: string;
    transfer_secret: string;
  };
  return { kemSk: base64UrlToBytes(state.kem_sk), transferSecret: base64UrlToBytes(state.transfer_secret) };
}

function expectNoSecretsSent(transports: Recorded[], secrets: Record<string, Uint8Array>) {
  for (const t of transports) {
    for (const req of t.requests) {
      for (const [name, secret] of Object.entries(secrets)) {
        expect(textContainsSecret(req.bodyText + JSON.stringify(req.headers), secret), `${name} sent in ${req.method} ${req.path}`).toBe(false);
      }
    }
  }
}

async function addTargetImmediately(w: Wallet, t: Target = newTarget()) {
  const pairing = await begin(t);
  const win = await openTransferWindow(w.unlock);
  const auth = await authorizeDeviceAdd({
    ...w.unlock,
    pairing: pairing.qrPayload,
    confirmationCode: pairing.confirmationCode,
    transferWindowId: win.transferWindowId,
    serviceUrl: SERVICE_URL,
  });
  expect(auth).toMatchObject({ ok: true, path: 'immediate' });
  const done = await complete(t);
  if (done.status !== 'completed') throw new Error(`device add did not complete: ${JSON.stringify(done)}`);
  return { t, pairing, done };
}

describe.skipIf(!process.env['DATABASE_URL'])('multi-device wallets against the real wallet-service handlers (Step 1.10)', () => {
  beforeAll(async () => {
    svc = await startInProcessService();
  });
  afterAll(async () => {
    await svc?.close();
  });

  it('setupWallet (v0.5): the service stores this device\'s wrapper, hands it back on GET service-secret, and it opens the cached keyring', async () => {
    const w = await newWallet();
    const s = await secretsOf(w.unlock);
    expect(s.decryptionKey).toHaveLength(32);
    // The v0.4 derivation is NOT the key: the wallet key is random, independent of the passkey and secret.
    expect(Buffer.from(deriveDecryptionKey(s.devicePasskeyOutput, s.serviceSecret)).equals(Buffer.from(s.decryptionKey))).toBe(false);
    const [row] = await svc.query<{ device_wrapper: string; webauthn_public_key: string }>(
      'SELECT device_wrapper, webauthn_public_key FROM holder_devices WHERE webauthn_credential_id = $1',
      [bytesToBase64Url(w.deviceCredentialId)]
    );
    expect(row!.device_wrapper).toBeTruthy();
    expect(base64UrlToBytes(row!.webauthn_public_key)).toEqual(w.auth.coseFor(w.deviceCredentialId));
    // The synced passkey backup carries its cancel credential (COSE key of the backup passkey).
    const [backup] = await svc.query<{ cancel_credential: { webauthn_credential_id: string; webauthn_public_key: string } }>(
      'SELECT cancel_credential FROM backup_registrations WHERE id = $1',
      [w.syncedBackupId]
    );
    expect(backup!.cancel_credential.webauthn_credential_id).toBe(bytesToBase64Url(w.syncedCredentialId));
    expect(base64UrlToBytes(backup!.cancel_credential.webauthn_public_key)).toEqual(w.auth.coseFor(w.syncedCredentialId));
    expectNoSecretsSent([w.transport], { decryptionKey: s.decryptionKey, primarySecretKey: s.primarySecretKey, devicePasskeyOutput: s.devicePasskeyOutput });
  });

  it('Process 4, transfer window: QR pairing, matching codes, immediate add; the new device unlocks on its own and the service never sees a secret', async () => {
    const w = await newWallet();
    const before = await secretsOf(w.unlock);

    // Holder details exist on the source and must follow the wallet to the new device.
    const profiles: DetailsProfileSet = {
      version: 1,
      profiles: { home: { card: 'home', fields: { display_name: { value: 'Ada', share_default: 'ask' } }, updated_at: new Date().toISOString() } },
    };
    const session = await passkeyLogin(w.unlock);
    await uploadEncryptedDetailsBlob({ transport: w.transport, sessionToken: session.sessionToken, cardHash: w.cardHash, blob: encryptDetailsProfiles(profiles, before.decryptionKey) });

    const t = newTarget();
    const pairing = await begin(t);
    expect(pairing.words).toHaveLength(24);
    expect(pairing.confirmationCode).toMatch(/^\d{6}$/);
    const pending = await pendingSecrets(t);
    expect(await getPendingDeviceAdd(t.storage)).toMatchObject({ transferId: pairing.transferId });

    const preview = await previewDeviceAdd({ transport: w.transport, pairing: pairing.qrPayload, serviceUrl: SERVICE_URL });
    expect(preview).toMatchObject({ ok: true, confirmationCode: pairing.confirmationCode, targetDescription: 'Laptop (Chrome on Windows)' });

    const win = await openTransferWindow(w.unlock);
    const authorized = await authorizeDeviceAdd({
      ...w.unlock,
      pairing: pairing.qrPayload,
      confirmationCode: pairing.confirmationCode,
      transferWindowId: win.transferWindowId,
      serviceUrl: SERVICE_URL,
    });
    expect(authorized).toMatchObject({ ok: true, path: 'immediate' });
    expect(authorized.ok && authorized.securityActionId).toBeFalsy();

    // The window was consumed by this add.
    const [winRow] = await svc.query<{ consumed_by: string }>('SELECT consumed_by FROM transfer_windows WHERE id = $1', [win.transferWindowId]);
    expect(winRow!.consumed_by).toBe(pairing.transferId);

    const done = await complete(t);
    expect(done.status).toBe('completed');
    if (done.status !== 'completed') return;
    expect(done.cardHash).toBe(w.cardHash);
    expect(done.detailsRestore).toBe('restored');
    expect(await new DetailsProfileStore(t.storage).load()).toEqual(profiles);
    expect(done.subCard.ok).toBe(true);
    expect(t.registerSubCard.documents).toHaveLength(1);
    expect(await getPendingDeviceAdd(t.storage)).toBeNull();
    expect(await loadDeviceCredentialId(t.storage)).toEqual(pairing.credentialId);

    // The mailbox is gone after the single read.
    const [tr] = await svc.query<{ mailbox_blob: string | null; status: string }>('SELECT mailbox_blob, status FROM transfer_sessions WHERE transfer_id = $1', [
      pairing.transferId,
    ]);
    expect(tr!.mailbox_blob).toBeNull();

    // The new device unlocks by itself: same key and keyring, its own wrapper.
    const after = await secretsOf(targetUnlock(t, w.cardHash));
    expect(after.decryptionKey).toEqual(before.decryptionKey);
    expect(after.primarySecretKey).toEqual(before.primarySecretKey);
    expect(after.keyringId).toBe(before.keyringId);
    expect(after.devicePasskeyOutput).not.toEqual(before.devicePasskeyOutput);
    const wrappers = await svc.query<{ device_wrapper: string }>('SELECT device_wrapper FROM holder_devices WHERE webauthn_credential_id = ANY($1)', [
      [bytesToBase64Url(w.deviceCredentialId), bytesToBase64Url(pairing.credentialId)],
    ]);
    expect(new Set(wrappers.map((r) => r.device_wrapper)).size).toBe(2);

    const list = await listDevices({ transport: t.transport, cardHash: w.cardHash, sessionToken: done.sessionToken });
    expect(list).toHaveLength(2);
    expect(list.find((d) => d.isCurrent)).toMatchObject({ deviceId: done.deviceId, addedViaTransfer: true, status: 'active', description: 'Laptop (Chrome on Windows)' });
    expect(list.find((d) => !d.isCurrent)).toMatchObject({ addedViaTransfer: false, status: 'active' });

    expectNoSecretsSent([w.transport, t.transport], {
      decryptionKey: before.decryptionKey,
      primarySecretKey: before.primarySecretKey,
      sourcePasskeyOutput: before.devicePasskeyOutput,
      sourcePrf: w.auth.prfFor(w.deviceCredentialId),
      targetPasskeyOutput: after.devicePasskeyOutput,
      targetPrf: t.auth.prfFor(pairing.credentialId),
      kemSecretKey: pending.kemSk,
      transferSecret: pending.transferSecret,
    });
    // The target entry the service stored carries a MAC, not the secret.
    expect(JSON.stringify((await svc.query('SELECT target_entry FROM transfer_sessions WHERE transfer_id = $1', [pairing.transferId]))[0])).not.toContain(
      bytesToBase64Url(pending.transferSecret)
    );
  });

  it('typed 24 words, no transfer window: the 72-hour path; the target waits (425) until the action executes, then completes', async () => {
    const w = await newWallet();
    const t = newTarget();
    const pairing = await begin(t);
    const authorized = await authorizeDeviceAdd({ ...w.unlock, pairing: pairing.words.join(' '), confirmationCode: pairing.confirmationCode });
    expect(authorized).toMatchObject({ ok: true, path: 'delayed' });
    if (!authorized.ok) return;
    expect(new Date(authorized.releasesAt).getTime() - Date.now()).toBeGreaterThan(71 * 3_600_000);

    const promptsBefore = t.auth.calls.length;
    const waiting = await complete(t);
    expect(waiting).toMatchObject({ status: 'waiting' });
    expect((waiting as { retryAfterSeconds: number }).retryAfterSeconds).toBeGreaterThan(0);
    expect(t.auth.calls.length).toBe(promptsBefore + 1); // unlocked the sealed KEM key, got 425, nothing consumed
    expect(await getPendingDeviceAdd(t.storage)).not.toBeNull();

    // 72 hours pass: the action executes and the mailbox's releases_at is reached.
    await svc.elapseAndExecute(authorized.securityActionId!);
    await svc.query(`UPDATE transfer_sessions SET releases_at = now() - interval '1 second' WHERE transfer_id = $1`, [pairing.transferId]);
    const done = await complete(t);
    expect(done.status).toBe('completed');
    const s = await secretsOf(targetUnlock(t, w.cardHash));
    expect(s.decryptionKey).toEqual((await secretsOf(w.unlock)).decryptionKey);
  });

  it('a delayed add cancelled from the source device leaves the target with "gone" and no pending state', async () => {
    const w = await newWallet();
    const t = newTarget();
    const pairing = await begin(t);
    const authorized = await authorizeDeviceAdd({ ...w.unlock, pairing: pairing.qrPayload, confirmationCode: pairing.confirmationCode });
    expect(authorized).toMatchObject({ ok: true, path: 'delayed' });
    if (!authorized.ok) return;

    const cancelled = await cancelSecurityAction({
      transport: w.transport,
      cardHash: w.cardHash,
      securityActionId: authorized.securityActionId!,
      auth: { kind: 'device', passkeyProvider: w.auth, storageProvider: w.storage },
    });
    expect(cancelled).toEqual({ ok: true, securityActionId: authorized.securityActionId });

    expect(await complete(t)).toMatchObject({ status: 'gone' });
    expect(await getPendingDeviceAdd(t.storage)).toBeNull();
    // Executing the (cancelled) action changes nothing.
    await svc.elapseAndExecute(authorized.securityActionId!);
    const session = await passkeyLogin(w.unlock);
    expect(await listDevices({ transport: w.transport, cardHash: w.cardHash, sessionToken: session.sessionToken })).toHaveLength(1);
  });

  it('a transfer window already consumed, or expired, falls back to the 72-hour path', async () => {
    const w = await newWallet();
    const win = await openTransferWindow(w.unlock);
    const t1 = newTarget();
    const p1 = await begin(t1);
    expect(
      await authorizeDeviceAdd({ ...w.unlock, pairing: p1.qrPayload, confirmationCode: p1.confirmationCode, transferWindowId: win.transferWindowId })
    ).toMatchObject({ ok: true, path: 'immediate' });

    const t2 = newTarget();
    const p2 = await begin(t2);
    const second = await authorizeDeviceAdd({ ...w.unlock, pairing: p2.qrPayload, confirmationCode: p2.confirmationCode, transferWindowId: win.transferWindowId });
    expect(second).toMatchObject({ ok: true, path: 'delayed' });
    expect(second.ok && second.securityActionId).toBeTruthy();

    const expired = await openTransferWindow(w.unlock);
    await svc.query(`UPDATE transfer_windows SET expires_at = now() - interval '1 second' WHERE id = $1`, [expired.transferWindowId]);
    const t3 = newTarget();
    const p3 = await begin(t3);
    expect(
      await authorizeDeviceAdd({ ...w.unlock, pairing: p3.qrPayload, confirmationCode: p3.confirmationCode, transferWindowId: expired.transferWindowId })
    ).toMatchObject({ ok: true, path: 'delayed' });
  });

  it('a wrong confirmation code stops the source before any unlock, signature or upload', async () => {
    const w = await newWallet();
    const t = newTarget();
    const pairing = await begin(t);
    const wrong = String((Number(pairing.confirmationCode) + 1) % 1_000_000).padStart(6, '0');
    const prompts = w.auth.calls.length;
    const requests = w.transport.requests.length;
    expect(await authorizeDeviceAdd({ ...w.unlock, pairing: pairing.qrPayload, confirmationCode: wrong })).toEqual({ ok: false, reason: 'confirmation_mismatch' });
    expect(await authorizeDeviceAdd({ ...w.unlock, pairing: pairing.qrPayload, confirmationCode: '' })).toEqual({ ok: false, reason: 'confirmation_mismatch' });
    expect(w.auth.calls.length).toBe(prompts);
    // Only the two target-entry reads.
    expect(w.transport.requests.slice(requests).map((r) => `${r.method} ${r.path}`)).toEqual([
      `GET /transfer/${pairing.transferId}/target`,
      `GET /transfer/${pairing.transferId}/target`,
    ]);
    const [tr] = await svc.query<{ status: string }>('SELECT status FROM transfer_sessions WHERE transfer_id = $1', [pairing.transferId]);
    expect(tr!.status).toBe('open');
  });

  it('a target entry swapped by the service (substituted KEM key, or another transfer\'s entry) fails the MAC check', async () => {
    const w = await newWallet();
    const t = newTarget();
    const pairing = await begin(t);
    const attacker = newTarget();
    const attackerPairing = await begin(attacker);

    // (a) The attacker's own entry, MAC'd under the attacker's secret.
    const [attackerRow] = await svc.query<{ target_entry: unknown }>('SELECT target_entry FROM transfer_sessions WHERE transfer_id = $1', [attackerPairing.transferId]);
    await svc.query('UPDATE transfer_sessions SET target_entry = $2 WHERE transfer_id = $1', [pairing.transferId, JSON.stringify(attackerRow!.target_entry)]);
    expect(await previewDeviceAdd({ transport: w.transport, pairing: pairing.qrPayload })).toEqual({ ok: false, reason: 'mac_mismatch' });
    // Even with the code the attacker's screen shows, the source refuses.
    expect(await authorizeDeviceAdd({ ...w.unlock, pairing: pairing.qrPayload, confirmationCode: attackerPairing.confirmationCode })).toEqual({
      ok: false,
      reason: 'mac_mismatch',
    });

    // (b) A genuine entry with only kem_pk replaced by the attacker's (MAC left as it was).
    const attackerKemPk = (attackerRow!.target_entry as { body: { kem_pk: string } }).body.kem_pk;
    const t2 = newTarget();
    const p2 = await begin(t2);
    const [row2] = await svc.query<{ target_entry: { body: Record<string, unknown>; mac: string } }>('SELECT target_entry FROM transfer_sessions WHERE transfer_id = $1', [
      p2.transferId,
    ]);
    const swapped = { ...row2!.target_entry, body: { ...row2!.target_entry.body, kem_pk: attackerKemPk } };
    await svc.query('UPDATE transfer_sessions SET target_entry = $2 WHERE transfer_id = $1', [p2.transferId, JSON.stringify(swapped)]);
    expect(await previewDeviceAdd({ transport: w.transport, pairing: p2.qrPayload })).toEqual({ ok: false, reason: 'mac_mismatch' });
    expect(await authorizeDeviceAdd({ ...w.unlock, pairing: p2.qrPayload, confirmationCode: p2.confirmationCode })).toEqual({ ok: false, reason: 'mac_mismatch' });
  });

  it('refuses a pairing QR from another wallet service, and an already-authorized transfer', async () => {
    const w = await newWallet();
    const t = newTarget();
    const pairing = await begin(t);
    expect(await previewDeviceAdd({ transport: w.transport, pairing: pairing.qrPayload, serviceUrl: 'https://other.example' })).toEqual({
      ok: false,
      reason: 'wrong_service',
    });
    await authorizeDeviceAdd({ ...w.unlock, pairing: pairing.qrPayload, confirmationCode: pairing.confirmationCode });
    expect(await previewDeviceAdd({ transport: w.transport, pairing: pairing.qrPayload })).toEqual({ ok: false, reason: 'already_authorized' });
  });

  it('a pending recovery blocks a device add (409 → recovery_pending)', async () => {
    const w = await newWallet();
    await svc.createRecoveryWindow(w.syncedBackupId);
    const t = newTarget();
    const pairing = await begin(t);
    expect(await authorizeDeviceAdd({ ...w.unlock, pairing: pairing.qrPayload, confirmationCode: pairing.confirmationCode })).toMatchObject({
      ok: false,
      reason: 'recovery_pending',
      status: 409,
    });
  });

  it('Process 5: removing another device suspends it (it cannot unlock); a backup factor restores it and suspends the remover', async () => {
    const w = await newWallet();
    const { t, done } = await addTargetImmediately(w);

    const removed = await removeDevice({
      transport: w.transport,
      cardHash: w.cardHash,
      deviceId: done.deviceId,
      reason: 'lost',
      auth: { kind: 'device', passkeyProvider: w.auth, storageProvider: w.storage },
    });
    expect(removed).toMatchObject({ ok: true, status: 'suspended' });
    if (!removed.ok) return;
    expect(removed.securityActionId).toBeTruthy();
    expect(new Date(removed.suspendedUntil!).getTime() - Date.now()).toBeGreaterThan(71 * 3_600_000);

    // The suspended device cannot unlock (nor even log in). The service's login
    // challenge only serves ACTIVE devices, so a suspended one is refused there
    // with 404 and surfaces as 'not_found' (the 403 'suspended' answer is only
    // reachable if the suspension lands between challenge and login).
    await expect(secretsOf(targetUnlock(t, w.cardHash))).rejects.toMatchObject({ code: 'not_found' });
    await expect(passkeyLogin(targetUnlock(t, w.cardHash))).rejects.toBeInstanceOf(DeviceAccessError);

    // A device cannot cancel a removal: only a backup factor restores.
    expect(
      await cancelSecurityAction({
        transport: w.transport,
        cardHash: w.cardHash,
        securityActionId: removed.securityActionId!,
        auth: { kind: 'device', passkeyProvider: w.auth, storageProvider: w.storage },
      })
    ).toMatchObject({ ok: false, status: 403, reason: 'restore_needs_backup_factor' });

    const restored = await removeDevice({
      transport: w.transport,
      cardHash: w.cardHash,
      deviceId: done.deviceId,
      backupFactorAction: 'restore',
      auth: { kind: 'backup_factor', passkeyProvider: w.auth, credentialId: w.syncedCredentialId },
    });
    expect(restored).toMatchObject({ ok: true, status: 'active' });

    // OQ-DEVICE-4: the device that removed it is now suspended; the restored one unlocks again.
    await expect(secretsOf(w.unlock)).rejects.toMatchObject({ code: 'not_found' });
    const s = await secretsOf(targetUnlock(t, w.cardHash));
    expect(s.decryptionKey).toHaveLength(32);
  });

  it('cancelling a device removal with a backup factor restores the device', async () => {
    const w = await newWallet();
    const { t, done } = await addTargetImmediately(w);
    const removed = await removeDevice({
      transport: t.transport,
      cardHash: w.cardHash,
      deviceId: (await listDevices({ transport: t.transport, cardHash: w.cardHash, sessionToken: done.sessionToken })).find((d) => !d.isCurrent)!.deviceId,
      reason: 'not_mine',
      auth: { kind: 'device', passkeyProvider: t.auth, storageProvider: t.storage },
    });
    expect(removed).toMatchObject({ ok: true, status: 'suspended' });
    if (!removed.ok) return;
    await expect(secretsOf(w.unlock)).rejects.toMatchObject({ code: 'not_found' });
    const cancel = await cancelSecurityAction({
      transport: w.transport,
      cardHash: w.cardHash,
      securityActionId: removed.securityActionId!,
      auth: { kind: 'backup_factor', passkeyProvider: w.auth, credentialId: w.syncedCredentialId },
    });
    expect(cancel).toEqual({ ok: true, securityActionId: removed.securityActionId });
    expect((await secretsOf(w.unlock)).decryptionKey).toHaveLength(32);
  });

  it('retiring this device removes it at once, wipes its local wallet state, and it can no longer log in', async () => {
    const w = await newWallet();
    const { t, done } = await addTargetImmediately(w);
    const subCardKeyId = done.status === 'completed' && done.subCard.ok ? done.subCard.subCardKeyId : 'device-sub-card';
    const result = await removeDevice({
      transport: t.transport,
      cardHash: w.cardHash,
      deviceId: done.deviceId,
      reason: 'retired',
      auth: { kind: 'device', passkeyProvider: t.auth, storageProvider: t.storage },
      retire: { secureKeyProvider: t.secureKeyProvider, subCardKeyId },
    });
    expect(result).toMatchObject({ ok: true, status: 'removed', localStateWiped: true });
    expect(await t.storage.get('keyring')).toBeUndefined();
    expect(await loadDeviceCredentialId(t.storage)).toBeUndefined();
    expect(await t.storage.get('holder-details-profiles')).toBeUndefined();
    expect(t.secureKeyProvider.keys.has(subCardKeyId)).toBe(false);
    await expect(passkeyLogin({ ...targetUnlock(t, w.cardHash), credentialId: done.credentialId })).rejects.toBeInstanceOf(DeviceAccessError);
    // The source is unaffected.
    expect((await secretsOf(w.unlock)).decryptionKey).toHaveLength(32);
  });

  it('a backup factor reverses a device add from the last 7 days', async () => {
    const w = await newWallet();
    const { t, done } = await addTargetImmediately(w);
    const reversed = await removeDevice({
      transport: w.transport,
      cardHash: w.cardHash,
      deviceId: done.deviceId,
      backupFactorAction: 'reverse',
      auth: { kind: 'backup_factor', passkeyProvider: w.auth, credentialId: w.syncedCredentialId },
    });
    expect(reversed).toMatchObject({ ok: true, status: 'removed', subCardStillActive: true });
    await expect(secretsOf(targetUnlock(t, w.cardHash))).rejects.toBeInstanceOf(DeviceAccessError);
    // The original device was not added by transfer: a backup factor cannot remove it.
    const session = await passkeyLogin(w.unlock);
    const self = (await listDevices({ transport: w.transport, cardHash: w.cardHash, sessionToken: session.sessionToken })).find((d) => d.isCurrent)!;
    expect(
      await removeDevice({
        transport: w.transport,
        cardHash: w.cardHash,
        deviceId: self.deviceId,
        backupFactorAction: 'reverse',
        auth: { kind: 'backup_factor', passkeyProvider: w.auth, credentialId: w.syncedCredentialId },
      })
    ).toMatchObject({ ok: false, status: 403, reason: 'forbidden' });
  });

  it('Process 2d: early approval needs an open transfer window, consumes it, and cannot be repeated', async () => {
    const w = await newWallet();
    const recovery = await svc.createRecoveryWindow(w.syncedBackupId);
    expect(
      await approveRecovery({ ...w.unlock, recoveryId: recovery.id, transferWindowId: '00000000-0000-4000-8000-000000000000' })
    ).toMatchObject({ ok: false, status: 403, reason: 'window_not_open' });

    const win = await openTransferWindow(w.unlock);
    const approved = await approveRecovery({ ...w.unlock, recoveryId: recovery.id, transferWindowId: win.transferWindowId });
    expect(approved).toMatchObject({ ok: true });
    const [row] = await svc.query<{ approved_at: string | null; approved_transfer_window_id: string }>(
      'SELECT approved_at, approved_transfer_window_id FROM recovery_windows WHERE id = $1',
      [recovery.id]
    );
    expect(row!.approved_at).not.toBeNull();
    expect(row!.approved_transfer_window_id).toBe(win.transferWindowId);
    const [winRow] = await svc.query<{ consumed_by: string }>('SELECT consumed_by FROM transfer_windows WHERE id = $1', [win.transferWindowId]);
    expect(winRow!.consumed_by).toBe(`recovery:${recovery.id}`);

    // An approved recovery is no longer cancellable.
    expect(await cancelRecoveryFromDevice({ ...w.unlock, recoveryId: recovery.id })).toMatchObject({ ok: false, status: 410, reason: 'not_cancellable' });
  });

  it('review 4 part 1: an early-approved recovery finishes as a device add — the new device gets its own wrapper; nothing is rotated, removed or cancelled', async () => {
    const w = await newWallet();
    const before = await secretsOf(w.unlock);
    const devicesBefore = await svc.query<{ id: string }>("SELECT d.id FROM holder_devices d JOIN holder_accounts a ON a.id = d.holder_id WHERE a.card_hash = $1 AND d.status = 'active'", [w.cardHash]);
    // The new phone: the synced passkey reached it (same FakeAuthenticator), its storage is empty.
    const newStorage = makeStorage();
    const t = recording(svc.transport);
    const started = await initiateRecovery(t, w.cardHash, w.syncedBackupId, { passkeyProvider: w.auth, storageProvider: newStorage }, { kind: 'webauthn', passkeyProvider: w.auth });
    const win = await openTransferWindow(w.unlock);
    expect(await approveRecovery({ ...w.unlock, recoveryId: started.recoveryId, transferWindowId: win.transferWindowId })).toMatchObject({ ok: true });

    const released = await releaseRecoveryKey(t, started.recoveryId);
    expect(released).toMatchObject({ status: 'released', approvedEarly: true });
    if (released.status !== 'released') throw new Error('not released');
    // The holder picks the synced passkey in the platform's passkey sheet.
    w.auth.discoverable = w.syncedCredentialId;
    const recovered = await recoverWallet({
      transport: t,
      storageProvider: newStorage,
      secureKeyProvider: makeSecureKeyProvider(),
      passkeyProvider: w.auth,
      walletAppCard: makeWalletAppCard(),
      registerSubCard: makeRegisterSubCard().fn,
      cardVerifier: makeTrustingCardVerifier(),
      capabilities: ['auth_response'],
      cardHash: w.cardHash,
      method: 'synced_passkey',
      wrappedBlob: released.wrappedBlob,
      keyringId: released.keyringId,
      recoveryId: started.recoveryId,
      deviceDescription: 'Recovered phone',
    });
    expect(recovered.completion).toBe('device_added');
    expect(recovered.keyringId).toBe(before.keyringId);
    expect(recovered.backupsNeedReRegistration).toBe(false);
    expect(recovered.subCardDeregistrations).toBeUndefined();

    // The old device is untouched and still unlocks to the same keys.
    const after = await secretsOf(w.unlock);
    expect(after.serviceSecret).toEqual(before.serviceSecret);
    expect(after.decryptionKey).toEqual(before.decryptionKey);
    expect(after.keyringId).toBe(before.keyringId);
    // The new device unlocks on its own, through its own wrapper, to the same decryption_key.
    const mine = await secretsOf({ transport: t, passkeyProvider: w.auth, cardHash: w.cardHash, storageProvider: newStorage });
    expect(mine.decryptionKey).toEqual(before.decryptionKey);
    const [added] = await svc.query<{ status: string; has_wrapper: boolean; description: string }>(
      'SELECT status, device_wrapper IS NOT NULL AS has_wrapper, description FROM holder_devices WHERE added_via_recovery_id = $1',
      [started.recoveryId]
    );
    expect(added).toEqual({ status: 'active', has_wrapper: true, description: 'Recovered phone' });
    const devicesAfter = await svc.query<{ id: string }>("SELECT d.id FROM holder_devices d JOIN holder_accounts a ON a.id = d.holder_id WHERE a.card_hash = $1 AND d.status = 'active'", [w.cardHash]);
    expect(devicesAfter.length).toBe(devicesBefore.length + 1);
    // The recovery is spent and its backups stay registered.
    const [rw] = await svc.query<{ rotation_used_at: string | null }>('SELECT rotation_used_at FROM recovery_windows WHERE id = $1', [started.recoveryId]);
    expect(rw!.rotation_used_at).not.toBeNull();
    const [bk] = await svc.query<{ n: string }>("SELECT count(*)::text AS n FROM backup_registrations WHERE id = $1 AND removed_at IS NULL", [w.syncedBackupId]);
    expect(bk!.n).toBe('1');
    // Custody: no request carried a key.
    expectNoSecretsSent([t], { decryptionKey: before.decryptionKey, primarySecretKey: before.primarySecretKey, devicePasskeyOutput: mine.devicePasskeyOutput });
  });

  it('review 4 part 4: the synced passkey carries card_hash and backup_id in its user handle; a new device finds the account from it alone and starts a recovery', async () => {
    const w = await newWallet();
    // On the authenticator itself: the synced passkey was created with the
    // recovery ids as its user handle, the device-bound one with a random handle.
    const syncedHandle = w.auth.userHandleFor(w.syncedCredentialId);
    expect(syncedHandle).toHaveLength(49);
    expect(recoveryIdsFromUserHandle(syncedHandle)).toEqual({ cardHash: w.cardHash, backupId: w.syncedBackupId });
    expect(recoveryIdsFromUserHandle(w.auth.userHandleFor(w.deviceCredentialId))).toBeNull();
    expect(w.auth.calls.filter((c) => c.op === 'register' && c.userHandle !== undefined)).toHaveLength(1);

    // A new phone signed into the same platform account: the synced passkey
    // reached it, nothing else did. A credential-less assertion finds the account.
    const newPhone = new FakeAuthenticator();
    w.auth.syncTo(newPhone, w.syncedCredentialId);
    const found = await findRecoveryIdsWithPasskey(newPhone);
    expect(found.ids).toEqual({ cardHash: w.cardHash, backupId: w.syncedBackupId });
    expect(found.credentialId).toEqual(w.syncedCredentialId);
    expect(newPhone.calls).toHaveLength(1);
    expect(newPhone.calls[0]).toMatchObject({ op: 'assert' });
    expect(newPhone.calls[0]!.credentialId).toBeUndefined();

    // Those ids are enough to start the recovery at the service.
    const t = recording(svc.transport);
    const started = await initiateRecovery(t, found.ids!.cardHash, found.ids!.backupId, { passkeyProvider: newPhone, storageProvider: makeStorage() }, { kind: 'webauthn', passkeyProvider: newPhone });
    const [rw] = await svc.query<{ backup_reg_id: string }>('SELECT backup_reg_id FROM recovery_windows WHERE id = $1', [started.recoveryId]);
    expect(rw!.backup_reg_id).toBe(w.syncedBackupId);
    const [row] = await svc.query<{ type: string }>('SELECT type FROM backup_registrations WHERE id = $1', [w.syncedBackupId]);
    expect(row!.type).toBe('synced_passkey');
  });

  it('review 4 part 4: a passkey whose handle carries no ids (an older passkey) finds nothing', async () => {
    const old = new FakeAuthenticator();
    await old.register(randomBytes(32)); // no userHandle: a random one, as before
    const found = await findRecoveryIdsWithPasskey(old);
    expect(found.ids).toBeNull();
    expect(found.credentialId).toEqual(old.credentials[0]!.id);
  });

  it('recovery cancellation: from a device with the primary key; with a backup factor only if it is not the one that started it', async () => {
    const w = await newWallet();
    const r1 = await svc.createRecoveryWindow(w.syncedBackupId);
    expect(await cancelRecoveryFromDevice({ ...w.unlock, recoveryId: r1.id })).toEqual({ ok: true });

    // A second synced passkey backup (another credential), registered from the unlocked device.
    const other = new FakeAuthenticator();
    const added = await addBackupsFromDevice({ ...w.unlock, notificationChannels: NOTIFY, syncedPasskeyProvider: other });
    expect(added.syncedPasskeyBackupId).toBeTruthy();
    // Step 1.10: after the first setup a backup is a delayed security action;
    // it protects (and can cancel recoveries) only once its 72 hours pass.
    expect(added.pendingBackups).toHaveLength(1);

    const r2 = await svc.createRecoveryWindow(w.syncedBackupId);
    expect(await cancelRecoveryWithBackupFactor({ transport: w.transport, recoveryId: r2.id, passkeyProvider: other })).toMatchObject({ ok: false, status: 401 });
    await svc.elapseAndExecute(added.pendingBackups[0]!.securityActionId);
    // The backup that started it cannot cancel it.
    expect(await cancelRecoveryWithBackupFactor({ transport: w.transport, recoveryId: r2.id, passkeyProvider: w.auth, credentialId: w.syncedCredentialId })).toMatchObject({
      ok: false,
      status: 403,
      reason: 'not_allowed',
    });
    // A different backup factor can; its assertion's challenge is the recovery id.
    const cancelled = await cancelRecoveryWithBackupFactor({ transport: w.transport, recoveryId: r2.id, passkeyProvider: other });
    expect(cancelled).toEqual({ ok: true });
    expect(new TextDecoder().decode(other.calls.at(-1)!.challenge)).toBe(r2.id);
    const [row] = await svc.query<{ status: string }>('SELECT status FROM recovery_windows WHERE id = $1', [r2.id]);
    expect(row!.status).toBe('cancelled');
  });

  it('review 3: a paper backup added from the device starts a recovery only with the right code, against the real handlers', async () => {
    const w = await newWallet();
    const paperSecret = generatePaperSecret();
    try {
      const added = await addBackupsFromDevice({ ...w.unlock, notificationChannels: NOTIFY, syncedPasskey: false, paper: { paperSecret } });
      expect(added.paperBackupId).toBeTruthy();
      expect(added.pendingBackups.map((p) => p.type)).toEqual(['paper']);
      await svc.elapseAndExecute(added.pendingBackups[0]!.securityActionId);
      const [row] = await svc.query<{ type: string; paper_verifier: string; cancel_credential: unknown }>(
        'SELECT type, paper_verifier, cancel_credential FROM backup_registrations WHERE id = $1',
        [added.paperBackupId]
      );
      expect(row).toMatchObject({ type: 'paper', paper_verifier: paperVerifier(paperSecret), cancel_credential: null });

      const device = () => ({ passkeyProvider: new FakeAuthenticator(), storageProvider: makeStorage() });
      await expect(
        initiateRecovery(w.transport, w.cardHash, added.paperBackupId!, device(), { kind: 'paper', paperSecret: generatePaperSecret() })
      ).rejects.toMatchObject({ code: 'backup_proof_rejected', status: 401 });
      const started = await initiateRecovery(w.transport, w.cardHash, added.paperBackupId!, device(), { kind: 'paper', paperSecret });
      const [win] = await svc.query<{ status: string }>('SELECT status FROM recovery_windows WHERE id = $1', [started.recoveryId]);
      expect(win!.status).toBe('pending');
      // The service never received the paper secret or the wrap key.
      expectNoSecretsSent([w.transport], { paperSecret, wrapKey: derivePaperWrapKey(paperSecret) });
    } finally {
      paperSecret.fill(0);
    }
  });

  it('a YubiKey backup registered with its own cancel credential: OQ-DEVICE-2 cancellation rules hold end to end', async () => {
    const transport = recording(svc.transport);
    const auth = new FakeAuthenticator();
    const securityKey = new FakeAuthenticator();
    const storage = makeStorage();
    const r = await setupWallet({
      passkeyProvider: auth,
      storageProvider: storage,
      transport,
      secureKeyProvider: makeSecureKeyProvider(),
      walletAppCard: makeWalletAppCard(),
      registerSubCard: makeRegisterSubCard().fn,
      cardVerifier: makeTrustingCardVerifier(),
      capabilities: ['auth_response'],
      notificationChannels: NOTIFY,
      yubiKeyProvider: { deriveWrappingKey: async () => new Uint8Array(randomBytes(32)) },
      yubiKeyPin: '123456',
      yubiKeyCancelCredentialProvider: securityKey,
    });
    expect(r.yubiKeyBackupId).toBeTruthy();
    const [yk] = await svc.query<{ cancel_credential: { webauthn_credential_id: string; webauthn_public_key: string } }>(
      'SELECT cancel_credential FROM backup_registrations WHERE id = $1',
      [r.yubiKeyBackupId]
    );
    expect(yk!.cancel_credential.webauthn_credential_id).toBe(bytesToBase64Url(securityKey.credentials[0]!.id));
    expect(base64UrlToBytes(yk!.cancel_credential.webauthn_public_key)).toEqual(securityKey.coseFor(securityKey.credentials[0]!.id));

    const unlock = { transport, passkeyProvider: auth, cardHash: r.cardHash, storageProvider: storage };
    // A recovery started with the YubiKey: neither the primary card key, nor the YubiKey's own
    // cancel credential, nor (review 4 part 2) the synced passkey may cancel it.
    const byYubiKey = await svc.createRecoveryWindow(r.yubiKeyBackupId!);
    expect(await cancelRecoveryFromDevice({ ...unlock, recoveryId: byYubiKey.id })).toMatchObject({ ok: false, status: 403, reason: 'not_allowed' });
    expect(await cancelRecoveryWithBackupFactor({ transport, recoveryId: byYubiKey.id, passkeyProvider: securityKey })).toMatchObject({ ok: false, status: 403 });
    expect(await cancelRecoveryWithBackupFactor({ transport, recoveryId: byYubiKey.id, passkeyProvider: auth, credentialId: auth.credentials[1]!.id })).toMatchObject({ ok: false, status: 403 });
    const [stillPending] = await svc.query<{ status: string }>('SELECT status FROM recovery_windows WHERE id = $1', [byYubiKey.id]);
    expect(stillPending!.status).toBe('pending');
    // A recovery started with the synced passkey: the YubiKey's cancel credential cancels it.
    const bySynced = await svc.createRecoveryWindow(r.syncedPasskeyBackupId);
    expect(await cancelRecoveryWithBackupFactor({ transport, recoveryId: bySynced.id, passkeyProvider: securityKey })).toEqual({ ok: true });
  });

  it('v0.4 → v0.5 migration on first unlock: re-keys the keyring and details, installs the wrapper, new backups first, old ones scheduled for removal', async () => {
    const w = await newWallet();
    // Turn the account into a v0.4 one: keyring under KDF(passkey_output, service_secret), no device wrapper.
    const s = await secretsOf(w.unlock);
    const entries: KeyringEntry[] = await withUnlockedWallet(w.unlock, async (u) => u.entries.map((e) => ({ cardAddress: e.cardAddress, privateKey: e.privateKey.slice() })));
    const legacyKey = deriveDecryptionKey(s.devicePasskeyOutput, s.serviceSecret);
    const legacyBlob = encryptKeyring(entries, legacyKey);
    const signedBody = await signedRequestBody(w.transport, w.cardHash, s.primarySecretKey, 'keyring-update', {
      new_encrypted_keyring_blob: bytesToBase64Url(legacyBlob),
      rotate_service_secret: false,
      expected_keyring_id: computeKeyringId((await w.storage.get('keyring'))!),
    });
    const put = await w.transport.request(
      { kind: 'wallet_service' },
      {
        method: 'PUT',
        path: `/accounts/${w.cardHash}/keyring`,
        // Review 2 (H4): a keyring-only PUT needs a device session.
        headers: { 'content-type': 'application/json', authorization: `Bearer ${s.sessionToken}` },
        body: utf8(JSON.stringify(signedBody)),
      }
    );
    expect(put.status).toBe(200);
    await svc.query('UPDATE holder_devices SET device_wrapper = NULL WHERE webauthn_credential_id = $1', [bytesToBase64Url(w.deviceCredentialId)]);
    await w.storage.set('keyring', legacyBlob);
    const profiles: DetailsProfileSet = { version: 1, profiles: {} };
    const session = await passkeyLogin(w.unlock);
    await uploadEncryptedDetailsBlob({ transport: w.transport, sessionToken: session.sessionToken, cardHash: w.cardHash, blob: encryptDetailsProfiles(profiles, legacyKey) });

    await expect(openTransferWindow(w.unlock)).rejects.toBeInstanceOf(WalletMigrationRequiredError);

    const newSynced = new FakeAuthenticator();
    const migrated = await migrateToDeviceWrappers({
      ...w.unlock,
      notificationChannels: NOTIFY,
      syncedPasskeyProvider: newSynced,
      previousBackupIds: [w.syncedBackupId],
    });
    expect(migrated).toMatchObject({ details: 'migrated', paperBackupsVoided: true });
    expect(migrated.syncedPasskeyBackupId).toBeTruthy();
    // Step 1.10: not the first setup, so the new backup is a delayed security action.
    expect(migrated.pendingBackups).toMatchObject([{ type: 'synced_passkey', backupId: migrated.syncedPasskeyBackupId }]);
    expect(migrated.previousBackupRemovals).toHaveLength(1);
    expect(migrated.previousBackupRemovals[0]!.securityActionId).toBeTruthy();

    const blob = (await w.storage.get('keyring'))!;
    expect(computeKeyringId(blob)).toBe(migrated.keyringId);
    expect(() => decryptKeyring(blob, legacyKey)).toThrow();
    const after = await secretsOf(w.unlock);
    expect(after.decryptionKey).not.toEqual(legacyKey);
    expect(after.primarySecretKey).toEqual(s.primarySecretKey);
    expect(after.serviceSecret).toEqual(s.serviceSecret); // no rotation
    expect(await restoreDetailsBackup({ transport: w.transport, cardHash: w.cardHash, decryptionKey: after.decryptionKey })).toMatchObject({ status: 'restored' });

    // Backups were registered before the keyring was replaced.
    const paths = w.transport.requests.map((r) => `${r.method} ${r.path}`);
    const lastBackup = paths.lastIndexOf(`POST /accounts/${w.cardHash}/backups`);
    const lastPut = paths.lastIndexOf(`PUT /accounts/${w.cardHash}/keyring`);
    expect(lastBackup).toBeGreaterThan(-1);
    expect(lastBackup).toBeLessThan(lastPut);
    expectNoSecretsSent([w.transport], { newDecryptionKey: after.decryptionKey, legacyKey, primarySecretKey: s.primarySecretKey });

    // Running it again is refused: the device already has a wrapper.
    await expect(migrateToDeviceWrappers({ ...w.unlock, notificationChannels: NOTIFY, syncedPasskey: false })).rejects.toThrow(/already has a v0.5 device wrapper/);
  });

  // ─── Review 5 (spec-change-1.10-review5.md, approved by David as drafted, 2026-12-14) ───

  it('review 5 part 2: phone lost, YubiKey only: the new device reads the ids from the YubiKey, recovers after 72 hours, and is told to migrate the card', async () => {
    const setupTransport = recording(svc.transport);
    const phone = new FakeAuthenticator();
    const securityKey = new FakeAuthenticator();
    const yubiKeySecret = new Uint8Array(randomBytes(32));
    const yubiKeyProvider = { deriveWrappingKey: async (pin: string) => (pin === '123456' ? yubiKeySecret.slice() : new Uint8Array(randomBytes(32))) };
    const phoneStorage = makeStorage();
    const r = await setupWallet({
      passkeyProvider: phone,
      storageProvider: phoneStorage,
      transport: setupTransport,
      secureKeyProvider: makeSecureKeyProvider(),
      walletAppCard: makeWalletAppCard(),
      registerSubCard: makeRegisterSubCard().fn,
      cardVerifier: makeTrustingCardVerifier(),
      capabilities: ['auth_response'],
      notificationChannels: NOTIFY,
      yubiKeyProvider,
      yubiKeyPin: '123456',
      yubiKeyCancelCredentialProvider: securityKey,
    });
    const phoneUnlock = { transport: setupTransport, passkeyProvider: phone, cardHash: r.cardHash, storageProvider: phoneStorage };
    const before = await secretsOf(phoneUnlock);
    // On the security key: one discoverable credential, its handle the recovery ids of the YubiKey backup.
    expect(securityKey.credentials).toHaveLength(1);
    const handle = securityKey.userHandleFor(securityKey.credentials[0]!.id);
    expect(handle).toHaveLength(49);
    expect(recoveryIdsFromUserHandle(handle)).toEqual({ cardHash: r.cardHash, backupId: r.yubiKeyBackupId });
    const [row] = await svc.query<{ id: string; type: string }>('SELECT id, type FROM backup_registrations WHERE id = $1', [r.yubiKeyBackupId]);
    expect(row).toEqual({ id: r.yubiKeyBackupId, type: 'yubikey' });

    // The phone is lost. A new phone has nothing but the YubiKey: no synced
    // passkey (another platform account), no app record, no paper sheet.
    const newPhone = new FakeAuthenticator();
    const newStorage = makeStorage();
    const t = recording(svc.transport);
    const found = await findRecoveryIdsWithYubiKey(securityKey);
    expect(found.ids).toEqual({ cardHash: r.cardHash, backupId: r.yubiKeyBackupId });
    expect(securityKey.calls.at(-1)).toMatchObject({ op: 'assert' });
    expect(securityKey.calls.at(-1)!.credentialId).toBeUndefined(); // a discoverable-credential assertion
    expect(newPhone.calls).toHaveLength(0);

    const started = await initiateRecovery(
      t,
      found.ids!.cardHash,
      found.ids!.backupId,
      { passkeyProvider: newPhone, storageProvider: newStorage },
      { kind: 'webauthn', passkeyProvider: securityKey }
    );
    expect(await releaseRecoveryKey(t, started.recoveryId)).toMatchObject({ status: 'too_early' });
    // The 72 hours pass with nobody cancelling.
    await svc.query(`UPDATE recovery_windows SET expires_at = now() - interval '1 second' WHERE id = $1`, [started.recoveryId]);
    const released = await releaseRecoveryKey(t, started.recoveryId);
    if (released.status !== 'released') throw new Error(`not released: ${JSON.stringify(released)}`);
    expect(released.approvedEarly).toBeFalsy();

    const recovered = await recoverWallet({
      transport: t,
      storageProvider: newStorage,
      secureKeyProvider: makeSecureKeyProvider(),
      passkeyProvider: newPhone,
      walletAppCard: makeWalletAppCard(),
      registerSubCard: makeRegisterSubCard().fn,
      cardVerifier: makeTrustingCardVerifier(),
      capabilities: ['auth_response'],
      cardHash: found.ids!.cardHash,
      method: 'yubikey',
      yubiKeyProvider,
      yubiKeyPin: '123456',
      wrappedBlob: released.wrappedBlob,
      keyringId: released.keyringId,
      recoveryId: started.recoveryId,
    });
    expect(recovered.completion).toBe('rotated');
    expect(recovered.backupsNeedReRegistration).toBe(true);
    // Review 5 part 1: the primary card key did not change, so the app prompts a card migration.
    expect(recovered.cardMigrationRecommended).toBe(true);
    expect(shouldPromptCardMigration(recovered)).toBe(true);

    const mine = await secretsOf({ transport: t, passkeyProvider: newPhone, cardHash: r.cardHash, storageProvider: newStorage });
    expect(mine.primarySecretKey).toEqual(before.primarySecretKey); // the primary card key is unchanged by a recovery
    expect(mine.decryptionKey).not.toEqual(before.decryptionKey);
    expect(mine.serviceSecret).not.toEqual(before.serviceSecret);
    // The lost phone is removed and can no longer unlock.
    await expect(secretsOf(phoneUnlock)).rejects.toBeInstanceOf(DeviceAccessError);
    // Custody: nothing secret reached the service on the new phone's requests.
    expectNoSecretsSent([t], {
      oldDecryptionKey: before.decryptionKey,
      newDecryptionKey: mine.decryptionKey,
      primarySecretKey: before.primarySecretKey,
      yubiKeyWrappingKey: yubiKeySecret,
      devicePasskeyOutput: mine.devicePasskeyOutput,
    });
  });

  it('review 6 L3: a YubiKey lookup that reaches the synced passkey is not_yubikey once the host knows the backup types', async () => {
    const phone = new FakeAuthenticator();
    const securityKey = new FakeAuthenticator();
    const r = await setupWallet({
      passkeyProvider: phone,
      storageProvider: makeStorage(),
      transport: recording(svc.transport),
      secureKeyProvider: makeSecureKeyProvider(),
      walletAppCard: makeWalletAppCard(),
      registerSubCard: makeRegisterSubCard().fn,
      cardVerifier: makeTrustingCardVerifier(),
      capabilities: ['auth_response'],
      notificationChannels: NOTIFY,
      yubiKeyProvider: { deriveWrappingKey: async () => new Uint8Array(randomBytes(32)) },
      yubiKeyPin: '123456',
      yubiKeyCancelCredentialProvider: securityKey,
    });
    // The host's record of the account's backups, as the service has them.
    const rows = await svc.query<{ id: string; type: 'synced_passkey' | 'yubikey' | 'paper' }>(
      'SELECT b.id, b.type FROM backup_registrations b WHERE b.id = ANY($1::uuid[])',
      [[r.syncedPasskeyBackupId, r.yubiKeyBackupId]]
    );
    const typeOf = new Map(rows.map((row) => [row.id, row.type]));
    expect(typeOf.get(r.syncedPasskeyBackupId)).toBe('synced_passkey');
    expect(typeOf.get(r.yubiKeyBackupId!)).toBe('yubikey');
    const backupTypeOf = (ids: { backupId: string }) => typeOf.get(ids.backupId) ?? null;

    // A provider that also offers platform passkeys: the synced passkey answers the credential-less assertion.
    const synced = phone.credentials.find((c) => recoveryIdsFromUserHandle(phone.userHandleFor(c.id))?.backupId === r.syncedPasskeyBackupId);
    if (!synced) throw new Error('no synced passkey on the phone');
    phone.discoverable = synced.id;
    const wrong = await findRecoveryIdsWithYubiKey(phone, { backupTypeOf });
    expect(wrong).toEqual({ ok: false, reason: 'not_yubikey', ids: null, credentialId: synced.id, backupType: 'synced_passkey' });

    // The security key itself (a roaming-only provider): confirmed.
    const right = await findRecoveryIdsWithYubiKey(securityKey, { backupTypeOf });
    expect(right).toMatchObject({ ok: true, ids: { cardHash: r.cardHash, backupId: r.yubiKeyBackupId }, backupType: 'yubikey' });
    expect(right.credentialId).toEqual(securityKey.credentials[0]!.id);
  });

  it('review 5 part 2: a YubiKey added later from an unlocked device also carries its backup ids', async () => {
    const w = await newWallet();
    const securityKey = new FakeAuthenticator();
    const added = await addBackupsFromDevice({
      ...w.unlock,
      notificationChannels: NOTIFY,
      syncedPasskey: false,
      yubiKey: { provider: { deriveWrappingKey: async () => new Uint8Array(randomBytes(32)) }, pin: '123456', cancelCredentialProvider: securityKey },
    });
    expect(added.yubiKeyBackupId).toBeTruthy();
    expect(added.pendingBackups).toMatchObject([{ type: 'yubikey', backupId: added.yubiKeyBackupId }]);
    expect((await findRecoveryIdsWithYubiKey(securityKey)).ids).toEqual({ cardHash: w.cardHash, backupId: added.yubiKeyBackupId });
  });

  it('review 5 part 1: an early-approved recovery does not prompt a card migration', async () => {
    const w = await newWallet();
    const newStorage = makeStorage();
    const t = recording(svc.transport);
    const started = await initiateRecovery(t, w.cardHash, w.syncedBackupId, { passkeyProvider: w.auth, storageProvider: newStorage }, { kind: 'webauthn', passkeyProvider: w.auth });
    const win = await openTransferWindow(w.unlock);
    expect(await approveRecovery({ ...w.unlock, recoveryId: started.recoveryId, transferWindowId: win.transferWindowId })).toMatchObject({ ok: true });
    const released = await releaseRecoveryKey(t, started.recoveryId);
    if (released.status !== 'released') throw new Error('not released');
    w.auth.discoverable = w.syncedCredentialId;
    const recovered = await recoverWallet({
      transport: t,
      storageProvider: newStorage,
      secureKeyProvider: makeSecureKeyProvider(),
      passkeyProvider: w.auth,
      walletAppCard: makeWalletAppCard(),
      registerSubCard: makeRegisterSubCard().fn,
      cardVerifier: makeTrustingCardVerifier(),
      capabilities: ['auth_response'],
      cardHash: w.cardHash,
      method: 'synced_passkey',
      wrappedBlob: released.wrappedBlob,
      keyringId: released.keyringId,
      recoveryId: started.recoveryId,
    });
    expect(recovered.completion).toBe('device_added');
    expect(recovered.cardMigrationRecommended).toBe(false);
    expect(shouldPromptCardMigration(recovered)).toBe(false);
  });

  it('review 5 part 1: cancelling from a device sends its session; listRecoveries shows the open recoveries to a device', async () => {
    const w = await newWallet();
    // Cancelling a pending add from the device: the primary card key's cancel carries the device's session.
    const t = newTarget();
    const pairing = await begin(t);
    const auth = await authorizeDeviceAdd({ ...w.unlock, pairing: pairing.qrPayload, confirmationCode: pairing.confirmationCode });
    expect(auth).toMatchObject({ ok: true, path: 'delayed' });
    if (!auth.ok) return;
    const actionId = auth.securityActionId!;
    const cancelled = await cancelSecurityAction({ transport: w.transport, cardHash: w.cardHash, securityActionId: actionId, auth: { kind: 'device', passkeyProvider: w.auth, storageProvider: w.storage } });
    expect(cancelled).toEqual({ ok: true, securityActionId: actionId });
    const req = w.transport.requests.filter((q) => q.path === `/security-actions/${actionId}/cancel`).at(-1)!;
    expect(req.headers['authorization']).toMatch(/^Bearer /);

    const session = await passkeyLogin(w.unlock);
    expect(await listRecoveries({ transport: w.transport, cardHash: w.cardHash, sessionToken: session.sessionToken })).toEqual([]);
    // A thief holding a device the synced passkey reached starts a recovery: the holder's app sees it.
    const thief = new FakeAuthenticator();
    w.auth.syncTo(thief, w.syncedCredentialId);
    const started = await initiateRecovery(recording(svc.transport), w.cardHash, w.syncedBackupId, { passkeyProvider: thief, storageProvider: makeStorage() }, { kind: 'webauthn', passkeyProvider: thief });
    const list = await listRecoveries({ transport: w.transport, cardHash: w.cardHash, sessionToken: session.sessionToken });
    expect(list).toEqual([
      {
        recoveryId: started.recoveryId,
        backupId: w.syncedBackupId,
        backupType: 'synced_passkey',
        initiatedAt: expect.any(String),
        releasesAt: started.expiresAt,
        status: 'pending',
        approved: false,
      },
    ]);
    await expect(listRecoveries({ transport: w.transport, cardHash: w.cardHash, sessionToken: 'not-a-token' })).rejects.toThrow();
  });
  it('a synced passkey added from an unlocked device carries card_hash and its backup_id in its user handle, as at setup', async () => {
    const w = await newWallet();
    const other = new FakeAuthenticator();
    const added = await addBackupsFromDevice({ ...w.unlock, notificationChannels: NOTIFY, syncedPasskeyProvider: other });
    const backupId = added.syncedPasskeyBackupId!;
    expect(added.pendingBackups).toMatchObject([{ type: 'synced_passkey', backupId }]);
    const credentialId = other.credentials[0]!.id;
    expect(other.calls.filter((c) => c.op === 'register')).toHaveLength(1);
    expect(recoveryIdsFromUserHandle(other.userHandleFor(credentialId))).toEqual({ cardHash: w.cardHash, backupId });

    // A new phone the passkey synced to finds the account from it alone.
    const newPhone = new FakeAuthenticator();
    other.syncTo(newPhone, credentialId);
    const found = await findRecoveryIdsWithPasskey(newPhone);
    expect(found).toEqual({ ids: { cardHash: w.cardHash, backupId }, credentialId });

    // Once the 72 hours pass, the service holds the registration under that very id, and the ids start a recovery.
    await svc.elapseAndExecute(added.pendingBackups[0]!.securityActionId);
    const [row] = await svc.query<{ type: string }>('SELECT type FROM backup_registrations WHERE id = $1 AND removed_at IS NULL', [backupId]);
    expect(row!.type).toBe('synced_passkey');
    const started = await initiateRecovery(recording(svc.transport), w.cardHash, backupId, { passkeyProvider: newPhone, storageProvider: makeStorage() }, { kind: 'webauthn', passkeyProvider: newPhone });
    const [rw] = await svc.query<{ backup_reg_id: string }>('SELECT backup_reg_id FROM recovery_windows WHERE id = $1', [started.recoveryId]);
    expect(rw!.backup_reg_id).toBe(backupId);
  });

  it('removeBackup: after a theft the holder schedules the stolen synced passkey\'s removal; the thief can\'t cancel it, and it ends his recovery', async () => {
    const w = await newWallet();
    // The thief holds a device the synced passkey reached and starts a recovery with it.
    const thief = new FakeAuthenticator();
    w.auth.syncTo(thief, w.syncedCredentialId);
    const started = await initiateRecovery(recording(svc.transport), w.cardHash, w.syncedBackupId, { passkeyProvider: thief, storageProvider: makeStorage() }, { kind: 'webauthn', passkeyProvider: thief });

    const before = Date.now();
    const removed = await removeBackup({ ...w.unlock, backupId: w.syncedBackupId });
    expect(removed).toEqual({ ok: true, removal: 'pending', securityActionId: expect.any(String), executeAt: expect.any(String) });
    if (!removed.ok) return;
    const delay = Date.parse(removed.executeAt) - before;
    expect(delay).toBeGreaterThan(71 * 3600_000);
    expect(delay).toBeLessThanOrEqual(73 * 3600_000);
    // The session and the primary card key's signed action, as wallet.md §7.12 requires.
    const req = w.transport.requests.filter((q) => q.method === 'DELETE' && q.path === `/accounts/${w.cardHash}/backups/${w.syncedBackupId}`).at(-1)!;
    expect(req.headers['authorization']).toMatch(/^Bearer /);
    expect(Object.keys(JSON.parse(req.bodyText) as object).sort()).toEqual(['challenge', 'signature']);
    const [action] = await svc.query<{ kind: string; ref: string; status: string }>('SELECT kind, ref, status FROM pending_security_actions WHERE id = $1', [removed.securityActionId]);
    expect(action).toEqual({ kind: 'backup_removal', ref: w.syncedBackupId, status: 'pending' });

    // Asking again while it is pending answers the same action.
    expect(await removeBackup({ ...w.unlock, backupId: w.syncedBackupId })).toEqual(removed);

    // The stolen passkey can't cancel its own removal. Review 7: the service
    // refuses any backup factor on a backup removal, and the SDK names it.
    expect(
      await cancelSecurityAction({
        transport: recording(svc.transport),
        cardHash: w.cardHash,
        securityActionId: removed.securityActionId,
        auth: { kind: 'backup_factor', passkeyProvider: thief, credentialId: w.syncedCredentialId },
      })
    ).toMatchObject({ ok: false, status: 403, reason: 'backup_removal_needs_primary_key' });

    // After 72 hours the registration is gone and the thief's recovery with it.
    await svc.elapseAndExecute(removed.securityActionId);
    const [bk] = await svc.query<{ removed: boolean }>('SELECT removed_at IS NOT NULL AS removed FROM backup_registrations WHERE id = $1', [w.syncedBackupId]);
    expect(bk!.removed).toBe(true);
    const [rw] = await svc.query<{ status: string }>('SELECT status FROM recovery_windows WHERE id = $1', [started.recoveryId]);
    expect(rw!.status).toBe('cancelled');

    // A removed backup, or an id the account never had, is not found.
    expect(await removeBackup({ ...w.unlock, backupId: w.syncedBackupId })).toMatchObject({ ok: false, status: 404, reason: 'not_found' });
    expect(await removeBackup({ ...w.unlock, backupId: '00000000-0000-4000-8000-000000000000' })).toMatchObject({ ok: false, status: 404, reason: 'not_found' });
  });

  it("review 7: no backup factor cancels another backup's removal (backup_removal_needs_primary_key); the holder's device does", async () => {
    const w = await newWallet();
    const yubiCredential = new FakeAuthenticator();
    const added = await addBackupsFromDevice({
      ...w.unlock,
      notificationChannels: NOTIFY,
      syncedPasskey: false,
      yubiKey: { provider: { deriveWrappingKey: async () => new Uint8Array(randomBytes(32)) }, pin: '123456', cancelCredentialProvider: yubiCredential },
    });
    await svc.elapseAndExecute(added.pendingBackups[0]!.securityActionId);
    const removed = await removeBackup({ ...w.unlock, backupId: w.syncedBackupId });
    if (!removed.ok) throw new Error(removed.message);

    // The YubiKey, another backup's factor, is refused too, with a clear reason.
    const [yk] = await svc.query<{ id: string }>(
      "SELECT cancel_credential ->> 'webauthn_credential_id' AS id FROM backup_registrations WHERE id = $1",
      [added.yubiKeyBackupId]
    );
    const byYubiKey = await cancelSecurityAction({
      transport: recording(svc.transport),
      cardHash: w.cardHash,
      securityActionId: removed.securityActionId,
      auth: { kind: 'backup_factor', passkeyProvider: yubiCredential, credentialId: base64UrlToBytes(yk!.id) },
    });
    expect(byYubiKey).toMatchObject({ ok: false, status: 403, reason: 'backup_removal_needs_primary_key' });
    const [pending] = await svc.query<{ status: string }>('SELECT status FROM pending_security_actions WHERE id = $1', [removed.securityActionId]);
    expect(pending!.status).toBe('pending');

    // The holder, from an active device, cancels it.
    const byDevice = await cancelSecurityAction({ transport: w.transport, cardHash: w.cardHash, securityActionId: removed.securityActionId, auth: { kind: 'device', passkeyProvider: w.auth, storageProvider: w.storage } });
    expect(byDevice).toEqual({ ok: true, securityActionId: removed.securityActionId });
    const [after] = await svc.query<{ status: string; cancelled_by: string }>('SELECT status, cancelled_by FROM pending_security_actions WHERE id = $1', [removed.securityActionId]);
    expect(after).toEqual({ status: 'cancelled', cancelled_by: 'primary_card_key' });
  });

  it('removeBackup: a YubiKey backup that started a pending recovery is held back (409 → recovery_pending)', async () => {
    const w = await newWallet();
    const added = await addBackupsFromDevice({
      ...w.unlock,
      notificationChannels: NOTIFY,
      syncedPasskey: false,
      yubiKey: { provider: { deriveWrappingKey: async () => new Uint8Array(randomBytes(32)) }, pin: '123456', cancelCredentialProvider: new FakeAuthenticator() },
    });
    await svc.elapseAndExecute(added.pendingBackups[0]!.securityActionId);
    await svc.createRecoveryWindow(added.yubiKeyBackupId!);
    expect(await removeBackup({ ...w.unlock, backupId: added.yubiKeyBackupId! })).toMatchObject({ ok: false, status: 409, reason: 'recovery_pending' });
    const [n] = await svc.query<{ n: string }>("SELECT count(*)::text AS n FROM pending_security_actions WHERE kind = 'backup_removal' AND ref = $1", [added.yubiKeyBackupId]);
    expect(n!.n).toBe('0');
  });
});
