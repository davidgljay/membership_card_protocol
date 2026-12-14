/**
 * Fixtures for the multi-device tests: a real ML-DSA-44 primary card key, real
 * P-256 WebAuthn authenticators (so assertions go through the same
 * @simplewebauthn verification the service uses in production, not a mock), and
 * helpers to mint device-bound session tokens, sign actions and read the
 * notification queue.
 */

import { createHash, createHmac, createPrivateKey, createPublicKey, createSign, generateKeyPairSync, randomBytes, sign as nodeSign } from 'node:crypto';
import type { Pool } from 'pg';
import type { AuthenticationResponseJSON } from '@simplewebauthn/server';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { createAccount } from '../../server/db/accounts.js';
import { createBackupRegistration, type NotificationChannels } from '../../server/db/backups.js';
import { issueChallenge } from '../../server/db/challenges.js';
import { findDeviceById, insertDevice } from '../../server/db/devices.js';
import { issueSessionToken } from '../../src/auth/session-token.js';
import { signedActionMessage, type SignedActionPurpose } from '../../src/auth/signed-action.js';
import { loadConfig } from '../../src/config.js';
import { getSecretsService } from '../../server/utils/secrets.js';
import { handleSecurityChallenge } from '../../src/routes/devices.js';
import { canonicalize as canonicalizeForTest } from '../../src/canonicalize.js';

export const DATABASE_URL =
  process.env['DATABASE_URL'] ?? 'postgres://wallet_service:wallet_service@localhost:5433/wallet_service';

const b64 = (b: Uint8Array | Buffer) => Buffer.from(b).toString('base64url');

export class FakeAuthenticator {
  readonly credentialId = randomBytes(16).toString('base64url');
  counter: number;
  private readonly privateKey;
  readonly publicKeyCose: string;

  constructor(startCounter = 0) {
    this.counter = startCounter;
    const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    this.privateKey = privateKey;
    const jwk = publicKey.export({ format: 'jwk' });
    const x = Buffer.from(jwk.x!, 'base64url');
    const y = Buffer.from(jwk.y!, 'base64url');
    // COSE_Key, EC2 / P-256 / ES256: {1:2, 3:-7, -1:1, -2:x, -3:y}
    this.publicKeyCose = b64(
      Buffer.concat([Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]), x, Buffer.from([0x22, 0x58, 0x20]), y])
    );
  }

  /** A WebAuthn assertion over `challenge` (the base64url string the service issued). Increments the counter unless `counter` is given. */
  assert(
    challenge: string,
    opts: { counter?: number; origin?: string; rpId?: string; userVerified?: boolean } = {}
  ): AuthenticationResponseJSON {
    const cfg = loadConfig();
    this.counter = opts.counter ?? this.counter + 1;
    const clientDataJSON = Buffer.from(
      JSON.stringify({ type: 'webauthn.get', challenge, origin: opts.origin ?? cfg.WEBAUTHN_ORIGIN, crossOrigin: false })
    );
    const authData = Buffer.alloc(37);
    createHash('sha256')
      .update(opts.rpId ?? cfg.WEBAUTHN_RP_ID)
      .digest()
      .copy(authData, 0);
    authData[32] = opts.userVerified === false ? 0x01 : 0x05; // UP (+ UV)
    authData.writeUInt32BE(this.counter, 33);
    const signature = createSign('sha256')
      .update(Buffer.concat([authData, createHash('sha256').update(clientDataJSON).digest()]))
      .sign(this.privateKey);
    return {
      id: this.credentialId,
      rawId: this.credentialId,
      type: 'public-key',
      response: {
        clientDataJSON: b64(clientDataJSON),
        authenticatorData: b64(authData),
        signature: b64(signature),
      },
      clientExtensionResults: {},
    };
  }
}

export interface TestDevice {
  id: string;
  auth: FakeAuthenticator;
}

export interface TestBackup {
  id: string;
  auth: FakeAuthenticator | null;
  channels: NotificationChannels;
  /**
   * Paper backups: the 32-byte Ed25519 seed the holder's device derives from
   * the paper secret (review 4, part 5); its public key is the registered
   * `paper_verifier`.
   */
  paperKey?: Buffer;
}

export interface Holder {
  pool: Pool;
  cardHash: string;
  holderId: string;
  sk: Uint8Array;
  pk: string;
  devices: TestDevice[];
  backups: TestBackup[];
  /** `Bearer <token>` bound to device `i`, issued `ageMs` ago. */
  bearer(i?: number, ageMs?: number): string;
  /** `Bearer <token>` of the kind POST /accounts issues: the initial-setup session of device `i`. */
  setupBearer(i?: number): string;
  /** A keyring challenge, then the primary key's signature over `{purpose, challenge, payload}`. */
  sign(purpose: SignedActionPurpose, payload: unknown): Promise<{ challenge: string; signature: string }>;
  /** A security challenge bound to `bind` (the one action it may authorize), answered by backup `i`'s cancel credential. */
  backupAssertion(i: number, bind: ChallengeBinding): Promise<{ challenge: string; assertion: AuthenticationResponseJSON }>;
  /**
   * Review 3: proof of backup `i` for a recovery initiated by `recovering`: a
   * `kind: 'recovery'` security challenge, answered by the backup's own
   * credential (synced passkey, YubiKey) or MACed with its paper key.
   */
  recoveryProof(i: number, recovering: { credentialId: string }): Promise<RecoveryProof>;
  /** The full POST /recovery body for backup `i`, recovering device `recovering`, with a valid proof. */
  recoveryBody(i: number, recovering: { credentialId: string; publicKeyCose: string }): Promise<Record<string, unknown>>;
  /** notification_jobs of this holder by payload kind. */
  jobs(kind?: string): Promise<Array<{ channel: string; kind: string; to: string | null }>>;
}

/** Signs `msg` with the primary key the way `verifyPrimaryCardSignature` expects. */
export function mlSign(sk: Uint8Array, msg: Uint8Array): string {
  return b64(ml_dsa44.sign(msg, sk));
}

export async function makeHolder(
  pool: Pool,
  opts: {
    extraDevices?: number;
    backups?: Array<{ type?: 'synced_passkey' | 'yubikey' | 'paper'; channels?: NotificationChannels; cancel?: boolean }>;
  } = {}
): Promise<Holder> {
  const suffix = crypto.randomUUID();
  const keys = ml_dsa44.keygen(randomBytes(32));
  const pk = b64(keys.publicKey);
  const secret = randomBytes(32);
  const { ciphertext, dekEnc } = await getSecretsService().encryptSecret(secret);
  const first = new FakeAuthenticator();
  const account = await createAccount(pool, {
    cardHash: `card-${suffix}`,
    primaryPubkey: pk,
    keyringId: `kr-${suffix}`,
    serviceSecretEnc: ciphertext,
    serviceSecretDekEnc: dekEnc,
    webauthnCredentialId: first.credentialId,
    webauthnPublicKey: first.publicKeyCose,
    deviceDescription: 'Device 0',
  });
  await pool.query('UPDATE holder_devices SET device_wrapper = $2 WHERE id = $1', [account.device_id, b64(randomBytes(60))]);
  const devices: TestDevice[] = [{ id: account.device_id, auth: first }];
  for (let i = 0; i < (opts.extraDevices ?? 0); i++) {
    const auth = new FakeAuthenticator();
    const d = await insertDevice(pool, {
      holderId: account.id,
      credentialId: auth.credentialId,
      publicKey: auth.publicKeyCose,
      deviceWrapper: b64(randomBytes(60)),
      description: `Device ${i + 1}`,
      addedViaTransferId: null,
    });
    devices.push({ id: d.id, auth });
  }

  const backups: TestBackup[] = [];
  for (const spec of opts.backups ?? []) {
    const channels = spec.channels ?? { email: `h-${suffix}@example.com`, sms: '+15550000000' };
    const isPaper = spec.type === 'paper';
    const auth = spec.cancel === false || isPaper ? null : new FakeAuthenticator();
    const paperKey = isPaper ? randomBytes(32) : undefined;
    const row = await createBackupRegistration(pool, {
      holderId: account.id,
      type: spec.type ?? 'synced_passkey',
      wrappedBlob: `wrapped-${randomBytes(6).toString('hex')}`,
      keyringId: account.keyring_id,
      notificationChannels: channels,
      cancellationPubkey: pk,
      cancelCredential: auth ? { webauthn_credential_id: auth.credentialId, webauthn_public_key: auth.publicKeyCose } : null,
      ...(paperKey ? { paperVerifier: paperVerifierOf(paperKey) } : {}),
    });
    backups.push({ id: row.id, auth, channels, ...(paperKey ? { paperKey } : {}) });
  }

  const cardHash = account.card_hash;
  const secretKey = loadConfig().SESSION_TOKEN_SECRET;
  const holder: Holder = {
    pool,
    cardHash,
    holderId: account.id,
    sk: keys.secretKey,
    pk,
    devices,
    backups,
    bearer(i = 0, ageMs = 0) {
      if (ageMs === 0) return `Bearer ${issueSessionToken(cardHash, secretKey, devices[i]!.id).token}`;
      const issuedAt = Date.now() - ageMs;
      const payload = Buffer.from(
        JSON.stringify({ card_hash: cardHash, issued_at: issuedAt, expires_at: Date.now() + 600_000, device_id: devices[i]!.id })
      ).toString('base64url');
      return `Bearer ${payload}.${createHmac('sha256', secretKey).update(payload).digest('base64url')}`;
    },
    setupBearer(i = 0) {
      return `Bearer ${issueSessionToken(cardHash, secretKey, devices[i]!.id, { setup: true }).token}`;
    },
    async sign(purpose, payload) {
      const { challenge } = await issueChallenge(pool, 'keyring_rotation', cardHash);
      return { challenge, signature: mlSign(keys.secretKey, signedActionMessage(purpose, challenge, payload)) };
    },
    async backupAssertion(i, bind) {
      const c = await handleSecurityChallenge({ pool, cardHash, body: bind });
      if (!c.ok) throw new Error(`security challenge failed: ${c.statusMessage}`);
      const auth = backups[i]!.auth;
      if (!auth) throw new Error('backup has no cancel credential');
      return { challenge: c.challenge, assertion: auth.assert(c.challenge) };
    },
    async recoveryProof(i, recovering) {
      const b = backups[i]!;
      const c = await handleSecurityChallenge({
        pool,
        cardHash,
        body: { kind: 'recovery', target_id: b.id, webauthn_credential_id: recovering.credentialId },
      });
      if (!c.ok) throw new Error(`security challenge failed: ${c.statusMessage}`);
      if (b.paperKey) return { challenge: c.challenge, paper_proof: paperProof(b.paperKey, cardHash, b.id, recovering.credentialId, c.challenge) };
      if (!b.auth) throw new Error('backup has no credential');
      return { challenge: c.challenge, assertion: b.auth.assert(c.challenge) };
    },
    async recoveryBody(i, recovering) {
      return {
        backup_id: backups[i]!.id,
        webauthn_credential_id: recovering.credentialId,
        webauthn_public_key: recovering.publicKeyCose,
        ...(await holder.recoveryProof(i, recovering)),
      };
    },
    async jobs(kind) {
      const { rows } = await pool.query(
        `SELECT channel, payload->>'kind' AS kind, payload->>'to' AS "to" FROM notification_jobs
         WHERE holder_id = $1 AND ($2::text IS NULL OR payload->>'kind' = $2) ORDER BY created_at, id`,
        [account.id, kind ?? null]
      );
      return rows;
    },
  };
  return holder;
}

export type RecoveryProof = { challenge: string; assertion: AuthenticationResponseJSON } | { challenge: string; paper_proof: string };

/** An Ed25519 private key from its 32-byte seed (RFC 8410 PKCS#8 wrapping), with node:crypto. */
function ed25519FromSeed(seed: Buffer) {
  return createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
}

/** The `paper_verifier` of an Ed25519 seed: the raw 32-byte public key, base64url (node:crypto, independent of the service's @noble code). */
export function paperVerifierOf(seed: Buffer): string {
  return createPublicKey(ed25519FromSeed(seed)).export({ format: 'jwk' }).x!;
}

/**
 * A paper backup's recovery proof (wallet_backup_and_recovery.md §Byte Formats,
 * Paper recovery proof; review 4, part 5): an Ed25519 signature by the paper
 * signing key over the canonical JSON of `{ purpose: 'paper-recovery',
 * card_hash, backup_id, webauthn_credential_id, challenge }`. Computed here
 * with node:crypto, independently of the service's own code.
 */
export function paperProof(seed: Buffer, cardHash: string, backupId: string, credentialId: string, challenge: string): string {
  const msg = canonicalizeForTest({ purpose: 'paper-recovery', card_hash: cardHash, backup_id: backupId, webauthn_credential_id: credentialId, challenge });
  return nodeSign(null, msg, ed25519FromSeed(seed)).toString('base64url');
}

export const hoursFromNow = (ms: number) => ms / 3_600_000;

/** Moves a pending action's clock into the past, standing in for "72 hours later". */
export async function elapseAction(pool: Pool, actionId: string): Promise<void> {
  await pool.query(`UPDATE pending_security_actions SET execute_at = now() - interval '1 second' WHERE id = $1`, [actionId]);
}

export async function deviceStatus(pool: Pool, id: string) {
  return (await findDeviceById(pool, id))!.status;
}

/** Body of POST security-challenge: the action the challenge is for. A device challenge names 'reverse' or 'restore'. */
export type ChallengeBinding =
  | { kind: 'device'; target_id: string; action: 'reverse' | 'restore' }
  | { kind: 'security_action'; target_id: string };
export const forDevice = (id: string, action: 'reverse' | 'restore'): ChallengeBinding => ({ kind: 'device', target_id: id, action });
export const forAction = (id: string): ChallengeBinding => ({ kind: 'security_action', target_id: id });

/**
 * A released recovery of `h` (what a service_secret rotation must name): a
 * recovery window on backup `backupIdx` (one is registered if the holder has
 * none), marked released. `by` is the device that started it (H1, review 2):
 * only a rotation keeping that credential can spend it. Without `by` the
 * window records no device, as a window opened before the binding existed,
 * and no rotation can spend it.
 */
export async function releasedRecovery(
  pool: Pool,
  h: Holder,
  backupIdx = 0,
  by?: { credentialId: string; publicKeyCose: string }
): Promise<string> {
  let backupId = h.backups[backupIdx]?.id;
  if (!backupId) {
    const row = await createBackupRegistration(pool, {
      holderId: h.holderId,
      type: 'synced_passkey',
      wrappedBlob: `wrapped-${randomBytes(6).toString('hex')}`,
      keyringId: 'kr',
      notificationChannels: { email: `r-${randomBytes(4).toString('hex')}@example.com` },
      cancellationPubkey: h.pk,
    });
    backupId = row.id;
  }
  const { rows } = await pool.query<{ id: string }>(
    `INSERT INTO recovery_windows (backup_reg_id, expires_at, status, released_at, recovering_credential_id, recovering_public_key)
     VALUES ($1, now() - interval '1 second', 'released', now(), $2, $3) RETURNING id`,
    [backupId, by?.credentialId ?? null, by?.publicKeyCose ?? null]
  );
  return rows[0]!.id;
}

/** The account's current keyring_id (what a keyring PUT names as `expected_keyring_id`). */
export async function currentKeyringId(h: Holder): Promise<string> {
  const { rows } = await h.pool.query<{ keyring_id: string }>('SELECT keyring_id FROM holder_accounts WHERE id = $1', [h.holderId]);
  return rows[0]!.keyring_id;
}

/**
 * A PUT keyring body signed the way the service requires: the whole body as a
 * `keyring-update` signed action. Names the account's current keyring as
 * `expected_keyring_id` unless the body already has that key.
 */
export async function signedKeyringBody(h: Holder, body: Record<string, unknown>): Promise<Record<string, unknown>> {
  const full = 'expected_keyring_id' in body ? body : { ...body, expected_keyring_id: await currentKeyringId(h) };
  return { ...full, ...(await h.sign('keyring-update', full)) };
}

export const iso = (msFromNow = 0) => new Date(Date.now() + msFromNow).toISOString();

/**
 * Transfer mailbox read proof (wallet.md §7.12): tests upload every hand-off
 * with this verifier key and read it with {@link readProof}. The service never
 * sees transfer_secret, only this key, so tests need no real secret.
 */
export const TEST_READ_KEY = Buffer.alloc(32, 7).toString('base64url');

/** `Authorization: TransferRead <issued_at>.<mac>` for a mailbox read; undefined for a non-string id (fuzz cases). */
export function readProof(transferId: unknown, key: string = TEST_READ_KEY, issuedAt = Date.now()): string | undefined {
  if (typeof transferId !== 'string') return undefined;
  const msg = canonicalizeForTest({ purpose: 'transfer-mailbox-read', transfer_id: transferId, issued_at: issuedAt });
  return `TransferRead ${issuedAt}.${createHmac('sha3-256', Buffer.from(key, 'base64url')).update(msg).digest('base64url')}`;
}

/**
 * A new device that started a recovery of `h` and the released recovery it
 * started: `device` is the rotation body's `device` object for it.
 */
export async function recoveringDevice(pool: Pool, h: Holder, backupIdx = 0, description = 'Recovered') {
  const auth = new FakeAuthenticator();
  const recoveryId = await releasedRecovery(pool, h, backupIdx, auth);
  return {
    auth,
    recoveryId,
    device: { webauthn_credential_id: auth.credentialId, webauthn_public_key: auth.publicKeyCose, device_wrapper: b64(randomBytes(60)), description },
  };
}
