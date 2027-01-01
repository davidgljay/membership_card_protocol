/**
 * A DB-free stand-in for the wallet-service endpoints of wallet.md §7.12 that
 * Step 1.10 uses, so the multi-device flows also run without Postgres. Shapes
 * follow the real handlers (wallet-service `src/routes/passkey-login.ts`,
 * `devices.ts`, `transfer.ts`, `recovery-actions.ts`, `src/auth/signed-action.ts`):
 *
 *  - signed actions are verified exactly as `verifySignedAction` does: one
 *    ML-DSA-44 signature over `canonicalize({ purpose, challenge, payload })`
 *    with a single-use challenge from `POST /accounts/{c}/keyring/challenge`;
 *  - failures are `{ error }` with the real status codes; 425 carries Retry-After;
 *  - every mailbox read needs the `TransferRead` proof (HMAC under the
 *    `mailbox_read_key` uploaded with the blob, 5 minutes of skew); a read
 *    never deletes the blob, registration does (then 410).
 *
 * WebAuthn signatures are NOT verified here (the in-process suite runs the real
 * verifier); the login checks the challenge in clientDataJSON and the
 * credential id.
 */
import { newWalletId } from '../../src/wallet/walletId.js';
import { randomBytes, randomUUID, createHmac, timingSafeEqual } from 'node:crypto';
import {
  canonicalize,
  keccak256,
  mlDsa44Verify,
  base64UrlToBytes,
  bytesToBase64Url,
} from '@membership-card-protocol/app-sdk';
import type { ObliviousProtocolTransport, RequestOptions, ObliviousResponse } from '@membership-card-protocol/app-sdk';

export interface FakeDevice {
  id: string;
  credentialId: string;
  publicKey: string;
  wrapper: string | null;
  status: 'active' | 'suspended' | 'removed';
  description: string;
  addedViaTransferId: string | null;
  addedAt: string;
}

export interface FakeAccount {
  walletId: string;
  accountPublicKey: Uint8Array;
  serviceSecret: Uint8Array;
  keyringId: string;
  devices: FakeDevice[];
}

interface Transfer {
  entry: unknown;
  status: 'open' | 'authorized' | 'completed' | 'cancelled';
  expiresAt: string;
  walletId?: string;
  authorization?: Record<string, unknown>;
  mailbox?: string;
  mailboxReadKey?: string;
  mailboxRead?: boolean;
  releasesAt?: number;
  securityActionId?: string;
}

interface SecurityAction {
  id: string;
  walletId: string;
  kind: 'device_add' | 'device_removal_final';
  ref: string;
  status: 'pending' | 'executed' | 'cancelled';
}

const res = (status: number, body: unknown, headers: Record<string, string> = {}): ObliviousResponse => ({
  status,
  headers,
  body: new TextEncoder().encode(JSON.stringify(body)),
});
const fail = (status: number, error: string, headers: Record<string, string> = {}) => res(status, { error }, headers);

export class FakeWalletService {
  readonly accounts = new Map<string, FakeAccount>();
  readonly keyrings = new Map<string, Uint8Array>();
  readonly transfers = new Map<string, Transfer>();
  readonly windows = new Map<string, { walletId: string; expiresAt: number; consumedBy: string | null }>();
  readonly actions = new Map<string, SecurityAction>();
  readonly recoveries = new Map<string, { walletId: string; approved: boolean; cancelled: boolean }>();
  private readonly challenges = new Map<string, string>(); // challenge -> purpose:walletId
  private readonly sessions = new Map<string, { walletId: string; deviceId: string; at: number }>();
  /** Every request seen, decoded. */
  readonly log: Array<{ method: string; path: string; body: Record<string, unknown> | undefined; authorization?: string }> = [];
  /** Hooks a test can set to play a misbehaving service. */
  overrides: {
    keyringBlob?: (id: string, blob: Uint8Array) => Uint8Array;
    serviceSecretAfterRegister?: Uint8Array;
    mailbox?: (blob: string) => string;
    loginStatus?: { status: number; error: string };
    /** Return a response to answer a keyring PUT with it instead (nothing stored), or undefined to handle it. */
    keyringPut?: (body: Record<string, unknown>) => ObliviousResponse | undefined;
    /** Store the keyring PUT, then answer with this instead of the success (an answer lost in transit). */
    keyringPutAnswerAfterStore?: () => ObliviousResponse | undefined;
  } = {};
  /** Holder notifications sent (kind per keyring-only PUT: `keyring_replaced`, wallet.md §7.3). */
  readonly notices: Array<{ walletId: string; kind: string }> = [];

  /** A session for an active device of `walletId` (what a passkey login would return). */
  openSession(walletId: string, deviceId?: string): string {
    const a = this.accounts.get(walletId)!;
    const d = deviceId ? a.devices.find((x) => x.id === deviceId)! : a.devices.find((x) => x.status === 'active')!;
    return this.newSession(walletId, d.id).session_token;
  }

  addAccount(a: Omit<FakeAccount, 'devices'> & { device: Omit<FakeDevice, 'id' | 'status' | 'addedAt' | 'addedViaTransferId' | 'description'> & Partial<FakeDevice> }, keyringBlob: Uint8Array) {
    const device: FakeDevice = {
      id: randomUUID(),
      status: 'active',
      addedAt: new Date().toISOString(),
      addedViaTransferId: null,
      description: '',
      ...a.device,
    };
    this.accounts.set(a.walletId, { walletId: a.walletId, accountPublicKey: a.accountPublicKey, serviceSecret: a.serviceSecret, keyringId: a.keyringId, devices: [device] });
    this.keyrings.set(a.keyringId, keyringBlob);
    return device;
  }

  private issue(kind: string, walletId: string): string {
    const c = bytesToBase64Url(randomBytes(32));
    this.challenges.set(c, `${kind}:${walletId}`);
    return c;
  }

  private consume(kind: string, walletId: string, challenge: unknown): boolean {
    if (typeof challenge !== 'string' || this.challenges.get(challenge) !== `${kind}:${walletId}`) return false;
    this.challenges.delete(challenge);
    return true;
  }

  private verifySigned(account: FakeAccount, purpose: string, body: Record<string, unknown>, payload: unknown): ObliviousResponse | null {
    if (!this.consume('keyring_rotation', account.walletId, body['challenge'])) return fail(401, 'Invalid or expired challenge.');
    const msg = canonicalize({ purpose, challenge: body['challenge'], payload });
    if (!mlDsa44Verify(account.accountPublicKey, msg, base64UrlToBytes(String(body['signature'])))) {
      return fail(401, 'Invalid primary card key signature.');
    }
    return null;
  }

  private session(walletId: string, authorization: string | undefined, maxAgeMs?: number) {
    const token = authorization?.replace(/^Bearer /, '');
    const s = token ? this.sessions.get(token) : undefined;
    if (!s || s.walletId !== walletId) return null;
    const device = this.accounts.get(walletId)!.devices.find((d) => d.id === s.deviceId);
    if (!device || device.status !== 'active') return null;
    if (maxAgeMs !== undefined && Date.now() - s.at > maxAgeMs) return null;
    return { token: token!, device };
  }

  private newSession(walletId: string, deviceId: string) {
    const token = bytesToBase64Url(randomBytes(24));
    this.sessions.set(token, { walletId, deviceId, at: Date.now() });
    return { session_token: token, expires_at: new Date(Date.now() + 15 * 60_000).toISOString() };
  }

  readonly transport: ObliviousProtocolTransport = {
    request: async (_dest, options: RequestOptions) => this.handle(options),
  };

  private async handle(options: RequestOptions): Promise<ObliviousResponse> {
    const method = options.method ?? 'GET';
    const path = options.path ?? '/';
    const body = options.body && options.body.length ? (JSON.parse(new TextDecoder().decode(options.body)) as Record<string, unknown>) : undefined;
    const authorization = options.headers?.['authorization'];
    this.log.push({ method, path, body, ...(authorization ? { authorization } : {}) });
    const seg = path.split('/').filter(Boolean);

    if (method === 'POST' && path === '/auth/passkey/challenge') {
      const a = this.accounts.get(String(body?.['wallet_id']));
      const d = a?.devices.find((x) => x.status === 'active' && x.credentialId === body?.['credential_id']);
      if (!a || !d) return fail(404, 'No account found for this wallet_id.');
      return res(200, { challenge: this.issue('passkey_login', a.walletId), credential_id: d.credentialId, expires_at: new Date(Date.now() + 300_000).toISOString() });
    }
    if (method === 'POST' && path === '/auth/passkey/login') {
      const walletId = String(body?.['wallet_id']);
      const a = this.accounts.get(walletId);
      const assertion = body?.['assertion'] as { id: string; response: { clientDataJSON: string } };
      const d = a?.devices.find((x) => x.credentialId === assertion.id);
      if (!a || !d) return fail(404, 'Unknown device.');
      if (!this.consume('passkey_login', walletId, body?.['challenge'])) return fail(401, 'Invalid or expired challenge.');
      const cd = JSON.parse(Buffer.from(assertion.response.clientDataJSON, 'base64url').toString()) as { challenge: string };
      if (cd.challenge !== body?.['challenge']) return fail(401, 'Assertion is over another challenge.');
      if (this.overrides.loginStatus) return fail(this.overrides.loginStatus.status, this.overrides.loginStatus.error);
      if (d.status === 'suspended') return fail(403, 'This device is suspended.');
      if (d.status === 'removed') return fail(401, 'This device was removed.');
      return res(200, { ...this.newSession(walletId, d.id), keyring_id: a.keyringId });
    }
    if (method === 'GET' && seg[0] === 'keyrings' && seg[1]) {
      const blob = this.keyrings.get(seg[1]);
      if (!blob) return fail(404, 'No keyring.');
      const served = this.overrides.keyringBlob ? this.overrides.keyringBlob(seg[1], blob) : blob;
      return res(200, { encrypted_blob: bytesToBase64Url(served) });
    }
    if (seg[0] === 'transfer') {
      return this.handleTransfer(method, seg, body, authorization);
    }
    if (method === 'POST' && seg[0] === 'recovery' && seg[1] && seg[2] === 'approve') {
      const r = this.recoveries.get(seg[1]);
      if (!r) return fail(404, 'No recovery window found.');
      const approval = body?.['approval'] as Record<string, unknown>;
      const a = this.accounts.get(r.walletId)!;
      if (!mlDsa44Verify(a.accountPublicKey, canonicalize({ purpose: 'recovery-approval', payload: approval }), base64UrlToBytes(String(body?.['signature'])))) return fail(401, 'Invalid signature.');
      if (r.cancelled || r.approved) return fail(410, 'Recovery window is closed.');
      const w = this.windows.get(String(approval['transfer_window_id']));
      if (!w || w.walletId !== r.walletId || w.consumedBy || w.expiresAt < Date.now()) return fail(403, 'No open transfer window.');
      w.consumedBy = `recovery:${seg[1]}`;
      r.approved = true;
      return res(200, { approved: true, approved_at: new Date().toISOString() });
    }
    if (method === 'POST' && seg[0] === 'security-actions' && seg[1] && seg[2] === 'cancel') {
      const action = this.actions.get(seg[1]);
      if (!action) return fail(404, 'No such action.');
      const a = this.accounts.get(action.walletId)!;
      if (body?.['assertion']) return fail(400, 'Backup factors are not modelled by this fake.');
      const bad = this.verifySigned(a, 'security-action-cancel', body ?? {}, { security_action_id: seg[1] });
      if (bad) return bad;
      if (action.status === 'executed') return fail(410, 'This action already took effect.');
      if (action.kind === 'device_removal_final') return fail(403, 'Only a backup factor can restore a suspended device.');
      action.status = 'cancelled';
      const t = this.transfers.get(action.ref);
      if (t) {
        t.status = 'cancelled';
        delete t.mailbox;
      }
      return res(200, { status: 'cancelled' });
    }
    if (seg[0] === 'accounts' && seg[1]) {
      const a = this.accounts.get(seg[1]);
      if (!a) return fail(404, 'No account found for this wallet_id.');
      return this.handleAccount(a, method, seg, body, authorization);
    }
    return fail(404, `fake service: no route ${method} ${path}`);
  }

  private handleAccount(a: FakeAccount, method: string, seg: string[], body: Record<string, unknown> | undefined, authorization: string | undefined): ObliviousResponse {
    const sub = seg.slice(2).join('/');
    if (method === 'POST' && sub === 'keyring/challenge') {
      return res(200, { challenge: this.issue('keyring_rotation', a.walletId), expires_at: new Date(Date.now() + 300_000).toISOString() });
    }
    if (method === 'GET' && sub === 'service-secret') {
      const s = this.session(a.walletId, authorization);
      if (!s) return fail(401, 'Invalid session.');
      return res(200, { service_secret: bytesToBase64Url(a.serviceSecret), device_wrapper: s.device.wrapper, keyring_id: a.keyringId });
    }
    if (method === 'PUT' && sub === 'keyring') {
      // wallet-service src/routes/keyring-put.ts, rotate_service_secret: false
      // only (rotations are recovery's, not modelled here).
      const b = body ?? {};
      if (typeof b['new_encrypted_keyring_blob'] !== 'string' || typeof b['challenge'] !== 'string' || typeof b['signature'] !== 'string') {
        return fail(400, 'challenge, signature, and new_encrypted_keyring_blob are all required.');
      }
      if (typeof b['expected_keyring_id'] !== 'string') return fail(400, 'expected_keyring_id is required: the current keyring_id this update replaces.');
      if (b['rotate_service_secret'] !== false) return fail(400, 'fake service: only rotate_service_secret: false is modelled.');
      const s = this.session(a.walletId, authorization);
      if (!s) return fail(401, 'Invalid session.');
      const device = b['device'] as { webauthn_credential_id?: string; device_wrapper?: string } | undefined;
      if (device && device.webauthn_credential_id !== s.device.credentialId) return fail(403, "A device's wrapper can only be installed from that device's own session.");
      const { challenge: _c, signature: _s, ...payload } = b;
      void _c;
      void _s;
      const bad = this.verifySigned(a, 'keyring-update', b, payload);
      if (bad) return bad;
      if (a.keyringId !== b['expected_keyring_id']) return fail(409, 'stale_keyring: expected_keyring_id is not the current keyring_id; another update replaced it.');
      const injected = this.overrides.keyringPut?.(b);
      if (injected) return injected;
      const blob = base64UrlToBytes(b['new_encrypted_keyring_blob']);
      const id = keccak256(blob);
      this.keyrings.set(id, blob);
      a.keyringId = id;
      if (device?.device_wrapper) s.device.wrapper = device.device_wrapper;
      else this.notices.push({ walletId: a.walletId, kind: 'keyring_replaced' });
      const lost = this.overrides.keyringPutAnswerAfterStore?.();
      if (lost) return lost;
      return res(200, { service_secret: bytesToBase64Url(a.serviceSecret), keyring_id: id });
    }
    if (method === 'GET' && sub === 'devices') {
      const s = this.session(a.walletId, authorization);
      if (!s) return fail(401, 'Invalid session.');
      return res(200, {
        devices: a.devices.map((d) => ({
          id: d.id,
          description: d.description,
          status: d.status,
          suspended_until: d.status === 'suspended' ? new Date(Date.now() + 72 * 3_600_000).toISOString() : null,
          added_via_transfer_id: d.addedViaTransferId,
          added_at: d.addedAt,
          last_unlocked_at: null,
          is_current: d.id === s.device.id,
        })),
      });
    }
    if (method === 'POST' && sub === 'transfer-window') {
      const s = this.session(a.walletId, authorization, 5 * 60_000);
      if (!s) return fail(401, 'A fresh device session is required.');
      const tw = body?.['transfer_window'] as Record<string, unknown>;
      const bad = this.verifySigned(a, 'transfer-window', body ?? {}, tw);
      if (bad) return bad;
      const id = randomUUID();
      const expiresAt = Math.min(Date.parse(String(tw['expires_at'])), Date.now() + 15 * 60_000);
      this.windows.set(id, { walletId: a.walletId, expiresAt, consumedBy: null });
      return res(200, { transfer_window_id: id, expires_at: new Date(expiresAt).toISOString() });
    }
    if (method === 'POST' && sub === 'transfer') {
      const s = this.session(a.walletId, authorization, 5 * 60_000);
      if (!s) return fail(401, 'A fresh device session is required.');
      const auth = body?.['authorization'] as Record<string, unknown>;
      const bad = this.verifySigned(a, 'device-add', body ?? {}, auth);
      if (bad) return bad;
      if ([...this.recoveries.values()].some((r) => r.walletId === a.walletId && !r.cancelled && !r.approved)) {
        return fail(409, 'A recovery is pending for this account: cancel or approve it first.');
      }
      const t = this.transfers.get(String(auth['transfer_id']));
      if (!t) return fail(404, 'No such transfer.');
      if (t.status !== 'open') return fail(409, 'This transfer was already authorized.');
      const w = auth['transfer_window_id'] ? this.windows.get(String(auth['transfer_window_id'])) : undefined;
      t.status = 'authorized';
      t.walletId = a.walletId;
      t.authorization = auth;
      if (w && w.walletId === a.walletId && !w.consumedBy && w.expiresAt > Date.now()) {
        w.consumedBy = String(auth['transfer_id']);
        t.releasesAt = Date.now();
        return res(200, { releases_at: new Date().toISOString() });
      }
      const id = randomUUID();
      this.actions.set(id, { id, walletId: a.walletId, kind: 'device_add', ref: String(auth['transfer_id']), status: 'pending' });
      t.releasesAt = Date.now() + 72 * 3_600_000;
      t.securityActionId = id;
      return res(200, { releases_at: new Date(t.releasesAt).toISOString(), security_action_id: id });
    }
    if (method === 'POST' && sub === 'devices') {
      const b = body ?? {};
      const payload = {
        wallet_id: a.walletId,
        transfer_id: b['transfer_id'],
        webauthn_credential_id: b['webauthn_credential_id'],
        webauthn_public_key: b['webauthn_public_key'],
        device_wrapper: b['device_wrapper'],
        description: b['description'] ?? '',
      };
      const bad = this.verifySigned(a, 'device-register', b, payload);
      if (bad) return bad;
      const t = this.transfers.get(String(b['transfer_id']));
      if (!t || t.walletId !== a.walletId || !t.mailboxRead) return fail(409, 'This transfer is not ready for registration.');
      if (t.authorization?.['target_webauthn_credential_id'] !== b['webauthn_credential_id']) return fail(403, 'Credential differs from the authorized one.');
      t.status = 'completed';
      delete t.mailbox; // registration deletes the mailbox
      delete t.mailboxReadKey;
      const d: FakeDevice = {
        id: randomUUID(),
        credentialId: String(b['webauthn_credential_id']),
        publicKey: String(b['webauthn_public_key']),
        wrapper: String(b['device_wrapper']),
        status: 'active',
        description: String(b['description'] ?? ''),
        addedViaTransferId: String(b['transfer_id']),
        addedAt: new Date().toISOString(),
      };
      a.devices.push(d);
      if (this.overrides.serviceSecretAfterRegister) a.serviceSecret = this.overrides.serviceSecretAfterRegister;
      return res(200, { device_id: d.id, ...this.newSession(a.walletId, d.id) });
    }
    if (method === 'DELETE' && seg[2] === 'devices' && seg[3]) {
      const s = this.session(a.walletId, authorization);
      if (!s) return fail(401, 'Invalid session.');
      const removal = body?.['removal'] as Record<string, unknown>;
      const bad = this.verifySigned(a, 'device-removal', body ?? {}, removal);
      if (bad) return bad;
      if (removal['device_id'] !== seg[3] || removal['wallet_id'] !== a.walletId) return fail(400, 'removal does not match the path.');
      const d = a.devices.find((x) => x.id === seg[3]);
      if (!d) return fail(404, 'No such device.');
      if (d.id === s.device.id) {
        d.status = 'removed';
        return res(200, { device_id: d.id, status: 'removed' });
      }
      d.status = 'suspended';
      const id = randomUUID();
      this.actions.set(id, { id, walletId: a.walletId, kind: 'device_removal_final', ref: d.id, status: 'pending' });
      return res(200, { device_id: d.id, status: 'suspended', suspended_until: new Date(Date.now() + 72 * 3_600_000).toISOString(), security_action_id: id });
    }
    return fail(404, `fake service: no route ${method} /accounts/${a.walletId}/${sub}`);
  }

  private handleTransfer(method: string, seg: string[], body: Record<string, unknown> | undefined, authorization: string | undefined): ObliviousResponse {
    if (method === 'POST' && seg.length === 1) {
      const id = bytesToBase64Url(randomBytes(16));
      const expiresAt = new Date(Date.now() + 10 * 60_000).toISOString();
      this.transfers.set(id, { entry: body?.['target_entry'], status: 'open', expiresAt });
      return res(200, { transfer_id: id, expires_at: expiresAt });
    }
    const t = seg[1] ? this.transfers.get(seg[1]) : undefined;
    if (!t) return fail(404, 'No such transfer.');
    if (t.status === 'cancelled') return fail(410, 'This transfer was cancelled.');
    if (method === 'GET' && seg[2] === 'target') {
      if (t.status === 'completed') return fail(410, 'This transfer is finished.');
      return res(200, { target_entry: t.entry, status: t.status, expires_at: t.expiresAt });
    }
    if (method === 'PUT' && seg[2] === 'payload') {
      if (!t.walletId) return fail(409, 'This transfer has not been authorized.');
      if (!this.session(t.walletId, authorization)) return fail(401, 'Invalid session.');
      const blob = String(body?.['mailbox_blob']);
      const readKey = body?.['mailbox_read_key'];
      if (typeof readKey !== 'string' || Buffer.from(readKey, 'base64url').length !== 32) return fail(400, 'mailbox_read_key must be 32 bytes, base64url.');
      if (t.mailbox && (t.mailbox !== blob || t.mailboxReadKey !== readKey)) return fail(409, 'A different payload is already stored.');
      t.mailbox = blob;
      t.mailboxReadKey = readKey;
      return res(200, {});
    }
    if (method === 'GET' && seg[2] === 'payload') {
      if (t.status === 'completed') return fail(410, 'The device was registered: the mailbox was deleted.');
      if (!t.mailbox || !t.mailboxReadKey) return fail(425, 'Not released yet.', { 'retry-after': '5' });
      if (!this.readProofOk(seg[1]!, t.mailboxReadKey, authorization)) return fail(401, 'A valid mailbox read proof is required.');
      if ((t.releasesAt ?? Infinity) > Date.now()) {
        const wait = t.releasesAt ? Math.max(1, Math.ceil((t.releasesAt - Date.now()) / 1000)) : 5;
        return fail(425, 'Not released yet.', { 'retry-after': String(wait) });
      }
      const blob = this.overrides.mailbox ? this.overrides.mailbox(t.mailbox) : t.mailbox;
      t.mailboxRead = true;
      return res(200, { mailbox_blob: blob });
    }
    return fail(404, 'fake service: no transfer route');
  }

  /** The wallet-service `verifyMailboxReadProof` check (wallet.md §7.12). */
  private readProofOk(transferId: string, readKey: string, authorization: string | undefined): boolean {
    const m = /^TransferRead (\d{1,15})\.([A-Za-z0-9_-]{43})$/.exec(authorization ?? '');
    if (!m) return false;
    const issuedAt = Number(m[1]);
    if (Math.abs(Date.now() - issuedAt) > 5 * 60_000) return false;
    const expected = createHmac('sha3-256', Buffer.from(readKey, 'base64url'))
      .update(canonicalize({ purpose: 'transfer-mailbox-read', transfer_id: transferId, issued_at: issuedAt }))
      .digest();
    const given = Buffer.from(m[2]!, 'base64url');
    return given.length === expected.length && timingSafeEqual(given, expected);
  }

  /** Simulates 72 hours passing for a pending device add. */
  release(transferId: string) {
    const t = this.transfers.get(transferId)!;
    t.releasesAt = Date.now() - 1;
    if (t.securityActionId) this.actions.get(t.securityActionId)!.status = 'executed';
  }

  kemPkOf(transferId: string): Uint8Array {
    const entry = this.transfers.get(transferId)!.entry as { body: { kem_pk: string } };
    return base64UrlToBytes(entry.body.kem_pk);
  }

  keccakOfEntryKem(transferId: string): string {
    return keccak256(this.kemPkOf(transferId));
  }
}

/**
 * A wallet as `setupWallet` leaves it, on a fresh fake service: one account
 * whose keyring (primary key only, under `decryptionKey`) the service holds,
 * one active device and a session for it. `blob` is what the device caches.
 */
export async function seedWalletOnFakeService(decryptionKey: Uint8Array): Promise<{
  svc: FakeWalletService;
  walletId: string;
  sessionToken: string;
  blob: Uint8Array;
}> {
  const { mlDsa44GenerateKeypair } = await import('@membership-card-protocol/app-sdk');
  const { encryptKeyring, computeKeyringId } = await import('../../src/wallet/keyring.js');
  const primary = mlDsa44GenerateKeypair();
  const walletId = newWalletId();
  const blob = encryptKeyring([{ cardAddress: walletId, privateKey: primary.secretKey }], decryptionKey);
  const svc = new FakeWalletService();
  svc.addAccount(
    {
      walletId,
      accountPublicKey: primary.publicKey,
      serviceSecret: new Uint8Array(32).fill(3),
      keyringId: computeKeyringId(blob),
      device: { credentialId: 'cred-seed', publicKey: 'pk-seed', wrapper: 'wrapper-seed' },
    },
    blob
  );
  return { svc, walletId, sessionToken: svc.openSession(walletId), blob };
}
