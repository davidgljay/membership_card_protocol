import { describe, it, expect } from 'vitest';
import type { PasskeyProvider } from '@membership-card-protocol/app-sdk';
import { FakeAuthenticator } from '../helpers/webauthn.js';
import {
  RECOVERY_USER_HANDLE_BYTES,
  WEBAUTHN_USER_HANDLE_MAX_BYTES,
  accountWordsToRecoveryIds,
  findRecoveryIdsWithPasskey,
  findRecoveryIdsWithYubiKey,
  newBackupId,
  recoveryIdsFromUserHandle,
  recoveryIdsToAccountWords,
  recoveryUserHandle,
  recoveryUserHandleBase64Url,
} from '../../src/wallet/recoveryIds.js';
import { registerCancelCredential } from '../../src/wallet/setupWallet.js';

const ids = { cardHash: '11'.repeat(32), backupId: '00000000-0000-4000-8000-000000000001' };

describe('recovery ids in the synced passkey user handle (review 4 part 4, §Byte Formats)', () => {
  it('matches the pinned layout: 0x02 || card_hash || backup_id, 49 bytes, within WebAuthn\'s 64', () => {
    const uh = recoveryUserHandle(ids);
    expect(uh.length).toBe(RECOVERY_USER_HANDLE_BYTES);
    expect(uh.length).toBeLessThanOrEqual(WEBAUTHN_USER_HANDLE_MAX_BYTES);
    expect(Buffer.from(uh).toString('hex')).toBe('02' + '11'.repeat(32) + '00000000000040008000000000000001');
    expect(recoveryUserHandleBase64Url(ids)).toBe('AhERERERERERERERERERERERERERERERERERERERERERAAAAAAAAQACAAAAAAAAAAQ');
  });

  it('reads the ids back from bytes or base64url, and gives null for any other handle', () => {
    expect(recoveryIdsFromUserHandle(recoveryUserHandle(ids))).toEqual(ids);
    expect(recoveryIdsFromUserHandle(recoveryUserHandleBase64Url(ids))).toEqual(ids);
    // A provider's random user.id, a D19 0x01 locator, a truncated handle, nothing at all.
    expect(recoveryIdsFromUserHandle(new Uint8Array(16).fill(7))).toBeNull();
    const v1 = recoveryUserHandle(ids);
    v1[0] = 0x01;
    expect(recoveryIdsFromUserHandle(v1)).toBeNull();
    expect(recoveryIdsFromUserHandle(recoveryUserHandle(ids).subarray(0, 48))).toBeNull();
    expect(recoveryIdsFromUserHandle(null)).toBeNull();
    expect(recoveryIdsFromUserHandle(undefined)).toBeNull();
    expect(recoveryIdsFromUserHandle('!!not base64url')).toBeNull();
  });

  it('refuses non-canonical ids rather than writing a handle that reads back differently', () => {
    expect(() => recoveryUserHandle({ ...ids, cardHash: '0x' + ids.cardHash })).toThrow(/no 0x/);
    expect(() => recoveryUserHandle({ ...ids, cardHash: 'AB'.repeat(32) })).toThrow(/lowercase hex/);
    expect(() => recoveryUserHandle({ ...ids, backupId: '0000000A-0000-4000-8000-000000000001' })).toThrow(/lowercase UUID/);
    expect(() => recoveryUserHandle({ ...ids, backupId: 'backup-1' })).toThrow(/lowercase UUID/);
  });

  it('newBackupId gives a lowercase v4 UUID that round-trips through the handle', () => {
    const b = newBackupId();
    expect(b).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(recoveryIdsFromUserHandle(recoveryUserHandle({ ...ids, backupId: b }))).toEqual({ ...ids, backupId: b });
  });
});

describe('account words (card_hash and backup_id as BIP-39 words)', () => {
  it('24 words for card_hash and 12 for backup_id, each group checked', () => {
    const words = recoveryIdsToAccountWords(ids);
    expect(words).toHaveLength(36);
    expect(accountWordsToRecoveryIds(words)).toEqual({ ok: true, ids });
    expect(accountWordsToRecoveryIds(words.slice(0, 35))).toMatchObject({ ok: false, reason: 'word_count' });
    expect(accountWordsToRecoveryIds([...words.slice(0, 35), 'notaword'])).toMatchObject({ ok: false, reason: 'unknown_word' });
    // Fixed tamper: the last backup_id word 'adapt' -> 'abandon' breaks that group's checksum.
    expect(accountWordsToRecoveryIds([...words.slice(0, 35), 'abandon'])).toMatchObject({ ok: false, reason: 'checksum' });
  });
});

describe('findRecoveryIdsWithPasskey: a new device finds the account from the synced passkey (Process 2a step 2)', () => {
  it('round-trips through a real (software) authenticator: register with the handle, sync, credential-less assert, decode', async () => {
    const setupPhone = new FakeAuthenticator();
    await setupPhone.register(new Uint8Array(32)); // device-bound passkey, random handle
    const synced = await setupPhone.register(new Uint8Array(32), { userHandle: recoveryUserHandle(ids) });
    const newPhone = new FakeAuthenticator();
    setupPhone.syncTo(newPhone, synced.credentialId);
    const found = await findRecoveryIdsWithPasskey(newPhone);
    expect(found).toEqual({ ids, credentialId: synced.credentialId });
    // A discoverable-credential assertion: no credential named, so the platform offers its own.
    expect(newPhone.calls).toEqual([expect.objectContaining({ op: 'assert' })]);
    expect(newPhone.calls[0]!.credentialId).toBeUndefined();
  });

  it('returns null ids for a passkey with a random handle, or an authenticator that returns none', async () => {
    const old = new FakeAuthenticator();
    const reg = await old.register(new Uint8Array(32));
    expect(await findRecoveryIdsWithPasskey(old)).toEqual({ ids: null, credentialId: reg.credentialId });
    const bare: PasskeyProvider = {
      register: () => Promise.reject(new Error('unused')),
      assert: async () => ({ credentialId: new Uint8Array([1]), authenticatorData: new Uint8Array(37), clientDataJSON: new Uint8Array(1), signature: new Uint8Array(1) }),
    };
    expect(await findRecoveryIdsWithPasskey(bare)).toEqual({ ids: null, credentialId: new Uint8Array([1]) });
  });

  it('wipes the assertion\'s PRF output (the synced backup\'s wrapping secret), which it does not need', async () => {
    const prfOutput = new Uint8Array(32).fill(0xab);
    const provider: PasskeyProvider = {
      register: () => Promise.reject(new Error('unused')),
      assert: async () => ({
        credentialId: new Uint8Array([1]),
        authenticatorData: new Uint8Array(37),
        clientDataJSON: new Uint8Array(1),
        signature: new Uint8Array(1),
        prfOutput,
        userHandle: recoveryUserHandle(ids),
      }),
    };
    const found = await findRecoveryIdsWithPasskey(provider);
    expect(found.ids).toEqual(ids);
    expect(prfOutput.every((b) => b === 0)).toBe(true);
    expect('prfOutput' in found).toBe(false);
  });

  it('passes the provider\'s refusal through (holder cancelled, or no passkey here)', async () => {
    await expect(findRecoveryIdsWithPasskey(new FakeAuthenticator())).rejects.toThrow(/NotAllowedError/);
  });
});

describe('the YubiKey carries the recovery ids too (review 5 part 2)', () => {
  it('registerCancelCredential with recoveryIds creates the credential with the 49-byte handle; without, the provider picks one', async () => {
    const key = new FakeAuthenticator();
    const withIds = await registerCancelCredential(key, { recoveryIds: ids });
    expect(key.calls.at(-1)).toMatchObject({ op: 'register', userHandle: recoveryUserHandle(ids) });
    expect(key.userHandleFor(withIds.credentialId)).toEqual(recoveryUserHandle(ids));
    expect(withIds.publicKey).toEqual(key.coseFor(withIds.credentialId));

    const plain = await registerCancelCredential(key);
    expect(key.calls.at(-1)!.userHandle).toBeUndefined();
    expect(recoveryIdsFromUserHandle(key.userHandleFor(plain.credentialId))).toBeNull();
  });

  it('refuses ids not in canonical form before touching the authenticator', async () => {
    const key = new FakeAuthenticator();
    await expect(registerCancelCredential(key, { recoveryIds: { cardHash: '0x' + '11'.repeat(32), backupId: ids.backupId } })).rejects.toThrow(/card_hash/);
    expect(key.calls).toHaveLength(0);
  });

  it('wipes the registration\'s PRF output, which a cancel credential never uses', async () => {
    const prfOutput = new Uint8Array(32).fill(0xcd);
    const real = new FakeAuthenticator();
    const provider: PasskeyProvider = {
      register: async (challenge, options) => ({ ...(await real.register(challenge, options)), prfOutput }),
      assert: (c, id) => real.assert(c, id),
    };
    await registerCancelCredential(provider, { recoveryIds: ids });
    expect(prfOutput.every((b) => b === 0)).toBe(true);
  });

  it('findRecoveryIdsWithYubiKey: a credential-less assertion on the security key alone gives the ids', async () => {
    const key = new FakeAuthenticator();
    const reg = await registerCancelCredential(key, { recoveryIds: ids });
    const found = await findRecoveryIdsWithYubiKey(key);
    expect(found).toEqual({ ok: true, ids, credentialId: reg.credentialId, backupType: null });
    expect(key.calls.at(-1)).toMatchObject({ op: 'assert' });
    expect(key.calls.at(-1)!.credentialId).toBeUndefined();
  });

  it('findRecoveryIdsWithYubiKey: a YubiKey registered before review 5 (random handle) gives no ids', async () => {
    const key = new FakeAuthenticator();
    const reg = await registerCancelCredential(key);
    expect(await findRecoveryIdsWithYubiKey(key)).toEqual({ ok: true, ids: null, credentialId: reg.credentialId, backupType: null });
  });

  // Review 6 (L3): the credential-less assertion may reach the synced passkey.
  describe('findRecoveryIdsWithYubiKey: the ids must name a YubiKey backup once its type is known (review 6, L3)', () => {
    const yubiIds = { cardHash: ids.cardHash, backupId: '00000000-0000-4000-8000-0000000000aa' };
    const syncedIds = { cardHash: ids.cardHash, backupId: '00000000-0000-4000-8000-0000000000bb' };
    const paperIds = { cardHash: ids.cardHash, backupId: '00000000-0000-4000-8000-0000000000cc' };
    const types: Record<string, 'yubikey' | 'synced_passkey' | 'paper'> = {
      [yubiIds.backupId]: 'yubikey',
      [syncedIds.backupId]: 'synced_passkey',
      [paperIds.backupId]: 'paper',
    };
    const backupTypeOf = (found: { backupId: string }) => types[found.backupId] ?? null;

    it('a provider that also reaches platform passkeys answers with the synced passkey: not_yubikey, no ids, the asserted credential', async () => {
      // One provider, the platform's picker: only the synced passkey answers.
      const platform = new FakeAuthenticator();
      const synced = await platform.register(new Uint8Array(32), { userHandle: recoveryUserHandle(syncedIds) });
      // Without the type, the synced passkey's ids come back as if they were the YubiKey's.
      expect(await findRecoveryIdsWithYubiKey(platform)).toEqual({ ok: true, ids: syncedIds, credentialId: synced.credentialId, backupType: null });
      const found = await findRecoveryIdsWithYubiKey(platform, { backupTypeOf });
      expect(found).toEqual({ ok: false, reason: 'not_yubikey', ids: null, credentialId: synced.credentialId, backupType: 'synced_passkey' });
    });

    it('a handle naming a paper backup is not_yubikey too (async lookup)', async () => {
      const key = new FakeAuthenticator();
      const reg = await registerCancelCredential(key, { recoveryIds: paperIds });
      const found = await findRecoveryIdsWithYubiKey(key, { backupTypeOf: async (f) => backupTypeOf(f) });
      expect(found).toEqual({ ok: false, reason: 'not_yubikey', ids: null, credentialId: reg.credentialId, backupType: 'paper' });
    });

    it('the security key itself: ok, confirmed yubikey, with its own credential; the lookup sees the ids found', async () => {
      const key = new FakeAuthenticator();
      const reg = await registerCancelCredential(key, { recoveryIds: yubiIds });
      const seen: unknown[] = [];
      const found = await findRecoveryIdsWithYubiKey(key, { backupTypeOf: (f) => (seen.push(f), backupTypeOf(f)) });
      expect(found).toEqual({ ok: true, ids: yubiIds, credentialId: reg.credentialId, backupType: 'yubikey' });
      expect(seen).toEqual([yubiIds]);
    });

    it('a backup the host does not know: ok, type not checked (backupType null)', async () => {
      const key = new FakeAuthenticator();
      const unknown = { cardHash: ids.cardHash, backupId: '00000000-0000-4000-8000-0000000000dd' };
      const reg = await registerCancelCredential(key, { recoveryIds: unknown });
      expect(await findRecoveryIdsWithYubiKey(key, { backupTypeOf })).toEqual({ ok: true, ids: unknown, credentialId: reg.credentialId, backupType: null });
    });

    it('no ids (a random handle): the lookup is not called', async () => {
      const key = new FakeAuthenticator();
      const reg = await registerCancelCredential(key);
      let called = false;
      const found = await findRecoveryIdsWithYubiKey(key, { backupTypeOf: () => ((called = true), 'synced_passkey') });
      expect(found).toEqual({ ok: true, ids: null, credentialId: reg.credentialId, backupType: null });
      expect(called).toBe(false);
    });
  });
});
