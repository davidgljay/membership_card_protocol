import { describe, expect, it } from 'vitest';
import { FakeAuthenticator } from '../../src/testing/fakeAuthenticator.js';
import { PASSKEY_USER_HANDLE_MAX_BYTES, assertPasskeyUserHandle } from '../../src/providers/PasskeyProvider.js';

const challenge = () => crypto.getRandomValues(new Uint8Array(32));

describe('FakeAuthenticator user handle (PasskeyRegisterOptions.userHandle)', () => {
  it('keeps the handle given to register() and returns it from a discoverable (credential-less) assert()', async () => {
    const auth = new FakeAuthenticator();
    const handle = Uint8Array.from({ length: 49 }, (_, i) => i + 1);
    const reg = await auth.register(challenge(), { userHandle: handle });
    handle.fill(0); // the authenticator kept its own copy
    const a = await auth.assert(challenge());
    expect(a.credentialId).toEqual(reg.credentialId);
    expect(a.userHandle).toEqual(Uint8Array.from({ length: 49 }, (_, i) => i + 1));
    // And with an explicit credential id.
    expect((await auth.assert(challenge(), reg.credentialId)).userHandle).toEqual(a.userHandle);
    expect(auth.userHandleFor(reg.credentialId)).toEqual(a.userHandle);
  });

  it('without a handle (old callers) picks a random 16-byte one, distinct per credential', async () => {
    const auth = new FakeAuthenticator();
    const r1 = await auth.register(challenge());
    const r2 = await auth.register(challenge());
    const h1 = (await auth.assert(challenge(), r1.credentialId)).userHandle!;
    const h2 = (await auth.assert(challenge(), r2.credentialId)).userHandle!;
    expect(h1).toHaveLength(16);
    expect(h2).toHaveLength(16);
    expect(h1).not.toEqual(h2);
    expect(auth.calls.filter((c) => c.op === 'register').every((c) => c.userHandle === undefined)).toBe(true);
  });

  it('a synced passkey answers a new device with the handle it was created with', async () => {
    const setupPhone = new FakeAuthenticator();
    await setupPhone.register(challenge()); // device-bound passkey, random handle
    const handle = crypto.getRandomValues(new Uint8Array(49));
    const synced = await setupPhone.register(challenge(), { userHandle: handle });
    const newPhone = new FakeAuthenticator();
    setupPhone.syncTo(newPhone, synced.credentialId);
    const a = await newPhone.assert(challenge());
    expect(a.credentialId).toEqual(synced.credentialId);
    expect(a.userHandle).toEqual(handle);
  });

  it('refuses a handle WebAuthn would refuse (empty, or over 64 bytes), and accepts exactly 64', async () => {
    const auth = new FakeAuthenticator();
    await expect(auth.register(challenge(), { userHandle: new Uint8Array(0) })).rejects.toThrow(RangeError);
    await expect(auth.register(challenge(), { userHandle: new Uint8Array(PASSKEY_USER_HANDLE_MAX_BYTES + 1) })).rejects.toThrow(RangeError);
    await expect(auth.register(challenge(), { userHandle: [1, 2, 3] as unknown as Uint8Array })).rejects.toThrow(TypeError);
    expect(auth.credentials).toHaveLength(0);
    const ok = await auth.register(challenge(), { userHandle: new Uint8Array(PASSKEY_USER_HANDLE_MAX_BYTES).fill(7) });
    expect((await auth.assert(challenge(), ok.credentialId)).userHandle).toHaveLength(64);
    expect(() => assertPasskeyUserHandle(new Uint8Array(1))).not.toThrow();
  });

  it('a credential-less assert() with no credentials fails like a platform with no passkey', async () => {
    await expect(new FakeAuthenticator().assert(challenge())).rejects.toThrow(/NotAllowedError/);
  });
});
