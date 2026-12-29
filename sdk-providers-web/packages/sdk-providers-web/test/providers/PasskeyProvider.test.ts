import { describe, it, expect, vi, afterEach } from 'vitest';
import { WebAuthnPasskeyProvider } from '../../src/PasskeyProvider.js';

/**
 * jsdom does not implement WebAuthn (`navigator.credentials` is undefined
 * — confirmed empirically), so these tests mock `navigator.credentials`
 * directly rather than exercising a real authenticator ceremony. They
 * verify the provider's glue code: it builds correctly-shaped
 * `PublicKeyCredentialCreationOptions`/`...RequestOptions`, and maps the
 * (mocked) credential response back onto the `PasskeyProvider` interface
 * shape. The Step 1.2 `passkeyProviderContractTests` suite is still an
 * intentional placeholder (empty) until a fake-authenticator double
 * exists to run it against.
 */

afterEach(() => {
  vi.unstubAllGlobals();
});

function stubCredentialsContainer(overrides: Partial<CredentialsContainer>) {
  vi.stubGlobal('navigator', {
    ...globalThis.navigator,
    credentials: overrides,
  });
}

describe('WebAuthnPasskeyProvider', () => {
  it('register() passes the challenge through and maps the attestation response', async () => {
    const challenge = new Uint8Array([1, 2, 3]);
    const rawId = new Uint8Array([9, 9, 9]).buffer;
    const attestationObject = new Uint8Array([4, 5, 6]).buffer;
    const clientDataJSON = new Uint8Array([7, 8, 9]).buffer;

    const create = vi.fn().mockResolvedValue({
      rawId,
      response: { attestationObject, clientDataJSON },
      getClientExtensionResults: () => ({}),
    });
    stubCredentialsContainer({ create } as unknown as Partial<CredentialsContainer>);

    const provider = new WebAuthnPasskeyProvider({ rpId: 'example.com', rpName: 'Example' });
    const result = await provider.register(challenge);

    expect(create).toHaveBeenCalledTimes(1);
    const options = create.mock.calls[0][0].publicKey;
    expect(new Uint8Array(options.challenge)).toEqual(challenge);
    expect(options.rp).toEqual({ id: 'example.com', name: 'Example' });
    expect(options.extensions.prf.eval.first.length).toBe(32);

    expect(result.credentialId).toEqual(new Uint8Array(rawId));
    expect(result.attestationObject).toEqual(new Uint8Array(attestationObject));
    expect(result.clientDataJSON).toEqual(new Uint8Array(clientDataJSON));
  });

  it('register() maps the PRF extension output when the authenticator supports it', async () => {
    const prfFirst = new Uint8Array([42, 42, 42]).buffer;
    const create = vi.fn().mockResolvedValue({
      rawId: new Uint8Array([9]).buffer,
      response: { attestationObject: new Uint8Array([1]).buffer, clientDataJSON: new Uint8Array([2]).buffer },
      getClientExtensionResults: () => ({ prf: { results: { first: prfFirst } } }),
    });
    stubCredentialsContainer({ create } as unknown as Partial<CredentialsContainer>);

    const provider = new WebAuthnPasskeyProvider({ rpId: 'example.com' });
    const result = await provider.register(new Uint8Array([1, 2, 3]));

    expect(result.prfOutput).toEqual(new Uint8Array(prfFirst));
  });

  it('assert() omits allowCredentials when no credentialId is supplied', async () => {
    const rawId = new Uint8Array([1]).buffer;
    const get = vi.fn().mockResolvedValue({
      rawId,
      response: {
        authenticatorData: new Uint8Array([1]).buffer,
        clientDataJSON: new Uint8Array([2]).buffer,
        signature: new Uint8Array([3]).buffer,
      },
      getClientExtensionResults: () => ({}),
    });
    stubCredentialsContainer({ get } as unknown as Partial<CredentialsContainer>);

    const provider = new WebAuthnPasskeyProvider({ rpId: 'example.com' });
    await provider.assert(new Uint8Array([1, 2, 3]));

    const options = get.mock.calls[0][0].publicKey;
    expect('allowCredentials' in options).toBe(false);
    expect(options.extensions.prf.eval.first.length).toBe(32);
  });

  it('assert() includes allowCredentials when a credentialId is supplied', async () => {
    const credentialId = new Uint8Array([5, 5, 5]);
    const rawId = new Uint8Array([1]).buffer;
    const get = vi.fn().mockResolvedValue({
      rawId,
      response: {
        authenticatorData: new Uint8Array([1]).buffer,
        clientDataJSON: new Uint8Array([2]).buffer,
        signature: new Uint8Array([3]).buffer,
      },
      getClientExtensionResults: () => ({}),
    });
    stubCredentialsContainer({ get } as unknown as Partial<CredentialsContainer>);

    const provider = new WebAuthnPasskeyProvider({ rpId: 'example.com' });
    await provider.assert(new Uint8Array([1, 2, 3]), credentialId);

    const options = get.mock.calls[0][0].publicKey;
    expect(new Uint8Array(options.allowCredentials[0].id)).toEqual(credentialId);
  });

  it('assert() maps the PRF extension output when present', async () => {
    const prfFirst = new Uint8Array([7, 7, 7]).buffer;
    const get = vi.fn().mockResolvedValue({
      rawId: new Uint8Array([1]).buffer,
      response: {
        authenticatorData: new Uint8Array([1]).buffer,
        clientDataJSON: new Uint8Array([2]).buffer,
        signature: new Uint8Array([3]).buffer,
      },
      getClientExtensionResults: () => ({ prf: { results: { first: prfFirst } } }),
    });
    stubCredentialsContainer({ get } as unknown as Partial<CredentialsContainer>);

    const provider = new WebAuthnPasskeyProvider({ rpId: 'example.com' });
    const result = await provider.assert(new Uint8Array([1, 2, 3]));

    expect(result.prfOutput).toEqual(new Uint8Array(prfFirst));
  });

  it('register() uses a random 16-byte user.id when no userHandle is given', async () => {
    const create = vi.fn().mockResolvedValue({
      rawId: new Uint8Array([9]).buffer,
      response: { attestationObject: new Uint8Array([1]).buffer, clientDataJSON: new Uint8Array([2]).buffer },
      getClientExtensionResults: () => ({}),
    });
    stubCredentialsContainer({ create } as unknown as Partial<CredentialsContainer>);
    const provider = new WebAuthnPasskeyProvider({ rpId: 'example.com' });
    await provider.register(new Uint8Array([1]));
    await provider.register(new Uint8Array([1]));
    const ids = create.mock.calls.map((c) => new Uint8Array(c[0].publicKey.user.id));
    expect(ids[0]).toHaveLength(16);
    expect(ids[0]).not.toEqual(ids[1]);
    expect(create.mock.calls[0][0].publicKey.authenticatorSelection.residentKey).toBe('required');
  });

  it('register() sets user.id to the caller\'s userHandle', async () => {
    const create = vi.fn().mockResolvedValue({
      rawId: new Uint8Array([9]).buffer,
      response: { attestationObject: new Uint8Array([1]).buffer, clientDataJSON: new Uint8Array([2]).buffer },
      getClientExtensionResults: () => ({}),
    });
    stubCredentialsContainer({ create } as unknown as Partial<CredentialsContainer>);
    const userHandle = Uint8Array.from({ length: 49 }, (_, i) => i);
    await new WebAuthnPasskeyProvider({ rpId: 'example.com' }).register(new Uint8Array([1]), { userHandle });
    expect(new Uint8Array(create.mock.calls[0][0].publicKey.user.id)).toEqual(userHandle);
  });

  it('register() refuses a userHandle WebAuthn would refuse, before any ceremony', async () => {
    const create = vi.fn();
    stubCredentialsContainer({ create } as unknown as Partial<CredentialsContainer>);
    const provider = new WebAuthnPasskeyProvider({ rpId: 'example.com' });
    await expect(provider.register(new Uint8Array([1]), { userHandle: new Uint8Array(65) })).rejects.toThrow(RangeError);
    await expect(provider.register(new Uint8Array([1]), { userHandle: new Uint8Array(0) })).rejects.toThrow(RangeError);
    expect(create).not.toHaveBeenCalled();
  });

  it('assert() returns the userHandle the authenticator gives, and none when it gives null', async () => {
    const userHandle = new Uint8Array([2, 1, 1, 1]);
    const response = (h: ArrayBuffer | null) => ({
      rawId: new Uint8Array([1]).buffer,
      response: {
        authenticatorData: new Uint8Array([1]).buffer,
        clientDataJSON: new Uint8Array([2]).buffer,
        signature: new Uint8Array([3]).buffer,
        userHandle: h,
      },
      getClientExtensionResults: () => ({}),
    });
    const get = vi.fn().mockResolvedValueOnce(response(userHandle.slice().buffer)).mockResolvedValueOnce(response(null));
    stubCredentialsContainer({ get } as unknown as Partial<CredentialsContainer>);
    const provider = new WebAuthnPasskeyProvider({ rpId: 'example.com' });
    expect((await provider.assert(new Uint8Array([1]))).userHandle).toEqual(userHandle);
    const withId = await provider.assert(new Uint8Array([1]), new Uint8Array([1]));
    expect('userHandle' in withId).toBe(false);
  });
});
