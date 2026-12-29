const mockCreate = jest.fn();
const mockGet = jest.fn();

jest.mock('react-native-passkey', () => ({
  Passkey: {
    create: (...args: unknown[]) => mockCreate(...args),
    get: (...args: unknown[]) => mockGet(...args),
  },
}));

import { bytesToBase64Url, base64UrlToBytes } from '@membership-card-protocol/app-sdk';
import { sha256 } from '@noble/hashes/sha256';
import {
  ReactNativePasskeyProvider,
  PRF_SALT,
  decodePrfValue,
} from '../../src/PasskeyProvider.js';

beforeEach(() => {
  mockCreate.mockReset();
  mockGet.mockReset();
});

describe('ReactNativePasskeyProvider', () => {
  it('register() base64url-encodes the challenge and maps the attestation result back to bytes', async () => {
    const challenge = new Uint8Array([1, 2, 3]);
    mockCreate.mockResolvedValue({
      rawId: bytesToBase64Url(new Uint8Array([9, 9, 9])),
      response: {
        attestationObject: bytesToBase64Url(new Uint8Array([4, 5, 6])),
        clientDataJSON: bytesToBase64Url(new Uint8Array([7, 8, 9])),
      },
    });

    const provider = new ReactNativePasskeyProvider({ rpId: 'example.com', rpName: 'Example' });
    const result = await provider.register(challenge);

    expect(mockCreate).toHaveBeenCalledTimes(1);
    const request = mockCreate.mock.calls[0]![0];
    expect(base64UrlToBytes(request.challenge)).toEqual(challenge);
    expect(request.rp).toEqual({ id: 'example.com', name: 'Example' });

    expect(result.credentialId).toEqual(new Uint8Array([9, 9, 9]));
    expect(result.attestationObject).toEqual(new Uint8Array([4, 5, 6]));
    expect(result.clientDataJSON).toEqual(new Uint8Array([7, 8, 9]));
  });

  it('assert() omits allowCredentials when no credentialId is supplied', async () => {
    mockGet.mockResolvedValue({
      rawId: bytesToBase64Url(new Uint8Array([1])),
      response: {
        authenticatorData: bytesToBase64Url(new Uint8Array([1])),
        clientDataJSON: bytesToBase64Url(new Uint8Array([2])),
        signature: bytesToBase64Url(new Uint8Array([3])),
      },
    });

    const provider = new ReactNativePasskeyProvider({ rpId: 'example.com' });
    await provider.assert(new Uint8Array([1, 2, 3]));

    const request = mockGet.mock.calls[0]![0];
    expect('allowCredentials' in request).toBe(false);
  });

  it('assert() includes a base64url-encoded allowCredentials entry when a credentialId is supplied', async () => {
    mockGet.mockResolvedValue({
      rawId: bytesToBase64Url(new Uint8Array([1])),
      response: {
        authenticatorData: bytesToBase64Url(new Uint8Array([1])),
        clientDataJSON: bytesToBase64Url(new Uint8Array([2])),
        signature: bytesToBase64Url(new Uint8Array([3])),
      },
    });

    const credentialId = new Uint8Array([5, 5, 5]);
    const provider = new ReactNativePasskeyProvider({ rpId: 'example.com' });
    await provider.assert(new Uint8Array([1, 2, 3]), credentialId);

    const request = mockGet.mock.calls[0]![0];
    expect(base64UrlToBytes(request.allowCredentials[0].id)).toEqual(credentialId);
  });

  it('register() sends a random 16-byte user.id without a userHandle, and the caller\'s with one', async () => {
    mockCreate.mockResolvedValue(createResult());
    const provider = new ReactNativePasskeyProvider({ rpId: 'example.com' });
    await provider.register(new Uint8Array([1]));
    expect(base64UrlToBytes(mockCreate.mock.calls[0]![0].user.id)).toHaveLength(16);
    const userHandle = Uint8Array.from({ length: 49 }, (_, i) => 255 - i);
    await provider.register(new Uint8Array([1]), { userHandle });
    expect(base64UrlToBytes(mockCreate.mock.calls[1]![0].user.id)).toEqual(userHandle);
  });

  it('register() always asks for a discoverable (resident) credential, so a security key keeps the recovery ids (review 5)', async () => {
    mockCreate.mockResolvedValue(createResult());
    const provider = new ReactNativePasskeyProvider({ rpId: 'example.com' });
    await provider.register(new Uint8Array([1]));
    await provider.register(new Uint8Array([1]), { userHandle: new Uint8Array(49).fill(2) });
    for (const call of mockCreate.mock.calls) {
      expect(call[0].authenticatorSelection).toEqual({ userVerification: 'required', residentKey: 'required' });
    }
  });

  it('register() refuses an empty or over-64-byte userHandle before any ceremony', async () => {
    const provider = new ReactNativePasskeyProvider({ rpId: 'example.com' });
    await expect(provider.register(new Uint8Array([1]), { userHandle: new Uint8Array(65) })).rejects.toThrow(RangeError);
    await expect(provider.register(new Uint8Array([1]), { userHandle: new Uint8Array(0) })).rejects.toThrow(RangeError);
    expect(mockCreate).not.toHaveBeenCalled();
  });

  it('assert() returns the bridge\'s userHandle (base64url or standard base64) as bytes, and none when absent', async () => {
    const handle = Uint8Array.from({ length: 49 }, (_, i) => (i * 37) & 0xff);
    const withHandle = (h: string | undefined) => {
      const r = getResult();
      return { ...r, response: { ...r.response, ...(h !== undefined ? { userHandle: h } : {}) } };
    };
    mockGet
      .mockResolvedValueOnce(withHandle(b64(handle)))
      .mockResolvedValueOnce(withHandle(Buffer.from(handle).toString('base64')))
      .mockResolvedValueOnce(withHandle(undefined))
      .mockResolvedValueOnce(withHandle(''));
    const provider = new ReactNativePasskeyProvider({ rpId: 'example.com' });
    expect((await provider.assert(new Uint8Array([1]))).userHandle).toEqual(handle);
    expect((await provider.assert(new Uint8Array([1]))).userHandle).toEqual(handle);
    expect('userHandle' in (await provider.assert(new Uint8Array([1])))).toBe(false);
    expect('userHandle' in (await provider.assert(new Uint8Array([1])))).toBe(false);
  });
});

// ---- PRF (G9) ---------------------------------------------------------

const b64 = (b: Uint8Array) => bytesToBase64Url(b);

function createResult(extra: Record<string, unknown> = {}, rawId: Uint8Array | null = new Uint8Array([9, 9, 9])) {
  return {
    id: b64(new Uint8Array([8, 8, 8])),
    ...(rawId ? { rawId: b64(rawId) } : {}),
    response: {
      attestationObject: b64(new Uint8Array([4])),
      clientDataJSON: b64(new Uint8Array([5])),
    },
    ...extra,
  };
}

function getResult(prfFirst?: string, rawId = new Uint8Array([9, 9, 9])) {
  return {
    id: b64(rawId),
    rawId: b64(rawId),
    response: {
      authenticatorData: b64(new Uint8Array([1])),
      clientDataJSON: b64(new Uint8Array([2])),
      signature: b64(new Uint8Array([3])),
    },
    ...(prfFirst !== undefined ? { clientExtensionResults: { prf: { results: { first: prfFirst } } } } : {}),
  };
}

const prfCreate = (prf: unknown) => createResult({ clientExtensionResults: { prf } });

describe('PRF salt', () => {
  it('is byte-identical to the web provider salt (recomputed here)', () => {
    const webSalt = new Uint8Array(32);
    webSalt.set(new TextEncoder().encode('card-protocol-passkey-prf-v1').slice(0, 32));
    expect(PRF_SALT.length).toBe(32);
    expect(Array.from(PRF_SALT)).toEqual(Array.from(webSalt));
  });

  it('register() and assert() both send extensions.prf.eval.first equal to PRF_SALT', async () => {
    mockCreate.mockResolvedValue(createResult());
    mockGet.mockResolvedValue(getResult());
    const provider = new ReactNativePasskeyProvider({ rpId: 'example.com' });
    await provider.register(new Uint8Array([1]));
    await provider.assert(new Uint8Array([1]));
    expect(Array.from(mockCreate.mock.calls[0]![0].extensions.prf.eval.first)).toEqual(Array.from(PRF_SALT));
    expect(Array.from(mockGet.mock.calls[0]![0].extensions.prf.eval.first)).toEqual(Array.from(PRF_SALT));
  });
});

describe('register() PRF output', () => {
  const prf = new Uint8Array(32).map((_, i) => i * 8 + 1);

  it('returns prfOutput from a base64url results.first', async () => {
    mockCreate.mockResolvedValue(prfCreate({ enabled: true, results: { first: b64(prf) } }));
    const r = await new ReactNativePasskeyProvider({ rpId: 'e.com' }).register(new Uint8Array([1]));
    expect(r.prfOutput).toEqual(prf);
    expect(mockGet).not.toHaveBeenCalled();
  });

  it('returns prfOutput from padded standard base64 containing + and /', async () => {
    const bytes = new Uint8Array([0xfb, 0xff, 0xfe, 0xfb, 0xef, 0x3e, 0x3f, 0x01]);
    const std = Buffer.from(bytes).toString('base64');
    expect(std).toMatch(/[+/]/);
    expect(std).toMatch(/=$/);
    mockCreate.mockResolvedValue(prfCreate({ results: { first: std } }));
    const r = await new ReactNativePasskeyProvider({ rpId: 'e.com' }).register(new Uint8Array([1]));
    expect(r.prfOutput).toEqual(bytes);
  });

  it('assert() decodes padded standard base64 too', async () => {
    const bytes = new Uint8Array([0xfb, 0xff, 0xfe, 0xfb, 0xef, 0x3e, 0x3f, 0x01]);
    mockGet.mockResolvedValue(getResult(Buffer.from(bytes).toString('base64')));
    const r = await new ReactNativePasskeyProvider({ rpId: 'e.com' }).assert(new Uint8Array([1]));
    expect(r.prfOutput).toEqual(bytes);
  });

  it('has no prfOutput key when results are absent and enabled is not true', async () => {
    for (const ext of [undefined, { clientExtensionResults: { prf: {} } }, { clientExtensionResults: { prf: { enabled: false } } }]) {
      mockCreate.mockResolvedValue(createResult(ext ?? {}));
      const r = await new ReactNativePasskeyProvider({ rpId: 'e.com' }).register(new Uint8Array([1]));
      expect('prfOutput' in r).toBe(false);
    }
    expect(mockGet).not.toHaveBeenCalled();
  });

  it('assert() has no prfOutput key when PRF results are absent', async () => {
    mockGet.mockResolvedValue(getResult());
    const r = await new ReactNativePasskeyProvider({ rpId: 'e.com' }).assert(new Uint8Array([1]));
    expect('prfOutput' in r).toBe(false);
  });

  it('with prf.enabled but no results, makes one follow-up get for the new credential and returns its PRF output', async () => {
    mockCreate.mockResolvedValue(prfCreate({ enabled: true }));
    mockGet.mockResolvedValue(getResult(b64(prf)));
    const r = await new ReactNativePasskeyProvider({ rpId: 'e.com' }).register(new Uint8Array([1]));
    expect(mockGet).toHaveBeenCalledTimes(1);
    const req = mockGet.mock.calls[0]![0];
    expect(req.allowCredentials).toHaveLength(1);
    expect(base64UrlToBytes(req.allowCredentials[0].id)).toEqual(new Uint8Array([9, 9, 9]));
    expect(r.prfOutput).toEqual(prf);
    expect(r.credentialId).toEqual(new Uint8Array([9, 9, 9]));
  });

  it('with prfFollowUpAssert:false makes no get and returns no prfOutput', async () => {
    mockCreate.mockResolvedValue(prfCreate({ enabled: true }));
    const r = await new ReactNativePasskeyProvider({ rpId: 'e.com', prfFollowUpAssert: false }).register(new Uint8Array([1]));
    expect(mockGet).not.toHaveBeenCalled();
    expect('prfOutput' in r).toBe(false);
  });

  it('follow-up get without PRF output yields no prfOutput key', async () => {
    mockCreate.mockResolvedValue(prfCreate({ enabled: true }));
    mockGet.mockResolvedValue(getResult());
    const r = await new ReactNativePasskeyProvider({ rpId: 'e.com' }).register(new Uint8Array([1]));
    expect(mockGet).toHaveBeenCalledTimes(1);
    expect('prfOutput' in r).toBe(false);
  });

  it('uses result.id when rawId is missing', async () => {
    mockCreate.mockResolvedValue(createResult({}, null));
    const r = await new ReactNativePasskeyProvider({ rpId: 'e.com' }).register(new Uint8Array([1]));
    expect(r.credentialId).toEqual(new Uint8Array([8, 8, 8]));
  });
});

describe('decodePrfValue', () => {
  it('returns undefined for undefined, null and empty string', () => {
    expect(decodePrfValue(undefined)).toBeUndefined();
    expect(decodePrfValue(null)).toBeUndefined();
    expect(decodePrfValue('')).toBeUndefined();
  });

  it('accepts Uint8Array (copying it), ArrayBuffer and number[]', () => {
    const u = new Uint8Array([1, 2, 3]);
    const fromU = decodePrfValue(u)!;
    expect(fromU).toEqual(u);
    expect(fromU).not.toBe(u);
    expect(decodePrfValue(new Uint8Array([4, 5]).buffer)).toEqual(new Uint8Array([4, 5]));
    expect(decodePrfValue([6, 7, 8])).toEqual(new Uint8Array([6, 7, 8]));
  });

  it('returns undefined for unsupported types', () => {
    expect(decodePrfValue(42)).toBeUndefined();
    expect(decodePrfValue({})).toBeUndefined();
  });
});

describe('PRF determinism (what wallet-sdk recovery relies on)', () => {
  it('register then assert on the same credential yield equal prfOutput', async () => {
    const credentialId = new Uint8Array([10, 20, 30, 40]);
    const prfFor = (id: Uint8Array) => {
      const input = new Uint8Array(id.length + PRF_SALT.length);
      input.set(id);
      input.set(PRF_SALT, id.length);
      return sha256(input);
    };
    // Fake authenticator: output depends only on credential id and the salt it was sent.
    const salted = (req: { extensions: { prf: { eval: { first: Uint8Array } } } }, id: Uint8Array) => {
      const input = new Uint8Array(id.length + 32);
      input.set(id);
      input.set(req.extensions.prf.eval.first, id.length);
      return b64(sha256(input));
    };
    mockCreate.mockImplementation(async (req) =>
      createResult(
        { clientExtensionResults: { prf: { enabled: true, results: { first: salted(req, credentialId) } } } },
        credentialId
      )
    );
    mockGet.mockImplementation(async (req) => {
      const id = base64UrlToBytes(req.allowCredentials[0].id);
      return getResult(salted(req, id), id);
    });

    const provider = new ReactNativePasskeyProvider({ rpId: 'e.com' });
    const reg = await provider.register(new Uint8Array([1]));
    const asr = await provider.assert(new Uint8Array([2]), reg.credentialId);
    expect(reg.prfOutput).toEqual(prfFor(credentialId));
    expect(asr.prfOutput).toEqual(reg.prfOutput);

    // A different credential gives a different output.
    const other = await provider.assert(new Uint8Array([2]), new Uint8Array([99]));
    expect(other.prfOutput).not.toEqual(reg.prfOutput);
  });
});
