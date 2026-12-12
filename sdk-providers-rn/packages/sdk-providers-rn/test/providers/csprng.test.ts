jest.mock('@react-native-async-storage/async-storage', () =>
  require('@react-native-async-storage/async-storage/jest/async-storage-mock')
);
jest.mock('react-native-keychain', () => ({
  SECURITY_LEVEL: { SECURE_HARDWARE: 'SECURE_HARDWARE' },
  ACCESSIBLE: { WHEN_UNLOCKED_THIS_DEVICE_ONLY: 'x' },
  setGenericPassword: jest.fn(),
  getGenericPassword: jest.fn(),
  resetGenericPassword: jest.fn(),
}));
jest.mock('react-native-passkey', () => ({ Passkey: { create: jest.fn(), get: jest.fn() } }));

import { randomFillSync } from 'node:crypto';
import { assertSecureRandom, InsecureRandomError } from '../../src/csprng.js';
import { SecureEnclaveKeyProvider } from '../../src/SecureKeyProvider.js';
import { ReactNativePasskeyProvider } from '../../src/PasskeyProvider.js';

const original = Object.getOwnPropertyDescriptor(globalThis, 'crypto');

function setCrypto(value: unknown): void {
  Object.defineProperty(globalThis, 'crypto', { value, configurable: true, writable: true });
}

afterEach(() => {
  if (original) Object.defineProperty(globalThis, 'crypto', original);
  else delete (globalThis as { crypto?: unknown }).crypto;
});

describe('assertSecureRandom', () => {
  it('passes with the real Node webcrypto', () => {
    expect(() => assertSecureRandom()).not.toThrow();
  });

  it('CSPRNG test fails without the polyfill: throws InsecureRandomError when globalThis.crypto is undefined', () => {
    setCrypto(undefined);
    expect(() => assertSecureRandom()).toThrow(InsecureRandomError);
    expect(() => assertSecureRandom()).toThrow(/react-native-get-random-values/);
  });

  it('sets the error name', () => {
    setCrypto(undefined);
    try {
      assertSecureRandom();
      throw new Error('should have thrown');
    } catch (e) {
      expect((e as Error).name).toBe('InsecureRandomError');
      expect(e).toBeInstanceOf(Error);
    }
  });

  it('throws when crypto exists but getRandomValues is missing', () => {
    setCrypto({});
    expect(() => assertSecureRandom()).toThrow(InsecureRandomError);
  });

  it('throws when getRandomValues is not a function', () => {
    setCrypto({ getRandomValues: 'nope' });
    expect(() => assertSecureRandom()).toThrow(/not a function/);
  });

  it('throws InsecureRandomError (wrapping the cause) when getRandomValues throws', () => {
    setCrypto({
      getRandomValues: () => {
        throw new Error('native module not linked');
      },
    });
    expect(() => assertSecureRandom()).toThrow(InsecureRandomError);
    expect(() => assertSecureRandom()).toThrow(/native module not linked/);
  });

  it('throws when getRandomValues leaves the buffer zero-filled (no-op)', () => {
    setCrypto({ getRandomValues: (a: Uint8Array) => a });
    expect(() => assertSecureRandom()).toThrow(/zero-filled/);
  });

  it('throws when getRandomValues returns the same bytes on every call (constant fill)', () => {
    setCrypto({
      getRandomValues: (a: Uint8Array) => {
        a.fill(7);
        return a;
      },
    });
    expect(() => assertSecureRandom()).toThrow(/same bytes/);
  });

  it('passes with a fake backed by randomFillSync (simulating react-native-get-random-values)', () => {
    setCrypto({
      getRandomValues: (a: Uint8Array) => {
        randomFillSync(a);
        return a;
      },
    });
    expect(() => assertSecureRandom()).not.toThrow();
  });

  it('calls getRandomValues with crypto as `this`', () => {
    const fake = {
      seen: undefined as unknown,
      getRandomValues(this: unknown, a: Uint8Array) {
        fake.seen = this;
        randomFillSync(a);
        return a;
      },
    };
    setCrypto(fake);
    assertSecureRandom();
    expect(fake.seen).toBe(fake);
  });
});

describe('provider constructors require a CSPRNG', () => {
  it('SecureEnclaveKeyProvider throws InsecureRandomError with crypto removed', () => {
    setCrypto(undefined);
    expect(() => new SecureEnclaveKeyProvider()).toThrow(InsecureRandomError);
  });

  it('ReactNativePasskeyProvider throws InsecureRandomError with crypto removed', () => {
    setCrypto(undefined);
    expect(() => new ReactNativePasskeyProvider({ rpId: 'example.com' })).toThrow(
      InsecureRandomError
    );
  });

  it('both construct fine with real crypto', () => {
    expect(() => new SecureEnclaveKeyProvider()).not.toThrow();
    expect(() => new ReactNativePasskeyProvider({ rpId: 'example.com' })).not.toThrow();
  });
});
