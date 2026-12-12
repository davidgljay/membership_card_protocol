/**
 * Startup check for a cryptographically secure random source.
 *
 * React Native's Hermes engine has no `crypto.getRandomValues` of its own.
 * Every key, nonce and challenge in the SDK comes from it (directly, or via
 * `@noble/hashes`' `randomBytes`), so a host app must install a native-backed
 * polyfill such as `react-native-get-random-values` (or Expo's
 * `expo-crypto`) and import it before anything else. Without one, key
 * generation either throws deep inside a flow or, with some polyfills, falls
 * back to a non-CSPRNG source such as `Math.random`.
 *
 * `assertSecureRandom()` turns that into one clear error at startup. The
 * providers in this package call it in their constructors, so building them
 * fails before any key exists. Host apps should also call it once in their
 * entry file, right after importing the polyfill.
 *
 * What it can catch: a missing `crypto` or `getRandomValues`, a function that
 * throws, one that leaves the buffer untouched or zero-filled, one that
 * returns the same bytes twice. What it cannot catch: a generator such as
 * `Math.random` that still produces varied output. No runtime test
 * can tell that apart from a real CSPRNG, which is why the polyfill choice
 * is fixed in the host app's dependencies rather than left to chance.
 */

/** Thrown when no usable CSPRNG is available. */
export class InsecureRandomError extends Error {
  constructor(reason: string) {
    super(
      `No secure random source: ${reason}. Install react-native-get-random-values ` +
        `(or expo-crypto) and import it in the app entry file before using the SDK.`
    );
    this.name = 'InsecureRandomError';
  }
}

const SAMPLE_BYTES = 32;

type RandomFn = (array: Uint8Array) => Uint8Array;

/**
 * Throws {@link InsecureRandomError} unless `globalThis.crypto.getRandomValues`
 * exists and behaves like a CSPRNG on two 32-byte draws. Cheap enough to
 * call on every provider construction.
 */
export function assertSecureRandom(): void {
  const cryptoObj = (globalThis as { crypto?: { getRandomValues?: unknown } }).crypto;
  if (!cryptoObj) {
    throw new InsecureRandomError('globalThis.crypto is undefined');
  }
  const getRandomValues = cryptoObj.getRandomValues;
  if (typeof getRandomValues !== 'function') {
    throw new InsecureRandomError('crypto.getRandomValues is not a function');
  }

  const draw = (): Uint8Array => {
    const buf = new Uint8Array(SAMPLE_BYTES);
    try {
      (getRandomValues as RandomFn).call(cryptoObj, buf);
    } catch (err) {
      throw new InsecureRandomError(
        `crypto.getRandomValues threw (${err instanceof Error ? err.message : String(err)})`
      );
    }
    return buf;
  };

  const a = draw();
  const b = draw();
  // A real CSPRNG returns 32 zero bytes with probability 2^-256.
  if (a.every((x) => x === 0) || b.every((x) => x === 0)) {
    throw new InsecureRandomError('crypto.getRandomValues left the buffer zero-filled');
  }
  if (a.every((x, i) => x === b[i])) {
    throw new InsecureRandomError('crypto.getRandomValues returned the same bytes twice');
  }
}
