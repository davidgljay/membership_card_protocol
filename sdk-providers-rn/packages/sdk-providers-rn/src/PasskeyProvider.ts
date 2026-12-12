import { Passkey } from 'react-native-passkey';
import type { PasskeyProvider } from '@membership-card-protocol/app-sdk';
import { bytesToBase64Url, base64UrlToBytes } from '@membership-card-protocol/app-sdk';
import { assertSecureRandom } from './csprng.js';

export interface ReactNativePasskeyProviderOptions {
  rpId: string;
  rpName?: string;
  userName?: string;
  /**
   * Some authenticators accept the PRF extension at registration
   * (`prf.enabled: true`) but only evaluate it on a later assertion, so the
   * create result carries no PRF output. When this is true (the default),
   * `register()` then runs one assertion against the new credential to get
   * the output, which costs the user a second passkey prompt. Set false to
   * skip it and return no `prfOutput` in that case.
   */
  prfFollowUpAssert?: boolean;
}

/**
 * Fixed salt for the PRF extension's `eval.first` input. It must be
 * byte-for-byte the same as the web provider's
 * (`sdk-providers-web`'s `PasskeyProvider.ts`), because a synced passkey made
 * on one platform can be asserted on the other during recovery, and the
 * wallet's wrapping key is derived from the PRF output. Not secret.
 */
export const PRF_SALT: Uint8Array = (() => {
  const salt = new Uint8Array(32);
  salt.set(new TextEncoder().encode('card-protocol-passkey-prf-v1').slice(0, 32));
  return salt;
})();

const PRF_EXTENSION = { prf: { eval: { first: PRF_SALT } } };

type PrfResults = { enabled?: boolean; results?: { first?: unknown } } | undefined;

/**
 * Decodes a PRF result from the native bridge. iOS and Android have returned
 * both base64url and padded standard base64 across library versions, and
 * the type allows byte arrays too, so all of them are accepted.
 */
export function decodePrfValue(value: unknown): Uint8Array | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value === 'string') {
    if (value.length === 0) return undefined;
    const normalized = value.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    return base64UrlToBytes(normalized);
  }
  if (value instanceof Uint8Array) return new Uint8Array(value);
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (Array.isArray(value)) return Uint8Array.from(value as number[]);
  return undefined;
}

function readPrfOutput(prf: PrfResults): Uint8Array | undefined {
  const out = decodePrfValue(prf?.results?.first);
  return out && out.length > 0 ? out : undefined;
}

/**
 * Default React Native `PasskeyProvider` (OQ-SDK-2), wrapping
 * `react-native-passkey` (3.7+, which supports PRF on Android and iOS 18+).
 * A host app may inject its own implementation instead.
 *
 * `react-native-passkey`'s bridge is JSON, so every binary field crosses as
 * base64url rather than raw bytes.
 *
 * PRF (G9): both `register()` and `assert()` request the PRF extension with
 * {@link PRF_SALT} and return `prfOutput` when the platform gives one. When
 * it doesn't (iOS before 18, or an authenticator without PRF), `prfOutput`
 * is left out and Wallet SDK's setup and recovery flows stop with their own
 * error. There is no non-PRF fallback for the wallet's wrapping key; adding
 * one would be a spec change.
 */
export class ReactNativePasskeyProvider implements PasskeyProvider {
  readonly #options: ReactNativePasskeyProviderOptions;

  constructor(options: ReactNativePasskeyProviderOptions) {
    assertSecureRandom();
    this.#options = options;
  }

  async register(challenge: Uint8Array): ReturnType<PasskeyProvider['register']> {
    const rpId = this.#options.rpId;
    const rpName = this.#options.rpName ?? rpId;
    const userName = this.#options.userName ?? 'Card Protocol Wallet';
    const userId = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(16)));

    const result = await Passkey.create({
      challenge: bytesToBase64Url(challenge),
      rp: { id: rpId, name: rpName },
      user: { id: userId, name: userName, displayName: userName },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      authenticatorSelection: { userVerification: 'required', residentKey: 'required' },
      extensions: PRF_EXTENSION,
    });

    const credentialId = base64UrlToBytes(result.rawId ?? result.id);
    const prf = result.clientExtensionResults?.prf as PrfResults;
    let prfOutput = readPrfOutput(prf);
    if (!prfOutput && prf?.enabled === true && this.#options.prfFollowUpAssert !== false) {
      // The challenge only matters to a server verifying the assertion. This
      // one never leaves the device, so a local random value is enough.
      const followUp = await this.assert(crypto.getRandomValues(new Uint8Array(32)), credentialId);
      prfOutput = followUp.prfOutput;
    }

    return {
      credentialId,
      attestationObject: base64UrlToBytes(result.response.attestationObject),
      clientDataJSON: base64UrlToBytes(result.response.clientDataJSON),
      ...(prfOutput ? { prfOutput } : {}),
    };
  }

  async assert(
    challenge: Uint8Array,
    credentialId?: Uint8Array
  ): ReturnType<PasskeyProvider['assert']> {
    const result = await Passkey.get({
      challenge: bytesToBase64Url(challenge),
      rpId: this.#options.rpId,
      userVerification: 'required',
      extensions: PRF_EXTENSION,
      ...(credentialId
        ? { allowCredentials: [{ id: bytesToBase64Url(credentialId), type: 'public-key' as const }] }
        : {}),
    });

    const prfOutput = readPrfOutput(result.clientExtensionResults?.prf as PrfResults);
    return {
      credentialId: base64UrlToBytes(result.rawId ?? result.id),
      authenticatorData: base64UrlToBytes(result.response.authenticatorData),
      clientDataJSON: base64UrlToBytes(result.response.clientDataJSON),
      signature: base64UrlToBytes(result.response.signature),
      ...(prfOutput ? { prfOutput } : {}),
    };
  }
}
