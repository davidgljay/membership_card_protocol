/**
 * Injected WebAuthn/passkey abstraction (OQ-SDK-2).
 *
 * Abstracts `navigator.credentials` on web vs. an injected React Native
 * implementation, so device-custody setup and re-establishment flows
 * (`wallet_sdk.md`) can call one interface regardless of platform. This
 * package exports the interface for consistency with the other provider
 * interfaces, but does not require or consume `PasskeyProvider` directly —
 * see `wallet_sdk.md` for the flows that actually use it.
 *
 * Default implementations: `navigator.credentials` on web
 * (`@membership-card-protocol/sdk-providers-web`); `react-native-passkey` on
 * React Native (`@membership-card-protocol/sdk-providers-rn`) — a host app may
 * inject its own RN implementation to override the shipped default.
 */

/** WebAuthn's limit on a user handle (`user.id`): 1 to 64 bytes. */
export const PASSKEY_USER_HANDLE_MAX_BYTES = 64;

/** Options for {@link PasskeyProvider.register} beyond the challenge. */
export interface PasskeyRegisterOptions {
  /**
   * The WebAuthn user handle (`user.id`) to create the credential with, 1 to
   * {@link PASSKEY_USER_HANDLE_MAX_BYTES} bytes. Omitted: the provider picks a
   * random one, as before. Wallet SDK's `setupWallet` passes the recovery ids
   * (`0x02 || card_hash || backup_id`, `wallet_backup_and_recovery.md
   * §Recovery Ids`) for the synced passkey, so a new device reads them back
   * from a credential-less {@link PasskeyProvider.assert}'s `userHandle`.
   */
  userHandle?: Uint8Array;
}

/**
 * Throws unless `userHandle` is a valid WebAuthn user handle (a `Uint8Array`
 * of 1 to 64 bytes). Providers call it before passing a caller's handle to
 * the platform, so a bad one fails the same way everywhere.
 */
export function assertPasskeyUserHandle(userHandle: unknown): asserts userHandle is Uint8Array {
  if (!(userHandle instanceof Uint8Array)) throw new TypeError('PasskeyProvider.register: userHandle must be a Uint8Array.');
  if (userHandle.length < 1 || userHandle.length > PASSKEY_USER_HANDLE_MAX_BYTES) {
    throw new RangeError(`PasskeyProvider.register: userHandle must be 1 to ${PASSKEY_USER_HANDLE_MAX_BYTES} bytes (got ${userHandle.length}).`);
  }
}

export interface PasskeyProvider {
  /**
   * Register a new passkey for this device, per `wallet_sdk.md`'s
   * device-bound passkey creation step.
   *
   * @param challenge - Server-issued registration challenge.
   * @param options - Optional; `userHandle` sets the credential's WebAuthn
   *   user handle (default: random). Callers that pass nothing get the old
   *   behaviour.
   * @returns The attestation response and the resulting credential ID.
   */
  register(challenge: Uint8Array, options?: PasskeyRegisterOptions): Promise<{
    credentialId: Uint8Array;
    attestationObject: Uint8Array;
    clientDataJSON: Uint8Array;
    /**
     * WebAuthn PRF extension output, if the platform authenticator supports
     * it — a deterministic, credential-bound secret, unlike
     * `attestationObject` (which is ceremony-specific and never
     * reproducible from a later `assert()`). Required by Wallet SDK's
     * synced-passkey device-custody re-establishment flows to be usable
     * later, since those flows can only `assert()` against a synced
     * credential, never `register()` it again.
     */
    prfOutput?: Uint8Array;
  }>;

  /**
   * Produce an assertion against a previously registered passkey — used
   * both for routine authentication challenges and, in Wallet SDK, for
   * deriving `device_passkey_output` during its device-custody flows.
   *
   * @param challenge - Server-issued assertion challenge.
   * @param credentialId - Optional credential to assert against; omitted to
   *   let the platform's passkey UI resolve which credential to use (a
   *   discoverable-credential assertion, empty `allowCredentials`).
   */
  assert(
    challenge: Uint8Array,
    credentialId?: Uint8Array
  ): Promise<{
    credentialId: Uint8Array;
    authenticatorData: Uint8Array;
    clientDataJSON: Uint8Array;
    signature: Uint8Array;
    /** Same WebAuthn PRF extension output as {@link register}'s, for the same credential — see that field's doc. */
    prfOutput?: Uint8Array;
    /**
     * The credential's WebAuthn user handle (`user.id` at registration), when
     * the authenticator returns one: always for a discoverable credential
     * (every passkey this SDK creates), and possibly not when `credentialId`
     * was given.
     */
    userHandle?: Uint8Array;
  }>;
}
