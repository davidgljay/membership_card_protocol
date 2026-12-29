/**
 * WebAuthn test fixtures. The software authenticator lives in app-sdk's
 * `./testing` subpath (next to the `PasskeyProvider` interface it implements)
 * so integration_tests and dev-tests use the same one; re-exported here for
 * this package's tests.
 */
export {
  FakeAuthenticator,
  fakeAttestationObject,
  makeP256CoseKey,
  type FakeAuthenticatorOptions,
} from '@membership-card-protocol/app-sdk/testing';
