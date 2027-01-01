# Card Protocol — Wallet SDK

`@membership-card-protocol/wallet-sdk` is the SDK for building wallet applications that hold card holder's private keys and manage key custody for the Card Protocol.

## Overview

This package provides everything a wallet integrator needs:

- **Wallet setup** — initialize a new wallet with an account key, keyring, and backup registrations
- **Backup and recovery** — passkey/YubiKey wrapped backup and full wallet recovery flows
- **Sub-card authorization** — validate third-party app requests for sub-cards and sign authorization grants
- **Card offer acceptance** — review, verify, and countersign received card offers
- **Sub-card lifecycle** — revoke and deregister sub-cards, maintain the active sub-cards directory

This package imports and builds on [`@membership-card-protocol/app-sdk`](../app-sdk/packages/app-sdk) for all non-custody operations (offer construction, messaging, relay lifecycle, verification). You do **not** need to install `app-sdk` separately — it comes as a transitive dependency of `wallet-sdk`.

## Integrating Wallet SDK

### Provider Interfaces

Wallet SDK uses all six provider interfaces from App SDK. See the [App SDK README](../app-sdk/README.md#provider-interfaces) for a complete description of each. The same injected-provider pattern applies here: you supply implementations appropriate to your platform.

Default implementations are shipped in:
- [`@membership-card-protocol/sdk-providers-web`](../sdk-providers-web/packages/sdk-providers-web) — WebCrypto, IndexedDB, WebAuthn, EventSource/WebSocket
- [`@membership-card-protocol/sdk-providers-rn`](../sdk-providers-rn/packages/sdk-providers-rn) — React Native Keychain, AsyncStorage, react-native-passkey, SSE

If you're building a web app, do:

```ts
import * as WalletSDK from '@membership-card-protocol/wallet-sdk';
import {
  WebCryptoSecureKeyProvider,
  IndexedDBStorageProvider,
  WebAuthnPasskeyProvider,
  WebRealtimeTransportProvider,
} from '@membership-card-protocol/sdk-providers-web';

const wallet = {
  secureKeyProvider: new WebCryptoSecureKeyProvider(),
  storageProvider: new IndexedDBStorageProvider({ name: 'myapp-wallet' }),
  passkeyProvider: new WebAuthnPasskeyProvider(),
  realtimeTransportProvider: new WebRealtimeTransportProvider(),
};
```

For React Native, replace `sdk-providers-web` with `@membership-card-protocol/sdk-providers-rn` and instantiate the RN-specific providers instead.

### Account Key Custody Invariants

**Critical:** Understand these invariants before integrating:

1. **The account private key never leaves `setupWallet`/`recoverWallet`** — once setup is complete, there is no general "unlock the wallet" primitive that re-derives or returns the account key. The wallet-holder must re-derive it through their own authentication flow (asserting their passkey, fetching the current service secret from the service endpoint) whenever it's needed, and keep it scoped to the minimal function call that requires it.

2. **Per-card acceptance keys are "persist before sign"** — when a wallet accepts a new card offer, a fresh keypair (for an open offer: the new card's secrets, all its keys) is generated, the whole keyring (re-encrypted under the same `decryption_key`) is stored by the wallet service as a keyring-only update naming the keyring it replaces, then cached locally, and only then is the acceptance signed or the claim submitted. If the upload fails, nothing is signed and a retry for the same offer reuses the same staged key (a different offer never gets it: it gets a fresh key); a later call for an offer that already got a confirmed key gets that same key, so one offer is never signed by two card keys. Calls are serialized per keyring (in-process, and across contexts by Web Locks or an injected `lock`). The key is therefore recoverable by any backup, never left in a signed-but-unbacked-up state. The acceptance functions take `transport`, the wallet's `walletId` and a device `sessionToken` for this. `syncKeyringWithService` reconciles a device's cached keyring with the service's (and uploads card keys an older SDK kept only locally); `backUpKeyring` does the same behind its own passkey unlock, for hosts, which never hold the decryption key (it returns only the outcome, the keyring id and the card addresses); `recoverWallet` merges the account's current keyring into the backup's (backup entries win; only valid new entries are added), throws a retryable `RecoveryKeyringError` if the current keyring cannot be fetched intact and `current_keyring_unreadable` if it does not open under the backup's key (unless `acceptLossOfCardsSinceBackup: true`), and returns the recovered card keys in `cardKeys` and how the current keyring was used in `currentKeyring`. Open offers are on the private card format: `fetchOpenOffer`, `acceptOpenOfferForNewWallet` and `acceptOpenOfferForExistingWallet` (or `claimOpenOffer` with `keyringOfferCardStore` for a host's own flow) review the offer through the card-verifier port (`offerVerification` with the caller's `governancePresses`), store the card's keys in the keyring as typed `DidCardKeys` (`KeyringEntry.card`, `wallet/cardKeys.ts`; the recovery secret keys are not kept, `onRecoverySecrets` hands them out for paper) and post press-core's claim to `/v1/offer/claim`; the host passes press-core's `openOfferHolderKit`. If `acceptOpenOfferForNewWallet` throws `WalletCreatedClaimFailedError` after signing, it carries the signed claim and `resubmitClaim` sends it again unchanged (valid 5 minutes).

3. **The account key is cleared after use** — all functions that handle the account key clear it in a `finally` block. The wallet integrator is responsible for keeping the decryption key scoped and cleared as well.

4. **Sub-card keys are hardware-backed** — device sub-cards use the same non-exportable hardware-backed storage (`SecureKeyProvider`) as offer construction; they cannot be extracted or compromised via the SDK's interface.

See [`specs/object_specs/wallet_sdk.md` §10](../specs/object_specs/wallet_sdk.md#10-security-invariants) for the full formal statement of these invariants.

## Worked Example: Setup and Recovery

```ts
import * as WalletSDK from '@membership-card-protocol/wallet-sdk';
import { CardVerifier } from '@membership-card-protocol/app-sdk';
import { RpcProvider, IpfsProvider } from '@membership-card-protocol/app-sdk';

// 1. Initialize providers (see "Integrating Wallet SDK" above)
const providers = {
  secureKeyProvider: new WebCryptoSecureKeyProvider(),
  storageProvider: new IndexedDBStorageProvider({ name: 'myapp-wallet' }),
  passkeyProvider: new WebAuthnPasskeyProvider(),
  realtimeTransportProvider: new WebRealtimeTransportProvider(),
};

// 2. Create a CardVerifier (reuse this instance everywhere)
const verifier = createCardVerifier({
  rpc: yourRpcProvider,
  ipfs: yourIpfsProvider,
  appCertificationRoot: 'governance-root',
  trustedRoots: ['governance-root'],
});

// 3. Set up a new wallet
const setupResult = await WalletSDK.setupWallet({
  ...providers,
  cardVerifier: verifier,
  transport, // ObliviousProtocolTransport
  walletServiceBaseUrl: 'https://wallet.example',
  pressBaseUrl: 'https://press.example',
  relayBaseUrl: 'https://relay.example',
  deviceName: 'My iPhone',
  capabilities: ['send-mail', 'receive-mail'],
});

console.log('Wallet ID:', setupResult.walletId);
console.log('Keyring ID:', setupResult.keyringId);
console.log('Device sub-card:', setupResult.deviceSubCard.subCardPublicKey);

// Later, if the device is lost:
// 1. Initiate recovery on another device (similar setup flow, but different flow variant)
const recoveryResult = await WalletSDK.recoverWallet({
  ...providers,
  cardVerifier: verifier,
  transport,
  walletId: setupResult.walletId,
  backupId: setupResult.backupId,
  walletServiceBaseUrl: 'https://wallet.example',
  pressBaseUrl: 'https://press.example',
  relayBaseUrl: 'https://relay.example',
});

console.log('Wallet recovered. New keyring ID:', recoveryResult.keyringId);
```

## Accepting a Card Offer

```ts
import * as WalletSDK from '@membership-card-protocol/wallet-sdk';

// Review and accept a targeted offer
const approvedOffer = await WalletSDK.reviewTargetedOffer(
  offer,
  chainVerification, // chain/press verification options
);

if (!approvedOffer.approved) {
  console.error('Offer rejected:', approvedOffer.reason);
  return;
}

// Counter-sign and finalize
const result = await WalletSDK.acceptTargetedOffer({
  offer,
  chainVerification,
  storageProvider,
  decryptionKey, // obtained from your unlock flow
  // The keyring with the new card key is stored by the wallet service before countersigning:
  transport,
  cardHash, // the wallet's card_hash
  sessionToken, // a session of this device (passkeyLogin)
});

console.log('Card accepted. New card public key:', result.countersignedOffer);
```

## Sub-Card Authorization

```ts
// An app is requesting a sub-card for itself
const validated = await WalletSDK.handleSubCardRequest({
  cardVerifier: verifier,
  request: appRequest,
});

if (!validated.valid) {
  console.error('Request invalid:', validated.reason);
  return;
}

// Display consent screen to user
const consentData = WalletSDK.assembleSubCardConsent({
  validated,
  appIdentity: { name: 'My App' },
  walletGrantableCapabilities: ['send-mail', 'receive-mail'],
});

// User approves
const approved = {
  approved: true,
  approvedCapabilities: consentData.requestedCapabilities, // must match exactly
};

// Countersign and register
const result = await WalletSDK.countersignSubCardRequest({
  consentData,
  decision: approved,
  accountSecretKey,
  registerSubCard, // submission function
});

if (result.countersigned) {
  console.log('Sub-card registered:', result.document);
}
```

## Card Login (wallet side)

The `login` module answers a website's login request ([`process_specs/card_login.md`](../specs/process_specs/card_login.md), [`wallet_sdk.md §7a`](../specs/object_specs/wallet_sdk.md)).

```ts
// 1. The router opened handler_url#request_uri=…, or the user scanned an mcard://auth QR code
const handoff = WalletSDK.parseLoginHandoff({ url: location.href });
if ('error' in handoff) return showError(handoff.error);

// 2. Fetch the request and check who is asking (server card, login service card, domain binding)
const validated = await WalletSDK.fetchAndValidateLoginRequest({ handoff, verifier, fetch });
if (!validated.valid) return showError(validated.code);   // e.g. LOGIN_ORIGIN_NOT_BOUND

// 3. Find the user's cards that meet the request's policies
const matches = await WalletSDK.matchLoginCredentials({ request: validated.request, heldCards, chain });

// 4. After the user picks a card and confirms, sign with that card's device sub-card
const { response } = await WalletSDK.buildLoginResponse({ validated, presentedCard: matches[0].card, signer, protocolVersion: '0.1' });

// 5a. Same device: post the response back to the site
const { action, fields } = WalletSDK.formPostFields(validated.request, response);
// 5b. Cross device: send it as a card message instead (sendLoginMessage), then show
//     the one-time code from the site's auth_confirmation (handleAuthConfirmation)
```

`buildDecline` sends a refusal. Wallet-initiated logins use `startWalletInitiatedLogin` and `shouldSkipPrompt`. For login service operators: `authorizeServerCard` issues a server card, `signDomainBindingAttestation` and `postDomainBinding` bind a login service card to a domain (code 520), and `resolveEffectiveServices` reads a policy's `preferred_services`. Wallets register with the login router using `signWalletRegistrationToken` and `routerRegistrationUrl`; `registrationField` adds that step to card-offer acceptance.

**Limit today:** cross-device delivery needs the server card's ML-KEM key, which no protocol field records yet, so `sendLoginMessage` takes an injected `resolveRecipients`.

## Specification

See [`specs/object_specs/wallet_sdk.md`](../specs/object_specs/wallet_sdk.md) for the complete specification, including all exported functions, types, security invariants, and design decisions.

## Development

```sh
cd wallet-sdk/packages/wallet-sdk
pnpm install
pnpm typecheck
pnpm test
pnpm build
pnpm lint
```
