# Card Protocol — `@membership-card-protocol/wallet-sdk` npm Package Spec

**Version:** 0.3 (draft)
**Date:** 2026-07-06 (amended 2026-12-31)

**Changelog (2026-12-31, W117):** the SDK takes a `Transport` (Direct, Ohttp, Tor) chosen by the host app. Alpha: OHTTP through the relay on every platform, including press reads and Matrix fetches; Direct only in tests. Beta: native Tor on iOS, Android and desktop; the browser stays OHTTP. No silent fallback to Direct. See `press_registry.md §1.4`.
**Status:** Split from unified `client_sdk.md` (Phase 5 milestone) — represents the wallet-side, key-custody half of holder-side functionality

> **Revised 2026-12-31 (Phase 4.1, version 0.2; was 0.1).** Notes added for the private card format: card ids from DIDs, keyring holds content keys, sub-card registration and deregistration per the design, `active_subcards` directory maintenance removed, offer verification and claim per the open-offer design, `wallet_id` account.

**Changelog (2026-12-15, approved by David; plans/wallet-site/spec-change-oblivious-fetch.md):** §7a.2 and §7a.8 fetch login sites through oblivious fetch (`app_sdk.md §4.7`): they take the wallet's `transport`; `bypass: true` with `fetch` is for tests only. New `fetchLoginServiceMetadata` (one origin). (security review fixes) §7a.8: `fetchLoginServiceMetadata` returns `null` without fetching unless `origin` is a bare `https` origin, so only `/.well-known/membership-login` is asked for; `resolveEffectiveServices` pauses a random 0–250 ms between discovery fetches (`discoveryJitterMs`).

**Changelog (2026-12-07, wallet v1 D22):** `master` identifiers renamed to `primary` (for example `master_card_address` → `primary_card_address`). See `plans/wallet-site/spec-change-primary-rename.md`.

> **Provenance note.** This spec is derived from `specs/object_specs/client_sdk.md` via the split described in `plans/sdk-split-strategic-plan.md`. It represents all holder-side capabilities that require access to the wallet's account key and backup material, plus the authorization/countersigning side of flows that are initiated by App SDK code. This package imports and depends on `@membership-card-protocol/app-sdk`; see that spec for the app-side capabilities.

---

## Table of Contents

1. [Overview](#1-overview)
2. [Design Principles](#2-design-principles)
3. [Package Structure](#3-package-structure)
4. [Provider Interfaces (Inherited)](#4-provider-interfaces-inherited)
5. [Wallet Setup, Keyring, and Backup/Recovery](#5-wallet-setup-keyring-and-backuprecovery)
   - 5.1 [Key Derivation](#51-key-derivation)
   - 5.2 [Keyring](#52-keyring)
   - 5.3 [setupWallet](#53-setupwallet)
   - 5.4 [Device Sub-Card Registration](#54-device-sub-card-registration)
   - 5.5 [Backup Registration](#55-backup-registration)
   - 5.6 [Recovery and Re-Registration](#56-recovery-and-re-registration)
   - 5.7 [Post-Recovery Sub-Card Deregistration](#57-post-recovery-sub-card-deregistration)
   - 5.8 [Multiple Devices, Device Transfer and Early Recovery Approval](#58-multiple-devices-device-transfer-and-early-recovery-approval)
6. [Sub-Card Authorization (Granter-Side)](#6-sub-card-authorization-granter-side)
   - 6.1 [Wallet-Side Validation](#61-wallet-side-validation-implemented)
   - 6.2 [Consent Assembly](#62-consent-assembly-implemented)
   - 6.3 [Countersigning Sub-Card Requests](#63-countersigning-sub-card-requests-implemented)
   - 6.4 [Sub-Card Revocation](#64-sub-card-revocation-implemented)
   - 6.5 [Sub-Card Deregistration](#65-sub-card-deregistration-implemented-ahead-of-schedule)
   - 6.6 [Active Sub-Cards Directory Maintenance](#66-active-sub-cards-directory-maintenance-planned)
7. [Card Offers (Recipient-Side Acceptance)](#7-card-offers-recipient-side-acceptance)
   - 7.1 [Offer Review](#71-offer-review)
   - 7.2 [Countersigning](#72-countersigning)
   - 7.3 [New-Wallet Open-Offer Acceptance](#73-new-wallet-open-offer-acceptance)
   - 7.4 [Existing-Wallet Open-Offer Acceptance](#74-existing-wallet-open-offer-acceptance)
   - 7.5 [Targeted Offer Acceptance](#75-targeted-offer-acceptance)
7a. [Login (Wallet-Side)](#7a-login-wallet-side-not-implemented)
7b. [Notaries (Wallet-Side)](#7b-notaries-wallet-side-not-implemented)
8. [Messaging Helpers (Active Sub-Card Resolution)](#8-messaging-helpers-active-sub-card-resolution)
   - 8.1 [Resolving Active Sub-Cards from On-Chain Registry](#81-resolving-active-sub-cards-from-on-chain-registry-implemented)
9. [Cross-Platform Hardening and Documentation (Mostly Complete)](#9-cross-platform-hardening-and-documentation-mostly-complete)
10. [Security Invariants](#10-security-invariants)
11. [Result and Error Conventions](#11-result-and-error-conventions)
12. [Implementation Status](#12-implementation-status)
13. [Dependencies](#13-dependencies)
14. [Resolved Design Decisions](#14-resolved-design-decisions)
15. [Related Specs](#15-related-specs)

---

## 1. Overview

`@membership-card-protocol/wallet-sdk` is the library a wallet integrator (a mobile app that holds cards, a native or web wallet app, or a wallet-service backend) links against to perform on-device functions the protocol specs assign to "the wallet" — the entity that holds custody of the account key. It is the wallet-side counterpart to `@membership-card-protocol/app-sdk` (which it imports and depends on) and together they form the complete holder-side SDK.

**Terminology.** No card in a wallet is special. The wallet's signing key is the *account key* (wire field `primary_pubkey`, unchanged); cards are cards. "Primary card" appears below only in the protocol sense of the parent card of a sub-card (`holder_primary_card`, `active_subcards`, sub-card countersigning and deregistration).

This SDK handles:

1. **Account key generation and wallet setup** — creating the initial `decryption_key`, keyring, and backup registrations (passkey and/or YubiKey wrapping).
2. **Keyring and backup/recovery** — encrypting/decrypting the `decryption_key` and card private keys, running the full recovery flow across wallet services and synced passphrases, and re-registering after recovery.
3. **Sub-card request authorization** — validating third-party apps' requests, assembling consent screens, and countersigning authorized requests with the primary card key.
4. **Card offer acceptance** — reviewing offers (the pre-display verification gate, built on App SDK's `CardVerifier`), generating and persisting new per-card keypairs, countersigning acceptance, and submitting claims to the press.
5. **Sub-card lifecycle** — revoking sub-cards, deregistering them from relay pools, and managing active sub-card state.

**What this SDK explicitly does NOT do:** delegate key custody to any third party; run wallet-service backend endpoints (`plans/wallet-service/`); use the `decryption_key` or account key outside of the functions that directly require them; or expose those keys to untrusted code paths.

**Dependency relationship:** This package imports `@membership-card-protocol/app-sdk`. Every wallet integrator depends on `wallet-sdk` (which transitively brings in `app-sdk`). App-side integrators that do not run wallet code should depend only on `app-sdk`.

---

## 2. Design Principles

**Wallet SDK = App SDK + Key Custody.** This package re-exports every public interface, type, and function from App SDK (provider interfaces, verifier integration, messaging, UUID management) and adds the wallet-specific layer of key generation, backup, recovery, offer review/countersigning, and authorization on top of it. No module is duplicated or reimplemented — App SDK owns offer construction and offerer-side finalization; this package owns offer review and countersigning, in addition to everything else key-custody-related.

**One SDK, two runtimes, no forked protocol logic.** Protocol logic (key derivation, canonicalization, signing order, backup/recovery orchestration) contains no platform branches. Platform differences (passkey APIs, secure enclave access, keyring storage) are isolated behind App SDK's provider interfaces.

**Never leave a private key recoverable-but-unpersisted, or persisted-but-inaccessible.** The account key is a local variable in `setupWallet` and `recoverWallet` only — never returned, never logged, cleared in a `finally` block (§5.3, §5.6). Per-card acceptance keys generated during offer countersigning (§7.2, this package's own `offers/countersign.ts`) go through the recoverable keyring, with a non-exported helper structurally enforcing "persist before sign." Requester-side sub-card keys go through device-bound secure storage (App SDK's `SecureKeyProvider`; `subcards.md §Non-Exportability`). §10 security invariants list the structural guarantees.

**No independently re-derived trust logic.** Chain walking, revocation checking, policy-compliance evaluation, and app-card certification validation all go through App SDK's shared `CardVerifier` instance; this package never re-derives or duplicates that logic.

**Injected providers for every platform seam.** Six provider interfaces (inherited from App SDK) plus the oblivious-relay transport are the *only* points where platform-specific behavior enters; every other module in this package is pure, platform-independent TypeScript.

---

## 3. Package Structure

*(Restructured as part of the split from unified `client-sdk/`. Module layout builds on App SDK.)*

`wallet-sdk/` is its own pnpm workspace package:

```
@membership-card-protocol/wallet-sdk/     The core, platform-independent package.
                                           Depends on @membership-card-protocol/app-sdk.
```

Core package module layout (`src/`):

```
wallet/       Wallet setup, keyring, backup/recovery, device sub-card, deregistration (§5).
offers/       Offer review (`offerVerification.ts`), countersigning (`countersign.ts`), and all three acceptance paths (§7) — all owned here. Reuses only offer construction and offerer-side press finalization from App SDK.
subcards/     Wallet-side sub-card request validation, consent, and countersigning (§6). Reuses requester-side from App SDK.
(re-exported from app-sdk/)
  providers/  Provider interfaces (§4).
  crypto/     Crypto primitives.
  verification/ CardVerifier factory.
  messaging/  Envelope construction, fan-out, relay lifecycle.
  ...
```

The split preserves the original unified client-sdk's test coverage, with tests redistributed to match capability ownership: wallet-specific tests (setup, backup, recovery, authorization, acceptance) move to wallet-sdk; app-specific tests (offer construction, requester-side requests, messaging fan-out) move to app-sdk.

---

## 4. Provider Interfaces (Inherited)

*(Defined and shipped in App SDK.)*

This package imports all six provider interfaces, the `ObliviousProtocolTransport`, and all other provider-adjacent logic from App SDK. See `app_sdk.md` §4 for the complete interface definitions.

**Key providers for wallet-specific flows:**

- `PasskeyProvider` — used by `setupWallet` (§5.3) and `recoverWallet` (§5.6) for passkey-based factors.
- `YubiKeyProvider` — optional, for YubiKey-backed backup wrapping (§5.5) and recovery (§5.6).
- `StorageProvider` — used for keyring and backup state persistence.

**Not used by this package:** `SecureKeyProvider` — the account key bypasses any provider abstraction entirely. Per §10, every account-key-consuming function in this package (offer countersigning, sub-card authorization, deregistration, etc.) takes `primarySecretKey: Uint8Array` as a direct parameter, never an opaque `keyId` resolved through `SecureKeyProvider`'s contract. (`SecureKeyProvider` is still used elsewhere — by App SDK, for requester-side sub-card keys.) `RealtimeTransportProvider` is also not consumed directly by this package — per §12's Implementation Status table, messaging delivery (including SSE/WebSocket) is implemented entirely in `app_sdk.md` §9.5, not here.

Platform-specific default implementations are provided by `@membership-card-protocol/sdk-providers-web` and `@membership-card-protocol/sdk-providers-rn` (renamed from `client-sdk-web`/`client-sdk-rn` as part of the split). Both depend on App SDK, not on this package — this package has no dependency on either platform package, same as App SDK. A wallet integrator depends on this package *and*, separately, on whichever platform package matches its runtime.

---

## 5. Wallet Setup, Keyring, and Backup/Recovery

> **Format change 2026-12-31:** This document describes the code as built before the private card format. The call sites change in Phase 6.2 behind new `RegistryReader`, `BlobReader`, `ContentKeySource` and `PressClient` interfaces that return structured results and codes (no UX decisions in SDKs). Card ids are hashes of the DID identifier (`private_card_format.md §4.0`); the public key only verifies, and each card's content key and DID are stored in the keyring. The wallet account id is `wallet_id` (design §1.2), not a card id.

*(Implemented — Phase 2. Module: `wallet/`.)*

### 5.1 Key Derivation

`wallet/kdf.ts`:

```ts
function deriveDecryptionKey(devicePasskeyOutput: Uint8Array, serviceSecret: Uint8Array): Uint8Array;
function passkeyOutputFromPrf(prfOutput: Uint8Array): Uint8Array;
```

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (address `keccak256(pubkey)`, content key from the public key, chain registry). Authoritative: `private_card_format.md` (card id from the DID identifier; the public key only verifies).

`decryption_key = HKDF-SHA3-256(ikm=devicePasskeyOutput, salt=serviceSecret, info='card-protocol-wallet-decryption-key-v1')` — folding both factors via HKDF's dedicated `salt` slot so neither factor alone can reconstruct the output. `passkeyOutputFromPrf` is `keccak256(prfOutput)`, used for **both** the device-bound passkey's output and the synced-passkey backup wrapping key — the same operation, since a WebAuthn PRF output is what makes either reproducible.

### 5.2 Keyring

`wallet/keyring.ts`: `encryptKeyring(entries, decryptionKey)` / `decryptKeyring(blob, decryptionKey)` — AES-256-GCM, fresh random 12-byte nonce prepended to ciphertext (self-contained blob). `computeKeyringId(blob) = keccak256(blob)`. `KeyringEntry = { cardAddress: string; privateKey: Uint8Array }` — one entry per card private key the holder controls (account key at genesis; per-offer-acceptance keys appended during acceptance flows, §7).

### 5.3 setupWallet

`wallet/setupWallet.ts`:

```ts
function setupWallet<T = void>(options: WalletSetupOptions<T>): Promise<WalletSetupResult<T>>;
```

Implements `wallet_backup_and_recovery.md §Process 1` Steps 1–14 as one continuous function: account ML-DSA-44 keypair generation → device-bound passkey → the two-call `service_secret` bootstrap (`POST /accounts/challenge` → `POST /accounts`) → re-encrypt under the real `decryption_key` → `PUT /accounts/{card_hash}/keyring` with `rotate_service_secret: false` → keyring persistence → device sub-card generation and registration (§5.4, Steps 7–10) → synced-passkey backup registration (always) → optional YubiKey backup (Steps 14–15). A YubiKey backup needs `yubiKeyCancelCredentialProvider` (the YubiKey as a FIDO2 authenticator) besides `yubiKeyProvider`, checked before anything is created: that credential's assertion is what starts a YubiKey recovery (2026-12-13, third review).

`decryption_key` and the account private key are local variables scoped to this function's body only — never returned, logged, or exposed. An optional generic `postSetupHook?: (decryptionKey) => Promise<T>` runs inside this same scope, after keyring/backups/sub-card are established but before the account key is cleared — the mechanism that open-offer new-wallet flows (§7.3) use to "invoke wallet setup inline" without duplicating this function or exposing `decryption_key` to a second function.

**PRF requirement.** `setupWallet` requires `registration.prfOutput` to be truthy immediately after the passkey `register()` call, and throws a named error otherwise (`kdf.ts`'s `passkeyOutputFromPrf` has no fallback derivation). The default web provider returns it; the default React Native provider does not yet (`app_sdk.md` §4.3), so `setupWallet` and `recoverWallet` (§5.6) cannot complete in a native app until it does.

**Recovery ids in the synced passkey (2026-12-14, fourth review, approved by David as drafted).** `setupWallet` chooses the synced passkey backup's `backup_id` (`newBackupId()`, a random lowercase UUID) before creating the passkey, registers it with `passkeyProvider.register(challenge, { userHandle })`, where `userHandle = recoveryUserHandle({ cardHash, backupId })` is `0x02 || card_hash || backup_id` (49 bytes, `wallet_backup_and_recovery.md §Recovery Ids`, §Byte Formats), and registers the backup under that `backupId` (§5.5). The second `register` argument is app-sdk's `PasskeyRegisterOptions` (`userHandle`, 1 to 64 bytes; without it the provider picks a random handle, as before). The web and React Native providers and app-sdk's `FakeAuthenticator` put it into `user.id` and return the assertion's `userHandle`; on a new device `findRecoveryIdsWithPasskey(passkeyProvider)` runs a credential-less assertion over a local random challenge and decodes it with `recoveryIdsFromUserHandle`. `setupWallet` wipes the synced passkey's PRF output in a `finally`. *(2026-12-14, fifth review.)* With `yubiKeyProvider`, `setupWallet` does the same for the YubiKey: it chooses the YubiKey backup's `backup_id`, registers its cancel credential through `yubiKeyCancelCredentialProvider` with the same layout (`registerCancelCredential`, §5.5), registers the backup under that id, and wipes the YubiKey wrapping key in a `finally`. `findRecoveryIdsWithYubiKey` reads them back on a new device.

**Account locator (2026-12-06, D19; never built, replaced 2026-12-14 by the recovery ids above).** Was to be: when registering the synced recovery passkey, `setupWallet` generates a random 16-byte `account_tag`, builds the account locator from the backup service's origin (`wallet_backup_and_recovery.md §Account Locator`), registers the passkey with `{ userId: locator, discoverable: true }`, and sends `account_tag`, the credential ID, its public key and the RP ID with the `synced_passkey` backup registration (§5.5).

### 5.4 Device Sub-Card Registration (Collapsed)

> **Changed 2026-12-31:** the first device sub-card is created on first use of a card, one binding per (device, card) (design §1.8).

`wallet/deviceSubCard.ts`: `registerDeviceSubCard(options): Promise<DeviceSubCardResult>`

*(Per the strategic plan's resolved decision Split-SDK-3 on the deviceSubCard collapse — implemented.)*

The wallet's own "self-signing" sub-card path, per `subcards.md`'s wallet-self-signing exception — refactored via the collapse decision to avoid duplicating App SDK's request/consent/countersign logic.

**Implementation:** This function is a thin wrapper over App SDK's ordinary request/consent/countersign pipeline:

1. Calls App SDK's `requestSubCard` with the wallet's own primary card (`issuer_card`) and app identity, obtaining an `AppSignedSubCardDocument`.
2. Validates the request via this package's own `handleSubCardRequest` (same wallet-side checks any third-party sub-card would go through).
3. Assembles consent via this package's own `assembleSubCardConsent` — the wallet is both requester and granter, so it self-authorizes the request with `decision.approvedCapabilities === requestedCapabilities` (no actual UI/consent step).
4. Countersigns via this package's own `countersignSubCardRequest` with the wallet's `primarySecretKey`.
5. Submits the result via the press-submission path (App SDK's press-registration integration).

The wallet is both requester and granter here, so it avoids the UI consent step but still goes through the ordinary protocol pipeline, not a parallel self-signing shortcut. This ensures the device sub-card's lifecycle is identical to any other sub-card from a protocol perspective — a closed case for protocol-design consistency and security review.

Uses `attestation_level: 'T1'` (wallet v1 decision D17): a device-bound key with no app attestation (`subcards.md §Attestation Tiers`).

### 5.5 Backup Registration

`wallet/backupRegistration.ts`: `wrapDecryptionKey`/`unwrapDecryptionKey` (AES-256-GCM, self-contained-blob shape) and `registerBackup(options): Promise<BackupRegistrationResult>` — `POST /accounts/{card_hash}/backups`, Bearer-session-token-authenticated. Both synced-passkey and YubiKey paths wrap `decryption_key` under a wrapping key the wallet service never sees. Each backup's `cancelCredential` must be its own: one already on a live backup, or a pending backup add, of the account is refused by the service (`409`, message prefix `cancel_credential_taken`, 2026-12-14, seventh review), and `registerBackup` throws an error that says so.

```ts
type BackupRegistrationResult =
  | { backupId: string; status: 'active' }                                            // initial setup
  | { backupId: string; status: 'pending'; securityActionId: string; executeAt: string }; // later: 72-hour delayed action
```

`RegisterBackupOptions` also takes `backupId?` (a lowercase UUID the client chose, sent as `backup_id`; `registerBackup` throws if the service registers another id; 2026-12-14), `cancelCredential?: { credentialId, publicKey }` (the backup factor's own WebAuthn credential, `wallet_backup_and_recovery.md` Process 1 steps 13–14) and `signBody?`. After the wallet's first setup, adding a backup is a delayed security action (`wallet.md §7.4`) that the account key signs as the action `backup-add`; `signBody` signs the request body. Omit it only during initial setup. Hosts normally call `addBackupsFromDevice` (§5.8), which unlocks the wallet, signs and wipes the key itself.

*Every backup proves itself (2026-12-13, third review).* A `synced_passkey` or `yubikey` registration must carry `cancelCredential`, and `registerBackup` refuses one without it before sending anything: that credential's assertion is what starts a recovery (§5.6). A `paper` registration carries `paperVerifier` instead and no `cancelCredential`.

*The YubiKey carries the recovery ids (2026-12-14, fifth review, approved by David as drafted).* `registerCancelCredential(provider, options?: { recoveryIds?: RecoveryIds })` registers a backup factor's cancel credential through `provider`. With `recoveryIds` it passes `userHandle: recoveryUserHandle(recoveryIds)` (`0x02 || card_hash || backup_id`, 49 bytes, §Recovery Ids of `wallet_backup_and_recovery.md`) to `PasskeyProvider.register`; it throws before any ceremony if the ids are not canonical, and wipes any PRF output the registration returns. `setupWallet` (with `yubiKeyProvider`) and `addBackupsFromDevice` (with `yubiKey`) choose the YubiKey backup's `backup_id` with `newBackupId()`, register the credential with those ids, and register the backup under that `backup_id`. The shipped providers (`sdk-providers-web`, `sdk-providers-rn`) always create the credential with `residentKey: 'required'`, so it is discoverable and takes one of the key's resident slots; a host's own provider must do the same.

**Paper backup (D20 2026-12-06; keys changed 2026-12-13, third review).** `wallet/paperRecovery.ts` and `wallet/backupRegistration.ts`, implemented:

```ts
function generatePaperSecret(): Uint8Array;                         // 16 bytes
function paperSecretToWords(paperSecret): string[];                 // 12 BIP-39 English words
function wordsToPaperSecret(words: string | string[]): WordsDecodeResult; // checksum checked first
function derivePaperSigningKey(paperSecret): Uint8Array;            // Ed25519 seed; caller wipes
function paperVerifier(paperSecret): string;                        // base64url Ed25519 public key
function paperRecoveryProof(paperSecret, { cardHash, backupId, credentialId, challenge }): string; // base64url Ed25519 signature
function paperSheet(paperSecret, ids: RecoveryIds): PaperSheet;     // { words, accountWords, qr, ids }
function parsePaperQr(text): PaperQrDecodeResult;                   // v2 (secret + ids) or v1 (secret only)
function recoveryIdsFromPaperQr(text): RecoveryIds | null;          // the ids only; the secret is wiped
// wallet/recoveryIds.ts (2026-12-14)
interface RecoveryIds { cardHash: string /* 64 lowercase hex, no 0x */; backupId: string /* lowercase UUID */ }
function newBackupId(): string;
function recoveryUserHandle(ids): Uint8Array;                       // 49 bytes
function recoveryIdsFromUserHandle(userHandle: Uint8Array | string | null | undefined): RecoveryIds | null;
function recoveryIdsToAccountWords(ids): string[];                  // 36 words
function accountWordsToRecoveryIds(words): AccountWordsDecodeResult; // checksums checked first
function registerPaperBackup(options: Omit<RegisterBackupOptions, 'type' | 'wrappingKey' | 'cancelCredential' | 'paperVerifier'> & { paperSecret }): Promise<BackupRegistrationResult>;
```

`registerPaperBackup` derives `wrap_key` and `paper_signing_key` from `paper_secret` (`wallet_backup_and_recovery.md §Recovery Code`, §Byte Formats "Recovery proof"), wraps `decryption_key` under `wrap_key`, registers `{ type: "paper", …, paper_verifier }` with `paper_verifier` the Ed25519 public key, and wipes the derived keys in a `finally`. The service never receives `paper_secret`, `paper_signing_key` or `wrap_key`. The caller owns `paper_secret` and wipes it once the holder has the sheet. Ed25519 is `@noble/curves` `ed25519`. *(2026-12-14, fourth review: the Ed25519 key replaces `recovery_mac_key` and `derivePaperRecoveryMacKey`; a host passes `backupId` (`newBackupId()`) so it can print the sheet's ids, `paperSheet(paperSecret, { cardHash, backupId })`. Replaces D20's `account_tag` and `initiation_proof_hash`.)*

*Finding the account on a new device (2026-12-14).* `recoveryIdsFromUserHandle(assertion.userHandle)` reads the ids from a credential-less assertion by the synced passkey (`null` for a passkey without them); `findRecoveryIdsWithYubiKey(securityKeyProvider, { backupTypeOf? })` (fifth review) does the same on the YubiKey, through a `PasskeyProvider` that reaches the security key, and returns `{ ok: true, ids, credentialId, backupType }` (`ids` null for a YubiKey registered before then; `credentialId` is the credential that actually asserted). *(Sixth review, code-only.)* The assertion names no credential, and `PasskeyProvider` has no `authenticatorAttachment` or hint, so a provider that can also reach platform passkeys may let the synced passkey answer and return the synced passkey backup's ids. **Hosts should pass a roaming-only provider here** (on the web, `authenticatorAttachment: 'cross-platform'` and `hints: ['security-key']`). When the host knows the account's backup types (its own record from `setupWallet`/`addBackupsFromDevice`, or `listRecoveries` from another device; the service tells a new device nothing before a recovery starts), it passes `backupTypeOf(ids)`: ids naming a backup that is not a YubiKey give `{ ok: false, reason: 'not_yubikey', ids: null, credentialId, backupType }`, and a confirmed YubiKey gives `backupType: 'yubikey'` (null means not checked); `parsePaperQr`/`recoveryIdsFromPaperQr` and `accountWordsToRecoveryIds` read them from the sheet. The host then calls `initiateRecovery` with them (§5.6). None of these makes a request.

From an unlocked device a host adds one with `addBackupsFromDevice({ …, paper: { paperSecret } })` (§5.8), which derives and wipes the keys inside the unlock; `RegisteredBackups.paperBackupId` names it. *Not implemented yet:* the one-call `addPaperBackup(providers, session)` (generate the secret, register, return the 12 words and QR payload once) and `confirmPaperWords`; a host composes them today from `generatePaperSecret`, `addBackupsFromDevice` and `paperSecretToWords`, and wipes the secret.

### 5.6 Recovery and Re-Registration

`wallet/recovery.ts`, implementing `wallet_backup_and_recovery.md §Process 2a/2b` (synced-passkey / YubiKey recovery) and `§Process 3` (re-registration):

```ts
function initiateRecovery(transport, cardHash, backupId, device: RecoveringDeviceOptions, factor: RecoveryFactorProof): Promise<InitiateRecoveryResult>;
  // device: { passkeyProvider, storageProvider }
  // factor: { kind: 'webauthn', passkeyProvider } | { kind: 'paper', paperSecret }
function cancelRecovery(transport, recoveryId, primarySecretKey): Promise<CancelRecoveryResult>;
function releaseRecoveryKey(transport, recoveryId): Promise<ReleaseRecoveryKeyOutcome>; // 'released': { wrappedBlob, keyringId, currentKeyringId?, approvedEarly }
function fetchKeyringBlob(transport, keyringId): Promise<Uint8Array>;
function recoverWallet(options: RecoverWalletOptions): Promise<RecoverWalletResult>;
```

`recoverWallet` is the large orchestrator, mirroring `setupWallet`'s structure: unwrap the released `wrapped_blob` → fetch keyring by ID → decrypt → (optionally) batch-deregister previously-active sub-cards (§5.7) → re-register (the device-bound passkey created when the recovery started, a new `decryption_key`, a new `keyring_id`, via the same provisional/final two-call bootstrap §5.3 uses) → new device sub-card.

*Early-approved recoveries (2026-12-14, fourth review, approved by David as drafted).* An early-approved recovery (Process 2d) never rotates (`wallet.md §7.3`, `403 recovery_approved_early`). `recoverWallet` reads `approved_early` from `GET /recovery/{id}/release` and, when it is set, finishes as a **device add**: it unwraps `decryption_key` with the backup factor as usual, checks that it opens the account's current keyring and that the keyring holds the card's account key, signs `recovery-device-register` with the account key and calls `POST /accounts/{card_hash}/devices` with `recovery_id` and the recorded device credential (a `409` after a lost response is answered by logging in with that credential), fetches the unchanged `service_secret` with the returned session, wraps `decryption_key` for this device (the service secret is wiped at once), and installs the wrapper with `PUT /accounts/{card_hash}/keyring`, `rotate_service_secret: false`, re-sending the current keyring blob. It then stores the keyring, saves this device's credential, deletes the recovering record and registers the device sub-card. No sub-card is deregistered, and nothing else on the account changes. `RecoverWalletResult` gains `completion: 'rotated' | 'device_added'` and `backupsNeedReRegistration` (true only after a rotation); `keyringId` is unchanged after a device add; `subCardDeregistrations` is absent after one. `RecoverWalletOptions` gains `deviceDescription`. Secrets are wiped in `finally` blocks as on the rotation path.

*Card migration after a theft (2026-12-14, fifth review, approved by David as drafted).* A recovery never changes the account key (`wallet_backup_and_recovery.md` Process 3, §After a theft). `RecoverWalletResult.cardMigrationRecommended` is `true` after a rotation (`completion: 'rotated'`: the recovery ran its full 72 hours, so the holder had no device left and one may be in a thief's hands with the key) and `false` after a device add. When it is true the host prompts the holder to migrate the card to a new account key (`card_migration.md`). `shouldPromptCardMigration(result)` gives the same answer from `completion` alone, for a host that kept only that.

*The recovering device (2026-12-13, 1.10 second review).* The service binds each recovery to the device that started it, and the `service_secret` rotation must keep exactly that device (`wallet.md §7.3–§7.4`). So `initiateRecovery` takes the new device's `passkeyProvider` and `storageProvider`: it registers the device-bound passkey (PRF output wiped at once), stores a public record of it (`RECOVERING_DEVICE_STORAGE_PREFIX + cardHash`: credential ID, COSE public key, backup and, once known, `recovery_id`) **before** the request, and sends the credential ID and public key with `POST /accounts/{card_hash}/recovery`. A retry after a lost response reuses the stored credential, and the service answers it with the same window. `InitiateRecoveryResult` gains `credentialId`. `recoverWallet` must run with the same `storageProvider`: it reads the record (and throws if this device did not start the recovery, or started another one), for a synced-passkey recovery takes the synced passkey's assertion while refusing this device's own credential, gets the device PRF output by asserting the recorded credential, sends the recorded public key in the rotation, and deletes the record once the re-registration is finished.

`RecoverWalletOptions` requires `recoveryId`: the released (or early-approved) recovery this re-registration completes. The `service_secret` rotation names it, and the service accepts each recovery for one rotation only (`wallet.md §7.3`). Before it changes anything, `recoverWallet` reads the account's current `keyring_id` from `GET /recovery/{id}/release` (`current_keyring_id`, also returned as `releaseRecoveryKey`'s `currentKeyringId`) and seals it into the pending-keyring record (§5.8, Interrupted keyring flows) as the keyring it replaces. Both keyring PUTs send `expected_keyring_id`: the rotation names the keyring seen at staging, and the final PUT names the provisional keyring, which `recoverWallet` checks is `keccak256` of the provisional blob it uploaded. If another recovery of the same card finishes first, the service answers 409 and `recoverWallet` throws `PendingKeyringError('stale_pending_keyring')`.

*Proof of the backup factor (2026-12-13, third review, approved by David as drafted).* `initiateRecovery` takes `factor` and proves the backup with it (`wallet.md §7.4`). It asks `POST /accounts/{card_hash}/security-challenge` for a `kind: "recovery"` challenge bound to `backupId` and this device's credential, then:
- `{ kind: 'webauthn', passkeyProvider }` (synced passkey or YubiKey): asserts the one credential the service names for this backup (`allowed_credentials`), refuses an answer by any other credential or by this device's own passkey, wipes any PRF output, and sends `{ challenge, assertion }`. For a synced passkey the new device's platform provider holds it after sync; for a YubiKey it is the YubiKey as a FIDO2 authenticator.
- `{ kind: 'paper', paperSecret }`: sends `{ challenge, paper_proof }` (`paperRecoveryProof`, an Ed25519 signature, which wipes `paper_signing_key`). The secret is never sent; the caller owns and wipes it.
A proof of the wrong kind for the backup throws `wrong_factor` before the recovery request. Failures throw `RecoveryInitiationError` with a `code` that names the next step: `backup_proof_rejected` (401: present the right factor and try again), `recovering_credential_conflict` (409: this device's passkey can't be the recovering device; the stored record is dropped so the next call creates a new one), `rate_limited` (429, with `retryAfterSeconds`), `not_found` (404). A pending recovery of the same backup from another device, or one whose 72 hours ran out unreleased, no longer blocks: the service replaces it and `InitiateRecoveryResult.replacedRecoveryIds` lists the ones it cancelled. A host that already started a recovery on this device should poll `releaseRecoveryKey` rather than call `initiateRecovery` again after the 72 hours, since a new start replaces the ripe window and restarts the wait.

`recoverWallet` takes `method: 'synced_passkey' | 'yubikey' | 'paper'`; for `paper` it takes `paperSecret`, derives `wrap_key`, and wipes it after unwrapping (every method's wrapping key is now wiped in a `finally`).

*Withdrawn (third review): `startPasskeyRecovery`, `startPaperRecovery`.* They were specified 2026-12-06 (D19, D20) against `POST /recovery/passkey` and `POST /recovery/paper`, which are withdrawn (`wallet.md §7.4`, OQ-WALLET-9), and never built. Every recovery starts with `initiateRecovery` and the `card_hash` and `backup_id` the host keeps. The original text follows for reference.

`startPasskeyRecovery` (added 2026-12-06, D19) is how passkey recovery starts on a fresh device. It needs no identifiers from the caller: it fetches a challenge from `POST /recovery/passkey/challenge`, runs a credential-less `assert()`, reads the account locator from `userHandle`, picks the backup service whose origin hashes to the locator's `service_tag` among `knownServices` (the wallet app's default service plus the federation peer list), and calls `POST /recovery/passkey` (`wallet.md §7.4`). It returns the `recovery_id`, `card_hash` and `backup_id`, which `recoverWallet` then uses as before. Like `initiateRecovery`, it must also create and record the recovering device's passkey and send it (`wallet.md §7.4`; specified 2026-12-13, not yet implemented). *(Withdrawn, above.)*

`startPaperRecovery` (added 2026-12-06, D20) takes the 12 words or the QR payload, checks the BIP-39 checksum before any request, derives `account_tag` and `initiation_proof`, and calls `POST /recovery/paper` on each of `knownServices` in order until one returns a recovery, sending the recovering device's passkey as `initiateRecovery` does (2026-12-13, not yet implemented). It returns the recovery identifiers plus an opaque `PaperUnwrap` handle that `recoverWallet` uses to unwrap the released blob; the handle holds the derived `wrap_key` in a closure and is cleared when `recoverWallet` finishes. The caller never sees `wrap_key` or `decryption_key`. *(Withdrawn, above.)*

`cancelRecovery` takes `primarySecretKey` as a direct parameter — this package has no general "unlock the wallet again after initial setup" primitive, so the caller is responsible for however it reconstructs its own account key to authorize a cancellation.

### 5.7 Post-Recovery Sub-Card Deregistration

`wallet/subCardDeregistration.ts` — see §6.5 (built ahead of its originally-planned Phase 4 step, since Phase 2's recovery flow needed it).

---

### 5.8 Multiple Devices, Device Transfer and Early Recovery Approval

*Implemented (2026-12, wallet v1 steps 1.9–1.10).* `wallet/devices.ts`, `wallet/transfer.ts`, `wallet/deviceSession.ts` and `wallet/pendingKeyring.ts`, implementing `wallet_backup_and_recovery.md` v0.5 §Keyring Key and Device Wrappers, Process 4 (add a device), Process 5 (remove a device) and Process 2d (early approval). The signatures below are the exported ones; options types are in the source.

```typescript
// Unlock. Every function that takes UnlockOptions ({ transport, cardHash, passkeyProvider,
// storageProvider, credentialId?, storageKey? }) prompts for a fresh passkey assertion,
// unwraps this device's wrapper, holds the account key only inside the call and wipes
// it in a finally block. No caller ever passes in, or gets back, a key.
function migrateToDeviceWrappers(options: MigrateOptions): Promise<MigrateResult>;          // one-time v0.4 → v0.5 re-key

// Settings → Transfer to a new device
function openTransferWindow(options: OpenTransferWindowOptions): Promise<TransferWindow>;

// Target side
function beginDeviceAddAsTarget(options: BeginDeviceAddOptions): Promise<DeviceAddPairing>;  // passkey + PRF check, ML-KEM keypair, POST /transfer
function completeDeviceAddAsTarget(options: CompleteDeviceAddOptions): Promise<CompleteDeviceAddOutcome>; // 'waiting' | 'completed' | failure
function getPendingDeviceAdd(storage): Promise<PendingDeviceAdd | null>;
function abandonDeviceAdd(storage): Promise<void>;

// Source side
function parseTransferPairing(input: string | string[]): ParsePairingResult;               // QR payload or typed words
function previewDeviceAdd(options): Promise<DeviceAddPreview>;                             // MAC check, confirmation code
function authorizeDeviceAdd(options: AuthorizeDeviceAddOptions): Promise<AuthorizeDeviceAddOutcome>; // { releasesAt, securityActionId? }

// Devices, removal, delayed actions
function listDevices(options: { transport, cardHash, sessionToken }): Promise<DeviceSummary[]>;
function removeDevice(options: RemoveDeviceOptions): Promise<RemoveDeviceOutcome>;
function revokeRemovedDeviceSubCard(options: UnlockOptions & { deviceId, reason, lostKeyCompromise?, subCardRevocation }): Promise<RevokeRemovedDeviceSubCardOutcome>;
function getDeferredSubCardRevocations(storage): Promise<DeferredSubCardRevocation[]>;     // stored by removeDevice, nothing secret
function retryDeferredSubCardRevocations(options: UnlockOptions): Promise<DeferredSubCardRevocationReport>; // { revoked, dropped, notFinal, failed }
function discardDeferredSubCardRevocation(storage, cardHash, deviceId): Promise<void>;
function cancelSecurityAction(options): Promise<CancelSecurityActionOutcome>;              // { auth: DeviceAuth | BackupFactorAuth }; the device path sends its session (review 5); a backup removal only with DeviceAuth (review 7: else reason 'backup_removal_needs_primary_key')
function addBackupsFromDevice(options: UnlockOptions & BackupFactorsInput): Promise<RegisteredBackups>; // BackupFactorsInput: syncedPasskey?, yubiKey?: { provider, pin, cancelCredentialProvider (required, review 3) }, paper?: { paperSecret } (review 3)
function removeBackup(options: UnlockOptions & { backupId }): Promise<RemoveBackupOutcome>; // { ok: true, removal: 'pending', securityActionId, executeAt } | { ok: false, status, reason: 'recovery_pending' | 'not_found' | 'unauthorized' | 'rejected', message }
function registerDeviceSubCardFromDevice(options: UnlockOptions & { … }): Promise<{ subCardPublicKey, subCardKeyId, subCardDocument, registered }>;

// Recovery from an active device
function approveRecovery(options: UnlockOptions & { recoveryId, transferWindowId }): Promise<ApproveRecoveryOutcome>; // needs an open transfer window; adds the recovering device, never rotates (2026-12-14)
function cancelRecoveryFromDevice(options: UnlockOptions & { recoveryId }): Promise<CancelRecoveryOutcome>;
function cancelRecoveryWithBackupFactor(options: { transport, recoveryId, passkeyProvider, credentialId? }): Promise<CancelRecoveryOutcome>;
function listRecoveries(options: { transport, cardHash, sessionToken }): Promise<RecoverySummary[]>; // open recoveries (review 5)
  // RecoverySummary: { recoveryId, backupId, backupType, initiatedAt, releasesAt, status: 'pending' | 'released', approved }

// Interrupted keyring flows (setupWallet, recoverWallet, migrateToDeviceWrappers)
function getPendingKeyring(storage): Promise<PendingKeyringInfo | null>;
function resumePendingKeyring(options: ResumePendingKeyringOptions): Promise<ResumePendingKeyringResult>;
function discardPendingKeyring(storage): Promise<void>;
```

Every function that signs with the account key (`authorizeDeviceAdd`, `completeDeviceAddAsTarget`, `migrateToDeviceWrappers`, `removeDevice` on the device path, `revokeRemovedDeviceSubCard`, `cancelSecurityAction` on the device path, `addBackupsFromDevice`, `removeBackup`, `registerDeviceSubCardFromDevice`, `approveRecovery`, `cancelRecoveryFromDevice`) holds it as a local variable cleared in a `finally` block and never returns it (§10). `approveRecovery` deviates from the earlier proposed signature: it takes no `primarySecretKey` and unlocks the wallet itself, so a caller cannot skip user verification.

**removeDevice.** `auth` is `DeviceAuth` (`{ kind: 'device', ...UnlockOptions }`, with a required `reason`: `'retired' | 'lost' | 'not_mine'`) or `BackupFactorAuth` (`{ kind: 'backup_factor', passkeyProvider, credentialId? }`). A backup factor must name `backupFactorAction`: `'reverse'` removes a device added through a transfer, or by an early-approved recovery, in the last 7 days, and `'restore'` brings back a suspended device (and suspends the device that removed it). The synced passkey can't restore a device a YubiKey restore suspended, reverse a device a YubiKey restored, or cancel a YubiKey recovery (`cancelRecoveryWithBackupFactor`): the service answers `403` (2026-12-14). The service binds the backup factor's challenge to `{ kind: 'device', target_id, action }`, so an assertion obtained for one action and device works for nothing else. Retiring this device removes it at once: the result has `status: 'removed'`, the sub-card in `subCardRevocation` is revoked (code 811), and with `retire` the UUID pool is deregistered and local state is deleted. Removing another device only suspends it for 72 hours (`status: 'suspended'`, `suspendedUntil`). A suspension can be undone and a revocation cannot, so the result says `subCardRevocationDeferred`. Once the removal is final, `revokeRemovedDeviceSubCard` revokes the sub-card (810 or 811 by `reason` and `lostKeyCompromise`). It refuses with `removal_not_final` while the service still lists the device as active or suspended. A backup-factor reversal returns `subCardStillActive: true`, because a backup factor holds no key to sign a revocation.

**Delayed actions and open recoveries (2026-12-14, fifth review).** `cancelSecurityAction` with `DeviceAuth` signs `{ security_action_id }` with the account key and sends the unlock's session as `Authorization: Bearer`: the service accepts the account key only from an active device (`wallet.md §7.12`). With `BackupFactorAuth` no session is sent. A backup removal is cancelled only with `DeviceAuth`: with `BackupFactorAuth` the service refuses it, whichever backup's removal it is (`403`), and the result is `{ ok: false, status: 403, reason: 'backup_removal_needs_primary_key' }` (2026-12-14, seventh review; before, only a backup's own removal was refused, as `rejected`). The reason is recognised by the service's message prefix, before the `restore_needs_backup_factor` check. `removeDevice` with `backupFactorAction: 'reverse'` is refused (`403`) when the synced passkey tries to reverse a device a YubiKey recovery added. `listRecoveries` returns the account's open recoveries (pending, or released and unspent) for the wallet app to show; the holder can then cancel one (`cancelRecoveryFromDevice`, `cancelRecoveryWithBackupFactor`), approve it (`approveRecovery`) or remove the backup that started it.

**Backups added and removed from a device (2026-12-14, fifth review, code-only).** `addBackupsFromDevice` (and `migrateToDeviceWrappers`, which shares its preparation) chooses the new synced passkey's `backup_id` first and registers the passkey with the user handle `0x02 || card_hash || backup_id`, as `setupWallet` does (`wallet_backup_and_recovery.md §Recovery Ids`), then registers the backup under that id; a device the passkey syncs to finds the account with `findRecoveryIdsWithPasskey`. `removeBackup` schedules the removal of a backup registration (`DELETE /accounts/{card_hash}/backups/{backup_id}`, `wallet.md §7.12`): it unlocks the wallet, sends the unlock's session as `Authorization: Bearer`, and signs `{ card_hash, backup_id }` with the account key as the signed action `backup-removal` (§6.1 of `wallet.md`). The service never removes a backup at once: every removal is a 72-hour `backup_removal` delayed action that notifies every channel, so the result is `{ ok: true, removal: 'pending', securityActionId, executeAt }`, and a repeat request while it is pending returns the same action. Until `executeAt` the backup still exists; the action can be cancelled only with `cancelSecurityAction` from an active device (`DeviceAuth`); no backup factor can cancel it, the removed backup's own or another's (`403`, reason `backup_removal_needs_primary_key`, 2026-12-14, seventh review). Removing a `synced_passkey` or `paper` backup cancels the recoveries it started; a `yubikey` backup that started a recovery still pending is refused (`409`, reason `recovery_pending`). `not_found` (`404`) for an id that is not a live registration of the account, `unauthorized` (`401`/`403`) for a session that is not an active device's. This is the SDK path for the advice after a theft: remove the stolen synced passkey first (`wallet_backup_and_recovery.md` Process 3, §After a theft).

**Deferred sub-card revocations.** A deferred revocation is not left to the host to remember: `removeDevice` stores it in the `StorageProvider` (`DeferredSubCardRevocation`: card, device, reason, the sub-card target, attempts, last error; no key material). Every later `withUnlockedWallet` on that device retries the stored ones after its callback, best effort: a device still suspended is left for later, a device active again (restored by a backup factor) is dropped without revoking, and a device the service no longer lists has its sub-card revoked with the primary card key, the record cleared only when that succeeds. `retryDeferredSubCardRevocations` does the same on demand and reports `{ revoked, dropped, notFinal, failed }`; `getDeferredSubCardRevocations` lists what is outstanding; `discardDeferredSubCardRevocation` gives one up (for instance one the press keeps refusing because it is already revoked).

**Transfer mailbox.** `authorizeDeviceAdd` derives `read_key = HKDF-SHA3-256(transfer_secret, salt = transfer_id, info = "card-protocol-transfer-mailbox-read-v1")` and uploads it with the sealed hand-off (`PUT /transfer/{id}/payload` `{ mailbox_blob, mailbox_read_key }`), then wipes it. The service never receives `transfer_secret`. `completeDeviceAddAsTarget` reads the mailbox with an `Authorization: TransferRead <issued_at>.<mac>` header, which proves it knows `transfer_secret` (`wallet_backup_and_recovery.md §Byte Formats`, Mailbox read proof). The mailbox is not deleted on read. It stays until this device registers, or the transfer expires or is cancelled. So a crash after the read but before registration is safe: the resumed call reads it again. A 425 (not yet released) or 429 (too many failed proofs against this transfer) answers `'waiting'` with `retryAfterSeconds` (no display text: the app words it). A 410 means the hand-off is gone (registered, cancelled or expired). Someone who knows only `transfer_id` cannot read the mailbox; someone who photographed the QR code or the 24 words can, but gets only ciphertext for `target_kem_sk`, and cannot delete it (`wallet_backup_and_recovery.md` Process 4 Step 10).

Failures throw `DeviceTransferError`, whose `retryable` says whether calling `completeDeviceAddAsTarget` again can succeed with nothing discarded. A read proof refused as too old or from the future (the service's `401` carries `server_time`, `wallet.md §7.12`) throws `mailbox_clock_skew`, retryable, with `serverTime` (ms since the epoch) and `clockSkewMs` (this device's clock minus the service's) when the service reported its time: the host asks the holder to correct the clock. A mailbox blob that does not open for this device throws `handoff_invalid`, retryable: the pending add is **kept** and the next call reads the mailbox again (a blob corrupted on the way then succeeds; a substituted one keeps failing and registers nothing, until the transfer expires or the host calls `abandonDeviceAdd`). Other mailbox failures throw `mailbox_failed`, retryable. `deriveMailboxReadKey` and `mailboxReadAuthorization` are exported from `wallet/transfer.ts` for tests and are not part of the package index.

`completeDeviceAddAsTarget` persists `target_kem_sk` encrypted under the new passkey's PRF output through `StorageProvider`, so that a delayed add survives the app being closed, and resumes from it. It changes nothing about the keyring, `decryption_key` or backups.

**Keyring PUTs (`expected_keyring_id`).** Every `PUT /accounts/{card_hash}/keyring` this package sends names the keyring it replaces as `expected_keyring_id`, inside the signed body (`wallet.md §7.3`). The service answers 409 `stale_keyring` if that is not the account's current keyring, checked in the same transaction under a row lock, so of two concurrent PUTs only one succeeds. The current id comes from the login response (`keyring_id`), `GET /accounts/{card_hash}/service-secret` (`keyring_id`) or, during recovery, `GET /recovery/{id}/release` (`current_keyring_id`).

**Interrupted keyring flows.** Before its first keyring PUT, `setupWallet`, `recoverWallet` and `migrateToDeviceWrappers` save a pending record that seals the new keyring key to this device's passkey (`wallet_backup_and_recovery.md §Byte Formats`). The record names the keyring the flow replaces (`replaces_keyring_id`, bound into the seal's AAD), and the keyring the next PUT replaces once the flow's own earlier PUT took effect. `resumePendingKeyring` finishes the flow and sends that id as `expected_keyring_id`. If the service's keyring has moved on since (for an interrupted recovery: a later recovery of the same card finished on another device), the service refuses with 409. `resumePendingKeyring` then throws `PendingKeyringError('stale_pending_keyring')` and changes nothing: the newer keyring and its device stay intact, and the pending record stays on this device. Nothing is rolled back. Whether to give the record up is the host's decision, with the holder: `discardPendingKeyring`. `getPendingKeyring` returns the flow, card hash and `replacesKeyringId` so the host can explain the choice.

`setupWallet` (§5.3) and `recoverWallet` (§5.6) for v0.5 accounts: `decryption_key` is random and stored as a per-device wrapper, and backup registration (§5.5) also sends the backup factor's `cancel_credential`. `addPaperBackup` (§5.5, not yet implemented) will likewise get `decryption_key` by unwrapping this device's wrapper rather than re-deriving it, and `completeDeviceAddAsTarget` fetches the holder details blob after registering, as `recoverWallet` does.

## 6. Sub-Card Authorization (Granter-Side)

*(Implemented — Phase 4. Module: `subcards/` for the wallet-side authorization path. Reuses App SDK's `requestSubCard` for the requester-side half.)*

### 6.1 Wallet-Side Validation (Implemented)

`subcards/handleSubCardRequest.ts`:

```ts
function handleSubCardRequest(options: HandleSubCardRequestOptions): Promise<HandleSubCardRequestResult>;
```

Per `subcards.md §Sub-Card Request Flow Step 2`: verify `app_signature`; apply keccak256 binding checks (`holder_primary_card_pubkey`, `app_card_pubkey`); confirm the app card's chain reaches the governance app-certification policy root and is currently valid, via App SDK's shared `CardVerifier` (inherited and re-exported). Returns `{ valid: true, request, appCardVerification }` or `{ valid: false, code, reason }` — never a throw for an expected rejection.

**CardVerifier instance decision (re-confirmed):** This function takes a `CardVerifier` as a direct parameter, expecting the caller to pass the **same shared instance** used everywhere else in both SDKs.

No annotation-board check and no attestation-proof verification are in scope.

**Login service scope rule (added 2026-11-08).** If the app card is a login-service-branch card — `appCardVerification.chain_card_addresses` includes the verifier's `loginServiceCertificationRoot`, the same test the press uses (`press.md §5.4` `verifyAppCertificationChain`) — the request is rejected with `LOGIN_SERVICE_SCOPE` unless `app_card == holder_primary_card` — a login service card may only authorize its own server cards, and those go through §7a.6, never through this third-party path. A request with `attestation_level: "S1"` is rejected here for the same reason.

### 6.2 Consent Assembly (Implemented)

`subcards/consent.ts`:

```ts
function assembleSubCardConsent(options: AssembleSubCardConsentOptions): SubCardConsentData;
```

Assembles the consent screen's data on a successful §6.1 validation: app identity (caller-supplied), `requestedCapabilities` (from the request), `grantableCapabilities` (`requestedCapabilities` intersected with the wallet's own configured capability whitelist), and a caller-supplied `suggestedValidUntil`.

### 6.3 Countersigning Sub-Card Requests (Implemented)

`subcards/countersign.ts`:

```ts
function countersignSubCardRequest(options: CountersignSubCardRequestOptions): Promise<CountersignSubCardRequestOutcome>;
```

Signs the request with the wallet's `primarySecretKey` — producing the `holder_signature` that completes the `SubCardDocument`. **Critical invariant** (from the original spec): requires `decision.approvedCapabilities` to **exactly** match `consentData.requestedCapabilities` — silently narrowing `capabilities` would make the stored document's own `app_signature` fail verification later. Returns `{ countersigned: false, reason }` if the approved set does not match, never a partial signature.

**Scope limit (D25, added 2026-12-11):** before countersigning, the wallet refuses with `SUBCARD_SCOPE_EXCEEDED` if any requested or approved capability is outside the primary card's policy `subcard_capabilities` (`subcards.md` Step 3). The caller supplies the policy (it already reads it for the consent screen). The device sub-card path (§5.4) applies the same check.

**Self-signing exception:** This module is not used at all when the requesting app is the wallet itself — `wallet/deviceSubCard.ts` (§5.4) handles that entire path via the collapse pattern (calling App SDK's request/consent/countersign back-to-back internally, since the wallet is both requester and granter).

`registerSubCard: RegisterSubCardFn` is an injected stub for real press-submission, standing in until App SDK's `createPressSubCardRegistrar` (`app_sdk.md` §7.3) is wired in as the real implementation.

### 6.4 Sub-Card Revocation (Implemented)

`subcards/revocation.ts`:

```ts
type SubCardRevocationCode = 800 | 801 | 810 | 811;
function revokeSubCard(options: RevokeSubCardOptions): Promise<RevokeSubCardResult>;
```

8xx revocation (`subcard_creation_policy.md §Revocation`; `card_updates.md`) via the general card-update-intent flow. User-initiated (code 801) is signed by the wallet's own device sub-card (via `deviceSubCard.ts`'s routine-signing key); app-initiated (code 811) is signed by the requesting app's own installation card — both expressed as an `UpdateIntentSigner` since the press resolves the signer's actual public key itself.

**Structural 9xx exclusion:** `SubCardRevocationCode` is a literal union of exactly `800 | 801 | 810 | 811` — no value of that type can name a 9xx code, so no caller can construct one even by mistake.

### 6.5 Sub-Card Deregistration (Implemented, Ahead of Schedule)

> **Changed 2026-12-31:** deregistration is permanent and ordered by the holder, the sub-card key, or the app for `purpose: app` only (design §1.7).

`wallet/subCardDeregistration.ts` — built during Phase 2 (Step 2.5) since post-recovery batch deregistration needed it:

```ts
function deregisterSubCard(options: DeregisterSubCardOptions): Promise<DeregisterSubCardResult>;                                    // POST /sub-card/deregister
function deregisterSubCardsAfterRecovery(transport, primarySecretKey, previouslyActiveSubCards): Promise<SubCardDeregistrationOutcome[]>;
```

Per `subcards.md §Authorization for Deregistration`: deregistration requires and is signed by the **primary card key only**, structurally enforced — `deregisterSubCard` has no "signer" callback parameter, only a direct `primarySecretKey: Uint8Array` argument, so there is no code path that could sign with anything else.

**This is the on-chain, primary-card-key-signed sub-card deregistration.** `deregisterSubCard` calls `POST /sub-card/deregister`, matching `press.md` §5.4's `processSubCardDeregistration`: the press verifies `signature` against the primary card's on-chain public key, then calls `DeregisterSubCard(sub_card_address, sig_payload, signature)` on the registry contract — an actual on-chain state change. (Per `press.md` §5.4's own note, this call alone does not update the holder's `active_subcards` field; that requires the separate code-511 update intent, §6.6.)

**Distinct from App SDK's §9.6 `deregisterCardUuids`.** That function (`DELETE /cards/{card_hash}/subcards/{subcard_hash}`) empties only the wallet service's local UUID pool for the sub-card — no shared code, no on-chain effect, and no relationship to sub-card revocation (8xx/9xx codes) or to this on-chain deregistration. The two are easy to conflate by name but operate at entirely different layers: this section's `deregisterSubCard` changes on-chain registry state; `app_sdk.md` §9.6's `deregisterCardUuids` only clears wallet-service-local relay bookkeeping.

### 6.6 Active Sub-Cards Directory Maintenance (Implemented)

> **Removed 2026-12-31:** there is no `active_subcards` directory; the wallet publishes a signed delivery manifest and may bump `subcard_epoch` (design §1.4, §1.8, §1.12).

*(Codes 510/511 posting; distinct from §8.1's read-only `resolveActiveSubCardTargets` helper.)*

Per `update_codes.md §5xx` and `card_updates.md §Sub-Card Directory Updates`: the holder posts code-510 (add) and code-511 (remove) update-intent entries against their own primary card to maintain the `active_subcards` field. Both are implemented via two exported functions in `subcards/activeSubcardsUpdate.ts`:

```ts
function postSubCardAddedToDirectory(options: PostSubCardAddedOptions): Promise<ActiveSubcardsUpdateResult>;
function postSubCardRemovedFromDirectory(options: PostSubCardRemovedOptions): Promise<ActiveSubcardsUpdateResult>;
```

Both:
- **Sign with the primary card key only** — `primarySecretKey: Uint8Array` is a direct parameter (no injectable signer callback), mirroring `deregisterSubCard`'s structural enforcement of primary-key-only signing.
- **Use the `POST /update` code-update-intent path** — same transport pattern as §6.4's `revokeSubCard`, with `field_updates: [{ field: 'active_subcards', value: <full new array> }]` payload shape per the spec.
- **Target the primary card itself** — `target_card === updater_card`, both pointing at the holder's own card.

Code-510 appends one pubkey; code-511 filters out exactly one pubkey (no-op if absent, allowing idempotent resubmission). Code-512 (atomic rotation) is out of scope for this step.

**Caller-composes-explicitly:** These two primitives exist and are exported for direct caller use. Callers that want to maintain `active_subcards` must explicitly invoke these functions alongside registration/deregistration flows — they are not implicitly wired in. This is the same composition pattern used elsewhere in this package (e.g., `deregisterSubCardsAfterRecovery` in §6.5 composes multiple primitives explicitly).

This capability is distinct from — and a prerequisite for making non-trivial — this package's own `resolveActiveSubCardTargets` (§8.1): §8.1 only *reads* `active_subcards`, whereas this section *writes* it. Until callers wire in explicit use of these functions, `active_subcards` is not reliably populated.

---

## 7. Card Offers (Recipient-Side Acceptance)

> **Changed 2026-12-31:** offer verification (`offerVerification.ts`, checks A1-A8) and claim follow design §2.7 and §2.11; open offers are an encrypted package opened by a link key.

*(Implemented — Phase 3. Module: `offers/`.)*

### 7.1 Offer Review

`offers/offerVerification.ts`: `reviewTargetedOffer` / `reviewOpenOffer` — the pre-display verification gate. This module is fully owned by this package — per `plans/sdk-split-strategic-plan.md` line 60's capability table ("Offer review + countersign + acceptance (recipient side)" → Wallet SDK) and `plans/sdk-split-implementation-plan.md` Step 2.3's salvage list, which explicitly names `offers/offerVerification.ts` as a Wallet SDK module (Step 2.2's App SDK salvage list does not include it). Per the original `client_sdk.md` §8.2:

1. keccak256 binding check (`ancestry_pubkeys[0]`/`issuer_card` for targeted offers; `issuer_pubkey`/`issuer_card` for open offers).
2. `issuer_signature` verification.
3. Chain-reaches-trusted-root and revocation status, via App SDK's `CardVerifier.verifyCard()` (`app_sdk.md` §6).
4. Authoritative on-chain press authorization via `RpcProvider.getPressAuthorization`, with the policy's `approved_presses` as an advisory-only cross-check.

Every code path returns `{ approved: true, offer, issuerVerification, pressAdvisoryWarning? }` or `{ approved: false, code, reason }` — never a partially-populated offer object, and never an uncaught exception. This package imports App SDK's `CardVerifier` factory to build the verifier instance passed into these functions, but the review logic itself — including the two binding checks and the on-chain press-authorization call — lives here, not in App SDK.

### 7.2 Countersigning

Offer *countersigning* (generating a new per-card keypair, persisting it, and signing the acceptance) is fully owned by this package — `offers/countersign.ts` is a Wallet SDK module, not an App SDK one, per `plans/sdk-split-strategic-plan.md`'s capability table and `plans/sdk-split-implementation-plan.md` Step 2.3's salvage list. It exports a **non-exported** internal helper that enforces the "persist before sign" invariant structurally: generate a fresh, in-memory (not `SecureKeyProvider` — this key must be backup-recoverable) ML-DSA-44 keypair, decrypt the current keyring via caller-supplied `decryptionKey`, append the new entry, re-encrypt, and `await` a `StorageProvider.set` — only then returning the keypair to the calling function for signing. Since the helper is not exported, there is no code path in this package that can produce a countersignature without a prior confirmed keyring write. This package wraps that helper for each acceptance path (§7.3–7.5):

```ts
function acceptTargetedOfferAndCountersign(approved: ApprovedTargetedOffer, keyringWrite: KeyringWriteOptions): Promise<AcceptTargetedOfferResult>;
function acceptOpenOfferAndCountersign(approved: ApprovedOpenOffer, keyringWrite: KeyringWriteOptions): Promise<AcceptOpenOfferResult>;
```

Both require an already-`review*`-approved input type (from this package's own §7.1 functions), not a raw offer.

### 7.3 New-Wallet Open-Offer Acceptance

`offers/newWalletOpenOfferAcceptance.ts`: `acceptOpenOfferForNewWallet(options): Promise<AcceptOpenOfferForNewWalletResult>` — `open_offer_acceptance_new_wallet.md` end-to-end: offer review (§7.1) → wallet setup (§5.3, invoked via `setupWallet`'s `postSetupHook`) → countersign (§7.2) → `POST /open-offer/claim` (via App SDK's oblivious transport) → SCIP. A rejected offer never triggers wallet setup or any network side effect.

### 7.4 Existing-Wallet Open-Offer Acceptance

`offers/existingWalletOpenOfferAcceptance.ts`: `acceptOpenOfferForExistingWallet(options): Promise<AcceptOpenOfferForExistingWalletResult>` — `open_offer_acceptance_existing_wallet.md` end-to-end: offer review (§7.1) → countersign (§7.2, keyring update only) → claim submission. No `passkeyProvider` field exists on this function's option surface (structural guarantee against creating a second passkey); `decryptionKey` is a required direct parameter this module never derives itself.

### 7.5 Targeted Offer Acceptance

`offers/targetedOfferAcceptance.ts` — the recipient-side half, implementing `card_offering_and_acceptance.md §Phase 5–6`:

```ts
function acceptTargetedOffer(options): Promise<TargetedOfferAcceptanceResult>;
```

Review (via this package's own `reviewTargetedOffer`, §7.1) + countersign (via this package's own `offers/countersign.ts`, §7.2). Returns the countersigned card for out-of-band delivery back to the offerer. The offerer then calls App SDK's `forwardCountersignedTargetedOffer` (app_sdk.md §8.2) to finalize with the press.

**Login router registration (all three acceptance paths, added 2026-11-08).** Each acceptance result gains an optional `routerRegistrationUrl` (§7a.7): when the wallet has not yet registered with the login router on this device, the host should send the browser through it instead of directly to the offer's `redirect_url` (open offers), or open it at the next browser hand-off (targeted offers). See `process_specs/card_login.md §Router Registration`.

---

## 7a. Login (Wallet-Side) (Not implemented)

*(Added 2026-11-08. Module: `login/`. Process: `process_specs/card_login.md` Phases 2–5 and 7; router: `object_specs/login_router.md`.)*

The wallet-side half of card login. Every gated function returns the §11 discriminated union; error codes are those in `card_login.md §Error Codes`. All trust decisions go through the shared `CardVerifier` (`verifyServerCard`, `verifyCard`), never re-implemented here.

**Card updates** *(2026-11-10)*: every update this SDK posts — directory updates (§6.6), sub-card revocation (§6.4), domain binding (§7a.6) — goes through one helper, `postCardUpdate`, to `POST /api/update` with `{ update_intent, intent_signature: { public_key, signature }, target_card_pubkey? }` (`card_updates.md` step 5). Earlier versions posted to `/update` with a bare signature, which the press could not route or verify.

### 7a.1 Receiving a request

```ts
type LoginHandoff = { requestUri: string; via: "router" | "deeplink" | "qr" };
function parseLoginHandoff(input: { url: string; scanned?: boolean }): LoginHandoff | { error: "LOGIN_REQUEST_MALFORMED" };
```

Accepts a handler URL fragment (`#request_uri=…`, from the router), an `mcard://auth?r=…` link, or a scanned QR payload. `via` drives how the one-time code is handed over (§7a.5).

### 7a.2 Validating a request

```ts
function fetchAndValidateLoginRequest(options: {
  handoff: LoginHandoff; verifier: CardVerifier; now?: Date;
} & LoginSiteFetchOptions): Promise<
  | { valid: true; request: AuthenticationRequest; requestHash: string;
      origin: string; serverCard: ServerCardVerificationResult & { valid: true };
      warnings: string[] }
  | { valid: false; code: string; reason: string }>;
```

`LoginSiteFetchOptions` is `{ transport: ObliviousProtocolTransport }` (the default: oblivious fetch through the wallet service's gateway, `app_sdk.md §4.7`) or `{ bypass: true; fetch }` (direct, tests only); with neither it throws. Any gateway refusal is `LOGIN_REQUEST_UNAVAILABLE` (2026-12-15).

`card_login.md` steps 10–16: fetch without credentials, shape and expiry checks, binding and signature checks, then `verifier.verifyServerCard(requester_pubkey, { origin })` for the server card, login service card, domain binding, status, and warnings. Nothing from a request is shown to the user unless this returns `valid: true`.

### 7a.3 Matching cards and the wallet-initiated shortcut

```ts
function matchLoginCredentials(options: {
  request: AuthenticationRequest; heldCards: string[]; verifier: CardVerifier;
}): Promise<{ matches: { card: string; matchedPolicy: string }[] }>;

interface PendingWalletLoginStore {
  create(entry: { origin: string; walletNonce: string; expiresAt: string; card?: string }): Promise<void>;
  consumeIfMatch(walletNonce: string, origin: string, now: string): Promise<{ card?: string } | null>; // atomic
}
function startWalletInitiatedLogin(options: {
  service: EffectiveService; store: PendingWalletLoginStore; walletAppCard: string; card?: string;
}): Promise<{ openUrl: string }>;  // start_url?wallet_nonce=…&wallet_hint=…
function shouldSkipPrompt(options: {
  request: AuthenticationRequest; origin: string; warnings: string[];
  matches: { card: string }[]; store: PendingWalletLoginStore; now?: string;
}): Promise<{ skip: true; card: string } | { skip: false }>;
```

`matchLoginCredentials` applies `protocol-objects.md §8.1` to each held card. `shouldSkipPrompt` implements step 18: it consumes the pending entry only when everything matches, there are no warnings, and exactly one card applies (or the entry named the card).

### 7a.4 Building and delivering the response

```ts
function buildLoginResponse(options: {
  request: AuthenticationRequest; requestHash: string; origin: string;
  presentedCard: string; loginServiceCard: string; signer: EnvelopeSigner;
}): Promise<AuthenticationResponse>;

function formPostFields(response: AuthenticationResponse): { action: string; fields: { state: string; auth_response: string } };
function formRelayUrl(relayPageUrl: string, response: AuthenticationResponse): string; // native wallets: fields in the fragment
function sendLoginMessage(options: {
  response: AuthenticationResponse; loginServiceCardDocument: CardDocument;
  sendRoutingEnvelopes: (envelopes: RoutingEnvelope[]) => Promise<void>;
}): Promise<{ messageId: string }>;
function buildDecline(request: AuthenticationRequest, mode: "form_post" | "mcard_message"):
  { action: string; fields: { state: string; error: "access_denied" } } | { envelopePayload: MessagePayload<"error"> };
```

`sendLoginMessage` fans out to the login service card's active sub-cards using `resolveActiveSubCardTargets` (§8.1) and App SDK's `fanOutMessageToSubCards`.

### 7a.5 Handling the confirmation

```ts
function handleAuthConfirmation(options: {
  envelope: CardMessageEnvelope<"auth_confirmation">; sentResponseId: string;
  request: AuthenticationRequest; requestHash: string; via: LoginHandoff["via"];
}): { ok: true; action: "open"; url: string } | { ok: true; action: "show"; code: string; origin: string; expiresAt: string }
 | { ok: false; code: "LOGIN_CONFIRMATION_INVALID"; reason: string };
```

Checks the confirmation (step 25), then returns `open` (`response_uri?code=…`) for `via: "router" | "deeplink"`, or `show` for `via: "qr"`. The host shows the code with the wording in `card_login.md` step 25.

### 7a.6 Authorizing a server card (site operator's wallet)

```ts
function authorizeServerCard(options: {
  unsignedDocument: UnsignedSubCardDocument; loginServiceCardSecretKey: Uint8Array;
  verifier: CardVerifier; registerSubCard: RegisterSubCardFn; postActiveSubcardAddition: (pubkey: string) => Promise<void>;
}): Promise<{ registered: true; document: SignedSubCardDocument } | { registered: false; code: string; reason: string }>;
```

Checks the shape required by `subcards.md §Server Cards` (`holder_primary_card == app_card ==` a login-service-branch card this wallet holds; `attestation_level: "S1"`; capabilities), signs `app_signature` then `holder_signature` with the login service card key, registers through the injected App SDK registrar, and posts the code-510 entry (§6.6). No consent step.

### 7a.7 Router registration

```ts
function routerRegistrationUrl(options: { routerOrigin: string; token: SignedWalletRegistrationToken; next?: string }): string;
function signWalletRegistrationToken(options: { token: WalletRegistrationTokenBody; appCardKeyId: string; keyProvider: SecureKeyProvider }):
  Promise<SignedWalletRegistrationToken>; // operator tooling — one token per wallet deployment
```

The wallet operator signs one token per deployment (`protocol-objects.md §19`) and ships it with the wallet; the wallet never signs per user. `routerRegistrationUrl` builds `https://<router>/register#token=…&next=…` (`login_router.md §4`).

### 7a.8 Services

```ts
type EffectiveService = { origin: string; name: string; icon?: string; description?: string;
                          metadata: LoginServiceMetadata };
function resolveEffectiveServices(options: {
  cardFields: Record<string, unknown>; cardAddress?: string; chain: ChainContext;
  verifier: CardVerifier; now?: Date; discoveryJitterMs?: number;
} & LoginSiteFetchOptions): Promise<EffectiveService[]>;
function fetchLoginServiceMetadata(options: {
  origin: string; verifier: CardVerifier; now?: Date;
} & LoginSiteFetchOptions): Promise<LoginServiceMetadata | null>;
```

Computes the card's effective `preferred_services` (`card_login.md §Service Discovery`), fetches and validates each service's `/.well-known/membership-login` (`protocol-objects.md §18`, server card checked with `verifyServerCard` for that origin), and keeps only services whose `accepts` matches the card. Display fields come from the policy entry. The well-known documents are fetched like §7a.2 (oblivious fetch by default); a refusal drops the service (`null` from `fetchLoginServiceMetadata`). `fetchLoginServiceMetadata` fetches exactly `https://<origin>/.well-known/membership-login` and returns `null` without fetching if `origin` is not a bare `https` origin (a path, query, fragment or userinfo). `resolveEffectiveServices` waits a random 0 to `discoveryJitterMs` ms (default 250; 0 turns it off) between discovery fetches (`card_login.md §Service Discovery`; security review fixes, 2026-12-15).

---

## 7b. Notaries (Wallet-Side) (Not implemented)

*(Added 2026-11-11. Module: `notary/`. Processes: `process_specs/notary_lifecycle.md` Phases 3–5 and 7, `notary_replication_and_recovery.md` §7, `derived_card_revocation_propagation.md` §3 and §8. Objects: `protocol-objects.md` §20–§34.)*

The wallet's side of a notary job. It checks the job and the enclave before encrypting anything, shows a consent screen built from the policy, submits a signed and sealed input, keeps the receipts, resubmits after a new epoch, and requests and countersigns derived cards.

Every gated function returns the §11 discriminated union. Card and chain checks go through the shared `CardVerifier`. The enclave attestation check is **not** card-chain logic, so it lives in the attestation verifier modules below. This is a stated exception to "no verification logic re-derived outside `CardVerifier`" (§10).

### 7b.1 Configuration

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (address `keccak256(pubkey)`, content key from the public key, chain registry). Authoritative: `private_card_format.md` (card id from the DID identifier; the public key only verifies).

```ts
interface NotaryConfig {
  attestationRoots: { "aws-nitro-enclaves": Uint8Array; simulator?: Uint8Array };
  allowSimulator: boolean;                 // hard-coded false in production builds
  acceptedRuntimesCard: string;            // list card address (protocol-objects.md §34); both lists must pass
                                           // algorithm L against the on-chain PressRegistryBody keyset
  programAllowlistCard: string;
  // Added 2026-11-21 (Phase 7, F4a): each list card's ML-DSA-44 public key, base64url, pinned in config.
  // `keccak256(pubkey)` must equal the address. Needed because card content is encrypted under a key derived from
  // the public key (ADR-006), and an address is only its hash.
  acceptedRuntimesCardPubkey: string;
  programAllowlistCardPubkey: string;
  notaryCardPolicy: string;                // NotaryCardPolicy CID
  acceptedKems: ["x-wing-draft-06"];
  maxAttestationAgeSeconds?: number;       // default 86400
}
```

### 7b.2 Verifying a job (algorithm W)

```ts
function verifyNotaryJob(options: {
  announcement: JobAnnouncement; verifier: CardVerifier; config: NotaryConfig;
  attestation: AttestationVerifier[]; storage: StorageProvider; now?: string;
}): Promise<
  | { valid: true; jobHash: string; consent: NotaryConsent; warnings: string[] }
  | { valid: false; code: string; reason: string }>;
```

This implements W1–W15 (`notary_lifecycle.md` Appendix A.2) exactly, using the wallet's own chain reads, never data from the notary host. The attestation verifier is one module per platform (`notary_runtime.md §5`), so only that module knows the AWS document format. The highest epoch seen for each job is stored, so a lower epoch is refused (W12).

### 7b.3 Consent model

**The SDK returns structured facts and codes; the wallet app writes every sentence the holder sees.** The SDK is the infrastructure for engaging with a wallet service and holds no front-end UX decisions, so nothing in `NotaryConsent` is display copy. The holder must still be told every fact below before consenting (`notary_lifecycle.md` step 25, `derived_card_revocation_propagation.md` §8); the wallet app words each one.

```ts
type NotaryConsent = {
  collects: FieldDefinition[];                       // notary.input_schema
  program: { allowlisted: true; name: string; version: string; auditReport: string }
         | { allowlisted: false };                   // the app says the program is custom and not independently audited
  recipients: { public: boolean; jobRequester: boolean; cards: string[] };
  privacy: { kMin: number; transforms: Record<string, object> };
  notaries: { notaryCard: string; operatorCard: string; platform: string }[];
  closesAt?: string; endsAt?: string;
  disclosures: NotaryDisclosure[];                   // codes with parameters, built from policy fields only
  singleOperatorQuorum: boolean;                     // L4: one operator's replicas reach q
  contributorPolicies: string[] | null;              // 6.0a: the closed set of contributor policies; null if open
  requesterText?: string;                            // the requester's words, as data; shown only as labelled requester text
};

type DerivedCardRevealedItem = "source_policy" | "field_names_and_values" | "issuing_notary" | "expiry_date";

// sourcePolicy is the job's source_policy parameter, or null when it has none.
type NotaryDisclosure =
  | { code: "participation_visible_to_operator" }    // lifecycle step 31 fallback: the operator learns this card took part
  | { code: "single_operator_quorum" }               // lifecycle step 25, L4
  | { code: "derived_card_expiry_only"; sourcePolicy: string | null }             // propagation §8, expiry_only
  | { code: "who_can_end"; sourcePolicy: string | null; fraudOnly: boolean }      // propagation §8 (6.5a)
  | { code: "sealed_link"; sourcePolicy: string | null }                          // propagation §8, sealed_link
  | { code: "batched_issuance"; interval: string; minAnonymitySet: number }       // propagation §8, any mode
  | { code: "derived_card_reveals"; sourcePolicy: string | null;                  // propagation §8, any mode
      projectedFields: string[]; reveals: DerivedCardRevealedItem[] };
```

| Code | When | The fact the app must convey |
|---|---|---|
| `participation_visible_to_operator` | the `contributor_predicate` has no `issued_under_template` policy (step-31 fallback) | the operator will learn that the holder's card took part |
| `single_operator_quorum` | one operator's replicas reach q (L4) | one operator runs enough of the job's notaries to close it alone; the count can include contributors that operator invents; the holder's own input stays private either way |
| `derived_card_expiry_only` | derived card, `expiry_only` | the card lasts until the end of its period; if the source card is revoked, it is not renewed |
| `who_can_end` | derived card, any mode | `fraudOnly: false`: the source issuer can end this card by ending the source card. `fraudOnly: true` (`sealed_link` whose `propagated_codes` are all 9xx): it cannot end it by ending the source card (leaving, being let go), only by revoking that card for fraud or compromise. Either way it can see that the job exists, but not who took part |
| `sealed_link` | derived card, `sealed_link` | the notary keeps a sealed link to the source card so it can revoke this card; the link is held only in the enclave and is lost if every replica fails; in small communities revocation timing may hint at the link |
| `batched_issuance` | derived card, any mode | cards are issued in batches every `interval` (default `PT6H`), only once at least `minAnonymitySet` (default 10) people share the same values; the holder's may take longer |
| `derived_card_reveals` | derived card, any mode | anyone who sees the card learns the source policy, the projected field names and values, the issuing notary and the expiry date |

*(6.5a)* Algorithm W step 6b: for a derived-card job the wallet reads the source policy's `derivable` flags and refuses the job (`JOB_FIELD_NOT_DERIVABLE`) if a projected field is not derivable. The consent carries `who_can_end` with `fraudOnly` set from the template's `propagated_codes` (`derived_card_revocation_propagation.md` §8).

The consent is built **only** from the policy (at its current head) and the job's signed fields. `requesterText` is never merged into any other field.

### 7b.4 Submitting an input

```ts
function submitNotaryInput(options: {
  announcement: JobAnnouncement; payload: object; revision?: number;
  signer: SubCardSigner; transport: ObliviousProtocolTransport; storage: StorageProvider;
}): Promise<
  | { submitted: true; inputHash: string; hostReceipt: HostReceipt;
      validationReceipt: ValidationReceipt }
  | { submitted: false; code: string; reason: string }>;
```

1. **Capability.** If the wallet's device sub-card lacks the `"notary_input"` capability, the wallet adds it to its own sub-card. This is the wallet self-signing exception (`protocol-objects.md §16`), so there is no app consent step.
2. **Build and sign.** Build the `NotaryInput`: `revision`, a recent `chain_ref`, and `evidence` (every IPFS object needed to check the contributor's card). Sign it, and **persist it before sending**, the same rule as persist-before-sign for keys.
3. **Seal.** Seal it to `job_public_key` (`protocol-objects.md §24`, using `@hpke/hybridkem-x-wing`), wrap it in the oblivious envelope, and send it through the relay.
4. **Check receipts.** Verify the `HostReceipt` against `operator_host_pubkey`. Open `receipt_sealed` with the exported secret, and verify the `ValidationReceipt` against the notary card's key, with `acks ≥ q`.
5. **Store.** Keep the receipts and the signed input until a valid notarization for the job has been seen, plus 7 days.

### 7b.5 Watching jobs and resubmitting

`watchNotaryJobs()` re-fetches announcements for jobs with stored inputs every 6 hours, and immediately when a validation receipt is missing after 10 minutes. On a higher epoch it:
1. runs `verifyNotaryJob`;
2. if the reason is `total_loss`, tells the user their input was resent;
3. re-seals the **stored** signed input (the latest revision, not re-signed, with no prompt) to the new key, and submits it (`notary_replication_and_recovery.md` steps 27–28).

### 7b.6 Checking inclusion and the result

`checkNotarization(jobHash)` calls `verifier.verifyNotarization` (`card_verifier.md §6.5`). It then confirms the wallet's latest accepted `input_hash` is in `counted_inputs`. If it is missing, the result includes `{ dropped: true, hostReceipt, validationReceipt }`, the evidence that attributes the drop to the operator.

### 7b.7 Derived cards

```ts
function requestDerivedCard(options: {
  announcement: JobAnnouncement; sourceCard: HeldCard; targetPeriod: number;
  signer: SubCardSigner; transport: ObliviousProtocolTransport; storage: StorageProvider;
}): Promise<
  | { pending: true; derivedAddress: string; expiresAt: string; issuedAtBoundary: string }
  | { pending: false; code: string; reason: string }>;
```

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (address `keccak256(pubkey)`, content key from the public key, chain registry). Authoritative: `private_card_format.md` (card id from the DID identifier; the public key only verifies).

`derived_card_revocation_propagation.md` §3, steps 1–9:
1. **Key.** Generate a fresh derived key and **persist it before signing** (§7.2's helper).
2. **Submit.** Submit the request as in §7b.4.
3. **Check the offer** returned in the validation receipt: `projected` matches the source card, and the fields match what was consented to.
4. **Countersign** without a new prompt, and send the `NotaryCountersign` the same way.
5. **Wait** for `keccak256(D_pub)` to appear in the registry. A re-offer (a new boundary) is countersigned automatically.
6. **Renew.** `renewDerivedCards()` runs during each card's `renewal_window`. *(Amended 2026-11-23, for David's review: it also runs in the card's period's last `issuance_batch_interval` window when given `batchIntervalMs`, and `derivedTargetPeriod(nowMs, periodMs, batchIntervalMs)` returns the period to request: the current one, or the next once no batch boundary of the current one is left (propagation §3, D1 amendment).)*

### 7b.8 Error codes

These are the `ATT_*`, `ANN_*`, `JOB_*`, `INPUT_*`, `DERIVE_*` and `NOT_*` codes in `notary_lifecycle.md` §Error Paths and `derived_card_revocation_propagation.md` §Error Paths, plus `NOTARY_NO_RECEIPT` (no validation receipt after retries), `DERIVE_OFFER_MISSING` (an accepted request whose validation receipt carries no `derived_offer`) and `DERIVE_OFFER_INVALID` (the offer differs from what the holder consented to at step 1, or its `issuer_signature` does not verify; the wallet does not countersign).

---

## 8. Messaging Helpers (Active Sub-Card Resolution)

*(Implemented — salvaged from `client-sdk-old` during the split's platform-package reconciliation step, having been built ahead of the original spec's own schedule the same way §6.5's deregistration was. Module: `messaging/`.)*

### 8.1 Resolving Active Sub-Cards from On-Chain Registry (Implemented)

```ts
function resolveActiveSubCardTargets(primaryCard: CardDocument): SubCardMessageTarget[];
// SubCardMessageTarget = { pubkey: string; address: string /* keccak256(pubkey), lowercase hex without 0x prefix */ }
```

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (address `keccak256(pubkey)`, content key from the public key, chain registry). Authoritative: `private_card_format.md` (card id from the DID identifier; the public key only verifies).

Given an already-decrypted primary card `CardDocument`, reads `active_subcards` (`protocol-objects.md §1.1`) and returns one `SubCardMessageTarget` per entry, deriving `address = keccak256(pubkey)` for each. `pubkey` is the base64url-encoded public key exactly as stored in `active_subcards`, not raw bytes — matching how every other signature/pubkey field in this SDK's protocol documents is represented on the wire. A card with no `active_subcards` field, or a non-array value in that field, returns `[]` rather than throwing.

This function bridges wallet state (primary card ownership) with App SDK's `fanOutMessageToSubCards` (app_sdk.md §9.1) — a wallet can pass `resolveActiveSubCardTargets(primaryCard)` directly as the `subCards` parameter to fan-out a message to all active sub-cards.

This is the **read side** of the `active_subcards` directory only. §6.6's code-510/511 posting primitives (the **write side**, maintaining `active_subcards` on registration/deregistration) now exist and are tested, but per §6.6's own caller-composes-explicitly note, nothing in this package invokes them automatically yet — until some caller wires them into the actual registration/deregistration call sites, `active_subcards` still isn't reliably populated in practice, even though both the read-side helper and the write-side primitives are individually complete. Both sides are tracked together in `subcard-registry-implementation-plan.md` Steps 4.1–4.2.

---

## 9. Cross-Platform Hardening and Documentation (Mostly Complete)

*(SDK-split implementation plan Step 3.2, substeps a–g. Scope narrowed from the original Phase 6 description — see `plans/sdk-split-implementation-plan.md`'s Phase 3 scope-correction note: validation against real *platform providers* is in scope; validation against real, deployed wallet-service/press/relay *infrastructure* is not — that belongs to the follow-on integration plan.)*

Covered: cross-platform scenario tests against real (non-stub) `SecureKeyProvider`/`StorageProvider`/`PasskeyProvider` implementations from `sdk-providers-web`/`sdk-providers-rn` (§6.1); integrator documentation, `wallet-sdk/README.md` (§6.3); and Clarification Checkpoint CP-2, a pre-production security review — covering the persist-before-sign invariant's bypass-resistance, the account key's confinement to `setupWallet`/`recoverWallet`, `SecureKeyProvider` non-exportability on both platforms, the sub-card 9xx-exclusion and primary-key-only-deregistration checks, and confirming no transient secrets appear in any log output — complete, see `plans/sdk-split/milestones/cp2-security-review.md`. Not covered, and explicitly out of this split's scope: validating `ObliviousProtocolTransport` against real deployed OHTTP endpoints (§6.2), which requires live wallet-service/press infrastructure.

---

## 10. Security Invariants

Cross-cutting properties this package maintains:

- **`decryption_key` and the account private key never cross a function's return boundary.** `setupWallet` and `recoverWallet` are the *only* functions that ever hold them (plus `addPaperBackup`, which re-derives `decryption_key` in its own scope and clears it before returning, and never touches the account key), and both clear the account key in a `finally` block. Every other function that needs `decryption_key` or `primarySecretKey` (e.g., offer countersigning, sub-card authorization) receives it as a direct parameter from a caller that obtained it some other way — this package has no general "unlock the wallet again after initial setup" primitive (documented gap, not silently assumed away). (§5.8's unlocking functions join this list under the same rule: each unwraps the keys inside the call and wipes them in a `finally` block.)
- **Persist before sign**, for every per-card keypair generated during offer acceptance — structurally enforced via a non-exported helper in this package's own `offers/countersign.ts` (§7.2), not a call-site convention and not imported from App SDK.
- **No verification logic is re-derived outside `CardVerifier` calls** (one stated exception: enclave attestation verification for notaries lives in per-platform `AttestationVerifier` modules, §7b — it is not card-chain logic) — chain walking, revocation checking, and policy-compliance evaluation are delegated to the shared verifier instance inherited from App SDK.
- **No key derivation input is ever also transmitted to a party the derivation must stay secret from.** The `passkeyOutputFromPrf` correction from the unified spec's CP-1 security review — neither the device passkey's PRF output nor the synced-passkey PRF output is ever sent to the wallet service or any other server (§5.1 reiterates this property).
- **Deregistration requires the primary card key, structurally, not just by policy** (§6.5) — no signer-substitution is possible via any exported function's type signature.
- **`SecureKeyProvider` never returns private key material**, on any platform — requester-side sub-card keys (App SDK) and account key usage (this package) both go through device-bound or scoped-local key material.

Two lower-severity, explicitly tracked gaps from the CP-1 review (not yet closed): transient secrets other than the account key (`decryptionKey`, wrapping keys, `serviceSecret`) are not explicitly zeroed after use in every function that handles them (relies on GC); and if the keyring ever grows to hold more than one entry that needs clearing on a given code path, only the entry aliased by whatever local variable gets `.fill(0)`-ed is actually cleared.

**CP-2 (pre-production security review, Step 3.2f) — complete, see `plans/sdk-split/milestones/cp2-security-review.md` for full detail.** No CRITICAL/HIGH finding. Re-confirmed the "persist before sign" invariant (`offers/countersign.ts`), `SecureKeyProvider` non-exportability on both platforms, and the 9xx-exclusion/primary-key-only-deregistration checks (including the new §6.6 primitives) all hold by direct code reading, not just passing tests. Confirmed no secret material appears in any log output. Two new/extended findings: (1) MEDIUM, **resolved** — `sdk-providers-rn`'s `SecureEnclaveKeyProvider` doc comment overstated its hardware-confinement guarantee (the wrapping key is retrieved into JS-accessible plaintext via `Keychain.getGenericPassword()` on every `sign()` call — a real, disclosed limitation that was stated inaccurately, not an undisclosed defect); corrected to accurately describe that hardware backing is device-dependent and the norm on RN but never available on web. (2) LOW, tracked and accepted as-is — both platform packages' `SecureKeyProvider.sign()` implementations don't explicitly zero the transiently-reconstructed secret key, extending CP-1 Finding 2's already-tracked pattern to code CP-1 predates.

---

## 11. Result and Error Conventions

Functions that gate on a verification step return a discriminated union (`{ approved: true, ... } | { approved: false, code, reason }`) rather than throwing on an expected rejection condition. A thrown exception is reserved for conditions the caller could not have anticipated from the inputs alone (network/transport failure, a malformed response) — even a `CardVerifier` internal error is caught and surfaced as a typed rejection, so callers can pattern-match on outcome rather than wrapping every call in `try`/`catch`.

---

## 12. Implementation Status

| Phase | Step | Status |
|---|---|---|
| 1 | 1.1–1.7 (workspace, providers, crypto, verifier, transport, platform defaults, CI) | **Implemented** |
| 2 | 2.1 Wallet setup | **Implemented** |
| — | §7a Login (wallet-side) and §6.1 login service scope rule | **Not started** — specified 2026-11-08 (`process_specs/card_login.md`) |
| — | §7b Notaries (wallet-side) | **Not started** — specified 2026-11-11 (`process_specs/notary_lifecycle.md`) |
| 2 | 2.2 Device sub-card (collapsed, thin wrapper over App SDK's `requestSubCard`) | **Implemented** |
| 2 | 2.3 Backup registration | **Implemented** |
| 2 | 2.4 Recovery and re-registration | **Implemented** |
| 2 | 2.5 Post-recovery deregistration | **Implemented** |
| 2 | CP-1 security review | **Done** — critical finding fixed; two lower-severity findings tracked open |
| 3 | 3.2 Offer review (`offers/offerVerification.ts`, wallet-owned) | **Implemented** |
| 3 | 3.3 Countersigning (`offers/countersign.ts`, wallet-owned) | **Implemented** |
| 3 | 3.4 New-wallet open-offer acceptance | **Implemented** |
| 3 | 3.5 Existing-wallet open-offer acceptance | **Implemented** |
| 3 | 3.6 Targeted offer acceptance (recipient side) | **Implemented** |
| 4 | 4.2 Wallet-side validation | **Implemented** |
| 4 | 4.3 Consent structure + countersigning | **Implemented** |
| 4 | 4.4 Sub-card revocation (8xx codes) | **Implemented** |
| 4 | Milestone review | **Done** |
| 5 | — (messaging/UUID delivery is App SDK responsibility) | **Implemented in App SDK** |
| 5 | Milestone review | **Done** |
| 6 | 6.1 Cross-platform scenario tests against real providers | **Implemented** — `test/scenarios/` (setupWallet, sub-card authorization, offer acceptance); RN `setupWallet` counterpart blocked by a confirmed Vitest/react-native toolchain gap, recorded as `it.todo` |
| 6 | 6.2 Real deployed OHTTP endpoint validation | **Not started** — out of this split's scope; belongs to the follow-on wallet-service/press/relay integration plan |
| 6 | 6.3 Integrator documentation | **Implemented** — `wallet-sdk/README.md` |
| 6 | CP-2 pre-production security review | **Done** — see `plans/sdk-split/milestones/cp2-security-review.md`; no CRITICAL/HIGH finding, one MEDIUM finding resolved, one LOW finding tracked and accepted as-is (§10) |
| — | §5.8 Multiple devices, device transfer and early recovery approval (`wallet_backup_and_recovery.md` v0.5 Processes 2d, 4, 5) | **Implemented** — including the mailbox read proof and `expected_keyring_id` (spec change 1.10) |
| — | §6.6 `active_subcards` directory maintenance (code-510/511 posting, caller-composed) | **Implemented** |
| — | §8.1 `resolveActiveSubCardTargets` helper (read side) | **Implemented** — salvaged during Step 2.4 platform-package reconciliation |
| — | Card migration, client-side initiation (`process_specs/card_migration.md`) | **Not started** — no module in this package's `src/` tree implements it yet. Client-side initiation (the cardholder's half of the dual-signature migration announcement, and the challenge-response authentication to the new wallet service, `card_migration.md` Steps 1 and 3) requires account-key or device-sub-card-key signing over a `CardBindingAnnouncement` payload — the same shape of operation (direct `primarySecretKey`/device-sub-card-key parameter, no provider abstraction) this package already performs for recovery (§5.6) and offer countersigning (§7.2). No other object spec claims this capability, so pending an explicit decision otherwise, this package is the natural owner; tracked here as an unimplemented gap rather than silently out of scope. |

As of this writing: 105 tests pass (plus 1 documented `it.todo` for the confirmed-blocked RN `setupWallet` scenario) in `wallet-sdk` alone, against the original unified `client-sdk`'s 243 total (spanning what's now split across four packages — see `plans/sdk-split/milestones/phase-2-summary.md` for the full cross-package reconciliation: combined total across all four packages is 326, above the original 243).

---

## 13. Dependencies

| Package | Used for |
|---|---|
| `@membership-card-protocol/app-sdk` | Provider interfaces, `CardVerifier` factory, offer construction, offerer-side press finalization, messaging, UUID/relay, sub-card request (requester side), sub-card press submission, crypto primitives |
| `@noble/post-quantum` | ML-DSA-44 (via app-sdk, used directly for account key operations) |
| `@noble/hashes` | keccak256, HKDF-SHA3-256 (via app-sdk, used directly for KDF) |
| `@noble/ciphers` | AES-256-GCM (keyring, backup wrapping) |
| `@membership-card-protocol/verifier` | `CardVerifier` (inherited from app-sdk) |
| `@membership-card-protocol/verifier-ipfs-provider` | Default `IpfsProvider` (inherited from app-sdk) |
| `@react-native-async-storage/async-storage` (RN only, via platform package) | Default `StorageProvider` |
| `react-native-keychain` (RN only, via platform package) | Default `SecureKeyProvider` |
| `react-native-passkey` (RN only, via platform package) | Default `PasskeyProvider` |
| `react-native-sse` (RN only, via platform package) | Default `RealtimeTransportProvider`'s SSE half |

No bundled RPC client is included — `RpcProvider` is always host-app-supplied.

---

## 14. Resolved Design Decisions

Carried forward from `plans/sdk-split-strategic-plan.md`'s resolved decisions and `plans/client-sdk/strategic-plan.md`'s open questions; treated as fixed unless a later phase surfaces a reason to revisit.

| ID | Decision |
|---|---|
| OQ-SDK-1 | Web `SecureKeyProvider`: non-extractable WebCrypto `CryptoKey` in IndexedDB (software-only, disclosed gap vs. native). |
| OQ-SDK-2 | RN `PasskeyProvider`: injected; `react-native-passkey` shipped default. |
| OQ-SDK-3 | RN realtime transport: default RN SSE implementation shipped; `GET /pending` remains catch-up path on both platforms. |
| OQ-SDK-4 | Network-level privacy: oblivious-relay (HPKE + relay forwarding) in alpha; native Tor on iOS, Android and desktop in beta (W117, `press_registry.md §1.4`). |
| OQ-SDK-5 | Local persistence: `StorageProvider`; IndexedDB (web), AsyncStorage (RN). |
| OQ-SDK-6 | Verifier dependency: `@membership-card-protocol/verifier` consumed as a normal pinned npm dependency. |
| OQ-SDK-7 | Wallet-service federation: single preferred base URL per SDK configuration; no peer-list/retry logic. |
| OQ-SDK-8 | Multi-tab coordination: `BroadcastChannel`-based on web; not applicable on RN. |
| OQ-SDK-10 | Requester-side sub-card flow: in scope (App SDK §7.1). Requester and granter both run this SDK (granter as Wallet SDK). |
| OQ-SDK-11 | Annotation-board integration: out of scope. `fetchAnnotations: false` throughout. |
| Split-SDK-2 | Server-side keystore: interface only in App SDK. Server integrators supply their own `SecureKeyProvider` backing. |
| Split-SDK-3 | Device sub-card collapse: Wallet SDK's device sub-card registration is a thin wrapper calling App SDK's `requestSubCard` + self-authorizing consent/countersign internally. |
| Split-SDK-4 | YubiKeyProvider placement: interface stays in App SDK for consistency; only Wallet SDK actually uses it (backup path). |

---

## 15. Related Specs

- `specs/process_specs/card_offering_and_acceptance.md`, `open_offer_acceptance_new_wallet.md`, `open_offer_acceptance_existing_wallet.md` — §7
- `specs/process_specs/wallet_backup_and_recovery.md` — §5 (Processes 2d, 4, 5 and device wrappers: §5.8)
- `specs/process_specs/card_migration.md` — client-side migration initiation (dual-signature construction, new-wallet-service challenge/response); not yet implemented in this package, see §12
- `specs/subcards.md`, `specs/process_specs/subcard_creation_policy.md` — §6
- `specs/object_specs/card_verifier.md` — verifier integration (inherited from App SDK)
- `specs/object_specs/app_sdk.md` — app-side (non-custody) counterpart; this package imports it
- `specs/object_specs/press.md` — the press-side counterpart
- `specs/process_specs/notary_lifecycle.md`, `notary_replication_and_recovery.md`, `derived_card_revocation_propagation.md`, `object_specs/notary_runtime.md` — §7b
- `specs/ARCHITECTURE.md` — ADR-004 (canonicalization/signing), ADR-006 (content encryption), ADR-007 (OHTTP), ADR-009 (keyring storage)
- `plans/sdk-split-strategic-plan.md` — the source plan for this split
- `plans/client-sdk/strategic-plan.md`, `plans/client-sdk/implementation-plan.md` — the unified-SDK plans both packages derive from

---

## Changelog

- §5.8, §7b.3 (2026-12-16, approved by David 2026-12-16): the SDK returns structured facts and codes; the wallet app writes every sentence the holder sees ("the SDK should not include front end UX decisions, just the infrastructure for engaging with a wallet service"). `NotaryConsent.disclosures` is `NotaryDisclosure[]` (codes `participation_visible_to_operator`, `single_operator_quorum`, `derived_card_expiry_only`, `who_can_end`, `sealed_link`, `batched_issuance`, `derived_card_reveals`, with their parameters) instead of English lines; a non-allowlisted `program` is `{ allowlisted: false }` with no label; `CUSTOM_PROGRAM_LABEL` and `PARTICIPATION_DISCLOSURE` are removed. `completeDeviceAddAsTarget`'s `'waiting'` outcome is `{ status, retryAfterSeconds }` with no `message`; `'gone'` keeps `message` as the service's own error text (`''` when there is none). The facts the holder must be told are unchanged.
- §5.5, §5.8 (2026-12-14, 1.10 seventh review, approved by David): no backup factor cancels a backup removal, its own or another backup's; only the primary card key from an active device does (`wallet.md §7.12`), so two synced passkeys a thief holds can't cancel each other's removal. `cancelSecurityAction` with `BackupFactorAuth` on a `backup_removal` returns `{ ok: false, status: 403, reason: 'backup_removal_needs_primary_key' }`, a new reason (before, its own removal gave `rejected`); `removeBackup`'s documentation says only the device path cancels the removal. `registerBackup` throws a clear error on `409 cancel_credential_taken`, a `cancelCredential` already on a live backup, or a pending backup add, of the account (`wallet.md §7.4`).
- §5.5 (2026-12-14, 1.10 sixth review, code-only): `findRecoveryIdsWithYubiKey` takes `{ backupTypeOf? }` and returns `{ ok, ids, credentialId, backupType }`, or `{ ok: false, reason: 'not_yubikey' }` when the ids found name a backup that is not a YubiKey (a provider that also reached the synced passkey). Hosts should use a roaming-only provider for it.
- §5.8 (2026-12-14, 1.10 fifth review, code-only): `addBackupsFromDevice` creates the synced passkey with the user handle `0x02 || card_hash || backup_id` (its `backup_id` chosen first), as `setupWallet` does; before, it got a random handle. New `removeBackup(options: UnlockOptions & { backupId })` (`DELETE /accounts/{card_hash}/backups/{backup_id}`, session plus the `backup-removal` signed action), returning the pending 72-hour `backup_removal` action, or `recovery_pending`, `not_found`, `unauthorized`.
- §5.5, §5.6, §5.8 (2026-12-14, 1.10 fifth review, approved by David as drafted, `plans/wallet-site/spec-change-1.10-review5.md`): `registerCancelCredential(provider, { recoveryIds? })` creates the YubiKey's cancel credential with the user handle `0x02 || card_hash || backup_id`; `setupWallet` and `addBackupsFromDevice` choose the YubiKey backup's `backup_id` first and pass it (the shipped providers always create a discoverable credential). New `findRecoveryIdsWithYubiKey(securityKeyProvider)`. `RecoverWalletResult.cardMigrationRecommended` (true after a rotation) and `shouldPromptCardMigration(result)` tell the host when to prompt the holder to migrate the card. New `listRecoveries` (`GET /accounts/{card_hash}/recoveries`). `cancelSecurityAction` on the device path sends the unlock's session, which the service now requires with the primary card key; a backup factor's cancel of its own removal is `403` (`rejected`). `setupWallet` and `addBackupsFromDevice` wipe the YubiKey and other prepared wrapping keys if a later step throws.
- §5.3, §5.5, §5.6, §5.8 (2026-12-14, 1.10 fourth review, approved by David as drafted, `plans/wallet-site/spec-change-1.10-review4.md`): `recoverWallet` finishes an early-approved recovery as a device add (`completion: 'device_added'`: `POST /accounts/{card_hash}/devices` with `recovery_id`, then this device's wrapper with a non-rotating keyring PUT; no rotation, no sub-card deregistration) and otherwise as before (`completion: 'rotated'`); `RecoverWalletResult` gains `completion` and `backupsNeedReRegistration`, `RecoverWalletOptions` gains `deviceDescription`, `releaseRecoveryKey` returns `approvedEarly`. The paper proof is an Ed25519 signature: `derivePaperSigningKey` replaces `derivePaperRecoveryMacKey`, and `paperVerifier` returns the public key (`@noble/curves` added). New `wallet/recoveryIds.ts` (`RecoveryIds`, `newBackupId`, `recoveryUserHandle`, `recoveryIdsFromUserHandle`, account words) and paper `paperSheet`, `parsePaperQr`, `recoveryIdsFromPaperQr`. `setupWallet` chooses the synced passkey's `backup_id` and passes the ids as `register(challenge, { userHandle })`; `registerBackup` takes `backupId`. app-sdk's `PasskeyProvider.register` takes `{ userHandle }` and `assert()` returns `userHandle` (web and React Native providers, `FakeAuthenticator`); `findRecoveryIdsWithPasskey` reads the ids on a new device.
- §5.3, §5.5, §5.6, §5.8 (2026-12-13, 1.10 third review, approved by David as drafted, `plans/wallet-site/spec-change-1.10-review3.md`): `initiateRecovery` takes a fifth argument, `factor` (`{ kind: 'webauthn', passkeyProvider }` or `{ kind: 'paper', paperSecret }`), and proves the backup factor over a `kind: "recovery"` security challenge bound to the card, backup and recovering device; failures throw `RecoveryInitiationError` (`backup_proof_rejected`, `recovering_credential_conflict`, which drops the stored device record, `rate_limited`, `not_found`, `wrong_factor`); `InitiateRecoveryResult` gains `replacedRecoveryIds`. Paper backups are implemented with the new keys: `generatePaperSecret`, `paperSecretToWords`, `wordsToPaperSecret`, `paperVerifier`, `paperRecoveryProof`, `registerPaperBackup` (the service gets `paper_verifier = recovery_mac_key`, never the secret or `wrap_key`), and `recoverWallet` `method: 'paper'` with `paperSecret`. `registerBackup` refuses a synced passkey or YubiKey without `cancelCredential`; `setupWallet` needs `yubiKeyCancelCredentialProvider` with `yubiKeyProvider`, and `addBackupsFromDevice` needs `yubiKey.cancelCredentialProvider`. `recoverWallet` wipes the backup wrapping key after unwrapping. `startPasskeyRecovery` and `startPaperRecovery` (D19, D20; never built) are withdrawn with their routes. App SDK's test `FakeAuthenticator` gains `syncTo` (passkey sync to another authenticator) and `impersonate` (a forged credential for adversarial tests).
- §5.6, §5.8 (2026-12-13, 1.10 second review, approved by David as drafted): `initiateRecovery` takes the recovering device (`{ passkeyProvider, storageProvider }`), creates its device-bound passkey, records it locally and sends it; the service binds the recovery to it, and `recoverWallet` re-registers with that recorded credential, from the same storage (`wallet.md §7.3–§7.4`). `startPasskeyRecovery` and `startPaperRecovery` are specified to do the same. §5.8 documents what the code already did: `DeviceTransferError.retryable`, `mailbox_clock_skew` with `serverTime`/`clockSkewMs`, `handoff_invalid` keeping the pending add, and the deferred sub-card revocation functions (`getDeferredSubCardRevocations`, `retryDeferredSubCardRevocations`, `discardDeferredSubCardRevocation`; records persisted in `StorageProvider` and retried on unlock).
- §5.5, §5.6, §5.8, §10, §12 (2026-12-13, spec change 1.10): §5.8 is implemented and documents the real signatures (`removeDevice` with `DeviceAuth`/`BackupFactorAuth` and `backupFactorAction`, `revokeRemovedDeviceSubCard`, `cancelRecoveryFromDevice`/`WithBackupFactor`, `addBackupsFromDevice`, `registerDeviceSubCardFromDevice`, `approveRecovery` without a key parameter, pending keyring functions). `registerBackup` returns `active` or a pending delayed action and takes `signBody`. `recoverWallet` requires `recoveryId`. The transfer mailbox is read with a proof of `transfer_secret` and is not deleted on read; the target re-reads it on resume. Every keyring PUT sends `expected_keyring_id`; a stale resume throws `stale_pending_keyring`.
- §5.8 (new, proposed): multi-device unlock, device add/remove, transfer window, security-action cancel and early recovery approval functions for `wallet_backup_and_recovery.md` v0.5.
- §5.5 and §5.6: paper backup — `addPaperBackup`, `confirmPaperWords`, `startPaperRecovery`; §10 invariant notes `addPaperBackup` (2026-12-06, wallet v1 D20).
- §4/§5.3/§5.6: account locator for the synced recovery passkey and `startPasskeyRecovery` (2026-12-06, wallet v1 D19).
- §7b.3: `NotaryConsent.singleOperatorQuorum` and the single-operator disclosure; W7 adds `JOB_SINGLE_OPERATOR_REFUSED` when governance has retired single-operator quorums (2026-11-12, notaries, E31/E32).
- §7b.1: both notary list cards must pass algorithm L (PressRegistryBody member `list_approval`) against the on-chain keyset before use (2026-11-12, notaries, CP3).
- Added §7b (Notaries, wallet-side): the job and enclave attestation check (algorithm W), a consent model built from the policy, sealed input submission, receipts, resubmission, notarization checks and derived cards. The attestation verifier is a stated exception to the `CardVerifier`-only rule (2026-11-11, notaries, ADR-013).
- Added §7a (Login, wallet-side), the §6.1 login service scope rule, and router registration on offer acceptance (§7.5 note) (2026-11-08, card login).

- Added `card_migration.md` as a Related Spec (§15) and an unimplemented-gap row in Implementation Status (§12), naming this package as client-side migration-initiation's natural owner pending a firmer decision (`plans/spec-consistency/inconsistencies/phase-1-consolidated-fixes.md` fix #14).
- §4: removed the `SecureKeyProvider` and `RealtimeTransportProvider` bullets from "Key providers for wallet-specific flows," which contradicted §10/§12 of this same file; added a "Not used by this package" note explaining why (fix #30).
- §6.5: restored the `// POST /sub-card/deregister` endpoint annotation and rewrote the description to correctly identify `deregisterSubCard` as the on-chain, primary-card-key-signed operation (matching `press.md` §5.4), distinguishing it from App SDK §9.6's unrelated wallet-service-local UUID-pool `deregisterCardUuids` (fix #31).
- §5.3: reordered `setupWallet`'s prose so device sub-card generation/registration (Steps 7–10) precedes synced-passkey/YubiKey backup registration (Steps 11–13), matching `wallet_backup_and_recovery.md §Process 1`'s numbered step order (fix #32).
- §5.3: corrected the optional YubiKey backup step's citation from "(Steps 11–13)" (synced-passkey backup registration) to "(Steps 14–15)" (the actual YubiKey steps in `wallet_backup_and_recovery.md`), per `plans/spec-consistency/inconsistencies/phase-2-consolidated-fixes.md` fix #58.
