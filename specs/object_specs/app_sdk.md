# Card Protocol — `@membership-card-protocol/app-sdk` npm Package Spec

**Version:** 0.2 (draft)
**Date:** 2026-07-06 (amended 2026-12-31)
**Status:** Split from unified `client_sdk.md` (Phase 5 milestone) — represents the app-side, key-independent half of holder-side functionality

> **Revised 2026-12-31 (Phase 4.1, version 0.2; was 0.1).** Notes added for the private card format: verifier integration via the new reader interfaces, sub-card request per the design, offer construction as a signed core plus details, message fan-out from the delivery manifest.

> **Provenance note.** This spec is derived from `specs/object_specs/client_sdk.md` via the split described in `plans/sdk-split-strategic-plan.md`. It represents all holder-side capabilities that do not require access to the wallet's primary card key or backup material. The wallet-side counterpart, which imports and depends on this package, is `specs/object_specs/wallet_sdk.md`.

**Changelog (2026-12-15, approved by David; plans/wallet-site/spec-change-oblivious-fetch.md):** §4.7: `obliviousFetch(transport, url)` and `HpkeObliviousProtocolTransport.obliviousFetch(url)`, the oblivious fetch helper (`oblivious_transport.md §Oblivious Fetch`). (security review fixes) Optional `keyConfigPinned(destination)` on the transport; `obliviousFetch` warns once when the wallet service's key config is not pinned in `use` mode.

**Changelog (2026-12-15, approved by David):** §4.7: `HpkeObliviousProtocolTransport` takes optional `pinnedKeyConfigs` (per destination base URL; `use` or `verify` mode) and sends the spec's custom content type; see `oblivious_transport.md §Browser Clients and Pinned Key Configurations`.

---

## Table of Contents

1. [Overview](#1-overview)
2. [Design Principles](#2-design-principles)
3. [Package Structure](#3-package-structure)
4. [Provider Interfaces](#4-provider-interfaces)
   - 4.1 [StorageProvider](#41-storageprovider)
   - 4.2 [SecureKeyProvider](#42-securekeyprovider)
   - 4.3 [PasskeyProvider](#43-passkeyprovider)
   - 4.4 [YubiKeyProvider](#44-yubikeyprovider)
   - 4.5 [RealtimeTransportProvider](#45-realtimetransportprovider)
   - 4.6 [MultiInstanceLock](#46-multiinstancelock)
   - 4.7 [ObliviousProtocolTransport](#47-obliviousprotocoltransport)
5. [Crypto and Canonicalization Core](#5-crypto-and-canonicalization-core)
6. [Verifier Integration](#6-verifier-integration)
7. [Sub-Card Requests (Requester-Side)](#7-sub-card-requests-requester-side)
   - 7.1 [Requester-Side Request](#71-requester-side-request-implemented)
   - 7.2 [Signing Arbitrary Data with a Sub-Card](#72-signing-arbitrary-data-with-a-sub-card-implemented)
   - 7.3 [Press Submission (Registration)](#73-press-submission-registration-implemented)
8. [Card Offers (Offerer-Side)](#8-card-offers-offerer-side)
   - 8.1 [Offer Construction](#81-offer-construction)
   - 8.2 [Offerer-Side Press Finalization](#82-offerer-side-press-finalization)
9. [Messaging and UUID/Relay Management](#9-messaging-and-uuidrelay-management)
    - 9.1 [Message Envelope Construction and Per-Subcard Fan-out](#91-message-envelope-construction-and-per-subcard-fan-out-implemented)
    - 9.2 [Inbound Message Verification and Decryption](#92-inbound-message-verification-and-decryption-implemented)
    - 9.3 [UUID Registration, Session Separation, and Staggering](#93-uuid-registration-session-separation-and-staggering-implemented)
    - 9.4 [Replenishment Scheduling](#94-replenishment-scheduling-implemented)
    - 9.5 [Realtime Delivery](#95-realtime-delivery-implemented)
    - 9.6 [UUID Pool Deregistration](#96-uuid-pool-deregistration-implemented)
    - 9.7 [Room Discovery (Card-Gated Matrix Rooms)](#97-room-discovery-card-gated-matrix-rooms-not-implemented)
9a. [Login (Site-Side)](#9a-login-site-side-not-implemented)
10. [Cross-Platform Hardening and Documentation (Mostly Complete)](#10-cross-platform-hardening-and-documentation-mostly-complete)
11. [Security Invariants](#11-security-invariants)
12. [Result and Error Conventions](#12-result-and-error-conventions)
13. [Implementation Status](#13-implementation-status)
14. [Dependencies](#14-dependencies)
15. [Resolved Design Decisions](#15-resolved-design-decisions)
16. [Related Specs](#16-related-specs)

---

## 1. Overview

`@membership-card-protocol/app-sdk` is the library a third-party application, server-side integrator (press, wallet-service, relay), or web frontend links against to perform on-device functions the protocol specs assign to roles that do not custody private keys. It is the app-side counterpart to `@membership-card-protocol/wallet-sdk` (which imports this package and adds custody/backup/recovery capabilities on top of it).

This SDK handles:

1. **Card offer construction** — targeted and open offers, from the issuer side only (constructing an offer to send, and the offerer-side press finalization once a recipient countersigns). Reviewing a received offer prior to acceptance (the pre-display verification gate) and countersigning it (which produces a new keypair, signed with the wallet's primary card key) are both entirely wallet-side — see `wallet_sdk.md` §7.
2. **Sub-card requests** — acting as a requesting app (constructing a request to send to a wallet for authorization), and the provider-interface definitions for wallet-side validation/authorization (see `wallet_sdk.md` for the granter-side implementation).
3. **Messaging and private relay** — constructing and verifying envelopes, fanout to subcards, and the complete UUID/relay lifecycle *without* touching any wallet's private key.
4. **Verification delegation** — all chain-walking, revocation checking, and policy-compliance evaluation goes through `@membership-card-protocol/verifier`; this package never re-implements trust logic.

**What this SDK explicitly does NOT do:** hold any card holder's private key or primary card key on any device; run backup/recovery; perform wallet setup; countersign offers or sub-card requests (those operations require the wallet's primary card key); or implement wallet-service/press/relay endpoint logic. Every function in this package can be called without ever touching a private key, and every piece of cryptographic material this SDK generates or stores on behalf of a caller is either non-secret (like public keys) or device-bound (like device sub-card keys; `subcards.md §Non-Exportability`).

**Dependency relationship:** `@membership-card-protocol/wallet-sdk` imports and depends on this package. App-side integrators should depend only on `app-sdk`. Server-side integrators that do not run Wallet SDK code (e.g., a relay, a press, a wallet-service that outsources holder-side operations) also depend only on `app-sdk`.

---

## 2. Design Principles

**One SDK, two runtimes, no forked protocol logic.** Protocol logic (canonicalization, signing order, key derivation, envelope construction) contains no platform branches. The only things that legitimately differ between web and React Native are I/O primitives — secure key storage, platform passkey/WebAuthn APIs, realtime transport — isolated behind injected provider interfaces (§4), the same architectural pattern `@membership-card-protocol/verifier` already uses for `RpcProvider`/`IpfsProvider`.

**Never leave a private key recoverable-but-unpersisted, or persisted-but-inaccessible.** This package's own per-card keys for *offer construction* (requester-side sub-card generation) go through device-bound secure storage (`subcards.md §Non-Exportability`). No SDK function returns raw private-key material, and key material never cross a function's return boundary except as key identifiers for device-bound keys (§11). Per-card keys generated for offer *acceptance* (including the "persist before sign" keyring-write invariant) are entirely a Wallet SDK concern — see `wallet_sdk.md` §7.

**No independently re-derived trust logic.** Chain walking, revocation checking, and policy-compliance evaluation always go through a shared `CardVerifier` instance (§6); this package never re-implements or duplicates that logic.

**Injected providers for every platform seam.** Six provider interfaces (§4.1–4.6) plus the oblivious-relay transport (§4.7) are the *only* points where platform-specific or transport-specific behavior enters; every other module in this package is pure, platform-independent TypeScript.

---

## 3. Package Structure

*(Implemented — Phase 1, Step 1.1.)*

`app-sdk/` is its own pnpm workspace package, as part of the split from the unified `client-sdk/`:

```
@membership-card-protocol/app-sdk/        The core, platform-independent package.
                                           Includes the oblivious-relay transport (implemented once, shared across platforms).
```

Core package module layout (`src/`):

```
providers/    Provider interfaces (§4) — contracts only, no implementations.
transport/    ObliviousProtocolTransport's implementation (§4.7).
crypto/       ML-DSA-44, ML-KEM-768, HPKE, keccak256/HKDF-SHA3-256, RFC 8785 canonicalization (§5).
verification/ CardVerifier factory (§6).
offers/       Offer construction and offerer-side finalization (§8). Does NOT include offer review or countersigning — see wallet_sdk.md §7.1 and §7.2.
subcards/     General (non-wallet-self-signing) sub-card request flow (§7).
messaging/    Envelope construction, verification, fan-out, relay lifecycle (§9).
login/        Card login, site side: server cards, requests, response handling, one-time codes, metadata (§9a). Not implemented.
util/         base64url encode/decode.
testing/      Shared provider-contract test suite and cross-platform scenario harness.
```

**Platform-specific default implementations:** `@membership-card-protocol/sdk-providers-web` and `@membership-card-protocol/sdk-providers-rn` (renamed from `client-sdk-web`/`client-sdk-rn` as part of the split) provide platform-specific defaults for providers and realtime transport. Each depends on this package (for the provider interface types their classes implement), not the other way around — this package has no dependency on either platform package. A host app depends on this package *and*, separately, on whichever platform package matches its runtime, then wires a default provider instance in itself.

TypeScript, ESLint, Vitest are configured per package, matching `membership_card_verifier`'s conventions.

---

## 4. Provider Interfaces

*(Implemented — Phase 1, Step 1.2; default implementations shipped in shared platform packages.)*

Every interface is exported from `src/providers/`, with a shared provider-contract test suite (`src/testing/providerContracts.ts`) that both platforms' default implementations, and any host-app-supplied implementation, are expected to pass.

### 4.1 StorageProvider

```ts
interface StorageProvider {
  get(key: string): Promise<Uint8Array | undefined>;
  set(key: string, value: Uint8Array): Promise<void>;
  delete(key: string): Promise<void>;
}
```

Every module needing durable local state (per-subcard UUID pools, message history, etc.) goes through an instance of this interface. **Defaults:** IndexedDB on web; `@react-native-async-storage/async-storage` on RN (chosen over MMKV/SQLite for exact key-value fit and an officially maintained Jest mock).

### 4.2 SecureKeyProvider

```ts
interface SecureKeyProvider {
  generateKey(keyId: string): Promise<Uint8Array>;                    // returns public key only
  sign(keyId: string, message: Uint8Array): Promise<Uint8Array>;
  getPublicKey(keyId: string): Promise<Uint8Array | undefined>;
  delete(keyId: string): Promise<void>;
}
```

Device-bound ML-DSA-44 keys: stored only encrypted under a non-extractable platform key, unwrapped inside the provider to sign (`subcards.md §Non-Exportability`). No method returns private key material under any circumstance. Used for the requester-side sub-card key (§7.1) and as a provider interface for offer construction when a caller (e.g., a press, a relay) has its own key to sign with. **Defaults:** non-extractable WebCrypto `CryptoKey` in IndexedDB on web (disclosed software-only posture, OQ-SDK-1); on RN, a Keychain item protected by the Secure Enclave (iOS) / a StrongBox-backed `AndroidKeyStore` wrapping key (Android) via `react-native-keychain`.

**Server-side keystore decision (Resolved):** App SDK ships the `SecureKeyProvider`-shaped interface with no Node.js default implementation. Server-side integrators (press, wallet-service, relay) that need to sign outbound traffic supply their own `SecureKeyProvider` implementation, backed by a KMS, encrypted file storage, or other secret-management service as appropriate to their deployment model. This defers the choice of server-side keystore to integration time, per `plans/sdk-split-strategic-plan.md`'s resolved decision.

### 4.3 PasskeyProvider

```ts
interface PasskeyRegisterOptions {
  /** WebAuthn user handle (user.id), at most 64 bytes. Default: random. */
  userId?: Uint8Array;
  /** WebAuthn user.name / displayName shown in the platform passkey UI. */
  userName?: string;
  /** Create a discoverable credential (residentKey: "required"). Default: false. */
  discoverable?: boolean;
}

interface PasskeyProvider {
  register(challenge: Uint8Array, options?: PasskeyRegisterOptions): Promise<{
    credentialId: Uint8Array;
    attestationObject: Uint8Array;
    clientDataJSON: Uint8Array;
    prfOutput?: Uint8Array;
  }>;
  assert(challenge: Uint8Array, credentialId?: Uint8Array): Promise<{
    credentialId: Uint8Array;
    authenticatorData: Uint8Array;
    clientDataJSON: Uint8Array;
    signature: Uint8Array;
    /** WebAuthn user handle, present for discoverable credentials. */
    userHandle?: Uint8Array;
    prfOutput?: Uint8Array;
  }>;
}
```

Abstracts WebAuthn registration/assertion. `prfOutput` (the WebAuthn PRF extension's evaluated output) is required in practice by wallet-side recovery flows (see `wallet_sdk.md` §7.1) — this package exports the interface for consistency with the other provider interfaces, but does not require or consume `PasskeyProvider` directly. **Defaults:** `navigator.credentials` on web; `react-native-passkey` on RN.

**Known gap, closed in code on both platforms.** The default web `WebAuthnPasskeyProvider` (`sdk-providers-web`) requests the WebAuthn PRF extension and returns `prfOutput` (commit 90f2bc06). The default React Native provider (`sdk-providers-rn`) does the same with the same salt, via `react-native-passkey` 3.7+ (Android, iOS 18+), as of step 1.6. Where a platform has no PRF, no `prfOutput` is returned and setup and recovery can't complete there; there is no non-PRF fallback. On-device proof is still open (`plans/wallet-site/protocol-fixes.md` G9).

**Account locator (2026-12-06, D19).** Wallet SDK registers the synced recovery passkey with `userId` set to the account locator and `discoverable: true` (`wallet_backup_and_recovery.md §Account Locator`), and reads `userHandle` from a credential-less `assert()` to start passkey recovery on a fresh device. Both platform providers must pass `userId`/`userName`/`discoverable` through to `navigator.credentials.create` / `react-native-passkey`, and return `userHandle`.

### 4.4 YubiKeyProvider

```ts
interface YubiKeyProvider {
  deriveWrappingKey(pin: string): Promise<Uint8Array>;
}
```

Added for optional YubiKey backup paths (see `wallet_sdk.md` §7.5). The provider *interface* is defined here for consistency with the other provider interfaces and to avoid duplicating interface definitions across packages. Only `@membership-card-protocol/wallet-sdk` actually uses this provider; app-side integrators do not. No concrete hardware-backed implementation exists yet on either platform — a real `YubiKeyProvider` (host-app-supplied or a future companion package) is expected to be injected by a wallet integrator that wants to offer this path.

### 4.5 RealtimeTransportProvider

Abstracts platform SSE/WebSocket for receiving real-time messages. Interface and both platform defaults exist; see `wallet_sdk.md` for details on consumption, which is platform-agnostic across both SDKs.

### 4.6 MultiInstanceLock

Acquire/release a named lock. **Defaults:** `BroadcastChannel`-based on web (multi-tab coordination, OQ-SDK-8); an in-process mutex keyed by name on RN (no second tab, but one JS runtime can still run a background handler and a foreground flow against the same storage at once; it does not coordinate across processes such as an app extension).

### 4.7 ObliviousProtocolTransport

```ts
type ObliviousDestination = { kind: 'wallet_service' } | { kind: 'press'; baseUrl: string };

interface RequestOptions {
  method: 'GET' | 'POST' | 'PUT' | 'DELETE';
  path: string;
  body?: Uint8Array;
  headers?: Record<string, string>;
  bypass?: boolean;   // direct HTTPS, for testing and explicit host-app opt-out
}

interface ObliviousResponse { status: number; headers: Record<string, string>; body: Uint8Array; }

interface ObliviousProtocolTransport {
  request(destination: ObliviousDestination, options: RequestOptions): Promise<ObliviousResponse>;
}
```

The oblivious-relay-backed HTTP client used for **every** press-facing sensitive/state-changing call (offer construction submission, sub-card registration) and private relay/messaging operations. Implemented once, in the core package (pure HTTP + HPKE, RFC 9180 — no platform-specific implementation needed): HPKE-encapsulates the request to the destination's published OHTTP key configuration, POSTs the opaque blob to the relay's oblivious-forwarding endpoint (`relay/`), and decapsulates the response.

The oblivious path is the default for every sensitive call — there is no separate "enable privacy mode" step. `bypass: true` exists for testing and for the press's public read endpoints, which never go through this transport at all.

The default implementation, `HpkeObliviousProtocolTransport({ relayBaseUrl, walletServiceBaseUrl, fetch?, keyConfigTtlMs?, pinnedKeyConfigs? })`, uses the global `fetch` and no `Buffer`, so it runs unchanged in a browser, and POSTs `Content-Type: application/x-card-protocol-ohttp+hpke` to the relay. It fetches each destination's key config from the destination itself, never through the relay. `pinnedKeyConfigs` maps a destination base URL to `{ kemId, kdfId, aeadId, publicKey, targetId, mode? }`: with `mode: 'use'` (default) the pin is used and key-config is never fetched; with `mode: 'verify'` the fetched config must equal the pin or the request fails with `PinnedKeyConfigMismatchError`. Without a pin nothing changes (2026-12-15).

**Oblivious fetch** (2026-12-15, approved by David; plans/wallet-site/spec-change-oblivious-fetch.md):

```ts
function obliviousFetch(transport: ObliviousProtocolTransport, url: string,
  options?: { bypass?: boolean; fetch?: typeof fetch }): Promise<{ status: number; contentType: string; body: Uint8Array }>;
function obliviousFetchJson<T>(result): T;
```

Sends `{ method: 'GET', path: '/fetch', body: { url } }` to the wallet service through `request` (`wallet.md §7.9`), so it works with any transport; `HpkeObliviousProtocolTransport` also has it as `obliviousFetch(url)`. A gateway refusal throws `ObliviousFetchError` with the `FETCH_*` `code` (and `upstreamStatus`). `bypass: true` fetches the URL directly with no credentials: tests only. Used for login-site fetches (`wallet_sdk.md §7a.2`, `§7a.8`).

The guarantee needs the wallet service's key config pinned in `use` mode (`oblivious_transport.md §Oblivious Fetch`). A transport may implement the optional `keyConfigPinned(destination): boolean` (`HpkeObliviousProtocolTransport` does: true only for a `use` pin); when it returns false for the wallet service, `obliviousFetch` logs a one-time `console.warn` per transport and goes on (security review fixes, 2026-12-15).

Server-side counterparts (also implemented, in their own codebases, not part of this package): `relay/server/api/ohttp/[target_id].post.ts` (stateless pass-through forwarding), `press/server/api/ohttp/{key-config,gateway}.*.ts`.

---

## 5. Crypto and Canonicalization Core

*(Implemented — Phase 1, Step 1.3.)*

Thin wrappers, no independent implementation of any primitive:

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (address `keccak256(pubkey)`, content key from the public key, chain registry). Authoritative: `private_card_format.md` (card id from the DID identifier; the public key only verifies).

| Function | Backing library | Used for |
|---|---|---|
| `canonicalize(obj)` | Vendored ~30-line RFC 8785 implementation, tested byte-identical against the verifier package's own copy | Every signed payload in this package |
| `keccak256(bytes)` | `@noble/hashes` | Address derivation (`address = keccak256(pubkey)`), binding checks |
| `hkdfSha3256(ikm, info, length?)` | `@noble/hashes` | General-purpose HKDF-SHA3-256 (message content-key derivation) |
| `mlDsa44GenerateKeypair` / `mlDsa44Sign` / `mlDsa44Verify` / `mlDsa44GetPublicKey` | `@noble/post-quantum` | Every ML-DSA-44 signing operation in this package |
| `mlKem768GenerateKeypair` / `mlKem768Encapsulate` / `mlKem768Decapsulate` | `@noble/post-quantum` | ML-KEM-768 (consumed by §9 for message encryption) |
| `hpkeGenerateKeyConfig` / `hpkeSeal` / `hpkeOpen` | `hpke-js` (RFC 9180) | `ObliviousProtocolTransport` (§4.7) |

Canonicalization output is tested against `specs/serialization-conformance.json` — the same conformance corpus the verifier package tests against.

---

## 6. Verifier Integration

> **Format change 2026-12-31:** This document describes the code as built before the private card format. The call sites change in Phase 6.2 behind new `RegistryReader`, `BlobReader`, `ContentKeySource` and `PressClient` interfaces that return structured results and codes (no UX decisions in SDKs). Card ids are hashes of the DID identifier (`private_card_format.md §4.0`); the public key only verifies, and each card's content key and DID are stored in the keyring.

*(Implemented — Phase 1, Step 1.4.)*

```ts
function createCardVerifier(options: CreateCardVerifierOptions): CardVerifier;
```

`CreateCardVerifierOptions` is `VerifierConfig` (from `@membership-card-protocol/verifier`) with `ipfs` optional, defaulting to `FilebaseIpfsProvider` from `@membership-card-protocol/verifier-ipfs-provider`. `rpc` is always required and host-app-supplied. One `CardVerifier` instance is constructed per distinct trust-root configuration and reused across calls. This factory is exported for use by any caller in either SDK that needs a `CardVerifier` — offer review (`wallet_sdk.md` §7.1), sub-card app-certification checks (`wallet_sdk.md` §6.1), and inbound message signature verification (§9.2) are each built on the same instance, constructed once per trust-root configuration and passed in rather than re-derived. This package never independently walks a chain, checks revocation, or evaluates policy compliance — those calls always go through `verifier.verifyCard()` / `verifier.verifyEnvelope()`, with the result surfaced unmodified.

---

## 7. Sub-Card Requests (Requester-Side)

> **Changed 2026-12-31:** the app supplies a fresh sub-card key and `app_signature`; the wallet adds the sub-card key proof and the primary countersignature; the press certifies a hash-only entry (design §1.4, §1.5). The app card must chain to a root through the committee-signed app list.

*(Implemented — Phase 4. Module: `subcards/requester/` for §7.1; planned for §7.2.)*

### 7.1 Requester-Side Request (Implemented)

`subcards/requestSubCard.ts`: `requestSubCard(options): Promise<RequestSubCardResult>` — the general, third-party-app side of `subcards.md §Sub-Card Request Flow Step 1`. Generates a fresh, non-exportable ML-DSA-44 keypair via `SecureKeyProvider`, assembles the `SubCardDocument`, signs with the app's own card key → `app_signature`. Returns an `AppSignedSubCardDocument` (`holder_signature` deliberately absent — added later by the wallet via wallet-sdk's authorization flow) for the host app to transmit via whatever delivery channel it implements.

### 7.2 Signing Arbitrary Data with a Sub-Card (Implemented)

*(App-side primitive for proving sub-card ownership. Implemented in Phase 2.*)

```ts
function signWithSubCard(options: SignWithSubCardOptions): Promise<Uint8Array>;
```

A thin wrapper over `SecureKeyProvider.sign` — given a `keyId` (obtained from §7.1's request result or from a wallet's own sub-card registry), signs an arbitrary message and returns the ML-DSA-44 signature. Used by apps and wallet-side integrators that need to prove sub-card ownership without going through a full protocol flow (e.g., a relay proving it owns its own sub-card when talking to a wallet-service, or an app signing a challenge during app-to-wallet communication). Structurally identical to `SecureKeyProvider.sign` but operates at the App SDK surface level, inheriting the same "structured guarantees against key export" contract as any other this-SDK-visible function using secure keys.

### 7.3 Press Submission (Registration) (Implemented)

`subcards/pressSubmission.ts`:

```ts
function submitSubCardRegistration(document: SignedSubCardDocument, options: SubmitSubCardRegistrationOptions): Promise<SubCardRegistrationResult>;
function createPressSubCardRegistrar(options: SubmitSubCardRegistrationOptions): RegisterSubCardFn;
```

`POST /sub-card/register` (`press.md §5.4 processSubCardRegistration`), via `ObliviousProtocolTransport`. This is the registration half only — per `plans/sdk-split-implementation-plan.md` Step 2.2's salvage list, `subcards/pressSubmission.ts`'s registration functions are an App SDK capability, distinct from `subcards/revocation.ts`'s 8xx/9xx revocation, which is wallet-owned (`wallet_sdk.md` §6.4).

`createPressSubCardRegistrar` adapts the richer `SubCardRegistrationResult` to the exact `RegisterSubCardFn` shape that Wallet SDK's `countersignSubCardRequest` (`wallet_sdk.md` §6.3) and `registerDeviceSubCard` (`wallet_sdk.md` §5.4) each expect as an injected callback — both wallet-side functions call into this App SDK primitive rather than talking to the press directly, swallowing a failed submission into `{ registered: false }` rather than throwing, since both callers treat that as a normal outcome to report.

---

## 8. Card Offers (Offerer-Side)

> **Changed 2026-12-31:** an offer is a signed core plus details inside an encrypted package opened by a link key (design §2.5); `ancestry_pubkeys` becomes an ancestor key bundle.

*(Implemented — Phase 3. Module: `offers/`.)*

### 8.1 Offer Construction

`offers/targetedOffer.ts`: `assembleAndSignTargetedOffer(options): Promise<SignedTargetedOffer>` — the offer-phase `CardDocument` (`card_offering_and_acceptance.md §Phase 3`): protocol-required fields (`policy_id`, `issuer_card`, `press_card`, `issued_at`, `ancestry_pubkeys`, `past_keys` if applicable) merged with caller-supplied policy-defined field values, signed with `issuer_signature`. `recipient_pubkey`/`holder_signature`/`press_signature`/`protocol_version` are absent, matching the offer phase. Requires the issuer's own card key via `SecureKeyProvider`.

`offers/openOffer.ts`: `assembleAndSignOpenOffer(options): Promise<AssembleOpenOfferResult>` — `OpenCardOffer` (`open_offer_creation.md §Phase 1–2`), plus `offerId = keccak256(canonicalize(complete signed document))` and the short-form claim link (`mcard://claim?o=<base64url of canonical offer bytes>`). Enforces `expires_at` must be future if set, and requires `acknowledgeUnconstrained: true` when both `max_acceptances`/`expires_at` are unconstrained.

Both functions accept a `SecureKeyProvider` + `keyId` for "the offerer's own card key," rather than assuming a specific card — matching the pattern that routine signing never touches a primary card key.

**Wallet SDK responsibility:** Reviewing a received offer (the pre-display verification gate: keccak256 binding check, `issuer_signature` verification, chain/revocation status via `CardVerifier.verifyCard()`, and authoritative on-chain press authorization) and countersigning it (creating the new keypair, persisting it via the "persist before sign" invariant, and signing back to the press) are both fully wallet-owned — see `wallet_sdk.md` §7 (`offers/offerVerification.ts` and `offers/countersign.ts`, both Wallet SDK modules, not App SDK ones).

### 8.2 Offerer-Side Press Finalization

`offers/targetedOfferAcceptance.ts`, implementing the offerer-side half of `card_offering_and_acceptance.md §Phase 5–6`:

```ts
function forwardCountersignedTargetedOffer(options): Promise<ForwardTargetedOfferResult>;
```

The offerer reconstructs the signed payload from the offer *the offerer itself issued* plus only `recipient_pubkey`/`holder_signature` from whatever the recipient sent back — every other field is read from the offerer's own trusted copy, so a tampered echoed-back field can never reach the press even via an untrusted intermediary. Submits the completed `CardDocument` to `POST /issue/finalize` via `ObliviousProtocolTransport`.

**Wallet SDK responsibility:** The *recipient-side* `acceptTargetedOffer` function, which reviews the offer and produces the `recipient_pubkey`/`holder_signature` half (including generating and persisting the new per-card keypair via `offers/countersign.ts`'s "persist before sign" helper), is entirely wallet-owned — see `wallet_sdk.md` §7.

---

## 9. Messaging and UUID/Relay Management

*(Implemented — Phase 5. Module: `messaging/`.)*

### 9.1 Message Envelope Construction and Per-Subcard Fan-out (Implemented)

> **Changed 2026-12-31:** fan-out comes from the recipient's signed delivery manifest, addressed by `route_id` (design §1.12).

`messaging/envelope.ts`:

```ts
function buildMessagePayload<T extends MessageType>(options: BuildMessagePayloadOptions<T>): MessagePayload<T>;
function signMessageEnvelope<T extends MessageType>(payload: MessagePayload<T>, signers: EnvelopeSigner[]): Promise<CardMessageEnvelope<T>>;
function messageId(payload: MessagePayload): string;
```

`MessageType` is a literal union of exactly this SDK's in-scope taxonomy (`messaging_protocol.md`): `text`, `reply`, `edit`, `reaction`, `read_receipt`, `card_offer`/`card_offer_accepted`/`card_offer_declined`, `card_update_notification`, `auth_request`/`auth_response`/`auth_confirmation` (`auth_confirmation` added 2026-11-08 for card login, §9a). Every other taxonomy entry is out of scope — the literal union makes constructing an out-of-scope-typed envelope a compile error.

`buildMessagePayload` enforces structural constraints at construction time: `edit_of`/`retracts`/`forwards` are mutually exclusive, `edit` requires `edit_of`, `type: edit` with `retracts` set is rejected, and `reply` requires `in_reply_to`. Optional fields are omitted entirely when absent (never `null`).

`messageId(payload) = keccak256(canonicalize(payload))` — no separate `id` field, matching the spec; used for dedup and edit-chain root derivation.

`messaging/fanout.ts`: `fanOutMessageToSubCards(recipientCardHash, envelope, subCards): RoutingEnvelope[]` — implements `message_routing.md §Sender-Side Fan-out`: encrypts the same `CardMessageEnvelope` independently to each sub-card's ML-KEM-768 public key, producing one distinct `RoutingEnvelope` per sub-card — never one ciphertext copied N times. See `wallet_sdk.md` for the helper that resolves a holder's active sub-cards from the on-chain `active_subcards` directory.

### 9.2 Inbound Message Verification and Decryption (Implemented)

`messaging/inbound.ts`:

```ts
function handleInboundRoutingEnvelope(options: HandleInboundRoutingEnvelopeOptions): Promise<InboundResult>;
```

Decrypts a `RoutingEnvelope` via `decryptRoutingEnvelope`, then verifies the recovered `CardMessageEnvelope`'s signature(s) via the shared `CardVerifier`'s `verifyEnvelope()` — never a hand-rolled signature check. Returns a discriminated union: `{ accepted: true, envelope, messageId, verification, trusted, signers, duplicate }` or `{ accepted: false, code, reason }`.

**`accepted` gates on every signer's signature; `trusted` reports the rest (revised 2026-12-11, D33; previously "at least one signer", clarified 2026-07-16).** `accepted: true` means every signature in the envelope verified. A single invalid signature rejects the whole envelope (`signature_invalid`, or `no_valid_signature` when none verify), so one good co-signer can never carry a forged one. An envelope with no signatures is rejected. `verifyEnvelope()` is always run in full, and its complete result is returned unmodified as `verification`. An accepted result also carries `trusted` and `signers`: `signers` lists, per signer in `signatures` order, its trust problems (`chain_untrusted` when the chain does not reach a trusted root, `scope_violation`, `app_card_untrusted`, `revoked`, `revocation_unknown`, `not_currently_valid`, `policy_noncompliant`), and `trusted` is `true` only when no signer has any. A message where `accepted: false` must never be displayed. A message where `accepted: true` and `trusted: false` may be displayed, but only marked with its problems, never as if fully trusted. `signerTrust(verification)` is exported for callers that run `verifyEnvelope` themselves.

Deduplication by `messageId(payload)` against a `StorageProvider`-backed history: a retransmitted duplicate is detected and reported via `duplicate: true` on the *second* delivery, with exactly one write ever made for that ID.

Message-type-specific handling helpers — `editTarget`, `reactionTarget`, `retractionTarget`, `resolveEditRoot` — derive the piece of state each type's linking rule needs without owning any durable message-history store themselves.

### 9.3 UUID Registration, Session Separation, and Staggering (Implemented)

`messaging/uuidRegistration.ts`:

```ts
function registerCardUuids(options: RegisterCardUuidsOptions): Promise<RegisterCardUuidsResult>;
function registerMultipleCardsUuids(options: RegisterMultipleCardsUuidsOptions): Promise<CardUuidRegistrationOutcome[]>;
```

`registerCardUuids` implements `notification_relay.md §Process 1` step 6: `POST /cards/{card_hash}/subcards/{subcard_hash}/uuids` with a signed envelope proving control of the subcard, via `ObliviousProtocolTransport`. Its option shape names exactly one `cardHash`/`subCardHash`/`uuids` triple — there is no parameter through which a second card could be named in the same call, per `§Registration Privacy`'s explicit requirement that batching multiple cards' registrations into one session or message is not permitted.

`registerMultipleCardsUuids` — the only entry point handling more than one card, as a device-local orchestration loop only — accepts an `ObliviousProtocolTransportFactory` rather than a shared transport instance, and calls it once per card, so each card's registration runs against a freshly constructed transport with its own session.

**Staggering:** inserts a randomized delay between successive cards' sessions, confirmed by a test.

### 9.4 Replenishment Scheduling (Implemented)

`messaging/replenishment.ts`:

```ts
class ReplenishmentScheduler {
  reportPoolStatus(status: PoolStatus): void;
  isScheduled(subCardHash: string): boolean;
  cancel(subCardHash: string): void;
  cancelAll(): void;
}
```

Implements `notification_relay.md §Replenishment`: proactive UUID pool replenishment when a subcard's pool drops to a threshold, on a randomized schedule, never immediately after message receipt. The anti-correlation requirement is structural: `reportPoolStatus` (called on every event that changes a pool's size) never invokes `onReplenish` synchronously or on the same tick — crossing the threshold only ever schedules a callback at a randomized future delay.

### 9.5 Realtime Delivery (Implemented)

`messaging/delivery.ts`:

```ts
function openDeviceSse(options: SseConnectionOptions): SseConnectionHandle;
function openCardWebSocket(options: WebSocketSessionOptions): WebSocketSessionHandle;
function fetchPending(options: FetchPendingOptions): Promise<DeliveredBlob[]>;
function ack(options: AckOptions): Promise<void>;
```

Covers all three delivery paths over the injected `RealtimeTransportProvider`: `openDeviceSse`, `openCardWebSocket`, and `fetchPending`. Central invariant: `ack` is the *only* function in this module that can trigger the relay's staggered wallet-clearance, and none of the three delivery functions ever calls it — each simply forwards a `DeliveredBlob` to the caller's `onDelivered` callback and returns. This is the device-side mirror of `message_routing.md`'s "wallet services must not clear messages based solely on relay delivery."

### 9.6 UUID Pool Deregistration (Implemented)

`messaging/uuidDeregistration.ts`:

```ts
function deregisterCardUuids(options: DeregisterCardUuidsOptions): Promise<DeregisterCardUuidsResult>;
```

`DELETE /cards/{card_hash}/subcards/{subcard_hash}`, structurally identical to `uuidRegistration.ts`'s `registerCardUuids` minus the `uuids` field. Succeeds or fails as a discriminated `{ deregistered: boolean }` result rather than throwing, since an invalid signature, an already-deregistered subcard, or a subcard never registered (each surfaced by the wallet service as 400/401/403/404) are all expected outcomes to report.

**Explicitly not on-chain sub-card revocation.** This function has no relationship to sub-card revocation (8xx/9xx codes, per `wallet_sdk.md` §6.4) — no shared code, no shared on-chain state. Wallet-service-local deregistration only empties this wallet service's UUID pool for the subcard.

### 9.7 Room Discovery (Card-Gated Matrix Rooms) (Not implemented)

```ts
interface DiscoverRoomsOptions {
  cardHash: string;
  verifier: CardVerifier;          // §6 — shared chain-walk/revocation/predicate-evaluation instance
  rpc: RpcProvider;                // for the local chain-walk
  ipfs: IpfsProvider;               // for the room index's predicate-document fetches
  roomIndexUrl: string;             // GET <wallet-service-public-host>/matrix/room-index
  fallback?: {                      // server-hosted path, used only when the local path can't run
    transport: ObliviousProtocolTransport; // §4.7 — this call is sensitive/card-identifying
    walletServiceBaseUrl: string;
  };
}

function discoverRooms(options: DiscoverRoomsOptions): Promise<string[]>; // room_ids
```

Implements `room_discovery.md §2`'s client-side discovery algorithm as the primary, default path: fetch the room index (§1 there, `GET /matrix/room-index`), chain-walk `cardHash` via the shared `CardVerifier` (§6 — the same walk `card_validation.md` Stages 3–4 define, not a separate implementation), then for each `{room_id, policy_id}` entry fetch the predicate document from IPFS and evaluate it using the same evaluator semantics as Synapse's `predicates.py` (`issued_under_template`, `card_field_matches`, `any_of` — `room_discovery.md §2` step 3b). No query in this path ever leaves the device bound to `cardHash`.

Falls back to the wallet-service's server-hosted path (`POST /matrix/discover-rooms`, `wallet.md §7.10`) only when `options.fallback` is supplied and a local RPC/IPFS read genuinely isn't available — per `room_discovery.md §3`'s "not the default" constraint, this function always attempts the local path first. The fallback builds and signs a minimal self-attestation `SignedMessageEnvelope` locally (never a bare `card_hash` — `room_discovery.md`'s 2026-07-12 correction) and submits it via `ObliviousProtocolTransport` (§4.7), since — unlike the anonymous local path — this call tells `wallet-service` which `card_hash` is asking, a real metadata exposure `room_discovery.md §3` calls out explicitly.

**Does not join a room.** Mirrors `room_discovery.md §2`'s own scope note: this returns the set of `room_id`s the card's chain currently satisfies; actually joining still goes through the Matrix join-attestation flow (`matrix_join_attestation_and_revocation.md §1-2`), which this SDK does not yet implement either.

---

## 9a. Login (Site-Side) (Not implemented)

*(Added 2026-11-08. Module: `login/`. Process: `process_specs/card_login.md`; objects: `protocol-objects.md §8, §9, §18`.)*

The site-side half of card login. A site's server links this module to create a server card, issue signed login requests, verify responses, and bind them to browser sessions. Every gated function returns the §12 discriminated union; error codes are those in `card_login.md §Error Codes`.

**Key custody.** The server card key is generated and used only through an injected `SecureKeyProvider` (§4.2), consistent with §1: this module never sees raw key material. Production sites supply a KMS/HSM-backed provider; `testing/` ships a file-backed provider for development only. A Node provider package is a Phase 3 decision (`plans/card-login-code-plan.md`).

**Pending-login storage.** Sites inject a `LoginStore`; the module holds no state of its own. `consume*` operations must be atomic so that `state` and codes are single-use across server instances.

```ts
interface LoginStore {
  putPending(record: PendingLogin): Promise<void>;                      // keyed by state
  getPending(state: string): Promise<PendingLogin | null>;
  transition(state: string, from: PendingLoginStatus, to: PendingLoginStatus,
             patch?: Partial<PendingLogin>): Promise<boolean>;          // atomic compare-and-set
  getByRequestId(requestId: string): Promise<PendingLogin | null>;
}
type PendingLoginStatus = "issued" | "responded" | "complete" | "failed";
interface PendingLogin {
  state: string; requestId: string; request: AuthenticationRequest; requestHash: string;
  status: PendingLoginStatus; createdAt: string;
  presentedCard?: string; code?: string; codeExpiresAt?: string; codeAttempts?: number;
}
```

### 9a.1 Server card setup

```ts
function createServerCardRequest(options: {
  loginServiceCard: string; loginServiceCardPubkey: string;
  keyProvider: SecureKeyProvider; validUntil?: string;
}): Promise<{ unsignedDocument: UnsignedSubCardDocument; keyId: string }>;
```

Generates the server key and builds the `SubCardDocument` with `holder_primary_card = app_card = loginServiceCard`, `attestation_level: "S1"`, and `capabilities: ["auth_request", "auth_confirmation", "error"]` (`subcards.md §Server Cards`). The site operator's wallet signs it (`wallet_sdk.md §7a.6`); registration then uses §7.3 unchanged.

### 9a.2 Starting a login

```ts
function createLoginRequest(options: {
  serverCard: { pointer: string; pubkey: string; keyId: string };
  keyProvider: SecureKeyProvider;
  store: LoginStore;
  policies: { id: string; include_children: boolean }[];
  predicate?: CardPredicate;
  responseMode: "form_post" | "mcard_message";
  responseUri: string;
  purpose: string;
  statement?: string;              // default: "Log in to <origin of responseUri>"
  context?: Record<string, string>;
  walletNonce?: string;            // from parseWalletStart, wallet-initiated logins only
  ttlSeconds?: number;             // default 300, max 600
}): Promise<{ request: AuthenticationRequest; requestId: string; state: string; requestHash: string }>;

function serveLoginRequest(store: LoginStore, requestId: string, now?: string):
  Promise<{ status: 200; body: AuthenticationRequest } | { status: 410 }>;

function stateCookie(state: string, expiresAt: string, path: string, name?: string): string; // Set-Cookie value
function routerLoginUrl(options: { routerOrigin: string; requestUri: string;
  walletHint?: string; fallbackUri?: string }): string;   // fragment-only parameters
function crossDeviceLink(requestUri: string): string;      // mcard://auth?r=…
function parseWalletStart(url: string): { walletNonce?: string; walletHint?: string };
```

`createLoginRequest` generates `state` and `nonce`, signs with the server card, stores the pending login, and returns it; the site hosts it at a URL containing `requestId` (≥ 128 bits) and serves it with `serveLoginRequest`, which returns `410` once the login has left `issued` or expired.

### 9a.3 Receiving a response

```ts
function handleFormPost(options: {
  body: { state?: string; auth_response?: string; error?: string };
  cookieState: string | undefined;
  store: LoginStore; verifier: CardVerifier; expectedOrigin: string;
}): Promise<{ ok: true; presentedCard: string; verification: LoginVerificationResult }
          | { ok: false; code: string; reason: string }>;

function handleLoginMessage(options: {
  envelope: CardMessageEnvelope<"auth_response" | "error">;
  messageId: string; receivedAt: string;
  store: LoginStore; verifier: CardVerifier; expectedOrigin: string;
  sendConfirmation: (to: string, envelope: CardMessageEnvelope<"auth_confirmation">) => Promise<void>;
  serverCard: { pointer: string; keyId: string }; keyProvider: SecureKeyProvider;
  onLatency?: (sample: { sentAt: string; receivedAt: string; latencyMs: number }) => void;
}): Promise<{ ok: true; state: string } | { ok: false; code: string; reason: string }>;

function redeemLoginCode(options: {
  code: string; cookieState: string | undefined; store: LoginStore; now?: string;
}): Promise<{ ok: true; presentedCard: string } | { ok: false; code: string; reason: string }>;
```

- `handleFormPost` implements `card_login.md` steps 23–24 (`form_post`): look up `state`, require the cookie to match (`LOGIN_SESSION_MISMATCH`), call `verifier.verifyLoginResponse` (`card_verifier.md §6.3`), and on success transition `issued → complete`. A posted `error=access_denied` transitions to `failed`.
- `handleLoginMessage` implements steps 23–24 (`mcard_message`): verify, transition `issued → responded`, report latency through `onLatency`, create the one-time code (8 Crockford base32 characters, 5-minute expiry), and send `auth_confirmation` to the presented card through §9.1's fan-out (`messaging_protocol.md §23`). Inbound messages arrive through §9.2 as for any other type.
- `redeemLoginCode` implements step 26: requires a cookie whose pending login is `responded`, a matching unexpired code, and fewer than 5 failed attempts; on success `responded → complete`.

None of these functions set cookies or sessions themselves; the site does that with the returned `presentedCard`.

### 9a.4 Service metadata and button

```ts
function buildLoginServiceMetadata(options: {
  origin: string; name: string; startUrl: string;
  accepts: { id: string; include_children: boolean }[];
  responseModes: ("form_post" | "mcard_message")[];
  serverCard: { pointer: string; pubkey: string; keyId: string }; keyProvider: SecureKeyProvider;
}): Promise<LoginServiceMetadata>;   // serve at /.well-known/membership-login
```

`login/browser.ts` exports `mountLoginButton(element, { startPath })`, a dependency-free helper that renders the button and navigates to the site's own start endpoint; everything else happens server-side.

---

## 10. Cross-Platform Hardening and Documentation (Mostly Complete)

*(SDK-split implementation plan Step 3.1, substeps a–e. Scope narrowed from the original Phase 6 description — see `plans/sdk-split-implementation-plan.md`'s Phase 3 scope-correction note: validation against real *platform providers* is in scope; validation against real, deployed backend *infrastructure* is not — that belongs to the follow-on integration plan.)*

Covered: cross-platform scenario tests against real (non-stub) `SecureKeyProvider` implementations from `sdk-providers-web`/`sdk-providers-rn` — sub-card request + signing, offer construction (§7.1, §7.2, §8.1); integrator documentation, `app-sdk/README.md`. Not covered, and explicitly out of this split's scope: validating `ObliviousProtocolTransport` against real deployed OHTTP endpoints, which requires live relay/press/wallet-service infrastructure.

**No separate CP-2 review for this package.** This package holds no long-lived custody surface (App SDK never touches a primary card key, a keyring, or backup material — see §1, §2), so the CP-2-equivalent security review (persist-before-sign, `SecureKeyProvider` non-exportability, log-safety) was scoped to `wallet-sdk` (Step 3.2f, `plans/sdk-split/milestones/cp2-security-review.md`), which covers this package's own `SecureKeyProvider` usage as part of reviewing both platform packages' real provider implementations — those same providers are the ones App SDK's requester-side sub-card flow (§7.1) uses.

---

## 11. Security Invariants

Cross-cutting properties this package maintains:

- **No verification logic is re-derived outside `CardVerifier` calls** (§6) — chain walking, revocation checking, and policy-compliance evaluation are delegated entirely to the shared verifier instance.
- **`SecureKeyProvider` never returns private key material**, on any platform, for any key it manages (requester-side sub-card, offer-construction key).
- **No part of this SDK ever touches the primary card private key, backup material, or `decryption_key`** — these are purely Wallet SDK concerns. This includes offer *countersigning*: this package never generates, persists, or signs with a per-card acceptance keypair — that entire flow, including the "persist before sign" invariant, is implemented in `offers/countersign.ts`, which lives in Wallet SDK, not here. See `wallet_sdk.md` §7.1 and §10.
- **No key derivation input is ever also transmitted to a party the derivation must stay secret from** — see `wallet_sdk.md` §10 for the full analysis.

---

## 12. Result and Error Conventions

Functions that gate on a verification step return a discriminated union (`{ approved: true, ... } | { approved: false, code, reason }`) rather than throwing on an expected rejection condition. A thrown exception is reserved for conditions the caller could not have anticipated from the inputs alone (network/transport failure, malformed response) — even a `CardVerifier` internal error is caught and surfaced as a typed rejection where a hard-rejection code exists for "verification failed," so callers can pattern-match on outcome rather than wrapping every call in `try`/`catch`.

---

## 13. Implementation Status

| Phase | Step | Status |
|---|---|---|
| 1 | 1.1–1.7 (workspace, providers, crypto, verifier integration, oblivious-relay transport, platform defaults, CI) | **Implemented** |
| 3 | 3.1 Offer construction | **Implemented** |
| 3 | 3.6 Targeted offer acceptance + finalization (offerer-side) | **Implemented** |
| 4 | 4.1 Requester-side sub-card request | **Implemented** |
| 4 | 4.4 Press submission (registration half — `submitSubCardRegistration`/`createPressSubCardRegistrar`) | **Implemented** |
| 5 | 5.1 Message envelope construction and per-subcard fan-out | **Implemented** |
| 5 | 5.2 Inbound message verification and decryption | **Implemented** |
| 5 | 5.3 UUID registration with session separation and staggering | **Implemented** |
| 5 | 5.4 Replenishment scheduling | **Implemented** |
| 5 | 5.5 Realtime delivery (SSE, WebSocket, push catch-up) | **Implemented** |
| 5 | 5.6 UUID pool deregistration | **Implemented** |
| 9 | 9.7 Room discovery (`discoverRooms`, local-first with wallet-service fallback) | **Not started** — spec gap identified in `plans/spec-consistency/inconsistencies/phase-2-consolidated-fixes.md` fix #49; API surface defined in §9.7, no implementation yet |
| 6 | 6.1 Cross-platform scenario tests against real providers | **Implemented** — `sdk-providers-web`/`sdk-providers-rn` `test/scenarios/` (sub-card request+signing, offer construction) |
| 6 | 6.2 Real deployed OHTTP endpoint validation | **Not started** — out of this split's scope; belongs to the follow-on wallet-service/press/relay integration plan |
| 6 | 6.3 Integrator documentation | **Implemented** — `app-sdk/README.md` |
| 6 | CP-2 pre-production security review | **Not applicable to this package** — see §10; scoped to `wallet-sdk` instead, which covers this package's `SecureKeyProvider` usage as part of reviewing the real platform providers |
| 4 | 4.2 Signing arbitrary data with a sub-card | **Implemented** |
| — | §9a Login (site-side) | **Not started** — specified 2026-11-08; build order in `plans/card-login-implementation-plan.md` Phase 4 |

As of this writing: 162 tests pass in `app-sdk` alone, against the original unified `client-sdk`'s 243 total (spanning what's now split across four packages — see `plans/sdk-split/milestones/phase-2-summary.md` for the full cross-package reconciliation: combined total across all four packages is 326, above the original 243).

---

## 14. Dependencies

| Package | Used for |
|---|---|
| `@noble/post-quantum` | ML-DSA-44, ML-KEM-768 |
| `@noble/hashes` | keccak256, HKDF-SHA3-256 |
| `@noble/ciphers` | AES-256-GCM (message encryption) |
| `hpke-js` | HPKE (RFC 9180) for `ObliviousProtocolTransport` |
| `@membership-card-protocol/verifier` | `CardVerifier` — chain walking, revocation, signature verification |
| `@membership-card-protocol/verifier-ipfs-provider` | Default `IpfsProvider` (Filebase-backed) |
| `@react-native-async-storage/async-storage` (RN only, via platform package) | Default `StorageProvider` |
| `react-native-keychain` (RN only, via platform package) | Default `SecureKeyProvider` |
| `react-native-passkey` (RN only, via platform package) | Default `PasskeyProvider` |
| `react-native-sse` (RN only, via platform package) | Default `RealtimeTransportProvider`'s SSE half |

No bundled RPC client is included — `RpcProvider` is always host-app-supplied.

---

## 15. Resolved Design Decisions

Carried forward from `plans/sdk-split-strategic-plan.md`'s resolved decisions and `plans/client-sdk/strategic-plan.md`'s open questions; treated as fixed unless a later phase surfaces a reason to revisit.

| ID | Decision |
|---|---|
| OQ-SDK-1 | Web `SecureKeyProvider`: non-extractable WebCrypto `CryptoKey` in IndexedDB (software-only, disclosed gap vs. native). |
| OQ-SDK-4 | Network-level privacy for press and relay traffic: oblivious-relay (HPKE + relay forwarding) in alpha; native Tor on iOS, Android and desktop in beta (W117, `press_registry.md §1.4`). See §4.7. |
| OQ-SDK-5 | Local persistence: App SDK imports `StorageProvider`; platform packages supply IndexedDB (web), AsyncStorage (RN) defaults. |
| OQ-SDK-6 | Verifier dependency: `@membership-card-protocol/verifier` consumed as a normal pinned npm dependency. |
| OQ-SDK-7 | Wallet-service federation: single preferred base URL per SDK configuration; no federation peer-list/retry logic in this package. |
| OQ-SDK-8 | Multi-tab coordination: `BroadcastChannel`-based on web (via shared platform package); an in-process mutex on RN (12-12). |
| OQ-SDK-9 | Sub-card request transport/UI: this package exposes only a validation entry point and requester-side request construction (§7.1); no owned deep-link transport, no shipped consent UI. |
| OQ-SDK-10 | Requester-side sub-card flow: in scope (§7.1). Requester and granter are both expected to run this SDK (on the granter side as part of Wallet SDK). |
| OQ-SDK-11 | Annotation-board integration: out of scope for now. `fetchAnnotations: false` throughout. |
| Split-SDK-2 | Server-side keystore: interface only. App SDK ships the `SecureKeyProvider`-shaped interface with no Node default implementation. |
| Split-SDK-3 | Device sub-card collapse: Wallet SDK's device sub-card registration is a thin wrapper calling App SDK's ordinary `requestSubCard` + self-authorizing consent/countersign internally. See `wallet_sdk.md` §7. |
| Split-SDK-4 | YubiKeyProvider placement: interface stays in App SDK for consistency with other providers; only Wallet SDK actually uses it (backup path). |

---

## 16. Related Specs

- `specs/process_specs/card_offering_and_acceptance.md`, `open_offer_creation.md` — §8
- `specs/subcards.md`, `specs/process_specs/subcard_creation_policy.md` — §7
- `specs/messaging_protocol.md`, `specs/process_specs/message_routing.md`, `specs/process_specs/notification_relay.md` — §9
- `specs/process_specs/room_discovery.md` — §9.7; defines the client-side discovery algorithm and the `POST /matrix/discover-rooms` fallback this section's `discoverRooms` implements
- `specs/object_specs/matrix_room.md`, `specs/process_specs/matrix_join_attestation_and_revocation.md` — §9.7's room-index/predicate-document and join-flow context
- `specs/object_specs/card_verifier.md` — §6
- `specs/object_specs/press.md` — the press-side counterpart to §8's press-facing calls
- `specs/object_specs/wallet_sdk.md` — wallet-side (custody/authorization) counterpart; imports and depends on this package
- `specs/ARCHITECTURE.md` — ADR-004 (canonicalization/signing), ADR-006 (content encryption), ADR-007 (OHTTP)
- `plans/sdk-split-strategic-plan.md` — the source plan for this split
- `plans/client-sdk/strategic-plan.md`, `plans/client-sdk/implementation-plan.md` — the unified-SDK plans both packages derive from

---

## Changelog

- Added §9a (Login, site-side) and `login/` to §3; `auth_confirmation` added to §9.1's `MessageType` union (2026-11-08, card login — `process_specs/card_login.md`).

- Added §9.7 (Room Discovery), a `discoverRooms` API surface implementing `room_discovery.md §2`'s client-side algorithm with fallback to the wallet-service's `POST /matrix/discover-rooms` (`wallet.md §7.10`) per `room_discovery.md §3` — this SDK previously defined no such function despite `room_discovery.md` repeatedly assigning the responsibility to "client SDKs." Not yet implemented; tracked in §13. See `plans/spec-consistency/inconsistencies/phase-2-consolidated-fixes.md` fix #49.
