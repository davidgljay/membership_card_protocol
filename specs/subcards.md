# Sub-Cards — Feature Specification

**Version:** 0.3 (Phase 4.1 revision, 2026-12-31)
**Date:** 2026-06-14 (amended 2026-12-31)
**Status:** Draft

> **Revised 2026-12-31 (Phase 4.1, version 0.3; was 0.2).** Request flow (Steps 1-5c) and deregistration authorization replaced by pointers to the sub-card design: hash-only registry entry (`active`, then `deregistered`, permanent), three signatures, `subcard_epoch`, no `active_subcards`, no chain keys, no gas, app list in the governance record. Pre-format key derivation text labelled legacy.

**Changelog (2026-12-07, wallet v1 D22):** `master` identifiers renamed to `primary` (for example `master_card_address` → `primary_card_address`). See `plans/wallet-site/spec-change-primary-rename.md`.

> **Scope note (spec-consistency Phase 2, Step C, Fix #32).** This file is where the actual sub-card creation/acceptance flow lives, and `process_specs/subcard_creation_policy.md` defers to it explicitly. It was not included in either Phase 1's object-spec review list or Phase 2's process-spec review list, so it has not received a formal Step A consistency-review pass. It should be added to the in-scope list for a follow-up review (Phase 3 or a supplemental pass). The targeted edits made alongside `subcard_creation_policy.md`'s Decision (d) rewrite and Fix #33 (see changelog at bottom) do not constitute that full pass.

> **Terminology note.** This spec uses "sub-card" as the canonical term for device-bound, app-specific credentials. All sub-cards follow the same `SubCardDocument` schema (see `protocol-objects.md §16`). The wallet is itself an app that creates sub-cards for its own use.

---

## Overview

A **sub-card** is a device-bound, app-specific credential that delegates a scoped subset of a holder's signing authority to a specific application. Sub-cards are the mechanism by which apps sign statements on a user's behalf, authenticate the user, and access cards the user has selected — while being structurally prevented from exfiltrating the user's primary card key or accessing unauthorized cards.

Every sub-card follows the same protocol:

1. The requesting app holds a registered **app card** and uses its app card key to sign a `SubCardDocument`.
2. The user's wallet presents the request and the requested capability whitelist to the user for approval.
3. The holder's **primary card key** countersigns the document, authorizing the delegation.
4. The completed sub-card is registered on-chain, linked to both the holder's primary card and the app's card.

The wallet is itself an app — it has its own app card and creates its own sub-cards (for message signing, authentication, and other routine operations) via the same protocol. The only difference is that the wallet self-signing flow skips the user approval step, since the user already trusts the wallet with their primary card key.

---

## App Cards and the Trust Chain

Every app that requests sub-cards must hold a certified card issued by a governance-approved certifier; these cards are not self-issued. *(Revised 2026-11-09.)* There are three kinds, each issued under its own branch of the app-certification root:

| Card | Branch | What it is for |
|---|---|---|
| **Wallet card** | Wallet branch | A wallet application, which holds users' primary card keys. It creates its own device sub-cards without a consent step (the wallet self-signing exception) and is the only kind of card the login router lists. |
| **App card** | App branch | A third-party application that asks a user's wallet for a sub-card and then signs **as that user**, within the capabilities the user granted. |
| **Login service card** | Login service branch | A website that offers card login. It signs **as itself** and never holds a user's signing authority. It may only create its own server cards (§Server Cards). |

The `SubCardDocument` field that names the certifying card is called `app_card` for all three kinds; the field name is kept for compatibility. In this spec, "app card" means the app-branch kind unless the text says otherwise.

The trust chain for a sub-card is:

```
Badge governance authority
  └── App-certification policy root (governed by badge governance authority; VerifierConfig.appCertificationRoot)
       ├── Wallet branch
       │    └── Certifier card → Wallet card (wallet operator)
       │         └── Device SubCardDocument (wallet self-signing)
       ├── App branch
       │    └── Certifier card (issued to an approved certifier)
       │         └── App card (issued by certifier; attests the app agrees to data-protection norms)
       │              └── SubCardDocument (signed by app card key + holder primary card key)
       └── Login service branch (VerifierConfig.loginServiceCertificationRoot — added 2026-11-08)
            └── Login service certifier card
                 └── Login service card (bound to a DNS domain)
                      └── Server card SubCardDocument (app card = holder = the login service card; see §Server Cards)
```

Runtime verifiers need to recognize only the login service branch: its cards may act as `app_card` only for their own server cards (§Server Cards), and verifiers tell them apart by whether the `app_card` chain passes through `loginServiceCertificationRoot` (`card_verifier.md §7.2` step 16f). Wallet and app cards are treated alike by verifiers. The wallet branch matters to the login router, which lists only wallet cards (`object_specs/login_router.md §5`).

A **certifier** is an entity approved by the governance authority to evaluate whether apps meet the protocol's user data-protection norms. Issuance of an app card by a certifier is a standing attestation that the app has agreed to those norms and passed initial review.

Third-party annotators may post annotations on an app's card using the EAS annotation layer — security audits, compliance certifications, or safety concerns. Wallets act on these annotations at sub-card issuance time and on an ongoing basis.

---

## Sub-Card Request Flow

*Replaced 2026-12-31.* Steps 1 to 5c (keypair, chain walk with `app_card_pubkey` and `holder_primary_card_pubkey`, on-chain `RegisterSubCard`, `active_subcards`, gas) are replaced by `plans/private-card-format/design-subcards-open-offers.md` §1.4 (creation flow), §1.5 (wire objects) and §1.6 (what the presses check). In short:

- A sub-card is a signed document plus a one-way hash-only registry entry (`active`, then `deregistered`, permanent). It has no DID, no blob, no content key and no directory in the primary card.
- Three signatures: the sub-card key (possession), the app, and the holder's primary card. Fresh key for every registration; the attestation is bound to holder, nonce and keys.
- The primary card carries only `subcard_epoch` (holder-only, never decreases); a bump kills all older sub-cards and their past signatures.
- The app-certification branch is public-read through the committee-signed app list in the governance record (`press_registry.md §8.1`); verifiers check the chain from that list, not from public keys in the document.
- DNS-admin primaries are refused (L5). No gas.

---

## Server Cards

*(Added 2026-11-08 for card login — `process_specs/card_login.md`.)*

A **server card** is a sub-card that lets a website's server sign login requests and confirmations on behalf of a **login service card** — a card issued under the login service branch and bound to a DNS domain (`protocol-objects.md §17`).

**Shape.** A server card's `SubCardDocument` has:
- `holder_primary_card` = `app_card` = the login service card (and the matching `*_pubkey` fields);
- `attestation_level: "S1"`, no `attestation_proof`;
- `capabilities` including `auth_request`, `auth_confirmation`, and `error`;
- `valid_until` recommended (e.g. 1 year), so forgotten server keys age out.

**Login service scope rule.** A login-service-branch card may be `app_card` **only** for sub-cards whose `holder_primary_card` is that same card. Without this rule, a login service card — which chains to the app-certification root — could pose as a wallet application and co-sign sub-cards for other people's cards. Enforced by the wallet before countersigning, by the press at registration (`press.md §5.4`, `P-26`), and by every runtime verifier (`card_verifier.md §7.2` step 16f, `LOGIN_SERVICE_SCOPE`).

**Creation flow.**
1. The site's server generates an ML-DSA-44 key through its `SecureKeyProvider` and builds an unsigned `SubCardDocument` of the shape above (`app_sdk.md §Login`).
2. The site operator's wallet — which holds the login service card key — checks the document's shape and the scope rule, then signs it twice with the login service card key: `app_signature`, then `holder_signature` (`wallet_sdk.md §Login`). There is no consent screen, as with the wallet self-signing exception (Step 3): the site operator is both app and holder.
3. The press validates and registers it as in Step 5, applying the scope rule and accepting `S1` only in this shape. Gas comes from the site operator's gas account.
4. The login service card's holder posts the code-510 `active_subcards` entry (Step 5b). The login service card's policy must have an approved press for this.

**Messages to a site.** Messages route to primary cards only (`process_specs/message_routing.md`), so login responses are addressed to the login service card and delivered to each of its active sub-cards — every server card, and any device sub-card the site operator has on the same card. Site operators should keep a card dedicated to login.

---

## Sub-Card Key Management

### Non-Exportability

No platform keystore can generate or hold an ML-DSA-44 key: the Secure Enclave supports only P-256, and the Android Keystore and StrongBox support RSA, EC and AES. The sub-card private key is therefore **device-bound**, not hardware-held. The app generates it and stores it only encrypted (wrapped) under a non-extractable key that the platform keystore holds, scoped to the app's signing identity:

- **iOS:** The wrapping key is a Secure Enclave P-256 key (`kSecAttrTokenIDSecureEnclave`, ECIES wrap) or a Keychain item with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, tagged with an app-specific `.applicationTag`.
- **Android:** The wrapping key is an AES-GCM key in the `AndroidKeyStore` provider, with `setIsStrongBoxBacked(true)` where the device supports it.
- **Web:** The wrapping key is a WebCrypto AES-GCM key created with `extractable: false` and stored in IndexedDB for the app's origin.

To sign, the app unwraps the private key into its own memory, signs, and clears the plaintext immediately. The private key is never stored or transmitted unencrypted, and it can't be copied off the device in usable form.

**Residual risk.** The plaintext key is in app memory during signing, so a compromised app process (or a compromised browser origin) can use or copy it. Device-bound storage protects against key copying at rest, not against a compromised runtime. App attestation (T2) does not change this; it proves the app binary is genuine.

### Attestation Tiers

App attestation verifies that the sub-card key was generated inside genuine, unmodified app code on genuine device hardware — not inside a modified binary or an emulated environment. The protocol defines two tiers:

| Tier | Mechanism | Guarantees |
|---|---|---|
| **T1** | Device-bound key: stored only encrypted under a non-extractable platform key (Secure Enclave or Keychain on iOS, Android Keystore, non-extractable WebCrypto key in a browser); decrypted only in app memory while signing | The key lives on one device and isn't stored in usable form. Says nothing about whether the device or the app binary is genuine. |
| **T2** | Device-bound key (as T1) plus full app attestation (iOS App Attest + DCAP / Android Play Integrity) bound to the key's hash | The key is device-bound AND the app binary is the genuine published version running on a non-rooted, non-emulated device. |

A third level, **S1**, applies only to server cards (§Server Cards):

| Tier | Mechanism | Guarantees |
|---|---|---|
| **S1** | Server key held by the site's key provider (KMS, HSM, or a protected file) | None about hardware or app binary. Accepted **only** for a sub-card whose `app_card` is a login-service-branch card equal to its `holder_primary_card`; rejected everywhere else. |

**T2 is the default and required for all device sub-cards.** The `SubCardDocument` MUST include an `attestation_level` field with value `"T2"` unless the governing policy explicitly accepts `"T1"`.

**T1 is available as a policy exception.** Some devices — including older hardware and Android devices without Google Play Services (an estimated 25–30% of Android devices globally) — cannot generate a Play Integrity token or an App Attest certificate. Policy bodies that serve populations where this is significant may explicitly declare that they accept T1-attested sub-cards. This is a policy decision, not a protocol default; absent explicit acceptance, T2 is required. Web apps cannot produce T2 at all, so any sub-card created in a browser is T1. **Wallet device sub-cards are T1 in v1** (wallet v1 decision D17), so verifiers that accept wallet-signed login or offer messages must accept T1.

**How attestation is presented in a SubCardDocument.** When T2 attestation is used, the app requests an App Attest (iOS) or Play Integrity (Android) assertion scoped to the newly-generated sub-card public key hash. The assertion is attached to the `SubCardDocument` before it is sent to the wallet. The wallet verifies the assertion before countersigning. The `attestation_level` field records the tier used; the `attestation_proof` field carries the raw assertion or certificate (for independent audit).

When T1 is used (permitted by policy), `attestation_level: "T1"` is recorded and `attestation_proof` is omitted. The wallet still confirms the wrapping key is non-extractable where the platform can report it (Step 6).

### Approved Keystore Library

All sub-card key operations MUST go through the **approved card keystore library** (`card-keystore-lib`), whose current version and SHA-256 hash are published in the protocol's trust-and-safety registry. The library:

- Wraps the platform keystore API (Secure Enclave / Keychain, Android Keystore, WebCrypto)
- Enforces that the sub-card private key exists outside the library only in encrypted form
- Exposes only sign, verify, and generate operations — no key export path

Apps are expected to declare this dependency with a pinned version hash in their build system. The absence of this library, or the presence of a keystore API call outside the library's code paths, is a finding in a trust-and-safety audit.

### Backup

The sub-card private key is device-bound and cannot be backed up directly. This is intentional: sub-cards are per-device and per-installation.

If the app is uninstalled, reinstalled, or moved to a new device, the sub-card key is permanently lost. The app must generate a new keypair and request a new sub-card. The wallet should revoke the old sub-card with code 811 (installation key lost or uninstalled) when issuing a replacement. When the wallet app itself is added to a new device (`process_specs/wallet_backup_and_recovery.md §Process 4`), the old device keeps its wallet sub-card; it is revoked with 811 only when the holder removes that device (`§Process 5`).

---

## Capabilities

The `capabilities` field on a `SubCardDocument` is a **whitelist array** of message type strings. A sub-card may only produce valid signatures for messages whose `type` appears in this list.

Examples:

```json
"capabilities": ["auth_response"]
```

```json
"capabilities": ["auth_response", "exchange_offer", "note"]
```

An app declares the capabilities it needs at request time. The wallet presents this list to the user at consent time. The wallet may grant a subset of what was requested but never more. The user may also further restrict the capability set during the consent flow.

Verifiers must check that a sub-card signature's message type appears in the sub-card's `capabilities` before accepting the signature. A signature from a sub-card on a message type not in its whitelist is invalid, regardless of the cryptographic validity of the signature.

---

## Limitations

`capabilities` is a coarse whitelist — it says *which* message types a sub-card may sign, but nothing about their content. `limitations` (`protocol-objects.md §16`) generalizes this: arbitrary, additional constraints on the *content* of what a sub-card signs, expressed in the same predicate/`field_requirements` grammar the protocol already uses for `update_policy` and card-pointer field validation (`card_protocol_spec.md` §The Predicate System, §The Field Type System) — not a new, parallel constraint language.

Each `limitations` entry has:
- `applies_to` (optional) — the message type(s) this entry constrains; absent means it applies to every type in `capabilities`.
- `field_requirements` — a list of `{ "field": "<dot-path into the signed message payload>", "regex": "<pattern>" }` pairs, evaluated against the payload of the statement being signed (the same `{ field, regex }` shape already used for `card-pointer`/`cid` field validation elsewhere, retargeted from "fields of a referenced card" to "fields of the message being signed").

A verifier evaluating a sub-card signature checks every `limitations` entry whose `applies_to` includes (or is absent, matching) the message's type; if any `field_requirements` pair fails to match, the signature is rejected — with the same rigor as the `capabilities` check.

**Worked example 1 — field_requirements-style content constraint.** Restrict the `note` field length and character set on a note-writing sub-card, mitigating the note-writing-as-surveillance risk identified in `plans/subcard_redteam_plan.md` (Finding S-5):

```json
"capabilities": ["note"],
"limitations": [
  {
    "applies_to": ["note"],
    "field_requirements": [
      { "field": "payload.note", "regex": "^[\\s\\S]{0,280}$" }
    ]
  }
]
```

This does not fully resolve S-5 (a 280-character note can still carry behavioral surveillance data), but it bounds the size and lets a policy pair it with a wallet-side content preview requirement — see `plans/subcard_redteam_plan.md` Finding S-5 for the full mitigation, of which this is one part.

**Worked example 2 — predicate-style time-window constraint.** Restrict an `exchange_offer`-signing sub-card to a specific calendar window by matching the message's own timestamp field:

```json
"capabilities": ["exchange_offer"],
"limitations": [
  {
    "applies_to": ["exchange_offer"],
    "field_requirements": [
      { "field": "payload.timestamp", "regex": "^2026-(0[7-9]|1[0-2])-" }
    ]
  }
]
```

This example restricts signing to July–December 2026 by matching the ISO 8601 prefix. It illustrates the mechanism's reach and its limit: `field_requirements` regex constraints are evaluated per-message and statelessly (consistent with the rest of the protocol's fully-offline, independently-re-derivable verification model — `card_validation.md`), so they can express calendar/time-of-day windows against a timestamp field, but they **cannot** express count-based rate limits (e.g., "at most 10 signatures per day") — that would require a verifier to track signing history across messages, which no part of this protocol does. Rate-limiting a sub-card is out of scope for `limitations` in this protocol version; a wallet-side mitigation (e.g., revoking a sub-card that misbehaves) remains the available lever.

**Acceptance criteria for `limitations` are listed alongside the rest of this spec's acceptance criteria below.**

---

## Sub-Card Revocation

Sub-cards follow the standard 8xx/9xx revocation model.

- **Wallet revokes (8xx):** The user withdraws the app's authorization — equivalent to revoking an OAuth grant. Code 801 (voluntary surrender) for explicit user-initiated revocation; code 811 if the device containing the sub-card key is lost.
- **App revokes (8xx):** The app is being uninstalled or migrating to a new device. Code 811 (installation key lost or uninstalled).
- **Automatic revocation on annotation escalation:** If an app's card receives a blocking annotation (8xx/9xx equivalent) after sub-card issuance, the wallet SHOULD automatically revoke all sub-cards for that app on next sync and notify the user.

Sub-card revocations are submitted to an approved press (for the primary card's policy), as with all card updates.

### Authorization for Deregistration

*Replaced 2026-12-31* (`plans/private-card-format/design-subcards-open-offers.md` §1.7). Deregistration is permanent and can be ordered by the holder (current primary key), by the sub-card's own key, or by the app only for `purpose: app` sub-cards, using the app card's current key and with the holder notified. Device sub-cards (`purpose: device`) are deregistered by the holder or the sub-card key only. No code-511 update and no `active_subcards` entry exist. After a recovery (new DID) old documents fail, and no registration reuses a key (§1.8); to invalidate all older sub-cards at once the holder bumps `subcard_epoch`.

---

## Trust-and-Safety Integration

### App Card Issuance

An app must obtain an **app card** before it can request sub-cards. The certifier that issues the app card:

1. Evaluates the app against the protocol's user data-protection norms.
2. Reviews the app's build configuration to confirm dependency pinning on `card-keystore-lib`.
3. Audits keystore interaction code paths.
4. Issues an app card under the governance authority's app-certification policy.

The app card's chain is verifiable by any wallet or verifier without contacting the certifier.

### Ongoing Compliance

Third-party annotators post annotations on the app's card:

| Annotation type | Wallet behavior at new sub-card requests | Wallet behavior for existing sub-cards |
|---|---|---|
| Advisory (6xx/7xx equivalent) | Warn user; allow proceed or cancel | No automatic action; shown on next wallet sync |
| Blocking (8xx/9xx equivalent) | Refuse; show reason | Auto-revoke all sub-cards on next sync; notify user |

### Wallet Enforcement

The wallet is the enforcement point. It:

- Refuses to countersign sub-card documents whose `app_card` chain does not reach the governance root.
- Refuses to countersign for apps with blocking annotations on their card.
- Warns users about apps with advisory annotations.
- Automatically revokes sub-cards for apps that receive blocking annotations after sub-card issuance, on next wallet sync.

---

## Acceptance Criteria

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (the public key derives the address or decrypts the card; `ancestry_pubkeys`; `PressIssuanceRecord`). Authoritative: `private_card_format.md` (the public key only verifies; the content key is separate and sealed).

- [ ] The wallet refuses to countersign a `SubCardDocument` whose `app_card` chain does not reach the governance authority's app-certification policy root.
- [ ] The press re-verifies the `app_card` chain (using `app_card_pubkey` and `ancestry_pubkeys`) before submitting `RegisterSubCard`; the press rejects registration if the chain does not reach the governance app-certification root.
- [ ] The wallet refuses to countersign for apps with a revocation-equivalent annotation on their card; the user is shown the reason.
- [ ] The sub-card private key is stored only encrypted under a non-extractable platform keystore key, scoped to the app's signing identity.
- [ ] The sub-card private key is in plaintext only in the holding app's memory, only during a signing operation, and is cleared afterwards.
- [ ] Both `app_signature` (app card key) and `holder_signature` (holder primary card key) are present and independently verifiable in every completed `SubCardDocument`.
- [ ] A runtime verifier can confirm a statement signed with a sub-card chains to the holder's primary card without contacting the wallet or the app, by reading `holder_primary_card_pubkey` from the decrypted sub-card document, applying the keccak256 binding check, decrypting the primary card, and then continuing the chain walk to a trusted root via the primary card's own `ancestry_pubkeys`. The runtime verifier also re-walks the `app_card` certification chain to `appCertificationRoot` (`card_verifier.md §7.2` step 16); the press's registration-time check is an early gate, not a substitute.
- [ ] The on-chain `SubCardEntry` for every registered sub-card carries `sub_card_doc_cid` — the CID of the IPFS `SubCardDocument` containing the app card address, app card pubkey, app signature, and holder signature.
- [ ] Verifiers reject sub-card signatures on message types not present in the sub-card's `capabilities` whitelist.
- [ ] Verifiers reject sub-card signatures where `valid_until` has passed.
- [ ] A sub-card whose `capabilities` exceed its primary card's policy `subcard_capabilities` is refused by the wallet, rejected by the press (`P-32`), and rejected by every verifier (`SUBCARD_SCOPE_EXCEEDED`). A policy without the field limits nothing (D25).
- [ ] Revoking a sub-card does not affect the holder's primary card or other sub-cards held by other apps.
- [ ] A user can list all active sub-cards for a given primary card from the wallet UI.
- [ ] A wallet that discovers a blocking annotation for an app automatically revokes all that app's sub-cards on next sync and notifies the user.
- [ ] An app receives only the capabilities the user authorized; it cannot escalate to un-granted capabilities post-issuance.
- [ ] The wallet self-signing flow (wallet creates its own sub-cards without user approval) uses the same `SubCardDocument` schema as third-party apps.
- [ ] A `SubCardDocument` with `attestation_level: "T2"` is accepted only if the `attestation_proof` verifies against the platform's attestation service and the attested key hash matches `recipient_pubkey`.
- [ ] A `SubCardDocument` with `attestation_level: "T1"` is rejected unless the governing policy explicitly declares T1 acceptable.
- [ ] The wallet blocks issuance if the `attestation_level` is missing or unrecognized.
- [ ] A `SubCardDocument` with `attestation_level: "S1"` is accepted by presses and verifiers only when its `app_card` is a login-service-branch card equal to `holder_primary_card`.
- [ ] A login-service-branch `app_card` on a sub-card whose `holder_primary_card` is a different card is rejected by the wallet (refuses to countersign), the press (`P-26`), and the verifier (`LOGIN_SERVICE_SCOPE`).
- [ ] A runtime verifier rejects a sub-card signature whenever the sub-card's registry address (`keccak256` of its public key) is absent from the primary card's `active_subcards` field, **even if** `SubCardRegistrations[sub_card_address].active` is `true` on-chain — the two checks are independent and both must pass.
- [ ] Sub-card issuance is not considered complete until the holder has posted a code-510 entry adding the new sub-card's pubkey to `active_subcards` on their own primary card.
- [ ] Sub-card deregistration is paired with a code-511 entry removing the sub-card's pubkey from `active_subcards`.
- [ ] A code-510, 511, or 512 entry on a primary card's log is accepted only when signed by that card's own holder key; an issuer-signed (or any other party's) 510/511/512 intent is rejected regardless of the governing policy's `update_policy`.
- [ ] A verifier rejects a sub-card-signed statement whose payload violates any `limitations` entry whose `applies_to` matches (or is absent for) the statement's message type.
- [ ] A verifier accepts a sub-card-signed statement that satisfies every applicable `limitations` entry, with the same message otherwise valid.
- [ ] A `SubCardDocument` with no `limitations` field is treated as having no additional content constraints (only `capabilities` applies) — absence must not be treated as a rejection.

---

## Open Questions

- **[Design — SM-SHARE-ALL]** Should the wallet support a "share all cards" option, or should per-card selection be mandatory? The latter is more privacy-preserving but may be friction-heavy for apps that legitimately need access to many cards.
- **[Engineering — SM-OFFLINE]** How should the wallet handle a sub-card request that arrives while the user is offline? Queue and present on next open, or reject with a retry instruction?
- ~~**[Engineering — SM-GAS]** Gas sponsorship: should the wallet offer to sponsor gas for sub-card registration, or is it always the app's responsibility?~~ ✅ **RESOLVED 2026-06-14 (updated 2026-06-16)** — Gas for `RegisterSubCard` is always the requesting app's responsibility; the press rejects the request if the balance is insufficient. Gas for `DeregisterSubCard` is the requesting app's responsibility; if the app balance is insufficient, the issuing organization's press sponsors the cost — deregistration must never be blocked by a depleted balance, since stranding an active sub-card key is a security risk. The wallet does not sponsor sub-card registration gas. See `registry_contract.md §4.12`.
- **[Trust-and-Safety — SM-CADENCE]** What is the minimum audit cadence for apps to maintain their app card's standing? Per-version? Per-major-version? Time-based (every 90 days)?
- **[Design — SM-RENEW]** When a user sets `valid_until` on a sub-card, should the wallet send a renewal reminder before expiry, or should the app re-request authorization?
- **[Security — SM-SPAM]** The app pays gas for sub-card registration. Could a malicious app exploit this to spam the registry? Rate limiting per app card should be considered.

---

**Changelog (spec-consistency Phase 2, Step C):** Added scope note acknowledging this file's out-of-formal-scope status (Fix #32) and updated §Step 5 to describe the DNS-admin-card secp256r1 co-authorization path added to `registry_contract.md §4.3`/`press.md §5.4` in Phase 1 (Fix #33, partial — see `subcard_creation_policy.md`'s companion rewrite for Decision (d)). See `plans/spec-consistency/inconsistencies/phase-2-consolidated-fixes.md`.

**Changelog (2026-11-08, card login):** Added the login service branch to the trust-chain diagram, the `S1` attestation level, and §Server Cards (creation flow and login service scope rule). Corrected Step 5 and an acceptance criterion that said runtime verifiers do not re-walk the `app_card` chain — they do (`card_verifier.md §7.2` step 16).

**Changelog (2026-12-06, wallet v1 D17):** T1 redefined as a device-bound key (an ML-DSA-44 key wrapped by a non-extractable platform key), because no platform keystore can hold ML-DSA keys. §Non-Exportability rewritten around the wrap model, with its residual risk; T2 = T1 plus app attestation. Sub-card storage wording changed from hardware-bound to device-bound throughout. Wallet device sub-cards are T1. See `plans/wallet-site/spec-change-T1.md`.
