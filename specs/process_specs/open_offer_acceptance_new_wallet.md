# Acceptance of an Open Offer and Creation of a New Wallet — Process Spec

**Version:** 0.2 (draft)  
**Date:** 2026-07-04  
**Status:** Draft  
**Amended 2026-12-06 (open-offer hosting, wallet v1 D18):** the press hosts the offer and the claim link goes through the login router's `/offer` route to a wallet app; steps 1–2 rewritten, and the new wallet is set up with the wallet service the link names. In the steps below, "wallet service" means the wallet app together with the wallet service it is set up with.  
**Amended 2026-11-08 (card login):** step 22a registers the wallet with the login router on the way to `redirect_url`.
**Changes from v0.1:** Corrected wallet creation (Step 7) and the keyring error path to describe the wallet service's keyring storage and federation replication, replacing an earlier IPFS-based description.

> **Terminology note.** This spec now uses "card" as the canonical term per the Naming Convention.

---

## Overview

This spec covers the flow for a **first-time recipient** — a person who has no existing wallet or card identity — who follows an open offer claim link and sets up a wallet in the process of claiming their first card. Wallet creation and offer acceptance are combined into a single guided flow so the recipient does not need prior protocol knowledge.

For recipients who already have a wallet, see `open_offer_acceptance_existing_wallet.md`.

---

## Actors

| Actor | Role |
|---|---|
| **Recipient** | A first-time user with no existing wallet or cards |
| **Login router** | Forwards the claim link to a wallet app (`login_router.md §3a`) |
| **Wallet service** | The wallet app the link reaches, with the wallet service it sets the new wallet up with. Fetches and verifies the offer; guides the recipient through wallet creation; submits the claim to the press |
| **Press** | Hosts the offer (`press.md §5.2`); validates the claim and issues the card on-chain |
| **Issuer** | Created and signed the open offer (passive during acceptance) |

---

## Preconditions

- The recipient has followed a valid claim link (`open_offer_creation.md` step 8). Because this browser has no registered wallet, the login router forwarded it to the wallet app named by `wallet_hint`, normally the issuer's, or the recipient picked one on the router's recovery screen. The short `mcard://claim` form opens an installed wallet app directly.
- The open offer has not expired (`expires_at` is null or in the future).
- The open offer has not reached `max_acceptances` (or `max_acceptances` is null).
- The policy card has `allow_open_offers: true`.
- The recipient has no existing wallet or card identity on this device.

---

## Steps

### Phase 1: Offer Display and Verification

1. The recipient follows the claim link. The login router forwards it to the wallet app's `handler_url` with the parameters in an `#offer=` fragment (`login_router.md §3a`). The wallet app:
   - fetches the offer from the press: `GET <p>/open-offer/<o>`, through the press's OHTTP gateway where available (`press.md §4`). For the short form it decodes the inline offer instead;
   - recomputes the offer ID from the fetched document (`open_offer_creation.md` step 6) and rejects it if that differs from `o`;
   - confirms `offer.press_card` equals the `press_card_cid` the press reports at `GET <p>/press`.

   The press is only a host: it can withhold an offer but cannot alter one without failing these checks or step 2.

   The new wallet will be set up with the wallet service named by `w` in the link, or the wallet app's default if `w` is absent. The wallet app may let the recipient choose another before setup finishes. Because keys stay on the recipient's device, this service is not trusted with custody.

2. The wallet service verifies the offer before displaying it:
   - Confirm `keccak256(issuer_pubkey)` equals the `issuer_card` pointer address. A mismatch is a hard rejection — do not display the offer.
   - Verify `issuer_signature` over the canonical RFC 8785 JSON of all offer fields (excluding the signature itself) using `issuer_pubkey`.
   - Derive the issuer card's content key as `HKDF-SHA3-256(issuer_pubkey, info="card-content-v1")` and decrypt the issuer card. An AES-GCM authentication failure is a hard rejection.
   - Walk the issuer's card chain to a trusted root using the issuer card's `ancestry_pubkeys`. If chain verification fails, **reject the offer before displaying it** with a clear error: "This offer could not be verified. Do not proceed."
   - Confirm the named press sub-card is authorized for this policy by checking the **on-chain `PressAuthorizations` table** (`IsPressActive` for the policy's on-chain address). This is the authoritative check (see `ARCHITECTURE.md` ADR-011). The IPFS `approved_presses` array from the policy snapshot may be consulted as an advisory cross-check; where the two diverge, on-chain `PressAuthorizations` governs. If the press is not active in the on-chain table, reject the offer.

3. The wallet service displays the offer review screen:
   - **Issuer identity:** Card pointer, chain summary (who issued the issuer's card, tracing to a trusted root).
   - **What you'll receive:** The proposed field values from `proposed_fields`, rendered with human-readable field names from `field_definitions`.
   - **Constraints:** Slots remaining (if `max_acceptances` is set), expiry countdown (if `expires_at` is set).
   - **Redirect destination:** The `redirect_url`, displayed so the recipient can evaluate it before deciding.
   - **Display message:** The issuer's `display_message` (if set).
   - **Requested details (if any):** each entry of `details_requests` from the policy snapshot at `policy_id`, with its purpose and intended recipients. The recipient may fill in or skip each one, and may add details nobody requested. All are optional. Values are saved only to the new card's on-device details profile and never go to the press (`holder_details.md §3`).

4. The recipient reviews the offer. If they choose not to accept, the flow ends with no action.

### Phase 2: Wallet Creation

5. Since the recipient has no existing wallet, the wallet service presents the **wallet setup flow** before allowing acceptance. The recipient must complete this before countersigning.

6. The wallet service guides the recipient through passkey creation:
   - The client generates a platform-bound passkey (WebAuthn, using the device's authenticator — Face ID, Touch ID, Windows Hello, etc.).
   - The wallet service generates a `service_secret` — a random value retained by the service.
   - The client generates the **keyring decryption key** (`decryption_key`) as a random 256-bit key and stores it at the wallet service only as this device's wrapper, encrypted under `KDF(device_passkey_output, service_secret)` (`wallet_backup_and_recovery.md §Keyring Key and Device Wrappers`). Neither the passkey output nor `service_secret` alone is sufficient to unwrap it.

7. The client generates the recipient's **primary card keypair** (ML-DSA-44):
   - The private key is stored in the keyring encrypted with `decryption_key`.
   - The keyring blob (the encrypted store of every card private key the holder holds) is sent to the wallet service, which stores it and replicates it to every other wallet service in the federation (see `wallet_backup_and_recovery.md §Keyring Storage and Replication`).
   - The primary card private key is never stored in plaintext outside secure storage.

8. The client generates a **device sub-card keypair**:
   - The sub-card private key is stored in secure device storage (Secure Enclave on Apple devices, TPM on others), scoped to this application.
   - The primary card key signs a sub-card registration, binding the sub-card to the primary card.
   - The sub-card registration is posted on Arbitrum One.

9. The wallet service prompts the recipient to optionally set up a YubiKey backup (see `wallet_backup_and_recovery.md`). This step is strongly recommended but may be deferred.

10. Wallet creation is complete. The recipient now has:
    - A primary card keypair (private key in the keyring, stored with the wallet service and replicated across the wallet service federation).
    - A device sub-card keypair (private key in secure device storage).
    - A device-bound passkey that, with `service_secret`, unwraps this device's wrapper of the keyring decryption key.

### Phase 3: Claim Submission

11. The client generates a fresh ML-DSA-44 keypair specifically for this new card:
    - **Do not reuse** the primary card or sub-card keys for issued card ownership. "Fresh" means never used to sign and never disclosed. A key staged for an offer whose upload failed may be reused for that same offer only.
    - The private key is stored in the keyring before proceeding (ensuring recoverability). The keyring uploaded at setup (step 7) holds the primary key alone, so the client adds the new key to the keyring it still holds under `decryption_key`, then sends a keyring-only `PUT /accounts/{card_hash}/keyring` (`rotate_service_secret: false`, no `device`) with `expected_keyring_id` under the device session from setup (`wallet.md §7.3`). On `409 stale_keyring` it fetches the current keyring, merges as in `wallet_backup_and_recovery.md` Process 2a step 9 (its own entries trusted), and retries (§Keyring Storage and Replication). The new key signs nothing until the wallet service confirms the updated keyring.

12. The client assembles the `claim_payload`:
    ```json
    {
      "offer":            { <verbatim OpenCardOffer document including issuer_signature> },
      "recipient_pubkey": "<base64url — the freshly generated ML-DSA-44 public key>"
    }
    ```

13. The client canonically serializes `claim_payload` (canonical RFC 8785 JSON).

14. The client signs the canonical serialization with the new card's private key → `recipient_signature`.

    > Note: The recipient signs with the **new card's private key** (not the device sub-card key). This signature proves the recipient controls the key that will own the issued card.

15. The wallet service submits an `OpenOfferClaimSubmission` to the press via HTTPS POST:
    ```json
    {
      "claim_payload":        { <claim_payload from Step 12> },
      "recipient_signature":  "<base64url>"
    }
    ```

### Phase 4: Press Validation and Issuance

16. The press validates the submission:
    - Confirm `keccak256(claim_payload.offer.issuer_pubkey)` equals the `claim_payload.offer.issuer_card` pointer address. A mismatch is a hard press-side rejection (E-14).
    - Re-verify `claim_payload.offer.issuer_signature` over the canonical RFC 8785 JSON of all offer fields (excluding `issuer_signature`) using `issuer_pubkey`. An AES-GCM failure when decrypting the issuer card is also a hard rejection (E-14).
    - Verify `recipient_signature` over the canonical RFC 8785 JSON of `claim_payload`.
    - Confirm `claim_payload.offer.press_card` matches the receiving press's own sub-card pointer.
    - Confirm the policy has `allow_open_offers: true`.
    - Submit an atomic Arbitrum One transaction that: checks `block.timestamp < expires_at` (if set); checks `OpenOfferUseCounts[offer_id] < max_acceptances` (if set); atomically increments the counter and registers the card. (Issuer-signature verification is press-side only — the contract does not receive or re-verify it.) If any check fails, the transaction reverts.

17. If validation succeeds, the press assembles the `CardDocument` from `proposed_fields` plus `recipient_pubkey`, with the verbatim offer as `open_offer`, the `recipient_signature` as `claim_signature`, and its own `press_pubkey` (`protocol-objects.md` §1.0b, D24), signs it with the press sub-card key (`press_signature`), and posts it to IPFS **encrypted** under the ADR-006 content key (`HKDF-SHA3-256(recipient_pubkey, info="card-content-v1")`, AES-256-GCM). (The offerer's `issuer_signature` travels inside `open_offer`, and the recipient's signature is `claim_signature`. A verifier checks both, as `protocol-objects.md` §1.0b describes.) This is the first point at which content encryption applies — the open offer document was not content-encrypted because no `recipient_pubkey` was present at offer-creation time.

18. The press registers the card on Arbitrum One (included in the atomic transaction from Step 16).

19. The press delivers a `PressIssuanceRecord` (`offer_type: "open"`, with the `offer_id`) to every active auditor in `policy.auditors`, the issuer's card, and the policy card's holder (see `log_auditing.md` and `protocol-objects.md §11`). The issuer and the policy holder each add the new card to their list of issued cards and can message it.

20. The press sends a confirmation to the wallet service.

### Phase 5: Completion

21. The wallet service receives the confirmation. It:
    - Records the new card in the wallet's card list. (Its private key is already in the wallet service's keyring: step 11 uploaded it before the claim.)
    - Presents a confirmation screen: card details, issuer identity summary, and a link to view the card.

21a. If the recipient chose to share any requested details with the issuer, the wallet sends a `holder_details` message from the new card to `issuer_card` (`card_offering_and_acceptance.md` Phase 7). The details are never part of the `OpenOfferClaimSubmission` and never reach the press. The new wallet's details profiles are included in its encrypted backup alongside the keyring (`wallet_backup_and_recovery.md`).

22. The wallet service displays the `redirect_url` to the recipient before navigating, and warns against known phishing domains.

22a. **Login router registration** *(added 2026-11-08)*. This is the wallet's first card, so the wallet routes the redirect in step 23 through the login router: it navigates to `https://<router>/register#token=<wallet registration token>&next=<redirect_url>` (`object_specs/login_router.md §4`). The router stores the wallet (add-only) and forwards to `redirect_url` with no visible page and no consent screen. If registration fails, the router still forwards.

23. The wallet service redirects the recipient to `redirect_url` (through the router, per step 22a).

---

## Postconditions

- The recipient holds a complete wallet: primary card keypair in the encrypted keyring, device sub-card for routine signing.
- The recipient holds the private key for the new card in their keyring.
- The wallet is registered with the login router in this browser, unless storage was unavailable (`process_specs/card_login.md §Router Registration`).
- The card is pinned on IPFS and registered on Arbitrum One.
- The on-chain acceptance counter for the offer has been atomically incremented.
- A `PressIssuanceRecord` for the issuance has been delivered to the policy's auditors, the issuer, and the policy card's holder.

---

## Error Paths

| Condition | Resolution |
|---|---|
| Offer issuer chain cannot be verified | Offer rejected before display; recipient should not proceed |
| Press not active in on-chain `PressAuthorizations` for this policy | Offer rejected before display |
| `expires_at` has passed | Press rejects with "offer expired"; wallet service shows clear error to recipient |
| `max_acceptances` reached (race lost) | Press rejects with "offer full"; wallet service shows clear error to recipient |
| Passkey creation fails on device | Wallet creation cannot complete; recipient must use a supported device or browser |
| Keyring storage or federation replication fails | Retry; do not allow the recipient to proceed to claim until the keyring blob is stored and replicated |
| Arbitrum transaction reverts | Press surfaces specific rejection reason to wallet service; wallet service shows it to recipient |

---

## Related Specs

- `open_offer_acceptance_existing_wallet.md` — same flow for recipients with an existing wallet
- `open_offer_creation.md` — how the offer was created by the issuer
- `wallet_backup_and_recovery.md` — YubiKey backup setup (recommended after wallet creation)
- `card_offering_and_acceptance.md` — targeted issuance alternative
- `card_protocol_spec.md §3` — keyring setup feature spec
- `card_protocol_spec.md §4` — receiving a card feature spec
- `protocol-objects.md §6` — `OpenCardOffer` object reference
- `protocol-objects.md §7` — `OpenOfferClaimSubmission` object reference
- `specs/object_specs/wallet.md` — wallet service wire protocol for account creation and keyring storage

---

**Changelog:** Fix #12 (`plans/spec-consistency/inconsistencies/phase-2-consolidated-fixes.md`) — corrected `openOfferUseCounts` to the PascalCase `OpenOfferUseCounts` used by `registry_contract.md §3.5`. Fix #14 — flagged the Precondition/Step 1 claim-link hosting assumption as an open architecture question; cross-referenced `wallet.md`'s `OQ-WALLET-6`.

**Changelog (2026-12-06, wallet v1 D18):** Claim links go through the login router to a wallet app, which fetches the offer from the press that hosts it and checks it (step 1). The new wallet's service comes from the link's `w` parameter. Removed the open architecture question (OQ-WALLET-6, closed).

**Changelog (2026-12-16, card key backup, approved by David 2026-12-16, `plans/wallet-site/spec-change-card-key-backup.md`):** Steps 6, 7 and 10: replaced the v0.4 key model (`KDF(passkey_output, service_secret)`) with the current one, a random `decryption_key` wrapped per device. Step 11: the new card key is uploaded with a keyring-only `PUT` naming `expected_keyring_id`, under a device session, with the stale-keyring merge, and confirmed before it signs anything; "fresh" means never used to sign and never disclosed, and a key staged for an offer whose upload failed may be reused for that same offer only.
