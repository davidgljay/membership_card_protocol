# Acceptance of an Open Offer and Addition to an Existing Wallet — Process Spec

**Version:** 0.3 (draft)  
**Date:** 2026-07-04 (amended 2026-12-31)  
**Status:** Draft  
**Amended 2026-12-06 (open-offer hosting, wallet v1 D18):** step 1 — the claim link reaches the recipient's own wallet through the login router, and the wallet fetches the offer from the press that hosts it.  
**Amended 2026-11-08 (card login):** step 17a registers the wallet with the login router (add-only).
**Changes from v0.1:** Corrected the keyring update step (Step 6) to describe the wallet service's keyring storage and federation replication, replacing an earlier IPFS-based description.

> **Revised 2026-12-31 (Phase 4.1, version 0.3; was 0.2).** Steps replaced by the claim flow of the open-offer design (link, fetch token, checks A1-A8, atomic claim writing only the new card entry). Old key-derivation text labelled legacy.

> **Terminology note.** This spec now uses "card" as the canonical term per the Naming Convention.

---

## Overview

This spec covers the flow for an **existing card holder** who follows an open offer claim link and adds the resulting card to their existing wallet. Because the recipient already has a wallet and signing keys, wallet setup is skipped. The claim is submitted using a freshly generated keypair for the new card.

For first-time recipients who need to create a wallet, see `open_offer_acceptance_new_wallet.md`.

---

## Actors

| Actor | Role |
|---|---|
| **Recipient** | An existing card holder with an active wallet and device sub-card |
| **Wallet service** | Hosts the offer; handles claim submission to the press; updates the keyring on completion |
| **Press** | Validates the claim and issues the card on-chain |
| **Issuer** | Created and signed the open offer (passive during acceptance) |

---

## Preconditions

- The recipient has followed a valid claim link (`open_offer_creation.md` step 8).
- The recipient has an existing wallet with at least one active card, a device sub-card private key in secure storage, and a passkey for keyring access.
- The open offer has not expired and has not reached `max_acceptances`.
- The policy card has `allow_open_offers: true`.

---

## Steps

*Replaced 2026-12-31 by `plans/private-card-format/design-subcards-open-offers.md` §2.7 and §2.11.* The claim flow for an unknown acceptor is:

1. **Display and verify.** The wallet reads `o`, `k`, `p`, `w` from the link, refuses a press not in the governance record, fetches the package with a fetch token and runs checks A1-A8 (issuer signature, bundle entries, chain to a root in `root_policies`, issuer and ancestors not revoked, `allow_open_offers`, predicate) (design §2.7 steps 1-7, §2.11). The ancestor key bundle in the link means the link reveals the community policy and issuer card to its holder.
2. **Keys and card build.** The wallet generates the new card's keys and a fresh content key `K`, builds the DID and log, writes everything to the keyring and waits for the wallet service to confirm before signing (design §2.7 steps 9 onward). No `recipient_pubkey` address, no IPFS pin.
3. **Claim.** One atomic request to the press; the press re-checks, counts privately, writes **only the new card's entry** and answers after the off-site journal confirms. No claim code, no public claim entry, no public counter (design §2.9, §2.10).
4. **Completion.** The holder receives the certificate and the card; the issuer gets a `card_issued` notice with the sealed envelope (design §1.11).

New wallet only: wallet setup with `wallet_id` (separate from any card), and the first device sub-card is created on first use. Existing wallet only: confirm which keyring receives the card.


**Wallet SDK (`wallet-sdk`, `src/offers`).** `acceptOpenOfferForExistingWallet({ offer, verification, kit, sealingPublicKey, host, transport, storageProvider, decryptionKey, walletId, sessionToken })` reviews the offer, stores the card's secrets in the keyring with the wallet service (confirmed before anything is signed), then builds and posts the claim to `/v1/offer/claim`. A failure throws `OpenOfferClaimFailedError` (`failure.step`, `code`, and the signed `claim` when there is one). A second call for the same offer names the same card (the keyring holds it); if the first claim had landed, the press answers `SCID_IN_USE`. Counters are private: the wallet cannot read how many places are left.

---

## Postconditions

> **Changed 2026-12-31:** read together with `plans/private-card-format/design-subcards-open-offers.md` §2.7, §2.9-§2.11. On-chain counters, `OpenOfferClaimSubmission`, claim codes, IPFS pins and gas no longer exist; error names follow the design's exact checks (for example `OFFER_FULL`, `OFFER_EPOCH_STALE`, `OFFER_REVOKED`, `OFFER_LINK_STALE`, `CARD_REVOKED`, `KEY_STALE`).

- The recipient's existing wallet now includes the new card's private key in the keyring.
- The new card is pinned on IPFS and registered on Arbitrum One.
- The on-chain acceptance counter for the offer has been atomically incremented.
- A `PressIssuanceRecord` for the issuance has been delivered to the policy's auditors, the issuer, and the policy card's holder.
- The wallet is registered with the login router in this browser (add-only), unless it already was or storage was unavailable.
- The recipient did not need to set up a new passkey or re-derive the keyring decryption key (the existing credential was used).

---

## Difference from New Wallet Flow

> **Changed 2026-12-31:** read together with `plans/private-card-format/design-subcards-open-offers.md` §2.7, §2.9-§2.11. On-chain counters, `OpenOfferClaimSubmission`, claim codes, IPFS pins and gas no longer exist; error names follow the design's exact checks (for example `OFFER_FULL`, `OFFER_EPOCH_STALE`, `OFFER_REVOKED`, `OFFER_LINK_STALE`, `CARD_REVOKED`, `KEY_STALE`).

| Step | New wallet | Existing wallet |
|---|---|---|
| Wallet setup | Required (Steps 5–9 of that spec) | Skipped entirely |
| Passkey | Created fresh | Already exists |
| Primary card keypair | Generated fresh | Already exists |
| Device sub-card | Generated and registered | Already registered |
| Keyring for new card key | Initialized, then updated | Updated only |
| Claim submission | Identical | Identical |
| Press validation | Identical | Identical |

---

## Error Paths

> **Changed 2026-12-31:** read together with `plans/private-card-format/design-subcards-open-offers.md` §2.7, §2.9-§2.11. On-chain counters, `OpenOfferClaimSubmission`, claim codes, IPFS pins and gas no longer exist; error names follow the design's exact checks (for example `OFFER_FULL`, `OFFER_EPOCH_STALE`, `OFFER_REVOKED`, `OFFER_LINK_STALE`, `CARD_REVOKED`, `KEY_STALE`).

| Condition | Resolution |
|---|---|
| Offer issuer chain cannot be verified | Offer rejected before display |
| Press not active in on-chain `PressAuthorizations` for this policy | Offer rejected before display |
| `expires_at` has passed | Press rejects with "offer expired"; wallet service shows clear error |
| `max_acceptances` reached (race lost) | Press rejects with "offer full"; wallet service shows clear error |
| Keyring update fails before claim submission | Do not proceed to claim; retry keyring update; new private key must be safely stored before signing |
| Arbitrum transaction reverts | Press surfaces specific rejection reason to wallet service |
| Recipient's passkey unavailable (device change) | Recipient must complete YubiKey recovery first before keyring can be updated; see `wallet_backup_and_recovery.md` |

---

## Related Specs

- `open_offer_acceptance_new_wallet.md` — same flow for recipients without an existing wallet
- `open_offer_creation.md` — how the offer was created by the issuer
- `wallet_backup_and_recovery.md` — recovery path when the passkey is unavailable
- `card_offering_and_acceptance.md` — targeted issuance alternative
- `card_protocol_spec.md §4` — receiving a card feature spec (open offer receipt flow)
- `plans/private-card-format/design-subcards-open-offers.md` — the offer, the claim and the press routes
- `specs/object_specs/wallet.md` — wallet service wire protocol for keyring updates and WebAuthn passkey login

---

**Changelog:** Fix #12 (`plans/spec-consistency/inconsistencies/phase-2-consolidated-fixes.md`) — corrected `openOfferUseCounts` to the PascalCase `OpenOfferUseCounts` used by `registry_contract.md §3.5`.

**Changelog (2026-12-06, wallet v1 D18):** Step 1 now describes routing through the login router to the recipient's own wallet and fetching the offer from the hosting press; `w` is ignored for existing wallets.

**Changelog (2026-12-16, card key backup, approved by David 2026-12-16, `plans/wallet-site/spec-change-card-key-backup.md`):** Step 5: "fresh" means never used to sign and never disclosed; a key staged for an offer whose upload failed may be reused for that same offer only. Step 6: replaced the v0.4 key model (`KDF(passkey_output, service_secret)`) with unlocking through the device wrapper, then a keyring-only `PUT` naming `expected_keyring_id` under a device session, with the stale-keyring merge.
