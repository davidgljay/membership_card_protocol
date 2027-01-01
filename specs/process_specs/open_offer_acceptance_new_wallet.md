# Acceptance of an Open Offer and Creation of a New Wallet — Process Spec

**Version:** 0.3 (draft)  
**Date:** 2026-07-04 (amended 2026-12-31)  
**Status:** Draft  
**Amended 2026-12-06 (open-offer hosting, wallet v1 D18):** the press hosts the offer and the claim link goes through the login router's `/offer` route to a wallet app; steps 1–2 rewritten, and the new wallet is set up with the wallet service the link names. In the steps below, "wallet service" means the wallet app together with the wallet service it is set up with.  
**Amended 2026-11-08 (card login):** step 22a registers the wallet with the login router on the way to `redirect_url`.
**Changes from v0.1:** Corrected wallet creation (Step 7) and the keyring error path to describe the wallet service's keyring storage and federation replication, replacing an earlier IPFS-based description.

> **Revised 2026-12-31 (Phase 4.1, version 0.3; was 0.2).** Steps replaced by the claim flow of the open-offer design; `wallet_id` is separate from any card; first device sub-card created on first use.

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

*Replaced 2026-12-31 by `plans/private-card-format/design-subcards-open-offers.md` §2.7 and §2.11.* The claim flow for an unknown acceptor is:

1. **Display and verify.** The wallet reads `o`, `k`, `p`, `w` from the link, refuses a press not in the governance record, fetches the package with a fetch token and runs checks A1-A8 (issuer signature, bundle entries, chain to a root in `root_policies`, issuer and ancestors not revoked, `allow_open_offers`, predicate) (design §2.7 steps 1-7, §2.11). The ancestor key bundle in the link means the link reveals the community policy and issuer card to its holder.
2. **Keys and card build.** The wallet generates the new card's keys and a fresh content key `K`, builds the DID and log, writes everything to the keyring and waits for the wallet service to confirm before signing (design §2.7 steps 9 onward). No `recipient_pubkey` address, no IPFS pin.
3. **Claim.** One atomic request to the press; the press re-checks, counts privately, writes **only the new card's entry** and answers after the off-site journal confirms. No claim code, no public claim entry, no public counter (design §2.9, §2.10).
4. **Completion.** The holder receives the certificate and the card; the issuer gets a `card_issued` notice with the sealed envelope (design §1.11).

**Wallet SDK (`wallet-sdk`, `src/offers`).** `fetchOpenOffer` (link, `POST /v1/offer/:obj/fetch` with the fetch token) gives a `FetchedOpenOffer`; `acceptOpenOfferForNewWallet({ offer, verification: { verifier, governancePresses }, kit, sealingPublicKey, host, ...setupWalletOptions })` reviews it through the card-verifier port, runs `setupWallet` (random `wallet_id`, account key, no primary card and no device sub-card), and in the setup hook stores the new card's secrets in the keyring with the wallet service (`keyringOfferCardStore`: stored means confirmed) before the claim is signed and posted to `/v1/offer/claim` (`claimOpenOffer`). The card id is `cardIdFromScid(scid)`. A failure after the wallet exists throws `WalletCreatedClaimFailedError` (`failure.step` and `code`; `claim` and `resubmitClaim` when a claim was signed, valid 5 minutes). The device sub-card for the new card is made on first use (`deviceSubCard` option, `ensureDeviceSubCard`); its refusal does not undo the acceptance.
New wallet only: wallet setup with `wallet_id` (separate from any card), and the first device sub-card is created on first use. Existing wallet only: confirm which keyring receives the card.

---

## Postconditions

> **Changed 2026-12-31:** read together with `plans/private-card-format/design-subcards-open-offers.md` §2.7, §2.9-§2.11. On-chain counters, `OpenOfferClaimSubmission`, claim codes, IPFS pins and gas no longer exist; error names follow the design's exact checks (for example `OFFER_FULL`, `OFFER_EPOCH_STALE`, `OFFER_REVOKED`, `OFFER_LINK_STALE`, `CARD_REVOKED`, `KEY_STALE`).

- The recipient holds a complete wallet: primary card keypair in the encrypted keyring, device sub-card for routine signing.
- The recipient holds the private key for the new card in their keyring.
- The wallet is registered with the login router in this browser, unless storage was unavailable (`process_specs/card_login.md §Router Registration`).
- The card is pinned on IPFS and registered on Arbitrum One.
- The on-chain acceptance counter for the offer has been atomically incremented.
- A `PressIssuanceRecord` for the issuance has been delivered to the policy's auditors, the issuer, and the policy card's holder.

---

## Error Paths

> **Changed 2026-12-31:** read together with `plans/private-card-format/design-subcards-open-offers.md` §2.7, §2.9-§2.11. On-chain counters, `OpenOfferClaimSubmission`, claim codes, IPFS pins and gas no longer exist; error names follow the design's exact checks (for example `OFFER_FULL`, `OFFER_EPOCH_STALE`, `OFFER_REVOKED`, `OFFER_LINK_STALE`, `CARD_REVOKED`, `KEY_STALE`).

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
- `plans/private-card-format/design-subcards-open-offers.md` — the offer, the claim and the press routes
- `specs/object_specs/wallet.md` — wallet service wire protocol for account creation and keyring storage

---

**Changelog:** Fix #12 (`plans/spec-consistency/inconsistencies/phase-2-consolidated-fixes.md`) — corrected `openOfferUseCounts` to the PascalCase `OpenOfferUseCounts` used by `registry_contract.md §3.5`. Fix #14 — flagged the Precondition/Step 1 claim-link hosting assumption as an open architecture question; cross-referenced `wallet.md`'s `OQ-WALLET-6`.

**Changelog (2026-12-06, wallet v1 D18):** Claim links go through the login router to a wallet app, which fetches the offer from the press that hosts it and checks it (step 1). The new wallet's service comes from the link's `w` parameter. Removed the open architecture question (OQ-WALLET-6, closed).

**Changelog (2026-12-16, card key backup, approved by David 2026-12-16, `plans/wallet-site/spec-change-card-key-backup.md`):** Steps 6, 7 and 10: replaced the v0.4 key model (`KDF(passkey_output, service_secret)`) with the current one, a random `decryption_key` wrapped per device. Step 11: the new card key is uploaded with a keyring-only `PUT` naming `expected_keyring_id`, under a device session, with the stale-keyring merge, and confirmed before it signs anything; "fresh" means never used to sign and never disclosed, and a key staged for an offer whose upload failed may be reused for that same offer only.
