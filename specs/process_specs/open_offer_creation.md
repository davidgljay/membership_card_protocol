# Creation of an Open Offer — Process Spec

**Version:** 0.1 (draft)  
**Date:** 2026-05-25  
**Status:** Draft  

> **Terminology note.** This spec now uses "card" as the canonical term per the Naming Convention.

---

## Overview

An open offer is a pre-signed batch authorization allowing any bearer to claim a card under a given policy, without requiring the issuer to be online or review individual requests at claim time. The issuer signs the offer document, which specifies the field values for all cards issued under it and the constraints on how many may be claimed and by when. The offer is hosted on a wallet service and distributed as a claim link.

Open offers are only permitted when the policy card has `allow_open_offers: true`.

---

## Actors

| Actor | Role |
|---|---|
| **Issuer** | The card holder creating and signing the open offer |
| **Issuer's tool** | The issuer's wallet app or an issuing tool; publishes the offer and builds the claim link |
| **Press** | Named in the offer; hosts the signed offer (`press.md §5.2`), and validates and issues cards at claim time |
| **Login router** | Forwards a claim link to the recipient's registered wallet (`login_router.md §3a`) |
| **Recipients** | Any bearer who follows the claim link and submits a claim |

---

## Preconditions

- The policy card has `allow_open_offers: true`.
- The press sub-card pointer named in the offer appears in the policy's `approved_presses`.
- The issuer's card chain satisfies the policy's `requester_predicate` (if set).
- The issuer has a sub-card signing key available on their device.
- The press named in the offer is running and reachable by recipients, directly or through its OHTTP gateway.

---

## Steps

### Phase 1: Offer Assembly

1. The issuer determines the offer parameters:
   - **Policy:** The policy card CID (`policy_id`) under which cards will be issued.
   - **Press:** The mutable pointer of the approved press that will issue cards at claim time.
   - **max_acceptances:** Maximum number of claims allowed (null = unconstrained). An offer with both `max_acceptances` and `expires_at` null requires explicit issuer acknowledgment.
   - **expires_at:** Expiry timestamp after which no further claims are accepted (null = unconstrained).
   - **proposed_fields:** All issuer-populated field values for cards issued under this offer. These are the same for every recipient.
   - **display_message:** Optional human-readable context shown to recipients in the wallet UI.
   - **redirect_url:** URL to redirect recipients to after successful issuance (e.g., an onboarding page).

2. The issuer assembles the `OpenCardOffer` document:
   ```json
   {
     "offer_type":       "open",
     "policy_id":        "<base64url — CID of the governing policy card>",
     "press_card":       "<base64url — mutable pointer of the approved press>",
     "issuer_card":      "<base64url — mutable pointer of the issuer's card>",
     "issuer_pubkey":    "<base64url — ML-DSA-44 public key of the issuer's card, 1312 bytes raw>",
     "max_acceptances":  <integer | null>,
     "expires_at":       "<ISO 8601 timestamp | null>",
     "display_message":  "<optional human-readable context>",
     "redirect_url":     "<URL>",
     "proposed_fields":  {
       "<field name>": "<issuer-populated value>",
       "...": "..."
     }
   }
   ```

   The `issuer_pubkey` field is the ML-DSA-44 public key of the card referenced by `issuer_card`. The issuer sets this at offer creation time; it is included in the canonical serialization that `issuer_signature` covers, so any tampering with `issuer_pubkey` invalidates the signature.

3. The issuer validates the offer locally:
   - Confirm all required fields in the policy's `field_definitions` are present in `proposed_fields`.
   - Confirm field values conform to their type and validation constraints (regex, min/max, etc.).
   - Confirm `expires_at` (if set) is in the future.
   - Confirm `redirect_url` is a trusted destination (not a known phishing domain).

### Phase 2: Signing

4. The issuer canonically serializes all fields of the `OpenCardOffer` document except `issuer_signature` (canonical RFC 8785 JSON). This includes `issuer_pubkey`, which is therefore covered by the signature.

5. The issuer signs the canonical serialization with their sub-card private key → `issuer_signature`.

6. The **offer ID** is computed as: `hash(canonical RFC 8785 JSON of the complete document including issuer_signature)`. This is the key used in the Arbitrum One on-chain acceptance counter (`OpenOfferUseCounts`). It is unforgeable and unique per issuer.

### Phase 3: Publishing

7. The issuer's tool submits the signed `OpenCardOffer` to the press named in `offer.press_card`: `POST /open-offer` (`press.md §5.2 publishOpenOffer`). The press checks the offer, pins it to IPFS, stores it, and returns `{ offer_id, offer_cid }`. If the press rejects the offer (`P-05`, `P-07`, `P-30`, `P-31`, `P-02`/`P-04`, `P-18`), the issuer fixes it and resubmits.

8. The issuer's tool builds the **claim link**. The protocol does not fix which wallet a recipient uses, so the hosted form goes through the login router, which forwards it to the recipient's own wallet:
   - **Hosted form:** `https://<router>/offer#o=<offer_id>&p=<press origin>&w=<wallet service origin>&wallet_hint=<issuer's wallet app card>`.
     - `o` is the offer ID, and `p` is the origin of the press that hosts it.
     - `w` is optional: the wallet service a recipient who has no wallet yet is set up with. If it is absent, the wallet app's own default is used.
     - `wallet_hint` is optional: the wallet app that handles the link when the recipient's browser has no registered wallet, normally the issuer's own.
     - All parameters are in the URL fragment, so the router's host never receives them.
   - **Short form:** `mcard://claim?o=<base64url of offer>&w=<wallet service origin>`, carrying the whole offer inline. It is suitable for QR codes and opens whichever installed wallet app handles the `mcard:` scheme.

9. The issuer's tool shows the claim link to the issuer.

### Phase 4: Distribution

10. The issuer distributes the claim link via any channel appropriate to the use case:
    - Private message (targeted distribution; high trust)
    - QR code posted publicly (open distribution; lower trust per-recipient)
    - Email broadcast
    - Embedded in a web page

    **Security note:** The security of the resulting cards is bounded by the channel's trustworthiness. Anyone who obtains the claim link can claim a card (subject to `max_acceptances` and `expires_at`). Issuers should set appropriate constraints for public distribution.

---

## On-Chain Counter Initialization

The Arbitrum One acceptance counter for this offer (`OpenOfferUseCounts[offer_id]`) is **lazily initialized** — no pre-registration transaction is required. The counter is created and atomically incremented on the first successful claim. The press verifies the issuer's ML-DSA-44 signature off-chain as part of its pre-flight validation before submitting any transaction. The press then includes the `offer_id`, `max_acceptances`, and `expires_at` in calldata alongside each card registration so the contract can enforce capacity and expiry constraints atomically. The `issuer_signature` is not passed to the contract.

---

## Postconditions

- A signed `OpenCardOffer` document is stored by the press named in it and pinned to IPFS.
- A claim link is available for distribution.
- The Arbitrum One counter for this offer is not yet initialized (lazy; created on first claim).
- Any recipient who follows the claim link and submits a valid claim will receive a card, subject to the stated constraints.

---

## Error Paths

| Condition | Resolution |
|---|---|
| Policy card has `allow_open_offers: false` | The press rejects publication and all claims (`P-31`); the issuer must update the policy to set `allow_open_offers: true` before creating the offer |
| `proposed_fields` missing a required field | Issuer must add the missing field before signing |
| Field value violates policy type or validation constraint | Issuer must correct the value before signing |
| `expires_at` is already in the past | Issuer must set a future expiry or set it to null |
| Both `max_acceptances` and `expires_at` are null | The issuer's tool requires explicit acknowledgment before publishing; issuer must confirm the unconstrained offer is intentional |
| Press sub-card pointer not in `approved_presses` | Claims under this offer will be rejected by the press; issuer must use a valid press pointer |

---

## Related Specs

- `open_offer_acceptance_new_wallet.md` — acceptance flow for first-time recipients
- `open_offer_acceptance_existing_wallet.md` — acceptance flow for existing card holders
- `card_offering_and_acceptance.md` — the targeted issuance alternative
- `policy_creation.md` — where `allow_open_offers` is set
- `card_protocol_spec.md §2` — Open offer issuance flow section
- `protocol-objects.md §6` — `OpenCardOffer` object reference
- `protocol-objects.md §14` — CardEntry (on-chain) object reference

---

**Changelog:** Fix #3 / Fix #5 (`plans/spec-consistency/inconsistencies/phase-1-consolidated-fixes.md`) — updated the superseded `RegistryEntry` citation to `CardEntry (on-chain)` and corrected `openOfferUseCounts` to the PascalCase `OpenOfferUseCounts` used by `registry_contract.md §3.5`.

**Changelog:** Fix #14 (`plans/spec-consistency/inconsistencies/phase-2-consolidated-fixes.md`) — flagged Phase 3 steps 7–9 as depending on an undecided open-offer hosting/claim-link architecture question; cross-referenced `wallet.md`'s `OQ-WALLET-6`.

**Changelog (2026-12-06, wallet v1 D18):** Phase 3 rewritten. The press named in the offer hosts it (`POST /open-offer`, `press.md §5.2`), and the hosted claim link goes through the login router's `/offer` route (`login_router.md §3a`) instead of a wallet-service URL. Closes the open architecture question and `wallet.md` OQ-WALLET-6.
