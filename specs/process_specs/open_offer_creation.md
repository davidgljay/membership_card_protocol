# Creation of an Open Offer — Process Spec

**Version:** 0.2 (draft)  
**Date:** 2026-05-25 (amended 2026-12-31)  
**Status:** Draft  

> **Revised 2026-12-31 (Phase 4.1, version 0.2; was 0.1).** Steps replaced by a summary pointing to the open-offer design: signed core plus details inside an encrypted package opened by a link key, one public hash-only entry, private counters, no on-chain counter, no `PressAuthorizations`, no IPFS pin, no claim code.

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

*Replaced 2026-12-31 by `plans/private-card-format/design-subcards-open-offers.md` Part 2.* The old phases (offer assembly, signing, publishing to a wallet service, on-chain counter, IPFS pin, `claim_code`) no longer apply. Instead:

1. **Assemble.** A signed **core** (limits and commitments; no free text; it goes in the proof part) and **details** (text and proposed fields, in the content part and deletable) are built by the issuer's wallet (design §2.5). Limits are checked against the policy's `open_offer_limits` or the governance defaults, and `allow_open_offers` must be true.
2. **Publish.** The package is encrypted under a random link key `k`; the press stores it behind a fetch token and writes one public registry object that shows only existence, state, epoch and blob hash (design §2.4, §2.6). The counters (`max`, `claims`, `expires`) are private to the single alpha press. There is no on-chain counter and no `PressAuthorizations` entry.
3. **Distribute.** The claim link is `#offer=...` carrying the offer id `o`, key `k`, press `p` and wallet service `w` in the fragment (design §2.3). Anyone with the link can read the offer and the issuer and policy cards it names.
4. **Manage.** Rotate the link (stops new claims only; leaked-link readers keep read access to later versions until keys change), revoke, or let it expire (design §2.6, §2.9).

An open offer is not a card and does not follow a successor link (`private_card_format.md §9`, §7.3). The issuer's card must be valid (not revoked) at claim time.

---

## Postconditions

> **Changed 2026-12-31:** read together with `plans/private-card-format/design-subcards-open-offers.md` §2.7, §2.9-§2.11. On-chain counters, `OpenOfferClaimSubmission`, claim codes, IPFS pins and gas no longer exist; error names follow the design's exact checks (for example `OFFER_FULL`, `OFFER_EPOCH_STALE`, `OFFER_REVOKED`, `OFFER_LINK_STALE`, `CARD_REVOKED`, `KEY_STALE`).

- A signed `OpenCardOffer` document is stored by the press named in it and pinned to IPFS.
- A claim link is available for distribution.
- The Arbitrum One counter for this offer is not yet initialized (lazy; created on first claim).
- Any recipient who follows the claim link and submits a valid claim will receive a card, subject to the stated constraints.

---

## Error Paths

> **Changed 2026-12-31:** read together with `plans/private-card-format/design-subcards-open-offers.md` §2.7, §2.9-§2.11. On-chain counters, `OpenOfferClaimSubmission`, claim codes, IPFS pins and gas no longer exist; error names follow the design's exact checks (for example `OFFER_FULL`, `OFFER_EPOCH_STALE`, `OFFER_REVOKED`, `OFFER_LINK_STALE`, `CARD_REVOKED`, `KEY_STALE`).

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
