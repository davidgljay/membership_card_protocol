# Card Protocol — Object Reference

**Version:** 0.3 (draft)  
**Date:** 2026-06-14 (amended 2026-12-31)  
**Status:** In Review  
**Amended 2026-11-12 (notaries):** §34 `list_approval` gains `single_operator_quorums` (program allowlist only), and rule E keeps it unchanged in emergency updates. Source: `plans/notary-spec-wording-e31.md`, approved by David 2026-11-12.

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (the public key derives the address or decrypts the card; `ancestry_pubkeys`; `PressIssuanceRecord`). Authoritative: `private_card_format.md` (the public key only verifies; the content key is separate and sealed).

> **Revised 2026-12-31 (Phase 4.1, version 0.3; was 0.2).** Objects revised to the private card format. §1 (CardDocument), §1.1 (`active_subcards` out, `subcard_epoch` in), §2 (policy lists issuers, revokers, updaters; new open-offer and sub-card limits), §3, §6, §7, §10, §11, §14, §15, §16 and §17 each carry a pointer to `private_card_format.md` or the sub-card and open-offer design; statements that a public key derives the address or decrypts a card are labelled legacy. Notary objects marked not in alpha.

**Changelog (2026-12-11, wallet v1 D24, card signatures):** `CardDocument` gains `press_pubkey`; open-offer cards carry `open_offer` and `claim_signature` in place of `issuer_signature` and `holder_signature`; §1 states which fields each signature excludes, and how a verifier checks each one. See `plans/wallet-site/spec-change-card-signatures.md`.

**Changelog (2026-12-07, wallet v1 D22):** `master` identifiers renamed to `primary` (for example `master_card_address` → `primary_card_address`). See `plans/wallet-site/spec-change-primary-rename.md`.

**Amended 2026-11-19 (notaries, 6.5), for David's review** (`plans/notary-questions-6.5.md` E6, E9): §30 Heartbeat gains optional `identity_states: [{ notary_card, version, header_cid?, serving, holders }]`; the identity-scope handoff payload gains `state_header_cid` and `holders`.

**Amended 2026-11-21 (notary step 6.5a), approved by David** (`plans/notary-spec-6.5a.md`, Q1–Q6): §2.2 `projected_fields` may be empty (a bare membership claim) and every named field must be `derivable` at the source policy's current head.

**Amended 2026-11-15 (notaries, 6.4), for David's review; security items D1, D2, D4 and D8 approved by David 2026-11-19, the rest still for review** (`plans/notary-questions-6.4.md`): §2.1 and §2.2 `parameter_bounds` may declare `append-only-array` of `text` (`item_type`, `min_count`, `max_count`, and the item's `regex` or `enum`), which is how `projected_fields` is bounded.

**Amended 2026-11-14 (notaries, 6.1):** §16 SubCardDocument gains optional `kem_pubkey`; §21 NotaryJob gains `output_recipient_keys`. David approved 2026-11-14 (`plans/notary-questions-phase-6.md`, Q4; the KEM key's home chosen in the 6.1 session).

**Amended 2026-11-14 (notaries, 6.0a):** §27 `contributor_policies` (the policies and states a notarization counted). David approved 2026-11-14 (`plans/notary-questions-phase-6.md`, Q2).

**Amended 2026-11-13 (notaries, 5.7 review):** §28 `at` is the enclave's attested time, not chain time (Q1). Source: `plans/notary-questions-5.7.md`, David approved 2026-11-13 (`plans/notary-questions-5.7.md`).

**Amended 2026-11-12 (notaries, batch 2):** notary conventions reject unknown fields (E2); §20 notary card gains `genesis_request`, and the genesis request is pinned (E17); §24 receipt nonce and aad (E7); §27 Merkle root of the empty set, raw-byte sort, `counted_inputs` format, raw-digest cosignatures (E1, E14, E6); §28 EAS schema types and how anchors are found (E3, E16), and identity-log `seq` 0 is `opened` (E26); §34 what members sign (E6, E12). Source: `plans/notary-spec-wording-batch2.md`, approved by David 2026-11-12.
**Amended 2026-11-11 (notaries, ADR-013):**
- §1 gains the optional `expires_at` field.
- §2 gains `approved_notaries`, the `notary` section (§2.1) and derived-card template policies (§2.2).
- §11 gains an exception for notary-issued cards.
- New §20–§34 define the notary objects.

See `process_specs/notary_lifecycle.md`.  
**Amended 2026-11-08 (card login):** §8–9 rewritten as v2 (server-card-signed request, DCQL `mcard` query, `form_post`/`mcard_message` response modes); new §17 `DomainBindingAttestation`, §18 `LoginServiceMetadata`, §19 `WalletRegistrationToken`; §1.1 gains `domain_binding`; §2 gains `preferred_services`; §16 gains attestation level `S1` and the login service scope rule. See `process_specs/card_login.md`.  
**Amended 2026-10-23:** §11 `PressIssuanceRecord` gains `issuer_card`, `policy_id`, and `offer_id`, and is delivered to the issuer and the policy card's holder as well as to auditors; §10 SCIP no longer has an administrator courtesy copy.  
**Amended 2026-12-11:** holder details (`holder_details.md`). §2 gains `details_requests`; §5 gains an optional `holder_details` sibling outside the signed payload and §5.1 forbids forwarding it; §8 (v2) gains `details_requests` (covered by `request_signature`); §9 (v2) gains an optional `holder_details`, sent as a `form_post` field or as the envelope attachment for `mcard_message`; new §36 `HolderDetailsAttachment`.  
**Amends:** v0.1 — §14 write authorization updated from ML-DSA-44/Stylus to secp256r1/RIP-7212 per ADR-012. Press dual-key model note added.

This document is the canonical reference for every structured object in the Card Protocol. Each object is shown as an annotated JSON template (the developer-facing input surface). Objects that are signed or hashed use **canonical RFC 8785 JSON** (JSON Canonicalization Scheme — deterministic Unicode code-point ordered JSON, no whitespace) as the byte sequence over which signatures are computed — see Appendix A of `card_protocol_spec.md` for the full serialization rules.

---

## Contents

1. [CardDocument](#1-carddocument)
2. [PolicyCardDocument](#2-policycarddocument)
3. [LogEntry](#3-logentry)
4. [UpdateIntentPayload](#4-updateintentpayload)
5. [SignedMessageEnvelope](#5-signedmessageenvelope)
6. [OpenCardOffer](#6-opencardoffer)
7. [OpenOfferClaimSubmission](#7-openofferclaimsubmission)
8. [AuthenticationRequest](#8-authenticationrequest)
9. [AuthenticationResponse](#9-authenticationresponse)
10. [SCIP](#10-scip)
11. [PressIssuanceRecord](#11-pressissuancerecord)
12. [AuditEpochEntry](#12-auditepochentry)
13. [AuditEpochCommitment](#13-auditepochcommitment)
14. [CardEntry (on-chain)](#14-cardentry-on-chain)
15. [SubCardRegistration](#15-subcardregistration)
16. [SubCardDocument](#16-subcarddocument)
17. [DomainBindingAttestation](#17-domainbindingattestation)
18. [LoginServiceMetadata](#18-loginservicemetadata)
19. [WalletRegistrationToken](#19-walletregistrationtoken)
20. [Notary Card and Genesis Request](#20-notary-card-and-genesis-request)
21. [NotaryJob](#21-notaryjob)
22. [JobAnnouncement](#22-jobannouncement)
23. [NotaryInput](#23-notaryinput)
24. [SealedInput](#24-sealedinput)
25. [HostReceipt](#25-hostreceipt)
26. [ValidationReceipt](#26-validationreceipt)
27. [Notarization](#27-notarization)
28. [JobLogRecord](#28-joblogrecord)
29. [HandoffRecord](#29-handoffrecord)
30. [Heartbeat](#30-heartbeat)
31. [StateBlobHeader](#31-stateblobheader)
32. [PropagationBatch](#32-propagationbatch)
33. [Enclave Attestation Binding](#33-enclave-attestation-binding)
34. [Notary Governance Lists](#34-notary-governance-lists)
35. [PeerEnvelope](#35-peerenvelope)
36. [HolderDetailsAttachment](#36-holderdetailsattachment)

---

## Common Sub-Objects

### SignatureEntry

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (the public key derives the address or decrypts the card; `ancestry_pubkeys`; `PressIssuanceRecord`). Authoritative: `private_card_format.md` (the public key only verifies; the content key is separate and sealed).

Appears inside several objects wherever a single party's ML-DSA-44 signature is recorded. A SignatureEntry carries only the public key and the signature; the signer's registry address is derived as `keccak256(public_key)` and is never stored in the entry. (All cards use public-key-derived addresses — see §1 *Address derivation* and `ARCHITECTURE.md` ADR-006.)

```json
{
  "public_key":   "<base64url — ML-DSA-44 public key, 1312 bytes raw>",
  "signature":    "<base64url — ML-DSA-44 signature, 2420 bytes raw>"
}
```

| Field | Type | Required | Notes |
|---|---|---|---|
| `public_key` | `base64url` | Yes | The signing sub-card's ML-DSA-44 public key; the signer's registry address is derived as `keccak256(public_key)` |
| `signature` | `base64url` | Yes | Over canonical RFC 8785 JSON of the stated payload (varies per object) |

---

## 1. CardDocument

> **Superseded in part (2026-12-31):** a card is now a two-part encrypted blob (a proof part and a content part) named by a `did:webvh` DID, not a JSON document pinned to IPFS (`private_card_format.md §4.2`, §4.8). The card id is a hash of the DID identifier; the public key is in the DID log and only checks signatures. `recipient_pubkey` as an address, `ancestry_pubkeys` (now the ancestor list in the proof part, §10), `press_signature` and `press_pubkey` (now the press certificate, §4.5) and `protocol_version` placement follow those sections. Cards are never transferable and hold no personal details (§1.2).

**Stored on:** IPFS  
**Signed by:** Issuer/offerer (`issuer_signature`), then Holder (`holder_signature` countersignature), then Press (`press_signature`, applied last after validation)  
**Serialized for signing:** Canonical RFC 8785 JSON. `issuer_signature` covers the offer (all fields except `recipient_pubkey`, `holder_signature`, `press_signature`, and the press-added `protocol_version` and `press_pubkey`; `ancestry_pubkeys` and `past_keys` — if present — are included). `holder_signature` covers the offer plus `recipient_pubkey` (all fields except `holder_signature`, `press_signature`, `protocol_version` and `press_pubkey`; `ancestry_pubkeys` and `past_keys` — if present — are included). `press_signature` covers the complete countersigned document (all fields except `press_signature`; `ancestry_pubkeys`, `past_keys` — if present — and `press_pubkey` are included). `past_keys` is never in an exclusion list and is immutable from genesis. **Open-offer cards** (§1.0b) have no `issuer_signature` or `holder_signature`; they carry the signed offer and the claim signature instead.

The genesis document of a card. Every card — including policy cards, press sub-cards, and user cards — begins life as a CardDocument posted to IPFS. Its CID is recorded as the initial log head in the Arbitrum One registry.

```json
{
  "active_subcards": [
    "<base64url — ML-DSA-44 public key of an active sub-card, 1312 bytes raw>",
    "..."
  ],
  "ancestry_pubkeys": [
    "<base64url — ML-DSA-44 public key of the immediate parent (issuer card), 1312 bytes raw>",
    "<base64url — ML-DSA-44 public key of the next ancestor up the issuer chain>",
    "...",
    "<base64url — ML-DSA-44 public key of the press card>",
    "<base64url — ML-DSA-44 public key of the press card's issuer (policy card holder), if applicable>",
    "..."
  ],
  "expires_at":        "<ISO 8601 timestamp — optional; the card lapses at this chain time>",
  "holder_signature":  "<base64url — holder's ML-DSA-44 countersignature over the offer including recipient_pubkey (excludes holder_signature, press_signature)>",
  "issued_at":         "<ISO 8601 timestamp>",
  "issuer_card":       "<base64url — mutable pointer in registry of the offerer (issuer) who constructed the offer>",
  "issuer_signature":  "<base64url — offerer's ML-DSA-44 signature over canonical RFC 8785 JSON of the offer (excludes recipient_pubkey, holder_signature, press_signature)>",
  "past_keys": [
    {
      "pubkey":      "<base64url — ML-DSA-44 public key that was previously the recipient_pubkey, 1312 bytes raw>",
      "valid_from":  "<ISO 8601 — start of validity window for this key (typically the issued_at of the card that first used it)>",
      "rotated_at":  "<ISO 8601 — timestamp at which this key was superseded by the next key in the chain>"
    }
  ],
  "policy_id":         "<base64url — CID of the governing policy card>",
  "press_card":        "<base64url — mutable pointer in registry of the press sub-card that validated and registered this card>",
  "press_signature":   "<base64url — press's ML-DSA-44 signature over the complete countersigned document (excludes press_signature), applied last after validation>",
  "protocol_version":  "<string — protocol version in force at issuance, e.g. '0.1'; read from the logic contract via getProtocolVersion()>",
  "recipient_pubkey":  "<base64url — recipient's ML-DSA-44 public key, 1312 bytes raw>",

  "<policy-defined fields>": "..."
}
```

> **RFC 8785 field ordering note:** The JSON example above lists fields in their RFC 8785 canonical order (lexicographic by Unicode code point). The `protocol_version` field sorts between `press_signature` (`press_s` < `proto`) and `recipient_pubkey` (`proto` < `r`). The `active_subcards` field, when present, sorts before `ancestry_pubkeys` (`active_s` < `ancest`). Signing tools that construct the object and then canonicalize it do not need to insert fields in this order — RFC 8785 re-sorts regardless of construction order.

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (the public key derives the address or decrypts the card; `ancestry_pubkeys`; `PressIssuanceRecord`). Authoritative: `private_card_format.md` (the public key only verifies; the content key is separate and sealed).

| Field | Type | Required | Mutable | Notes |
|---|---|---|---|---|
| `active_subcards` | `array of base64url` | No | Yes — codes 510, 511, 512 only | Flat array of ML-DSA-44 public keys (1312 bytes each, base64url) of the holder's currently-active sub-cards. **Not present at genesis** (see §1.1 for the protocol-reserved-field definition); absence means no active sub-cards, not an empty array — though once the field has been added by a code-510 entry, it is legal for it to be `[]` after all sub-cards are removed (the field itself is not deleted by removal, only its entries). Added, modified, and removed only via codes 510 (addition), 511 (removal), 512 (key rotation), each hardcoded to holder-only authorization (`{ "is_holder": true }`), not overridable by any policy's `field_definitions` or `update_policy`. See §1.1. |
| `policy_id` | `cid` | Yes | No | Pinned to the policy at time of issuance |
| `issuer_card` | `card-pointer` | Yes | No | The offerer who constructed and first-signed the offer; used to evaluate `requester_predicate` and verify `issuer_signature` |
| `press_card` | `card-pointer` | Yes | No | Identifies the press that validated and registered the card; used to walk the authorization chain |
| `protocol_version` | `string` | Yes | No | Protocol version string in force at the time of issuance (e.g. `"0.1"`). Set by the press: the press reads `getProtocolVersion()` from the logic contract and includes the returned value in the assembled card document. Covered by all three signatures. Verifiers reject cards whose `protocol_version` is not in their known-versions list. |
| `recipient_pubkey` | `base64url` | Yes | No | Added by holder before countersigning; empty in the offer phase |
| `issued_at` | `timestamp` | Yes | No | Set by the offerer at offer construction |
| `ancestry_pubkeys` | `array of base64url` | Yes | No | Ordered array of ML-DSA-44 public keys (1312 bytes each, base64url) for every ancestor card a verifier must resolve to walk this card's chain to a trusted root. Ordered from immediate parent (the issuer card's public key) up toward the root, covering the issuer chain and the press/policy chain as applicable. Set at issuance; covered by all three signatures. **Root base case:** a card whose own address is a registered trusted root (present in the on-chain `PolicyAuthorizerKeys` table) carries `ancestry_pubkeys: []` — the empty array. `[]` is a legal, signed value; omission of the field is a schema violation. A card whose immediate parent is a registered trusted root likewise carries `[]` (the parent is already the termination point). **This field is always present.** This is an **untrusted hint**: the verifier MUST confirm `keccak256(entry_pubkey)` equals the on-chain address it is resolving for each entry; a wrong or forged pubkey yields an address mismatch or an undecryptable ciphertext and MUST be rejected. Per-link on-chain addresses remain authoritative. |
| `past_keys` | `array of objects` | No | No | **Present only on cards produced by a primary card key rotation** (i.e., cards whose `recipient_pubkey` is a newly generated key replacing a prior key). Absent when inapplicable — a card that has never been the product of a rotation **omits `past_keys` entirely** (protocol convention: absent optional fields must be omitted from the document, not set to `null` or `[]`; the RFC 8785 canonicalizer does not strip `null` values, so `null` in the document would produce different bytes than omission). When present, lists all prior public keys the same holder controlled, **oldest-first**, each with its validity window: `{ "pubkey": "<base64url ML-DSA-44 public key, 1312 bytes>", "valid_from": "<ISO 8601>", "rotated_at": "<ISO 8601>" }`. `valid_from` is the `issued_at` of the first card that used that key; `rotated_at` is the timestamp at which that key was superseded by the next. A holder of the current `recipient_pubkey` can use each `past_keys` entry to derive the content key (`HKDF-SHA3-256(entry.pubkey, info="card-content-v1")`) for log entries produced during that key's validity window. **Provenance:** `past_keys` represents the **holder's** own key history. During a primary-card-key rotation, the holder/wallet supplies their prior-key history to the offerer as part of the rotation request; the offerer includes it verbatim in the assembled offer. The **holder is the authority on their own key history**: although `past_keys` appears in the `issuer_signature` payload (because it is present in the assembled offer the offerer signs), the authoritative attestation is the `holder_signature` — the holder explicitly countersigns, confirming the listed prior keys are their own. `issuer_signature` and `press_signature` also cover the bytes (neither excludes `past_keys`). `past_keys` is immutable after issuance. **Signing coverage:** included in the `issuer_signature` payload (excludes `recipient_pubkey`, `holder_signature`, `press_signature`), the `holder_signature` payload (excludes `holder_signature`, `press_signature`), and the `press_signature` payload (excludes `press_signature` only). `past_keys` is **not** in any exclusion list. See `key_rotation.md §2.3` for full semantics. |
| `issuer_signature` | `base64url` | Yes | No | Offerer signs the offer (all fields except `recipient_pubkey`, `holder_signature`, `press_signature`) |
| `holder_signature` | `base64url` | Yes | No | Holder signs the offer plus `recipient_pubkey` (all fields except `holder_signature`, `press_signature`) |
| `press_signature` | `base64url` | Yes | No | Press signs the complete countersigned document (all fields except `press_signature`), applied last after validating policy compliance |
| `press_pubkey` | `base64url` | Yes | No | *Added 2026-12-11 (D24).* The press's ML-DSA-44 public key (1312 bytes), added by the press with `protocol_version` and covered by `press_signature`. A verifier checks `press_signature` with it only after confirming `keccak256(press_pubkey)` equals `mldsa44_key_hash` in `PressAuthorizations[policy_address][press_address]`, where `press_address` is the press that wrote this document: `CardEntry.last_press_address` while the document is still the card's head, otherwise the `press_address` of the card's `CardRegistered` event (`registry_contract.md` §7). |
| `open_offer` | `OpenCardOffer` | Open-offer cards only | No | *Added 2026-12-11 (D24).* The verbatim signed `OpenCardOffer` (§6) the card was claimed from, including its `issuer_signature`. See §1.0b. |
| `claim_signature` | `base64url` | Open-offer cards only | No | *Added 2026-12-11 (D24).* The claim's `recipient_signature` (§7): the new card's key over canonical RFC 8785 JSON of `{ "offer": open_offer, "recipient_pubkey": recipient_pubkey }`. See §1.0b. |
| `supersedes` | `card-pointer` | No | No | Present only on un-revocation cards: the mutable pointer of the prior card this card corrects. Set by the issuer at genesis. See `card_protocol_spec.md §Background`. |
| `supersession_note` | `text` | No | No | Human-readable explanation of why this card supersedes the one pointed to by `supersedes`. Present only when `supersedes` is set. |
| `expires_at` | `timestamp` | No | No | *Added 2026-11-11.* When present, the card **lapses** at this time, compared with **chain time** (a block timestamp). Signatures made with the card's key before `expires_at` remain valid, the same "historical signatures valid before" semantics as an 8xx revocation (`update_codes.md`). After it, verifiers treat the card as no longer active. Set by the offerer at genesis, covered by all three signatures (it is in no exclusion list), and never changed: renewal means issuing a new card. Any policy may use it. Derived cards (§2.2) always carry it. Absent means the card does not expire. Distinct from `PolicyCardDocument.valid_until`, which is when a press stops issuing under a policy. |

**Signing sequence (three parties, fixed order):**
1. The **offerer's wallet service** assembles the document with all policy-defined fields, `issuer_card`, `press_card`, `issued_at`, `ancestry_pubkeys` (the ordered array of ancestor ML-DSA-44 public keys, from immediate parent toward root), and `past_keys` if applicable (present and oldest-first when this card is the product of a primary card key rotation; omitted otherwise), leaving `recipient_pubkey`, `holder_signature`, `press_signature`, and `protocol_version` absent. (`protocol_version` is added by the press in step 5 — the offerer does not know which version the press will attest to.)
2. The offerer signs canonical RFC 8785 JSON of that offer with the offerer's card key → `issuer_signature`. `ancestry_pubkeys` and `past_keys` (if present) are covered by this signature. `recipient_pubkey` and `protocol_version` are excluded (not yet present).
3. The offer is presented to the recipient, who reviews, generates a fresh ML-DSA-44 keypair, adds `recipient_pubkey`, and signs canonical RFC 8785 JSON of the offer-plus-pubkey → `holder_signature`. `ancestry_pubkeys` and `past_keys` (if present) are covered by this signature. `protocol_version` is excluded (not yet present).
4. The offerer validates the countersigned result (confirms the recipient countersigned the intended offer).
5. The countersigned card is sent to the **press**, which calls `getProtocolVersion()` on the logic contract to obtain the current protocol version string, adds `protocol_version` to the document, validates policy compliance, signs canonical RFC 8785 JSON of the complete document (including `protocol_version`) with its press sub-card key → `press_signature`, posts it to IPFS encrypted under the ADR-006 content key, and registers it on-chain. `ancestry_pubkeys`, `past_keys` (if present), and `protocol_version` are all covered by `press_signature`.

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (the public key derives the address or decrypts the card; `ancestry_pubkeys`; `PressIssuanceRecord`). Authoritative: `private_card_format.md` (the public key only verifies; the content key is separate and sealed).

**Content encryption and the offer phase.** ADR-006 content encryption (`content_key = HKDF-SHA3-256(recipient_pubkey, info="card-content-v1")`, AES-256-GCM) applies only to the **registered** card document the press posts in step 5. The offer-phase document assembled in steps 1–2 (without `recipient_pubkey`, `holder_signature`, or `press_signature`) has no `recipient_pubkey` yet, so the content key is undefined for it. Offer-phase `CardDocument`s are **not** content-encrypted under this scheme. They are conveyed to the prospective recipient either in the clear within the invite payload (e.g. a `mcard://invite` URL) or protected only by the transport / E2E message encryption used to deliver the `card_offer` message (ML-KEM per ADR-007). The distinction is important: the ADR-007 E2E transport encryption that protects the `card_offer` message in transit is separate from the ADR-006 at-rest content encryption that protects the registered card on IPFS. Content encryption begins only at step 5.

**Press dual-key model:** Each press card carries two distinct public keys with separate roles:
- `recipient_pubkey` (ML-DSA-44, 1312 bytes) — the press's IPFS identity key. Used for `press_signature` above and for all content stored on IPFS. Quantum-resistant from day one because IPFS content is permanent.
- secp256r1 key (64 bytes, uncompressed x||y) — the press's on-chain write authorization key. Registered separately in the on-chain `PressAuthorizations` table (not in this CardDocument). Verified via RIP-7212 precompile on each `RegisterCard` / `UpdateCardHead` call. Rotatable; upgradeable to ML-DSA-44 via ADR-012 upgrade path.

These are independent keys. Rotating the secp256r1 on-chain key does not affect the ML-DSA-44 IPFS identity key, and vice versa.

### 1.0a Checking a CardDocument's signatures (added 2026-12-11, D24)

A verifier checks every card it relies on, including each ancestor in a chain walk (`card_verifier.md` §7.3 step 3d). Any failure is a hard rejection with `INVALID_CARD_SIGNATURE`, naming the card and the signature.

1. **Issuer.** For a targeted card, verify `issuer_signature` with the card's own `ancestry_pubkeys[0]` (the issuer is the card's parent), after confirming `keccak256(ancestry_pubkeys[0])` equals `issuer_card`. Skipped only when `ancestry_pubkeys` is `[]` (a root). For an open-offer card, see §1.0b.
2. **Holder.** For a targeted card, verify `holder_signature` with `recipient_pubkey`. For an open-offer card, see §1.0b.
3. **Press.** Verify `press_signature` with `press_pubkey`, after the `mldsa44_key_hash` check in the `press_pubkey` row above. A press that has since been revoked keeps its authorization entry and key hash, so its earlier cards still verify.

For a card whose head is a `LogEntry`, steps 1–3 apply to the genesis document (`history[0]`), and the entry's own `press_signature` is checked the same way: `keccak256(press_signature.public_key)` must equal the `mldsa44_key_hash` for `CardEntry.last_press_address`, the press that wrote the head.

### 1.0b Open-offer cards (added 2026-12-11, D24)

A card claimed from an `OpenCardOffer` (§6) is assembled by the press from the offer: `policy_id`, `issuer_card`, `press_card` and every entry of `proposed_fields` as top-level fields, plus `issued_at`, `ancestry_pubkeys` (at least `[issuer_pubkey]`), `recipient_pubkey`, `protocol_version` and `press_pubkey`. It also carries `open_offer` (the verbatim offer) and `claim_signature`, and it has no `issuer_signature` or `holder_signature`. A verifier:

1. confirms `keccak256(open_offer.issuer_pubkey)` equals `open_offer.issuer_card`, and verifies `open_offer.issuer_signature` with `open_offer.issuer_pubkey` (§6);
2. verifies `claim_signature` with `recipient_pubkey` over `{ "offer": open_offer, "recipient_pubkey": recipient_pubkey }`;
3. confirms the card agrees with the offer: `policy_id` and `issuer_card` are equal, each `proposed_fields` entry equals the card's top-level field of the same name, and `ancestry_pubkeys[0]` equals `open_offer.issuer_pubkey`;
4. checks `press_signature` as in §1.0a step 3.

### 1.1 Protocol-Reserved Updatable Fields

> **Changed (2026-12-31):** `active_subcards` is removed; the primary card holds `subcard_epoch` (u32, holder-only, never decreases) instead (`plans/private-card-format/design-subcards-open-offers.md §1.8`). `successor` follows `private_card_format.md §7.3` (only an issuer-signed link moves an identity). Revocation fields follow `private_card_format.md §7.1`: a revoked card never becomes active again.

These fields are NOT present at genesis. They are added to an existing card via a 1xx `LogEntry` and are enforced by the press and verifiers regardless of the card's policy `field_definitions`. They may not be redefined or overridden by any policy.

| Field | Type | Authorization | Codes | Meaning |
|---|---|---|---|---|
| `successor` | `card-pointer` | Codes 100, 101: `{ "is_holder": true }`. Code 102: `{ "is_issuer": true }` with 72-hour pending window. | 100, 101, 102 | Mutable pointer of the card that supersedes this one. May be set at most once; once effective, it is immutable. See `key_rotation.md §8`. |
| `active_subcards` | `array of base64url` | Codes 510, 511, 512: `{ "is_holder": true }`, hardcoded — **not policy-configurable, not overridable by any policy's `field_definitions` or `update_policy`.** This is a hard protocol limit for this version of the protocol, not a default that policies may loosen or tighten. | 510, 511, 512 | Flat array of the holder's currently-active sub-card ML-DSA-44 public keys (1312 bytes each). Not present at genesis; added by the first code-510 entry. Entries are deleted outright from the array on removal (code 511) or rotation (code 512) — the array always reflects the live/current set; historical additions and removals are recorded permanently in the primary card's append-only log, not in the field itself. See `subcards.md` and `update_codes.md §5xx`. |

| `domain_binding` | `DomainBindingAttestation` (§17) | Code 520: `{ "is_holder": true }`, hardcoded, **plus** a valid attestation (§17) naming this card. Not policy-configurable. | 520 | Binds a **login service card** (a card under the login service branch, `subcards.md §Server Cards`) to a DNS domain for card login. Set at most once; immutable once set. To change domains, the site operator gets a new login service card. A press rejects code 520 on a card not under the login service branch. See `process_specs/card_login.md` Phase 0. |

A code-102 `successor` entry carries a `pending_until` field and is not effective until that timestamp is reached without a holder-submitted code-103 cancellation. See `key_rotation.md §2.6`.

**Codes 510/511/512 scope.** These three codes apply only to `LogEntry` records on the **primary card's own log** — they record changes the holder makes to their own `active_subcards` directory. This is distinct from the general prohibition on 5xx updates targeting a **sub-card's** log, which remains prohibited per `process_specs/subcard_creation_policy.md §Update Card Content`. A code-510/511/512 entry is never posted to a sub-card's log; it is always posted to the primary card's log by the primary card's own holder key.

- **Code 510 (subcard addition):** `field_updates` sets `active_subcards` to the current array plus one new pubkey (or, if the field is absent, initializes it to a single-element array).
- **Code 511 (subcard removal):** `field_updates` sets `active_subcards` to the current array with exactly one pubkey deleted.
- **Code 512 (subcard key rotation):** `field_updates` sets `active_subcards` to the current array with exactly one old pubkey replaced by exactly one new pubkey in a single atomic entry (not a separate 511 + 510 pair) — see `registry_contract.md` for the corresponding on-chain rotation path.

In all three cases, the press and every verifier reject the entry unless it is signed by the card's own holder key, regardless of what the governing policy's `update_policy` states — the authorization predicate above is hardcoded and takes precedence over any policy-supplied value for this field.

---

## 2. PolicyCardDocument

> **Changed (2026-12-31):** the policy adds `open_offer_limits`, `subcard_max_validity_days`, `max_active_subcards`, `allow_open_offers`, and lists of issuers, revokers and updaters (several, or the rule "all cards under this policy may revoke"; no single card); `approved_presses` is retired (the governance record lists presses, `press_registry.md §8.1`). A policy may name a range of cards that can update it. See `private_card_format.md §4.3`, §4.8, §7.3; `plans/private-card-format/design-subcards-open-offers.md §3.2`. No policy field may carry personal details (`private_card_format.md §1.2`).

**Stored on:** IPFS  
**Is a:** CardDocument (same protocol-required fields plus the policy fields below)

A policy card is a CardDocument whose content defines the rules for a class of cards. All the protocol-required fields of CardDocument apply, including `ancestry_pubkeys`. The additional fields below are the policy's own field values (analogous to the policy-defined fields of any card, but standardised across all policies).

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (the public key derives the address or decrypts the card; `ancestry_pubkeys`; `PressIssuanceRecord`). Authoritative: `private_card_format.md` (the public key only verifies; the content key is separate and sealed).

**`ancestry_pubkeys` on policy cards:** Policy cards have ancestry chains (the authorizer's card chain, and for press-issued policies, the press chain as well). The `ancestry_pubkeys` array is required on policy cards and follows the same convention as for ordinary cards: ordered from the immediate parent (the authorizer/issuer card's public key) up toward the root of the trust chain. A verifier walking the policy creation chain to evaluate `policy_creation` constraints uses the same `ancestry_pubkeys` hint and the same binding check (`keccak256(entry_pubkey)` must equal the on-chain address being resolved). **Root base case for policy cards:** a self-rooted trusted-root policy card — one whose own address is registered in `PolicyAuthorizerKeys` — carries `ancestry_pubkeys: []`. The empty array `[]` is the valid, signed value for this case; the field is still REQUIRED and MUST be present (not omitted).

```json
{
  "policy_id":        "<base64url — CID of the meta-policy governing this policy card>",
  "issuer_card":      "<base64url — mutable pointer in registry of the policy authorizer's card>",
  "recipient_pubkey": "<base64url — administrator's ML-DSA-44 public key>",
  "issued_at":        "<ISO 8601 timestamp>",
  "ancestry_pubkeys": [
    "<base64url — ML-DSA-44 public key of the authorizer (issuer) card, 1312 bytes raw>",
    "<base64url — ML-DSA-44 public key of the next ancestor up the issuer chain>",
    "..."
  ],
  "issuer_signature": "<base64url — authorizer's signature over the offer>",
  "holder_signature": "<base64url — administrator's countersignature>",

  "field_definitions": [
    {
      "name":          "<field name>",
      "type":          "<text | base64url | integer | number | boolean | date | timestamp | cid | card-pointer | card-pointer-array | append-only-array>",
      "required":      true,
      "description":   "<human-readable description>",
      "update_policy": { "<predicate expression>" },
      "<type-specific validation options>": "..."
    }
  ],
  "recipient_predicate":   { "<optional card predicate expression>" },
  "requester_predicate":   { "<optional card predicate expression>" },
  "auditors":              ["<press card document CID>", "..."],
  "approved_presses":      ["<press card document CID>", "..."],
  "approved_notaries":     ["<base64url card-pointer — optional; notary cards, §20>", "..."],
  "notary":                { "<optional — notary section, §2.1>": "..." },
  "valid_until":           "<ISO 8601 timestamp — optional>",
  "allow_open_offers":     false,
  "subcard_capabilities":  ["<optional — message types its cards' sub-cards may carry in capabilities (D25)>", "..."],
  "revocation_permissions": {
    "8xx": { "<predicate expression>" },
    "9xx": { "<predicate expression>" }
  },
  "notes":               ["<text>"],
  "preferred_services":  [
    { "origin": "<https origin>", "name": "<text>", "icon": "<cid — optional>", "description": "<text — optional>" }
  ],
  "policy_creation":     {
    "field_restrictions": [
      {
        "name":       "<field name>",
        "required":   true,
        "prohibited": false,
        "type":       "<optional — required type>",
        "regex":      "<optional — for text fields>"
      }
    ]
  },
  "details_requests":    [
    {
      "field":      "<holder details field name — standard (display_name, photo, pronouns, unit, phone, email, note) or x- prefixed>",
      "type":       "<Field Type System type — required for x- fields, ignored for standard fields>",
      "purpose":    "<human-readable reason shown to the holder>",
      "recipients": "issuer | members | issuer_and_members",
      "audience":   { "<optional suggested card predicate>" }
    }
  ]
}
```

| Field | Type | Required | Notes |
|---|---|---|---|
| `field_definitions` | array | Yes | Schema for cards issued under this policy |
| `recipient_predicate` | predicate | No | Chain predicate the recipient must satisfy; absent = unconstrained |
| `requester_predicate` | predicate | No | Chain predicate the requester must satisfy; absent = unconstrained |
| `auditors` | `card-pointer-array` | No | Card addresses that the press notifies at issuance time by delivering a `PressIssuanceRecord` via E2E encrypted message. See `PressIssuanceRecord` §11 and press spec §5.6. |
| `approved_presses` | `card-pointer-array` | No | Presses that may write to this policy's cards, each by the CID of its published press card document (the `press_card` value); see `card_protocol_spec.md` §1 |
| `valid_until` | `timestamp` | No | Press rejects issuance requests after this time |
| `allow_open_offers` | `boolean` | No | Default `false`; must be `true` to permit open card offers under this policy |
| `subcard_capabilities` | array of `text` | No | The message types that a sub-card of a card under this policy may carry in `capabilities` (§16): its scope. Absent means no limit. An empty array means its cards can't authorize sub-cards that sign anything. The wallet, the press and every verifier enforce it (§16 step 10a). Added 2026-12-11 (D25). |
| `revocation_permissions` | object | No | Predicates controlling who may post 8xx and 9xx entries; defaults to holder-or-issuer for 8xx, issuer-only for 9xx |
| `notes` | `append-only-array` of `text` | No | Append-only annotations |
| `policy_creation` | object | No | Constraints on policies that holders of this policy's cards may create |
| `approved_notaries` | `card-pointer-array` | No | *Added 2026-11-11.* Notary cards (§20) that may serve jobs under this policy. Read from the policy's **current** head; removing an entry stops new jobs and new inputs at once. For derived-card template policies (§2.2), the on-chain `PressAuthorizations` entry is authoritative for writes, as for presses (ADR-011). Default update policy `{ "is_holder": true }`. |
| `notary` | object | No | *Added 2026-11-11.* Present on a **notary policy**. Defines the program, its inputs and outputs, who may take part, and the privacy bounds. See §2.1. Default update policy `{ "is_issuer": true }` for the whole section. |
| `preferred_services` | `service-array` | No | Services card holders can log in to (card login). **Absent** = inherit the nearest ancestor policy's list along the issuance chain (§8.1); **present, including `[]`** = this list replaces the inherited one. Entries: `origin` (`https:` origin, unique), `name`, optional `icon` (CID), optional `description`. Read from the live policy head. Updated with code 302. See `card_protocol_spec.md §1`. Added 2026-11-08. |
| `details_requests` | array | No | Holder details the policy's administrator asks members to share at acceptance. Field names and purposes only, never values. Every request is optional and never gates issuance. Declared only here, never on offers. Default update policy `{ "is_holder": true }`. See `holder_details.md §3` |


### 2.1 Notary Section

*Added 2026-11-11 (ADR-013).* A **notary policy** is a `PolicyCardDocument` with a `notary` section. It names a WASM program and says who may open jobs, who may contribute inputs, what the output looks like, who receives it, and the privacy bounds the runtime enforces. The program computes the output; the policy, not the program, decides where it goes.

**`field_definitions` on a notary policy:**
- For an aggregation or vote policy, nothing is issued under it, so `field_definitions` is `[]`. The field stays required.
- For a derived-card template policy (§2.2), it describes the derived card.

**Not to be confused with the top-level predicates.** The top-level `requester_predicate` and `recipient_predicate` keep their usual meaning: who may request issuance under the policy, and who may receive a card. The notary predicates below have different names so they can't be mistaken for them.

**Pinning.** Jobs pin the policy state they were opened against (`NotaryJob.policy_state_cid`, §21). Wallets refuse a job whose pinned `notary` section or `approved_notaries` differs from the current head.

```json
"notary": {
  "contributor_predicate":   { "<card predicate; may use parameter references>" },
  "derived_card":            { "<output_action \"card\" only — see below>" },
  "input_replacement":       "reject_duplicates | latest_wins",
  "input_schema":            [ { "<field definition, without update_policy>" } ],
  "isolation":               "shared | dedicated",
  "job_requester_predicate": { "<optional card predicate>" },
  "limits":                  { "fuel": 0, "max_inputs": 0, "memory_pages": 0, "wall_ms": 0 },
  "mode":                    "aggregate | per_input",
  "output_action":           "statement | card",
  "output_recipients":       { "cards": ["<card-pointer>"], "job_requester": true, "public": false },
  "output_schema":           [ { "<field definition, with optional privacy transforms>" } ],
  "parameter_bounds":        [ { "<field definition>" } ],
  "platform":                "aws-nitro-enclaves",
  "privacy":                 { "k_min": 5 },
  "program_cid":             "<CIDv1, raw codec, sha2-256, of the WASM module>",
  "retention":               "none",
  "revocation_propagation":  { "<output_action \"card\" only — see below>" }
}
```

| Field | Type | Required | Notes |
|---|---|---|---|
| `program_cid` | `cid` | Yes | CIDv1, `raw` codec, sha2-256. The **program hash** is this CID's digest, which equals SHA-256 of the module bytes. |
| `mode` | `text` | Yes | `"aggregate"`: one output per job, computed at close from all counted inputs. Votes are aggregate jobs. `"per_input"`: a standing job with one output per input, and the job key rotated every `key_period` (§21). |
| `input_schema` | `field-definition-array` | Yes | Schema for the contributor's `payload` (§23), in the field type system (`card_protocol_spec.md` §The Field Type System) without `update_policy` |
| `input_replacement` | `text` | Yes | `"reject_duplicates"`: the first valid input per contributor counts. `"latest_wins"`: the input with the highest contributor-signed `revision` counts. A contributor is identified by their primary card's **root key**: `past_keys[0].pubkey` if present, otherwise `recipient_pubkey`. A key rotation therefore doesn't create a second contributor. |
| `contributor_predicate` | `card-predicate` | Yes | Evaluated on the contributor's primary card chain. May contain parameter references (below). |
| `job_requester_predicate` | `card-predicate` | No | Evaluated on the job requester's card chain. Absent means anyone may open a job. `{ "is_holder": true }` means only the policy holder. |
| `parameter_bounds` | `field-definition-array` | No | The job parameters (§21 `parameters`) and their limits (`min`, `max`, `regex`, `enum`). Absent means the job takes no parameters. |
| `output_schema` | `field-definition-array` | Yes | The program's output. Field types in v1 are `integer`, `boolean`, and `text` with a required `enum`. Must equal the module's `notary.output_schema` custom section byte for byte after RFC 8785 canonicalization (`object_specs/notary_runtime.md`, program admission). |
| `output_action` | `text` | Yes | `"statement"`: a notarization (§27) is produced. `"card"`: a derived card (§2.2). |
| `output_recipients` | object | If `statement` | `{ "public": boolean, "job_requester": boolean, "cards": card-pointer-array }`. If `public` is false, the output is sent only to the listed parties, encrypted as card messages. Absent for `"card"`, where the derived card always goes to the presenting holder. |
| `retention` | `text` | Yes | `"none"`, the only v1 value |
| `platform` | `text` | Yes | `"aws-nitro-enclaves"`. `"simulator"` is valid only for verifiers configured to accept the simulator's test root. |
| `isolation` | `text` | Yes | `"shared"`: the program may share an enclave with other jobs; allowed only if `program_cid` is on the program allowlist (§34). `"dedicated"`: the program runs alone in its enclave. |
| `privacy` | object | Yes | `{ "k_min": integer ≥ 1 }`. If fewer than `k_min` contributors are counted, the output is the fixed value `{ "insufficient_participation": true }`. The key `"dp"` is reserved for differential privacy, which is specified but not supported in v1; a runtime refuses a policy that sets it. |
| `limits` | object | No | `{ "fuel", "memory_pages", "wall_ms", "max_inputs" }` (integers). Each must be at or below the runtime's ceiling. Absent fields take the runtime defaults. |
| `derived_card` | object | If `card` | Issuance parameters (below) |
| `revocation_propagation` | object | If `card` | Revocation propagation parameters (below) |

**Privacy transforms.** `output_schema` integer fields may carry these. The runtime applies them in order to whatever the program returns:
1. `clamp: [min, max]`
2. Either `round_to: r` (to the nearest multiple of `r`, ties to even, in integer arithmetic) or `buckets: [e0, e1, …]` (the value becomes the largest edge ≤ it; requires `clamp` with `min = e0`). Not both.
3. `suppress_cell_below_k: k` (if `0 < value < k` the field is omitted; the field must be declared `required: false`).

The transforms guarantee that the output stays within the declared ranges and granularity whatever the program does. They do not make an arbitrary program private. For that, rely on the program allowlist (§34).

**Parameter references.** Inside a `notary` section only, a predicate leaf's value may be `{ "param": "<parameter name>" }` instead of a literal. Before the predicate is evaluated, the reference is replaced by the value of that parameter in the job's signed `parameters`. Example: `{ "issued_under_template": { "param": "source_policy" } }`. See `card_protocol_spec.md` §The Predicate System.

**`derived_card`** (`output_action: "card"`). All durations are ISO 8601. Defaults and bounds are in `process_specs/derived_card_revocation_propagation.md`.

| Field | Type | Default | Notes |
|---|---|---|---|
| `source_kind` | `text` | `"card"` | What the derived card is derived from. `"card"`: a presented source card, as in §2.2. `"web_evidence"`: **reserved** for cards derived from a verified HTTPS response (for example a zkTLS attestor claim), specified later (`card_protocol_spec.md §9`, P2). A v1 runtime refuses a policy with any value other than `"card"` (`ADM_FEATURE_UNSUPPORTED`, `object_specs/notary_runtime.md` §11), and a v1 verifier rejects such a derived card (`card_verifier.md` Stage 5 step 3a). |
| `nullifier_period` | duration | `P7D` | The length of an issuance period. Periods are aligned to multiples of this length from the Unix epoch, and every card issued for a period expires at its end. |
| `renewal_window` | duration | `P2D` | How long before a period ends a holder may get a card for the next period |
| `issuance_batch_interval` | duration | `PT6H` | Cards are released only at these boundaries |
| `min_batch_size` | integer | 5 | Smallest release batch |
| `min_anonymity_set` | integer | 10 | Holders who must share a card's issuer, `source_policy`, `projected` value and period before any such card is released |

**`revocation_propagation`** (`output_action: "card"`)

| Field | Type | Default | Notes |
|---|---|---|---|
| `mode` | `text` | — | `"expiry_only"`, `"sealed_link"`, or `"escrowed_link"` (specified; refused by v1 runtimes) |
| `propagated_codes` | array | `["8xx","9xx"]` | Source-card codes that trigger propagation: integers, or `"8xx"` / `"9xx"` ranges |
| `derived_code` | `text` or integer | `"range"` | `"range"`: 8xx becomes 820 and 9xx becomes 920. An integer: always that code. |
| `min_delay` | duration | `PT24H` | |
| `batch_window` | duration | `PT24H` | |
| `min_revocation_batch` | integer | 3 | |

**Example** (a vote policy; the ellipsis stands for the ordinary `CardDocument` fields):

```json
{
  "approved_notaries": ["<notary card A>", "<notary card B>"],
  "field_definitions": [],
  "notary": {
    "contributor_predicate": { "issued_under_template": "<club membership policy CID>" },
    "input_replacement": "latest_wins",
    "input_schema": [
      { "description": "Ballot choice", "enum": ["yes", "no", "abstain"], "name": "choice", "required": true, "type": "text" }
    ],
    "isolation": "shared",
    "job_requester_predicate": { "is_holder": true },
    "mode": "aggregate",
    "output_action": "statement",
    "output_recipients": { "cards": [], "job_requester": true, "public": true },
    "output_schema": [
      { "description": "Yes votes", "name": "yes", "required": true, "type": "integer" },
      { "description": "No votes", "name": "no", "required": true, "type": "integer" },
      { "description": "Abstentions", "name": "abstain", "required": true, "type": "integer" }
    ],
    "parameter_bounds": [
      { "description": "Question shown to voters", "name": "question", "regex": "^.{1,280}$", "required": true, "type": "text" }
    ],
    "platform": "aws-nitro-enclaves",
    "privacy": { "k_min": 5 },
    "program_cid": "<CID of the vote template>",
    "retention": "none"
  },
  "...": "..."
}
```

### 2.2 Derived-Card Template Policies

*Added 2026-11-11 (ADR-013).* Derived cards are issued **only** under a small set of governance-registered **template policies**, one per audited `derive` program. They are held and registered by the PressRegistryBody. Communities don't create derived-card policies. Anyone may open a derived-card job under a template, naming the source policy in the job's `parameters` (§21).

A template policy `T`:
- has `notary.output_action: "card"` and `notary.mode: "per_input"`;
- omits `job_requester_predicate`;
- has `contributor_predicate: { "issued_under_template": { "param": "source_policy" } }`;
- has `parameter_bounds` defining `source_policy` (`cid`) and `projected_fields` (an array of source field names, bounded per template; `min_count` is 0, so a **bare membership claim** with no projected fields is allowed, and then `projected` is `"{}"`). Every named field must be `derivable` at the source policy's **current head** (`card_protocol_spec.md §1`; `derived_card_revocation_propagation.md` §3, D5). The bare claim is never subject to that check;
- has fixed `field_definitions`:

| Field | Type | Notes |
|---|---|---|
| `source_policy` | `cid` | The policy the presented source card was issued under |
| `projected` | `text` | RFC 8785 canonical JSON of an object whose members are the requested source fields, under their **source-policy names**, with values copied verbatim. There is no free-text claim label. (`text` is used because the field type system has no object type.) |
| `dup_tag` | `base64url` | 32 bytes. Equal for two cards derived from the same source card for the same period, by any notary serving `T`. Not computable without a key held only in enclaves. See `derived_card_revocation_propagation.md`. |

Every derived card also carries `expires_at` (§1), the end of its period.

**Source kinds.** Everything in this section describes templates with `derived_card.source_kind: "card"` (§2.1), the only kind in v1. The value `"web_evidence"` is reserved for a later template kind that derives a card from a verified HTTPS response rather than a source card (`card_protocol_spec.md §9`, P2). Such a template would replace `source_policy` and `contributor_predicate` with an evidence check, and key `dup_tag` on a hash of the external account identifier instead of the root source key. It is reserved so that adding it later is a new value, not a breaking change.

**Who signs what:**
- `issuer_card` and `press_card` are the issuing notary card (§20), and its enclave-held key signs both `issuer_signature` and `press_signature`.
- `recipient_pubkey` is a fresh key the holder generates for this card.
- `ancestry_pubkeys` is `[<notary card public key>, <T's public key>]`.
- `press_pubkey` (§1, D24) is the notary card's own key, the same as `ancestry_pubkeys[0]`: the notary card is the press. Its `PressAuthorizations` entry under T carries that key's hash.

**Other fields:**
- `T.auditors` is absent. No `PressIssuanceRecord` is sent for derived cards (§11 exception).
- `T.revocation_permissions` allows each approved operator's current notary card through `card_field_matches` on the notary card's `operator_card` field, and keeps `{ "is_holder": true }` in `8xx` so holders can surrender:
  ```json
  "revocation_permissions": {
    "8xx": { "any_of": [ { "is_holder": true },
      { "card_field_matches": { "template": "<NotaryCardPolicy CID>", "field": "operator_card", "regex": "^<operator card>$" } } ] },
    "9xx": { "any_of": [
      { "card_field_matches": { "template": "<NotaryCardPolicy CID>", "field": "operator_card", "regex": "^<operator card>$" } } ] }
  }
  ```
  Each further operator adds one more `card_field_matches` alternative. The template's holder updates `revocation_permissions` when operators join or leave.

---

## 3. LogEntry

> **Superseded in part (2026-12-31):** updates use the update header and the DID log (`private_card_format.md §3`, §4.4); the press certificate replaces the press signature on the log head. Codes in `update_codes.md` still name the kind of change.

**Changelog:** Fix #7 (`plans/spec-consistency/inconsistencies/phase-1-consolidated-fixes.md`) — corrected the worked example's `"version"` value below to match this section's own rule that version 1 is the first post-genesis entry.

**Stored on:** IPFS (chained via `prev_log_root`; also self-describing via `history`)  
**On-chain pointer:** Arbitrum One registry entry for the card points to the current log head CID  
**Signed by:** Updater (`intent_signature`) then Press (`press_signature`)  
**Serialized for signing:**
- `intent_signature` covers canonical RFC 8785 JSON of the `UpdateIntentPayload` (see §4)
- `press_signature` covers canonical RFC 8785 JSON of the complete `LogEntry` document excluding the `press_signature` field itself

**Amended 2026-07-16** (see `plans/spec-consistency/`): a `LogEntry` now reposts the card's complete current field state (`card_state`) and carries a flat `history` array of every predecessor object's CID, rather than requiring a reader to walk `prev_log_root` backward one hop at a time to reconstruct current state or full provenance. `prev_log_root` is retained as the hash-chain integrity link (this entry cryptographically commits to the exact CID it supersedes); `history` is a convenience index over the same chain, always ending in `prev_log_root`'s own value.

Every post-genesis state change to a card — field updates, annotations, and revocations — is a LogEntry appended to the card's IPFS log. The log is a singly-linked list; each entry points back to the prior head via `prev_log_root`, and separately lists every prior CID in `history`. The Arbitrum One registry tracks only the current head CID.

```json
{
  "version":         1,
  "code":            300,
  "entry_type":      "field_update",
  "prev_log_root":   "<base64url — CID of the prior log entry (or genesis CardDocument for version 1)>",
  "history": [
    "<base64url — CID of the genesis CardDocument>",
    "<base64url — CID of LogEntry version 1>",
    "..."
  ],
  "card_state": {
    "<policy-defined field or protocol-reserved field>": "<its complete current value, post this entry's update>"
  },

  "field_updates": [
    { "field": "<field name>", "value": "<new value>" }
  ],

  "revocation": {
    "effective_date": "<ISO 8601 timestamp>",
    "note":           "<optional human-readable explanation>"
  },

  "notify_holder":   true,
  "updater_message": "<optional text — included in holder notification if notify_holder is true>",

  "intent_signature": {
    "public_key":   "<base64url — updater's ML-DSA-44 public key>",
    "signature":    "<base64url — sig over canonical RFC 8785 JSON of the UpdateIntentPayload>"
  },
  "press_signature": {
    "public_key":   "<base64url — press's ML-DSA-44 public key>",
    "signature":    "<base64url — sig over canonical RFC 8785 JSON of the complete LogEntry excluding press_signature>"
  }
}
```

| Field | Type | Required | Notes |
|---|---|---|---|
| `version` | `integer` | Yes | Monotonically increasing; version 1 is the first post-genesis entry |
| `code` | `integer` | Yes | 100–999; present in **all** entries, not only revocations. Determines `entry_type`. |
| `entry_type` | `text` | Yes | `"field_update"` for codes 1xx–7xx; `"revocation"` for codes 8xx–9xx |
| `prev_log_root` | `cid` | Yes | CID of the prior log entry; genesis CardDocument CID for `version == 1`. The hash-chain integrity anchor — this entry's signatures cover this value, so it cannot be forged after signing. |
| `history` | `array of cid` | Yes | Ordered oldest-first (genesis CID first), listing every predecessor IPFS object's CID for this card **excluding this entry's own CID** (which the reader derives after fetching). For `version == 1`, `history` is `["<genesis CardDocument CID>"]`, identical to `[prev_log_root]`. For every later version, `history = [...prior entry's history, prior entry's own CID]`, so its last element always equals this entry's own `prev_log_root`. Lets a reader reconstruct full provenance (every CID this card has ever had) from a single fetch of the current head, with no backward IPFS walk. See "Provenance verification" below for the on-chain cross-check. |
| `card_state` | object | Yes | The card's complete current field state — every policy-defined field plus any protocol-reserved field (`active_subcards`, `successor`, etc.) — with this entry's own `field_updates`/`revocation` already applied. Same field *set* as the genesis `CardDocument`'s policy-defined fields, but this object is not itself a `CardDocument`: it carries no `issuer_signature`/`holder_signature`/`press_signature`/`ancestry_pubkeys`/`recipient_pubkey` (those are genesis-only and immutable; see §1). Lets a reader learn a card's current values from the current head object alone, with no need to fold `field_updates` across every entry in the log. |
| `field_updates` | array | Conditional | Present for codes 1xx–7xx; absent for 8xx–9xx. Retained (alongside `card_state`) as the explicit, minimal record of exactly what this entry changed — useful for audit trails and for evaluating `update_policy` predicates against a single field's before/after, without diffing two full `card_state` snapshots. |
| `revocation` | object | Conditional | Present for codes 8xx–9xx; absent for 1xx–7xx |
| `revocation.effective_date` | `timestamp` | Yes (if revocation) | May predate the posting date |
| `revocation.note` | `text` | No | Human-readable context |
| `notify_holder` | `boolean` | Yes | Defaults to `true`; set `false` to suppress holder notification |
| `updater_message` | `text` | No | Forwarded to holder in the HTTPS notification |
| `intent_signature` | SignatureEntry | Yes | Updater's signature over the UpdateIntentPayload |
| `press_signature` | SignatureEntry | Yes | Press's signature over the complete LogEntry, including `history` and `card_state` |

**Code → entry_type mapping:**

| Code range | `entry_type` | `field_updates` | `revocation` |
|---|---|---|---|
| 1xx–7xx | `"field_update"` | Present | Absent |
| 8xx–9xx | `"revocation"` | Absent | Present |

**Provenance verification.** `history` is a claim made by the press that assembled and signed this `LogEntry` — it is not separately stored on-chain; the registry contract's `CardEntries` mapping (§14) still stores only the current `log_head_cid`, unchanged by this amendment. A verifier or auditor that needs cryptographic assurance the reported `history` is genuine (rather than trusting the press's self-consistency) reconstructs the ground-truth CID sequence by replaying that card's `CardRegistered` (genesis, `initial_log_cid`) and `CardHeadUpdated` (each subsequent entry, `new_log_cid`) events from the registry contract — both events are already emitted per write today (`registry_contract.md §7`) — and confirms the replayed sequence matches `history` plus this entry's own CID, in the same order. This is a strict-verification step for auditors and any verifier that must not merely trust the press; a reader fetching a single card only needs today's existing check (the on-chain `log_head_cid` matches the CID of the object actually fetched) to trust that object's content — `history`/`card_state` do not introduce a new mandatory on-chain check for routine reads.

---

## 4. UpdateIntentPayload

**Transmitted to:** Press (via HTTPS)  
**Signed by:** Updater  
**Serialized for signing:** Canonical RFC 8785 JSON of this object; becomes the `intent_signature` payload

The object the updater signs before submitting to a press. The press validates predicates against this payload and, if valid, assembles it into a LogEntry by adding `version`, `prev_log_root`, and `press_signature`.

```json
{
  "target_card":  "<base64url — mutable pointer in registry of the card being updated>",
  "updater_card": "<base64url — mutable pointer in registry of the updater's card>",
  "code":          300,
  "field_updates": [
    { "field": "<field name>", "value": "<new value>" }
  ],
  "revocation": {
    "effective_date": "<ISO 8601 timestamp>",
    "note":           "<optional>"
  },
  "notify_holder":   true,
  "updater_message": "<optional>",
  "note":            "<optional human-readable note>",
  "timestamp":       "<ISO 8601 timestamp — replay prevention>"
}
```

| Field | Type | Required | Notes |
|---|---|---|---|
| `target_card` | `card-pointer` | Yes | The card being updated |
| `updater_card` | `card-pointer` | Yes | The updater's card; used to evaluate `update_policy` predicates |
| `code` | `integer` | Yes | 100–999 |
| `field_updates` | array | Conditional | Present for codes 1xx–7xx; null or absent for 8xx–9xx |
| `revocation` | object | Conditional | Present for codes 8xx–9xx; null or absent for 1xx–7xx |
| `notify_holder` | `boolean` | Yes | Copied verbatim into the LogEntry |
| `updater_message` | `text` | No | Copied verbatim into the LogEntry |
| `note` | `string?` | No | Optional human-readable note attached to this update intent |
| `timestamp` | `timestamp` | Yes | Prevents replay; press rejects intents with stale timestamps |

The intent does **not** include `version` or `prev_log_root` — those are added by the press when assembling the LogEntry.

---

## 5. SignedMessageEnvelope

**Transmitted via:** OHTTP (optional) / HTTPS  
**Signed by:** One or more card holders (parallel co-signing)  
**Serialized for signing:** Canonical RFC 8785 JSON of the `payload` object only (not the outer envelope)

The primary object for card-authenticated communication and for authentication responses (§9). The canonical envelope format is defined in `messaging_protocol.md §1`; this section is the normative schema reference.

```json
{
  "payload": {
    "type":        "<message type — see messaging_protocol.md §2>",
    "content":     { "<type-specific fields — structure defined per type in messaging_protocol.md §2>" },
    "senders":     ["<base64url — mutable pointer of sender's primary card>", "..."],
    "recipients":  ["<base64url — mutable pointer>", "..."],
    "timestamp":   "<ISO 8601 timestamp>",
    "in_reply_to": "<base64url — hash of prior payload — optional>",
    "edit_of":     "<base64url — hash of prior payload — optional; mutually exclusive with retracts and forwards>",
    "retracts":    "<base64url — hash of prior payload — optional; mutually exclusive with edit_of and forwards>",
    "forwards":    "<base64url — hash of the original payload being forwarded — optional; mutually exclusive with edit_of and retracts; see ForwardPackage below>"
  },
  "signatures": [
    {
      "public_key":   "<base64url — ML-DSA-44 public key>",
      "signature":    "<base64url — sig over canonical RFC 8785 JSON of the payload object>"
    }
  ],
  "holder_details": { "<optional HolderDetailsAttachment — §36; outside the signed payload>" }
}
```

| Field | Type | Required | Notes |
|---|---|---|---|
| `payload.type` | `text` | Yes | Message type identifier; determines the `content` schema |
| `payload.content` | `object` | Yes | Type-specific content; structure defined per type in `messaging_protocol.md §2` |
| `payload.senders` | `card-pointer-array` | Yes | Primary card mutable pointers of the sending parties; parallel to `signatures` |
| `payload.recipients` | `card-pointer-array` | Yes | Mutable pointers of intended recipients; part of the signed payload |
| `payload.timestamp` | `timestamp` | Yes | ISO 8601; replay prevention |
| `payload.in_reply_to` | `base64url` | No | Hash of the payload this is replying to |
| `payload.edit_of` | `base64url` | No | Hash of the payload this supersedes; mutually exclusive with `retracts` and `forwards` |
| `payload.retracts` | `base64url` | No | Hash of the payload being retracted; mutually exclusive with `edit_of` and `forwards` |
| `payload.forwards` | `base64url` | No | Hash of the original payload being forwarded; mutually exclusive with `edit_of` and `retracts`. Set only on the `forward_envelope` of a `ForwardPackage` (§5.1) |
| `signatures` | array of SignatureEntry | Yes | One entry per signer; each covers the same canonical payload bytes |
| `holder_details` | HolderDetailsAttachment | No | Holder-supplied details shared with this message's recipients (§36). Outside `payload`, so it is not part of the message ID and can be stripped without invalidating any signature. MUST NOT appear on automated message types (see `holder_details.md §5`) |

The **message ID** is the hash of the canonical RFC 8785 JSON of `payload`. There is no separate ID field.

### 5.1 ForwardPackage

**Transmitted via:** OHTTP (optional) / HTTPS  
**Signed by:** The original signer(s) (inside `original_envelope`) and the forwarder (inside `forward_envelope`)

Forwarding a message to a party not in the original `recipients` array MUST use a `ForwardPackage` — a pair of envelopes that together establish the original sender, the forwarder, and the new recipients. Delivering only the original envelope to a party not listed in its `recipients` is an unauthenticated relay and MUST be rejected by verifiers (see `card_protocol_spec.md §6` and `process_specs/card_signing.md`).

```json
{
  "original_envelope": { "<original SignedMessageEnvelope, unmodified>" },
  "forward_envelope":  { "<new SignedMessageEnvelope signed by the forwarder>" }
}
```

| Field | Type | Required | Notes |
|---|---|---|---|
| `original_envelope` | SignedMessageEnvelope | Yes | The original message, unmodified; all its signatures remain independently verifiable |
| `forward_envelope` | SignedMessageEnvelope | Yes | Signed by the forwarder; its `payload.forwards` MUST equal the message ID (canonical-payload hash) of `original_envelope.payload`, and its `payload.recipients` lists the new recipients |

`original_envelope` MUST NOT carry a `holder_details` attachment: the forwarder's client removes it before packaging, and a recipient discards one if present. The original sender's details were shared only with the original recipients. The forwarder may attach their own details to `forward_envelope`.

The forwarder's signature commits only to the fact of forwarding and the new recipient set — not to the original content. The forwarder is not a co-signer of the original payload. From the pair, verifiers establish: **forwarded from** (addresses derived from `original_envelope.signatures[].public_key`), **forwarded by** (addresses derived from `forward_envelope.signatures[].public_key`), and **forwarded to** (`forward_envelope.payload.recipients`).

---

## 6. OpenCardOffer

> **Superseded (2026-12-31):** replaced by the offer core, details and package in `plans/private-card-format/design-subcards-open-offers.md §2.5`. No on-chain counter, no `PressAuthorizations`, no IPFS pin, no claim code.

**Stored on:** Wallet service (HTTPS); may also be pinned to IPFS  
**Signed by:** Issuer  
**Serialized for signing:** Canonical RFC 8785 JSON of all fields except `issuer_signature` (i.e. `display_message`, `expires_at`, `issuer_card`, `issuer_pubkey`, `max_acceptances`, `offer_type`, `policy_id`, `press_card`, `proposed_fields`, `redirect_url` — in Unicode code-point key order)

A pre-signed batch authorization allowing any bearer to claim a card under this policy without individual issuer review. The policy card must have `allow_open_offers: true`.

When a recipient accepts, their wallet wraps this document in an `OpenOfferClaimSubmission` (§7), adds a freshly-generated public key, countersigns, and POSTs to the press. The press constructs the `CardDocument` from `proposed_fields` plus the recipient's public key.

```json
{
  "offer_type":        "open",
  "policy_id":         "<base64url — CID of the governing policy card>",
  "press_card":       "<base64url — mutable pointer in registry of the approved press>",
  "issuer_card":      "<base64url — mutable pointer in registry of the issuer's card>",
  "issuer_pubkey":    "<base64url — ML-DSA-44 public key of the card referenced by issuer_card, 1312 bytes raw>",
  "max_acceptances":   100,
  "expires_at":        "<ISO 8601 timestamp — null if unconstrained>",
  "display_message":   "<optional human-readable context shown to recipient>",
  "redirect_url":      "<URL to redirect recipient to after successful issuance>",
  "proposed_fields":   {
    "<field name>": "<issuer-populated value>",
    "...": "..."
  },
  "issuer_signature":  "<base64url — ML-DSA-44 sig over canonical RFC 8785 JSON of all above fields>"
}
```

| Field | Type | Required | Notes |
|---|---|---|---|
| `offer_type` | `text` | Yes | Always `"open"` for this object type |
| `policy_id` | `cid` | Yes | Must have `allow_open_offers: true` |
| `press_card` | `card-pointer` | Yes | Must appear in policy's `approved_presses` |
| `issuer_card` | `card-pointer` | Yes | Used to evaluate `requester_predicate` |
| `issuer_pubkey` | `base64url` | Yes | ML-DSA-44 public key (1312 bytes raw) of the card referenced by `issuer_card`; set by the issuer at offer creation; **covered by `issuer_signature`** |
| `max_acceptances` | `integer` | No | Null = unconstrained |
| `expires_at` | `timestamp` | No | Null = unconstrained; enforced atomically on-chain |
| `display_message` | `text` | No | Human-readable context shown in wallet UI |
| `redirect_url` | `text` | No | Wallet redirects recipient here after issuance |
| `proposed_fields` | object | Yes | Issuer-populated field values for issued cards |
| `issuer_signature` | `base64url` | Yes | Covers canonical RFC 8785 JSON of all fields except itself, including `issuer_pubkey` |

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (the public key derives the address or decrypts the card; `ancestry_pubkeys`; `PressIssuanceRecord`). Authoritative: `private_card_format.md` (the public key only verifies; the content key is separate and sealed).

**Binding check (recipient wallet and press):** `issuer_pubkey` is an untrusted hint. Any verifier MUST confirm `keccak256(issuer_pubkey)` equals the `issuer_card` pointer address before using it to verify `issuer_signature` or to derive the issuer card's content key. A mismatch — or an AES-GCM authentication failure when decrypting the issuer card — is a hard rejection.

**Verifier usage:** verify `issuer_signature` with `issuer_pubkey`, then derive the issuer card's content key as `HKDF-SHA3-256(issuer_pubkey, info="card-content-v1")`, decrypt the issuer card, and walk the rest of the chain via that card's `ancestry_pubkeys`.

The **offer ID** used for on-chain counter tracking is `hash(canonical RFC 8785 JSON of the complete document including issuer_signature)`. Adding `issuer_pubkey` changes the bytes hashed relative to older versions of this object; the offer ID remains "the complete document" and is still unique per issuer and unforgeable. The contract stores a per-offer-ID acceptance counter in `openOfferUseCounts` (see §14).

---

## 7. OpenOfferClaimSubmission

> **Superseded (2026-12-31):** replaced by `plans/private-card-format/design-subcards-open-offers.md §2.12`. A claim writes only the new card's entry; counters are private to the press.

**Transmitted to:** Press (via HTTPS POST from wallet service)  
**Signed by:** Recipient  
**Serialized for signing:** Canonical RFC 8785 JSON of `claim_payload` (see below)

The object the wallet service POSTs to the press when a recipient accepts an open card offer. The press uses `claim_payload.offer.proposed_fields` to construct the `CardDocument`, adding `recipient_pubkey` and signing the result as in the targeted issuance flow.

```json
{
  "claim_payload": {
    "offer":           { "<verbatim OpenCardOffer document including issuer_signature>" },
    "recipient_pubkey": "<base64url — recipient's freshly-generated ML-DSA-44 public key, 1312 bytes raw>"
  },
  "recipient_signature": "<base64url — recipient's ML-DSA-44 sig over canonical RFC 8785 JSON of claim_payload>"
}
```

| Field | Type | Required | Notes |
|---|---|---|---|
| `claim_payload.offer` | OpenCardOffer | Yes | Verbatim; press re-verifies `issuer_signature` over this |
| `claim_payload.recipient_pubkey` | `base64url` | Yes | Public key for the new card; press copies this into the assembled `CardDocument` |
| `recipient_signature` | `base64url` | Yes | Sig over canonical RFC 8785 JSON of the entire `claim_payload` object (offer + recipient_pubkey); press verifies before proceeding |

**Press validation on receipt:**

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (the public key derives the address or decrypts the card; `ancestry_pubkeys`; `PressIssuanceRecord`). Authoritative: `private_card_format.md` (the public key only verifies; the content key is separate and sealed).

1. Confirm `keccak256(claim_payload.offer.issuer_pubkey)` equals the `claim_payload.offer.issuer_card` pointer address. A mismatch is a hard rejection (E-14, press-side). Re-verify `claim_payload.offer.issuer_signature` over the canonical RFC 8785 JSON of all offer fields except `issuer_signature`, using `issuer_pubkey`. An AES-GCM failure when subsequently decrypting the issuer card is also a hard rejection.
2. Verify `recipient_signature` over canonical RFC 8785 JSON of `claim_payload`.
3. Confirm `claim_payload.offer.press_card` matches the receiving press's own sub-card pointer.
4. Confirm the policy has `allow_open_offers: true`.
5. **Press pre-flight (before transaction):** read `OpenOfferUseCounts[offer_id]` on-chain and independently verify `expires_at` and capacity. Reject with a specific error before submitting any transaction if either constraint would be violated.
6. Assemble and countersign the `CardDocument` from `proposed_fields` + `recipient_pubkey`, then call `ClaimOpenOffer` on-chain (which independently re-validates constraints atomically with card registration). If the transaction reverts, surface the contract error code (E-12 or E-13) to the wallet service. Note: E-14 (invalid issuer signature) is a press-side rejection at step 1 above — it is never surfaced from the contract. See `registry_contract.md §4.5`.

**Note on the recipient's key:** `recipient_pubkey` in the claim payload is logically equivalent to the same field added by the holder in the targeted issuance flow — the recipient generates it fresh at claim time and its private counterpart never leaves their device.

**Note on `ancestry_pubkeys` in open offer claims:** When the press assembles the `CardDocument` from an `OpenOfferClaimSubmission`, it populates `ancestry_pubkeys` from the issuer card's chain (resolved at claim time) plus the press card's chain as applicable. The `issuer_signature` in the original `OpenCardOffer` covers `proposed_fields` but not `ancestry_pubkeys` (because the open offer does not include per-recipient card assembly); the per-recipient `holder_signature` and `press_signature` on the assembled `CardDocument` cover `ancestry_pubkeys` and bind it to the specific issuance.

---

## 8. AuthenticationRequest

**Hosted at:** Single-use HTTPS URL on the requesting site (the `request_uri`)  
**Signed by:** The requesting site's **server card** (a login-service-scoped sub-card — see §16 and `subcards.md §Server Cards`)  
**Serialized for signing:** Canonical RFC 8785 JSON of all fields except `request_signature`

The object a site creates when it wants a user to log in with a card. The site hosts it at a single-use `request_uri` and hands that URL to the user's wallet through the login router (`object_specs/login_router.md`), a QR code, or a `mcard://auth?r=<request_uri>` deep link. The wallet fetches it, validates it, and answers with an `AuthenticationResponse` (§9). Parameter names follow OpenID for Verifiable Presentations 1.0 (`state`, `nonce`, `response_mode`, `response_uri`, `dcql_query`, `wallet_nonce`), but the object is protocol-native: RFC 8785 JSON signed with ML-DSA-44, not a JWT. See `process_specs/card_login.md` for the full flow.

**Changed in v2 (2026-11-08):** replaces the v1 object. Removed: `session_id` (→ `state`), `requesting_site` (the wallet displays the verified `response_uri` origin instead), `payload` (→ top-level `statement`, `context`, `nonce`), `required_predicate` and `required_policy` (→ `dcql_query`), `callbacks` (→ `response_mode` + `response_uri`), and `redirect_uri` (the site redirects on `form_post`; the one-time code handles `mcard_message`). The CHAPI discovery path is removed. No implementation of v1 existed.

```json
{
  "context":           { "<optional display-only key>": "<text>" },
  "dcql_query": {
    "credentials": [
      {
        "id":     "<text — query-local identifier, e.g. 'membership'>",
        "format": "mcard",
        "meta": {
          "policies": [
            { "id": "<base64url — registry address (card pointer) of a policy card>", "include_children": false }
          ],
          "predicate": { "<optional card predicate expression — card_protocol_spec.md §The Predicate System>" }
        }
      }
    ]
  },
  "details_requests":  [ { "<optional holder details request — same shape as PolicyCardDocument.details_requests (§2), recipients always the requester>" } ],
  "expires_at":        "<ISO 8601 — at most 10 minutes after creation>",
  "nonce":             "<base64url — 32 random bytes>",
  "purpose":           "<text — shown to the user in the wallet>",
  "request_signature": "<base64url — ML-DSA-44 signature by the server card over all other fields>",
  "requester_card":    "<base64url — card pointer of the site's server card>",
  "requester_pubkey":  "<base64url — ML-DSA-44 public key of the server card, 1312 bytes raw>",
  "response_mode":     "form_post | mcard_message",
  "response_uri":      "<HTTPS URL on the site — where the browser posts or redeems>",
  "state":             "<base64url — at least 16 random bytes; binds the response to one browser session>",
  "statement":         "<text — the statement the user signs>",
  "version":           "2",
  "wallet_nonce":      "<base64url — optional; present only on wallet-initiated logins>"
}
```

| Field | Type | Required | Notes |
|---|---|---|---|
| `context` | object | No | Display-only key/value text shown with the statement. Not echoed into the response; covered by `request_hash`. |
| `dcql_query` | object | Yes | Exactly one entry in `credentials` in v2 (multi-card requests are P2). `format` MUST be `"mcard"`. Matching rules: §8.1. |
| `details_requests` | array | No | *Added 2026-12-11.* Holder details the site asks for, each with a `purpose` (`holder_details.md §8`). All are optional, and a login with no details is complete. Covered by `request_signature` and `request_hash`. The wallet shows them on its approval screen with the share sheet. |
| `expires_at` | `timestamp` | Yes | Wallet rejects the request after this time. MUST be no more than 10 minutes after the site created the request. |
| `nonce` | `base64url` | Yes | 32 random bytes; echoed in the signed response. |
| `purpose` | `text` | Yes | Why the site is asking, shown in the wallet. |
| `request_signature` | `base64url` | Yes | Covers every other field, including `requester_pubkey`. |
| `requester_card` | `card-pointer` | Yes | The **server card**. Its `SubCardDocument` MUST name a login-service-branch card as both `holder_primary_card` and `app_card`, MUST carry `attestation_level: "S1"`, and its `capabilities` MUST include `auth_request`. |
| `requester_pubkey` | `base64url` | Yes | Untrusted hint; binding check below. |
| `response_mode` | `text` | Yes | `"form_post"` (same-device, through the browser) or `"mcard_message"` (card message to the login service card; required for cross-device). |
| `response_uri` | `text` | Yes | Absolute `https:` URL, default port, no fragment, no userinfo. Its **origin** is what the wallet displays and checks against the login service card's `domain_binding` (§17). `form_post`: the wallet's browser POSTs the response here. `mcard_message`: the browser redeems the one-time code here (`response_uri` with query parameter `code`). |
| `state` | `base64url` | Yes | At least 16 random bytes. The site also sets it in a cookie on the starting browser (`card_login.md` Phase 1). Echoed in the signed response. |
| `statement` | `text` | Yes | Echoed verbatim in the signed response. Sites with nothing specific to say use `card_login.md`'s default login statement. |
| `version` | `text` | Yes | `"2"`. Wallets reject other values. |
| `wallet_nonce` | `base64url` | No | Copied from the `wallet_nonce` query parameter of the site's start URL on a wallet-initiated login (`card_login.md` Phase 6). The wallet skips its approval prompt only when this matches a pending login it created. |

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (the public key derives the address or decrypts the card; `ancestry_pubkeys`; `PressIssuanceRecord`). Authoritative: `private_card_format.md` (the public key only verifies; the content key is separate and sealed).

**Binding check (wallet):** `requester_pubkey` is an untrusted hint. The wallet MUST confirm `keccak256(requester_pubkey)` equals the `requester_card` pointer address before using it to verify `request_signature` or to derive the server card's content key. A mismatch — or an AES-GCM authentication failure when decrypting the server card's `SubCardDocument` — is a hard rejection.

**Requester validation (wallet):** after the binding check and signature check, the wallet resolves the server card's `SubCardDocument` and runs the chain, scope, domain-binding, and status checks in `card_login.md` Phase 3 before showing anything to the user. In summary: the server card is a login-service-scoped sub-card (§16 login service scope rule) whose primary card — the login service card — chains to `loginServiceCertificationRoot`; the login service card's `domain_binding` (§17) covers the `response_uri` origin and is still current; and no card on that chain is revoked. Every check failure is a rejection before display.

**Request hash.** `request_hash = base64url(keccak256(canonical RFC 8785 JSON of the complete AuthenticationRequest, including request_signature))`. The wallet puts it in the signed response so a response cannot be replayed against any other request (OpenID4VP `transaction_data` semantics). keccak256 is the same function the protocol uses for message IDs (§5).

### 8.1 `mcard` DCQL credential query

A held card **matches** the query when all of the following hold:

1. **Policy match.** For at least one entry `p` in `meta.policies`: resolve the card's `policy_id` (a snapshot CID) to its policy card's registry address `A`.
   - `include_children: false` — `A` equals `p.id`.
   - `include_children: true` — `A` equals `p.id`, **or** `p.id` is an ancestor of `A`. A policy's ancestors are found by walking its **issuance chain**: the policy card's `ancestry_pubkeys[0]` is its issuer (authorizer) card; that card's `policy_id` resolves to the parent policy; repeat until a trusted root or `maxChainDepth`. This is the same walk used for `preferred_services` inheritance (§2) and is deliberately not the holder-lineage walk used for `policy_creation` constraints (`card_protocol_spec.md §1`).
   Policies are compared by registry address, never by CID, so a policy update (new CID) does not break matching. The card's own policy address is the `policy_address` in its on-chain `CardEntry` (authoritative); deriving it from the policy snapshot's `recipient_pubkey` is a fallback. *(2026-11-10: today's press records `keccak256(policy CID)` as a card's `policy_address` rather than a policy card's key-derived address — see `plans/card-login-code-plan.md` F13 — so in current deployments `include_children` can only match a card's own policy.)*
2. **Predicate.** If `meta.predicate` is present, the card's chain satisfies it, evaluated by the existing predicate engine with the presented card as the subject.
3. **Status.** The card is not revoked (no 8xx/9xx with `effective_date` ≤ now) and its chain reaches a trusted root.

The site re-runs the same three checks on the presented card when verifying the response (`card_verifier.md §6.3`).

---

## 9. AuthenticationResponse

**Transmitted via:** `form_post` (browser POST to `response_uri`) or `mcard_message` (routed card message to the login service card)  
**Sent by:** The user's wallet  
**Contains:** A `SignedMessageEnvelope` (§5) with `type: "auth_response"`

**Changed in v2 (2026-11-08):** `session_id` → `state` (now a fixed signed field rather than inside `context`); `card_pointer` removed (redundant with `senders`); `request_hash` and `audience` added; `recipients` is the login service card, not `requester_card`; OHTTP and `callbacks.https` transports replaced by the two response modes.

```json
{
  "state": "<unsigned copy of AuthenticationRequest.state — for routing/lookup only>",
  "signed_statement": {
    "payload": {
      "type":    "auth_response",
      "content": {
        "audience":     "<origin of AuthenticationRequest.response_uri, e.g. 'https://example.com'>",
        "nonce":        "<copied from AuthenticationRequest.nonce>",
        "request_hash": "<base64url — §8 request hash>",
        "state":        "<copied from AuthenticationRequest.state>",
        "statement":    "<copied verbatim from AuthenticationRequest.statement>"
      },
      "protocol_version": "<current protocol version>",
      "recipients": ["<base64url — the login service card: holder_primary_card of the server card>"],
      "senders":    ["<base64url — card pointer of the presented card>"],
      "timestamp":  "<ISO 8601 — set by the wallet at signing time>"
    },
    "signatures": [
      { "public_key": "<base64url>", "signature": "<base64url>" }
    ]
  },
  "holder_details": { "<optional HolderDetailsAttachment — §36; message_id = message ID of signed_statement.payload>" }
}
```

| Field | Type | Required | Notes |
|---|---|---|---|
| `state` | `base64url` | Yes | Unsigned convenience copy for server-side lookup. The verifier MUST also check the signed `content.state`. |
| `signed_statement` | SignedMessageEnvelope | Yes | `type` MUST be `"auth_response"`. Signed by one of the presented card's active device sub-cards, whose `capabilities` include `auth_response` (messaging_protocol.md §14; the verifier accepts sub-card signatures only, `card_verifier.md §7.2`). |
| `content.audience` | `text` | Yes | Origin (scheme + host, plus port if non-default) of `response_uri`. The site rejects a response whose `audience` is not its own origin. |
| `content.nonce` | `base64url` | Yes | Must equal the issued `nonce`. |
| `content.request_hash` | `base64url` | Yes | Must equal the hash of the request the site issued for this `state`. |
| `content.state` | `base64url` | Yes | Signed copy; must equal the issued `state`. |
| `content.statement` | `text` | Yes | Must equal the issued `statement`. |
| `payload.senders` | `card-pointer-array` | Yes | Exactly one entry: the **presented card** — the card that satisfies `dcql_query`. This is the identifier the site binds the account to. |
| `payload.recipients` | `card-pointer-array` | Yes | Exactly one entry: the login service card (primary card of `requester_card`). Messages route only to primary cards (`process_specs/message_routing.md`), so this is also the `mcard_message` delivery address. |
| `holder_details` | HolderDetailsAttachment | No | *Added 2026-12-11.* Details the user chose to share with the site (§36), signed by the same sub-card key as `signed_statement` and bound to its message ID. Verified after `signed_statement` (`card_protocol_spec.md §7` step 9); a failed attachment is discarded without failing the login. |
| `payload.timestamp` | `timestamp` | Yes | Must fall between the request's creation and `expires_at`, and within the site's freshness window (default 5 minutes). |

**On the wire.**
- `form_post`: the browser POSTs `application/x-www-form-urlencoded` to `response_uri` with fields `state` and `auth_response`, where `auth_response` is base64url(canonical RFC 8785 JSON of `signed_statement`). If the user shared holder details, a third field `holder_details` carries base64url(canonical RFC 8785 JSON of the attachment). A declined request posts `state` and `error=access_denied` instead.
- `mcard_message`: the wallet sends `signed_statement` as an ordinary routed message to the login service card (`messaging_protocol.md §14`), with any holder details as the envelope's `holder_details` attachment (§5). The `state` wrapper field is not sent; the site reads `content.state`. A declined request sends an `error` message (`messaging_protocol.md §22`) to the login service card with `content.code: "access_denied"` and `content.state` set; `content.in_reply_to` is omitted because the request was fetched, not received as a message.

**Verification (site).** `card_verifier.md §6.3` `verifyLoginResponse`: envelope signature and sub-card link, presented card chain and revocation, `type`, `state`, `nonce`, `request_hash`, `audience`, `recipients`, `timestamp` freshness, then the §8.1 DCQL match. Only after every check passes does the site establish a session (`form_post`) or issue a one-time code (`mcard_message`).

---

## 10. SCIP

> **Superseded (2026-12-31):** replaced by the press certificate (`private_card_format.md §4.5`; `press_registry.md §5`).

**Signed Card Inclusion Proof**  
**Produced by:** Press  
**Delivered to:** Recipient, via HTTPS to their wallet service endpoint. The issuer, the policy card's holder, and auditors learn of the issuance from the `PressIssuanceRecord` (§11), which carries `scip_cid`.  
**Serialized for signing:** Canonical RFC 8785 JSON of all fields except `press_signature`

A small signed object that binds a newly-issued card's CID to its position in the policy's issuance log at time of inclusion. The recipient retains this as verifiable proof of issuance.

```json
{
  "card_cid":                  "<base64url — CID of the completed CardDocument>",
  "policy_log_entry_index":     1,
  "policy_log_root_at_inclusion":"<base64url — CID of the policy card's log head at time of issuance>",
  "issued_at":                  "<ISO 8601 timestamp>",
  "press_signature": {
    "public_key":   "<base64url>",
    "signature":    "<base64url — sig over canonical RFC 8785 JSON of all above fields>"
  }
}
```

| Field | Type | Required | Notes |
|---|---|---|---|
| `card_cid` | `cid` | Yes | Content address of the issued card; verifier can fetch and inspect |
| `policy_log_entry_index` | `integer` | Yes | Position of the issuance record in the policy's press log |
| `policy_log_root_at_inclusion` | `cid` | Yes | Allows the recipient to anchor the issuance to the policy log state at a specific point in time |
| `issued_at` | `timestamp` | Yes | Must match the card's `issued_at` field |
| `press_signature` | SignatureEntry | Yes | Binds all above fields; verifier confirms press is in `approved_presses` |

---

## 11. PressIssuanceRecord

> **Superseded (2026-12-31):** replaced by key envelopes in the blob header and a `card_issued` notice carrying the sealed envelope (`private_card_format.md §4.3`; `plans/private-card-format/design-subcards-open-offers.md §1.11`). The record's `recipient_pubkey` no longer gives message or read access.

**Delivered by:** Press, via E2E-encrypted message (normal message routing layer) immediately after assembling and signing the `CardDocument`
**Delivered to:** Every active auditor in `policy.auditors`, the issuing card (`issuer_card`), and the policy card (the card at `policy_id`, whose messaging address reaches the policy card's holder). Duplicates are removed: a card that fills more than one of these roles receives one record.

The record of a single issuance. Each recipient receives its own independently encrypted copy and keeps it locally. Together, a recipient's records form its **list of issued cards**:

- **Auditors** use the list to inspect issuances for policy compliance (`log_auditing.md`).
- **The issuer** gets records only for cards it issued, and uses the list to see and message those cards.
- **The policy card's holder** gets records for every card issued under the policy, including cards issued by delegated issuers.

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (the public key derives the address or decrypts the card; `ancestry_pubkeys`; `PressIssuanceRecord`). Authoritative: `private_card_format.md` (the public key only verifies; the content key is separate and sealed).

`recipient_pubkey` is the issued card's messaging address (`keccak256(recipient_pubkey)`) and the key to its content, so holding the record is enough to message the card individually or as part of a collective `announcement`. The list is visible only to the parties that receive these records. It is never posted to IPFS or on-chain.

```json
{
  "card_cid":         "<base64url — CID of the issued CardDocument>",
  "recipient_pubkey": "<base64url — ML-DSA-44 public key of the issued CardDocument, 1312 bytes raw>",
  "issuer_card":      "<card-pointer — the issuing card>",
  "policy_id":        "<cid — the policy the card was issued under>",
  "scip_cid":         "<base64url — CID of the SCIP posted to IPFS>",
  "issued_at":        "<ISO 8601 timestamp>",
  "offer_type":       "targeted | open",
  "offer_id":         "<hex — open offers only; omitted for targeted issuance>"
}
```

| Field | Type | Required | Notes |
|---|---|---|---|
| `card_cid` | `cid` | Yes | Links to the issued card |
| `recipient_pubkey` | `base64url` | Yes | ML-DSA-44 public key of the issued `CardDocument` (1312 bytes raw). Gives the card's messaging address (`keccak256(recipient_pubkey)`) and its content key (`HKDF-SHA3-256(recipient_pubkey, info="card-content-v1")`), which recipients use to decrypt the card, read its current log state, and message it. Populated by the press from the `CardDocument` it just assembled. |
| `issuer_card` | `card-pointer` | Yes | Copied from the issued card's `issuer_card`. Lets the policy holder and auditors group cards by issuer (for example, by delegated steward). |
| `policy_id` | `cid` | Yes | Copied from the issued card's `policy_id`. Lets a holder of several policies, or an issuer under several policies, group cards by policy. |
| `scip_cid` | `cid` | Yes | Links to the SCIP for this issuance |
| `issued_at` | `timestamp` | Yes | Must match the card's `issued_at` |
| `offer_type` | `text` | Yes | `"targeted"` or `"open"` |
| `offer_id` | `text` | Open offers only | The open offer's `offer_id`, letting the issuer see which invite link a card was claimed through. Omitted for targeted issuance. |

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (the public key derives the address or decrypts the card; `ancestry_pubkeys`; `PressIssuanceRecord`). Authoritative: `private_card_format.md` (the public key only verifies; the content key is separate and sealed).

**Binding and consistency check.** After decrypting the issued card at `card_cid`, a recipient SHOULD confirm `keccak256(recipient_pubkey)` equals the card's on-chain registry address, and that `issuer_card` and `policy_id` match the decrypted card. A mismatch indicates a malformed or forged record; an auditor MUST flag it in the audit findings, and an issuer or policy holder MUST NOT add the card to their list.

**Exception: notary-issued cards (added 2026-11-11).** No `PressIssuanceRecord` is sent for a card whose `press_card` is a notary card (§20), that is, a derived card under a template policy (§2.2). A record carries `recipient_pubkey`, which unlocks the card's messaging address and content. Sending one to the template's holder would give governance a decryptable directory of every derived card and its projected values, which derived cards exist to prevent. The notary's public job log records only the number of cards in each issuance batch (§28, `kind: "issued"`). Template policies declare no `auditors`.

**Current state and display.** The record is a snapshot at issuance. Wallets resolve each listed card's current state from its log. Revoked cards (8xx or 9xx) remain in the list and are shown greyed out.

---

## 12. AuditEpochEntry

> **Legacy (2026-12-31):** not part of the new format.

**Removed.** Audit epoch key distribution via ML-KEM is replaced by direct auditor messaging. See press spec §5.6 for the current auditor notification model.

---

## 13. AuditEpochCommitment

**Removed.** Audit epoch key distribution via ML-KEM is replaced by direct auditor messaging. See press spec §5.6 for the current auditor notification model.

---

## 14. CardEntry (on-chain)

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (the public key derives the address or decrypts the card; `ancestry_pubkeys`; `PressIssuanceRecord`). Authoritative: `private_card_format.md` (the public key only verifies; the content key is separate and sealed).

> **Superseded (2026-12-31):** there is no on-chain entry. The registry entry is hash-only (`private_card_format.md §4.1`) and kept by presses (`press_registry.md §3`). The address is not `keccak256(recipient_pubkey)`.

**Changelog:** Fix #1 (`plans/spec-consistency/inconsistencies/phase-1-consolidated-fixes.md`) — added the `forward_to` field below, bringing this struct in line with `registry_contract.md §3.1`'s 5-field version.

**Stored on:** Arbitrum One (on-chain)  
**Written by:** Press sub-card key (verified on-chain via secp256r1 / RIP-7212 precompile in Phase 1; upgradeable to ML-DSA-44 via ADR-012 upgrade path)  
**Authoritative spec:** `specs/object_specs/registry_contract.md §3` — that document takes precedence over this section for all implementation details.

The on-chain records managed by the Card registry contract. Not JSON documents — this is the conceptual structure of the Stylus contract state.

**Per-card entry** (`CardEntries` mapping, keyed by `card_address`):

```
CardEntry {
    log_head_cid       bytes    — Current IPFS log head CID, stored as plaintext CID bytes.
                                  Updated on every successful RegisterCard or UpdateCardHead call.

    policy_address     bytes32  — On-chain registry address of the policy card under which
                                  this card was issued. Set at RegisterCard time; immutable
                                  thereafter. Used by the write gate to look up
                                  PressAuthorizations[policy_address, press_address].

    last_press_address bytes32  — On-chain registry address of the press sub-card whose key
                                  signed the most recent write (RegisterCard or UpdateCardHead).
                                  Updated on every successful write. Provides an on-chain
                                  attribution trail independent of IPFS content.

    forward_to         bytes32  — If non-zero, the registry address of the card that supersedes
                                  this one following a key rotation; immutable once set.

    exists             bool     — True once the entry has been created by RegisterCard;
                                  used to distinguish unregistered addresses from cards
                                  whose log_head_cid is empty.
}
```

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (the public key derives the address or decrypts the card; `ancestry_pubkeys`; `PressIssuanceRecord`). Authoritative: `private_card_format.md` (the public key only verifies; the content key is separate and sealed).

**Address derivation** (client-side; not enforced by the contract): a card's address is always `keccak256(recipient_pubkey)`. There is a single public derivation — no private/secret-derived addresses (see `ARCHITECTURE.md` ADR-006).

**Write authorization:** A write to `log_head_cid` requires a valid secp256r1 signature (r||s, 64 bytes) from a press whose key is registered in the on-chain `PressAuthorizations` table for the card's `policy_address`. The contract verifies this signature via the RIP-7212 precompile before accepting the write. The press also registers an `mldsa44_key_hash` at authorization time to support the future on-chain key scheme upgrade to ML-DSA-44 (see ADR-012 in `ARCHITECTURE.md`). Note: the `recipient_pubkey` in the IPFS-stored `CardDocument` is always ML-DSA-44 (IPFS identity key) — the secp256r1 key is a separate on-chain-only authorization key. (Note: the IPFS-stored `approved_presses` field in the policy card is an audit surface kept in sync with on-chain state; in the event of a discrepancy, on-chain state is authoritative — see ADR-011 in `ARCHITECTURE.md`.)

**Open offer counter table** (`OpenOfferUseCounts` mapping, keyed by offer ID):

```
OpenOfferUseCounts (mapping: bytes32 → uint64)
  offer_id   (bytes32)  — hash(canonical RFC 8785 JSON of the complete OpenCardOffer document
                           including issuer_signature); lazily initialized on first use
  use_count  (uint64)   — number of accepted claims; atomically incremented on each
                           successful card registration under this offer
```

The press verifies the issuer's ML-DSA-44 signature over the offer payload before submitting any transaction (press-side pre-flight; see `registry_contract.md §4.5`). The contract then performs the following checks atomically with card registration: (1) verifies the press's secp256r1 signature via RIP-7212; (2) confirms `block.timestamp < expires_at` (skipped if `expires_at` is null); (3) confirms `OpenOfferUseCounts[offer_id] < max_acceptances` (skipped if `max_acceptances` is null); (4) atomically increments the counter and registers the card. If any check fails, the transaction reverts.

For the full storage layout, write operations, read operations, governance tables, events, and error codes, see `specs/object_specs/registry_contract.md`.

---

## 15. SubCardRegistration

> **Superseded (2026-12-31):** replaced by `plans/private-card-format/design-subcards-open-offers.md §1.3` (hash-only entry, `active` then `deregistered`, permanent).

**Stored on:** Arbitrum One (on-chain)  
**Written by:** Press (authorized for the card's policy), on behalf of the holder — see `registry_contract.md §4.3` for the authoritative on-chain schema, preconditions, and state changes. §15 here is a high-level summary only.  
**IPFS document:** See §16 (SubCardDocument) for the full off-chain record; §15 describes only the on-chain registration entry.

Maps a sub-card's registry address to the holder's primary card address, a CID pointer to the IPFS SubCardDocument, and a snapshot of the primary card's log head at registration time (for scope-attenuation checks). The on-chain entry does **not** store the app card address — that lives in the IPFS `SubCardDocument` (§16) along with the app's signature and public key.

**App-chain verification is press-side, not on-chain.** Before submitting `RegisterSubCard`, the press fetches the `SubCardDocument` from IPFS, verifies `app_signature`, and walks the `app_card` chain to confirm it reaches the governance authority's app-certification policy root. The contract stores only the `sub_card_doc_cid` pointer to that document; no app-chain check runs on-chain. Runtime verifiers rely on the press having completed this check at registration time and do not re-walk the app-certification chain independently (see §16 Verifier chain walk for runtime verifier responsibilities).

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (the public key derives the address or decrypts the card; `ancestry_pubkeys`; `PressIssuanceRecord`). Authoritative: `private_card_format.md` (the public key only verifies; the content key is separate and sealed).

**Note on parent public keys:** The on-chain entry stores only the *address* (`primary_card_address`) of the holder's primary card — not its public key. The ML-DSA-44 public keys needed to decrypt the primary card and app cards and walk their chains are carried in the IPFS `SubCardDocument` (§16) as `holder_primary_card_pubkey` and `app_card_pubkey`. Verifiers read those fields from the decrypted sub-card document and apply the keccak256 binding check before using them.

```
SubCardEntry (on-chain) {
  primary_card_address    — Registry address of the holder's primary card.
  registration_log_head  — Log head CID of the primary card at registration time;
                           used for scope-attenuation verification.
  sub_card_doc_cid       — CID of the SubCardDocument stored on IPFS; points to the
                           full off-chain record containing app_card, app_card_pubkey,
                           app_signature, holder_signature, capabilities, and all
                           other sub-card metadata.
  active                 — True until DeregisterSubCard is called.
  registered_at          — Unix timestamp of registration.
  deregistered_at        — Unix timestamp of deregistration; 0 if still active.
}
```

| Field | Type | Notes |
|---|---|---|
| `primary_card_address` | `bytes32` | Registry address of the holder's primary card; establishes the delegation chain |
| `registration_log_head` | `bytes` | CID snapshot of primary card log state at registration; used for scope-attenuation verification |
| `sub_card_doc_cid` | `bytes` | CID of the `SubCardDocument` on IPFS; contains `app_card`, `app_card_pubkey`, `app_signature`, `holder_signature`, and all other sub-card metadata. The app card address is **not** on-chain — it is in this document. |
| `active` | `bool` | True until `DeregisterSubCard` is called |
| `registered_at` | `uint64` | Unix timestamp of registration |
| `deregistered_at` | `uint64` | Unix timestamp of deregistration; 0 if still active |

---

## 16. SubCardDocument

> **Superseded (2026-12-31):** replaced by `SubCardDocument` v2, `plans/private-card-format/design-subcards-open-offers.md §1.10` (three signatures, `subcard_epoch`, no chain keys, no pubkey fields).

**Stored on:** IPFS  
**Signed by:** App card key (first), then Holder primary card key (countersignature)  
**Serialized for signing:** Canonical RFC 8785 JSON of the full document (offer phase: without `app_signature` and `holder_signature`; countersign phase: including `app_signature`, without `holder_signature`; final: complete)

The genesis document for a sub-card — a device-bound, app-specific credential that delegates a scoped subset of a holder's signing authority to a specific application. A `SubCardDocument` is initiated and first-signed by the **requesting app** using its own app card key, then countersigned by the **holder** using their primary card key (authorizing the delegation). A **press** also participates: after both signatures are in place, the press verifies the app-certification chain off-chain and submits `RegisterSubCard` on-chain (see `registry_contract.md §4.3`). The holder/wallet is the delegating party; the press is the on-chain registration party.

```json
{
  "holder_primary_card":        "<base64url — mutable pointer of the holder's primary card>",
  "holder_primary_card_pubkey": "<base64url — ML-DSA-44 public key of the holder's primary card, 1312 bytes raw>",
  "app_card":                   "<base64url — mutable pointer of the requesting app's card>",
  "app_card_pubkey":            "<base64url — ML-DSA-44 public key of the app's card, 1312 bytes raw>",
  "capabilities":               ["<message type string>", "..."],
  "limitations":                [
    {
      "applies_to": ["<message type string>", "..."],
      "field_requirements": [
        { "field": "<dot-path into the signed payload>", "regex": "<pattern the value must match>" }
      ]
    }
  ],
  "recipient_pubkey":           "<base64url — sub-card ML-DSA-44 public key, 1312 bytes raw>",
  "kem_pubkey":                 "<base64url — sub-card ML-KEM-768 public key, 1184 bytes raw; optional>",
  "dns_path_scope":             "<regex string — optional; present only when holder_primary_card is a DNS admin card>",
  "issued_at":                  "<ISO 8601 timestamp>",
  "valid_until":                "<ISO 8601 timestamp — optional; absent means no expiry>",
  "attestation_level":          "T2 | T1 | S1",
  "attestation_proof":          "<base64url — App Attest / Play Integrity assertion scoped to recipient_pubkey hash; omitted if attestation_level is T1 or S1>",
  "app_signature":              "<base64url — app card key ML-DSA-44 signature over canonical RFC 8785 JSON of document without both signature fields>",
  "holder_signature":           "<base64url — holder primary card key ML-DSA-44 signature over canonical RFC 8785 JSON of document including app_signature, without holder_signature>"
}
```

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (the public key derives the address or decrypts the card; `ancestry_pubkeys`; `PressIssuanceRecord`). Authoritative: `private_card_format.md` (the public key only verifies; the content key is separate and sealed).

| Field | Type | Required | Notes |
|---|---|---|---|
| `holder_primary_card` | `card-pointer` | Yes | Mutable pointer of the card this sub-card delegates from; establishes the chain-of-trust link on verification |
| `holder_primary_card_pubkey` | `base64url` | Yes | ML-DSA-44 public key (1312 bytes raw) of the card referenced by `holder_primary_card`. **Untrusted hint**: the verifier MUST confirm `keccak256(holder_primary_card_pubkey)` equals the `holder_primary_card` pointer address before using it to derive a content key or verify a signature. A mismatch, or an AES-GCM authentication failure when decrypting the referenced card, is a hard rejection. Set at sub-card issuance; covered by both `app_signature` and `holder_signature`. |
| `app_card` | `card-pointer` | Yes | Mutable pointer of the requesting app's card; must chain to the governance authority's app-certification policy. **Login service scope rule (2026-11-08):** if the chain passes through `loginServiceCertificationRoot` (the login service branch), `app_card` MUST equal `holder_primary_card` — a login service card may only authorize its own server cards (`subcards.md §Server Cards`). |
| `app_card_pubkey` | `base64url` | Yes | ML-DSA-44 public key (1312 bytes raw) of the card referenced by `app_card`. **Untrusted hint**: the verifier MUST confirm `keccak256(app_card_pubkey)` equals the `app_card` pointer address before using it to derive a content key or verify a signature. A mismatch, or an AES-GCM authentication failure when decrypting the referenced card, is a hard rejection. Set at sub-card issuance; covered by both `app_signature` and `holder_signature`. |
| `capabilities` | `array of text` | Yes | Whitelist of message type strings this sub-card may sign (e.g. `["auth_response", "exchange_offer"]`). An empty array is valid but non-functional. |
| `limitations` | `array of objects` | No | Additional constraints on statements this sub-card may sign, beyond the `capabilities` whitelist, expressed using the protocol's existing predicate/`field_requirements` grammar (`card_protocol_spec.md` §The Field Type System, §The Predicate System) rather than a new vocabulary. Absent means no additional limitations. Each entry has an optional `applies_to` (array of message type strings this entry constrains; absent means it applies to all message types in `capabilities`) and `field_requirements` (array of `{ "field": "<dot-path into the signed message payload>", "regex": "<pattern>" }` pairs — the same shape used elsewhere for `card-pointer`/`cid` field validation, here evaluated against the payload of the statement being signed rather than a referenced card's fields). Combinators (`any_of`/`all_of`/`none_of`) may wrap multiple `limitations` entries the same way they wrap predicate leaves elsewhere. Covered by both `app_signature` and `holder_signature`, like `capabilities`. See `subcards.md §Limitations` for worked examples and the stateless-evaluation caveat (count-based rate limits are out of scope for this mechanism — see that section). |
| `recipient_pubkey` | `base64url` | Yes | ML-DSA-44 public key; the private key is stored device-bound (`subcards.md §Non-Exportability`); 1312 bytes raw |
| `kem_pubkey` | `base64url` | No | ML-KEM-768 public key (1184 bytes raw) for end-to-end messages to this sub-card. **Required for a sub-card that receives messages**, including `notary_output` (`messaging_protocol.md §24`). The matching decapsulation key lives in the same device secure storage as the `recipient_pubkey` key. A sender, including a notary enclave, encrypts to this key and reads it only from a verified SubCardDocument, so a relaying host can't substitute one: both signatures cover the field. A sub-card with no `kem_pubkey` can't receive encrypted messages. |
| `issued_at` | `timestamp` | Yes | Set by the app at document assembly time |
| `valid_until` | `timestamp` | No | Optional expiry; verifiers must reject signatures from expired sub-cards |
| `attestation_level` | `text` | Yes | `"T2"` (full app attestation; default and required), `"T1"` (device-bound key; app binary not checked; permitted only if the governing policy explicitly accepts it), or `"S1"` (server key; permitted **only** for server cards — login-service-branch `app_card` equal to `holder_primary_card`). See `subcards.md §Attestation Tiers`. |
| `attestation_proof` | `base64url` | Conditional | Present when `attestation_level` is `"T2"`: the platform attestation assertion (iOS App Attest certificate / Android Play Integrity token) scoped to the hash of `recipient_pubkey`. Omitted when `attestation_level` is `"T1"` or `"S1"`. |
| `app_signature` | `base64url` | Yes | App's card key signature over canonical RFC 8785 JSON of the document without `app_signature` or `holder_signature`. Covers `holder_primary_card_pubkey` and `app_card_pubkey`. |
| `holder_signature` | `base64url` | Yes | Holder's primary card key signature over canonical RFC 8785 JSON of the document including `app_signature`, without `holder_signature`. Covers `holder_primary_card_pubkey` and `app_card_pubkey`. |

**Serialized for signing:** Canonical RFC 8785 JSON. `app_signature` covers all fields except `app_signature` and `holder_signature` (both `holder_primary_card_pubkey` and `app_card_pubkey` are present and included). `holder_signature` covers all fields including `app_signature`, except `holder_signature` (both `holder_primary_card_pubkey` and `app_card_pubkey` are present and included).

**Signing sequence:**

1. App generates a fresh ML-DSA-44 keypair and stores the private key device-bound (`subcards.md §Non-Exportability`) → `recipient_pubkey`. The private key is scoped to the app's signing identity and never leaves the device in usable form.
2. App requests an attestation assertion scoped to `hash(recipient_pubkey)` from the platform (iOS App Attest / Android Play Integrity for T2; or skips for T1) → `attestation_proof`.
3. App assembles the document with all fields — including `holder_primary_card_pubkey` (the ML-DSA-44 public key of the holder's primary card) and `app_card_pubkey` (the ML-DSA-44 public key of the app's card) — except the two signature fields.
4. App signs canonical RFC 8785 JSON of that document → `app_signature`. Both `holder_primary_card_pubkey` and `app_card_pubkey` are present and covered by this signature.
5. App sends the partially-signed document to the wallet.
6. Wallet verifies `app_signature`, confirms `keccak256(holder_primary_card_pubkey)` equals the `holder_primary_card` pointer address and `keccak256(app_card_pubkey)` equals the `app_card` pointer address (binding checks), walks the `app_card` chain using `app_card_pubkey` to confirm it chains to the governance authority's app-certification policy root, and verifies the `attestation_proof` (or confirms T1 is policy-permitted if `attestation_level` is `"T1"`).
7. Wallet presents to the user: app identity (from `app_card`), requested `capabilities`, and optional `valid_until`. User approves or denies. The wallet refuses, before asking, if the requested `capabilities` exceed the primary card's policy `subcard_capabilities` (§2, D25).
   - **Wallet self-signing exception:** When the wallet is the requesting app (i.e. `app_card` is the wallet's own card), step 7 is skipped. The user already trusts the wallet with their primary key.
8. Holder's primary card key signs canonical RFC 8785 JSON of the document including `app_signature`, without `holder_signature` → `holder_signature`. Both `holder_primary_card_pubkey` and `app_card_pubkey` are present and covered by this signature.
9. Completed SubCardDocument is posted to IPFS.
10. Sub-card is registered on Arbitrum One via `RegisterSubCard` (see §15).

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (the public key derives the address or decrypts the card; `ancestry_pubkeys`; `PressIssuanceRecord`). Authoritative: `private_card_format.md` (the public key only verifies; the content key is separate and sealed).

**Verifier chain walk (runtime).** A verifier encountering a signature from a sub-card must: (1) confirm the message type appears in the sub-card's `capabilities`; (2) confirm `valid_until` has not passed; (3) verify `app_signature` is valid; (4) verify `holder_signature` is valid; (5) read `holder_primary_card_pubkey` from the decrypted sub-card document; (6) confirm `keccak256(holder_primary_card_pubkey)` equals the `holder_primary_card` pointer address — if the addresses do not match, reject; (7) derive the primary card's content key as `HKDF-SHA3-256(holder_primary_card_pubkey, info="card-content-v1")` and decrypt the primary card from IPFS — if AES-GCM authentication fails, reject; (8) read `active_subcards` from the now-decrypted primary card (§1.1) and, for each entry, derive `keccak256(entry_pubkey)`; confirm one of these matches the sub-card's own registry address (`keccak256` of the `SignatureEntry`'s `public_key`) — **hard-reject if absent, independent of the on-chain `SubCardRegistrations[sub_card_address].active` flag checked in step 10** (the on-chain flag and the IPFS directory are two independent sources that could in principle desync; absence from `active_subcards` is a hard rejection on its own regardless of the on-chain flag's value); if `active_subcards` is absent from the primary card entirely, treat it as an empty directory and reject; (9) walk the holder's primary card chain to a trusted root using the primary card's `ancestry_pubkeys` (Stage 3 of `card_validation.md`); (10) confirm the sub-card is not revoked in the on-chain registry (check `SubCardRegistrations[sub_card_address].active`); (10a) **scope attenuation (D25):** if the policy snapshot at the primary card's `policy_id` carries `subcard_capabilities`, every entry of the sub-card's `capabilities` must be in it — else hard-reject with `SUBCARD_SCOPE_EXCEEDED` and `scope_clean: false`; (11) confirm `attestation_level` is `"T2"` unless the governing policy explicitly accepts `"T1"`, or is `"S1"` on a server card (step 13); (12) walk the `app_card` chain: derive `app_card` content key via `HKDF-SHA3-256(app_card_pubkey_bytes, "card-content-v1")`; fetch and decrypt the app card document from IPFS; walk `ancestry_pubkeys` hop by hop until the chain reaches `VerifierConfig.appCertificationRoot`. Hard-reject with `APP_CARD_CHAIN_NOT_TRUSTED` and `scope_clean: false` if the chain exhausts without reaching the configured root or exceeds `maxChainDepth`. (13) **Login service scope rule:** if the step-12 walk passed through `loginServiceCertificationRoot`, confirm `app_card` equals `holder_primary_card`; otherwise hard-reject with `LOGIN_SERVICE_SCOPE` and `scope_clean: false`. A sub-card with `attestation_level: "S1"` that does not satisfy this rule is rejected with `ATTESTATION_LEVEL_INSUFFICIENT`.

**Server cards (2026-11-08).** A server card is a sub-card with `holder_primary_card == app_card ==` a login-service-branch card and `attestation_level: "S1"`. Its signing sequence collapses: the site operator's wallet signs steps 4 and 8 with the same login service card key, and step 7 (user consent) is skipped. See `subcards.md §Server Cards`.

**App-certification chain: verifier-enforced.** Runtime verifiers independently walk the `app_card` chain from `app_card_pubkey` up to the governance authority's app-certification policy root configured as `appCertificationRoot` in `VerifierConfig`. A sub-card whose `app_card` does not reach that root is rejected at Stage 2 (`APP_CARD_CHAIN_NOT_TRUSTED`) regardless of whether a press accepted it at registration time. The press also performs this check as an early gate before submitting `RegisterSubCard` (see §5.4 of press.md), but the verifier's check is the binding enforcement layer. Per-link on-chain addresses remain authoritative; `holder_primary_card_pubkey` and `app_card_pubkey` are untrusted hints whose validity is established by the binding check before use.

---

## 17. DomainBindingAttestation

> **Changed for alpha (2026-12-31):** login uses a committee-signed list of login sites in the governance record (`login_sites`, `press_registry.md §8.1`); no DNS registry port in alpha.

**Stored in:** the login service card's `domain_binding` protocol-reserved field (§1.1), set once by a code-520 `LogEntry`  
**Signed by:** The domain's **full-domain DNS admin card** (ML-DSA-44 holder key — the same key that signs `SetPolicyAddressIntent`s, `dns_resolution.md §6.2`)  
**Serialized for signing:** Canonical RFC 8785 JSON of all fields except `admin_signature`

Binds a login service card to a DNS domain, so that a wallet can check that the site asking for a login controls the domain it claims. Added 2026-11-08 for card login (`process_specs/card_login.md`).

```json
{
  "admin_card":            "<base64url — card pointer of the full-domain DNS admin card>",
  "admin_card_pubkey":     "<base64url — ML-DSA-44 public key of admin_card, 1312 bytes raw>",
  "admin_signature":       "<base64url — ML-DSA-44 signature by admin_card over all other fields>",
  "login_service_card":        "<base64url — card pointer of the login service card being bound>",
  "login_service_card_pubkey": "<base64url — ML-DSA-44 public key of login_service_card, 1312 bytes raw>",
  "domain":                "<lowercase DNS name, no trailing dot — e.g. 'example.com'>",
  "issued_at":             "<ISO 8601>"
}
```

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (the public key derives the address or decrypts the card; `ancestry_pubkeys`; `PressIssuanceRecord`). Authoritative: `private_card_format.md` (the public key only verifies; the content key is separate and sealed).

| Field | Type | Required | Notes |
|---|---|---|---|
| `admin_card` | `card-pointer` | Yes | MUST be `DomainRegistrations[domain].admin_card_address` (`dns_resolution.md §4.1`) when the binding is set **and** whenever it is used. Sub-path-scoped admin sub-cards (`dns_resolution.md §5.2`) cannot sign a binding. |
| `admin_card_pubkey` | `base64url` | Yes | Untrusted hint; `keccak256(admin_card_pubkey)` MUST equal `admin_card`. |
| `admin_signature` | `base64url` | Yes | |
| `login_service_card` | `card-pointer` | Yes | The card whose log carries this attestation. |
| `login_service_card_pubkey` | `base64url` | Yes | `keccak256(login_service_card_pubkey)` MUST equal `login_service_card`. |
| `domain` | `text` | Yes | RFC 1123 name, lowercase, no trailing dot. Must be a registered domain (`DomainRegistrations[domain].exists`). |
| `issued_at` | `timestamp` | Yes | |

**Coverage rule.** A binding to `domain` covers an origin when the origin's scheme is `https`, its port is the default (443), and its host equals `domain` or ends with `"." + domain`. Nothing else is covered (no `http`, no non-default ports, no IP literals).

**Currency rule (checked at every use, not just when set).** The binding is usable only while: `admin_card` is still `DomainRegistrations[domain].admin_card_address` (so a domain handoff, `dns_resolution.md §8`, silently retires every binding the old owner signed); the admin card is not revoked; and the domain is not suspended (`fraud_risk == 2` with `block.timestamp < suspension_expires_at` → `DOMAIN_SUSPENDED`).

**Verifier usage:** binding checks on both pubkeys; verify `admin_signature` with `admin_card_pubkey`; read `DomainRegistrations[domain]` and apply the currency rule; apply the coverage rule to the origin being checked.

---

## 18. LoginServiceMetadata

**Served at:** `https://<origin>/.well-known/membership-login` (`Content-Type: application/json`)  
**Signed by:** The site's server card  
**Serialized for signing:** Canonical RFC 8785 JSON of `metadata`

Lets a wallet confirm that a site listed in a card's `preferred_services` (§2) accepts that card, and tells the wallet where to start a wallet-initiated login. Added 2026-11-08.

```json
{
  "metadata": {
    "accepts":            [ { "id": "<base64url — policy card pointer>", "include_children": true } ],
    "name":               "<text — the site's own name; informational only>",
    "origin":             "<origin this document is served from>",
    "response_modes":     ["form_post", "mcard_message"],
    "server_card":        "<base64url — card pointer of the server card>",
    "server_card_pubkey": "<base64url — ML-DSA-44 public key, 1312 bytes raw>",
    "start_url":          "<https URL on origin — wallet-initiated login entry point>",
    "updated_at":         "<ISO 8601>",
    "version":            "1"
  },
  "signature": "<base64url — ML-DSA-44 signature by server_card over canonical metadata>"
}
```

| Field | Type | Required | Notes |
|---|---|---|---|
| `metadata.accepts` | array | Yes | Same shape and matching rules as `dcql_query…meta.policies` (§8.1 step 1). |
| `metadata.name` | `text` | Yes | Not used for display when the service came from a policy's `preferred_services`; the policy's `name` is shown instead. |
| `metadata.origin` | `text` | Yes | MUST equal the origin the document was fetched from. |
| `metadata.response_modes` | `array of text` | Yes | Modes the site supports. |
| `metadata.server_card`, `server_card_pubkey` | | Yes | Binding check as §8. The server card MUST pass the same requester validation as a login request for `origin` (`card_login.md` Phase 3). |
| `metadata.start_url` | `text` | Yes | `https:` URL with the same origin. The wallet appends `wallet_nonce` and `wallet_hint` query parameters. |
| `metadata.updated_at` | `timestamp` | Yes | |
| `metadata.version` | `text` | Yes | `"1"`. |
| `signature` | `base64url` | Yes | |

Wallets may cache a validated document for up to 24 hours.

---

## 19. WalletRegistrationToken

**Presented to:** the login router's `/register` route; also served by the wallet operator at `https://<wallet domain>/.well-known/membership-wallet` for the router's address lookup (`object_specs/login_router.md §4, §6`)  
**Signed by:** a **wallet card** — a card under the wallet branch of the app-certification root (`subcards.md §App Cards and the Trust Chain`)  
**Serialized for signing:** Canonical RFC 8785 JSON of `token`

Proves to the login router that a wallet asking to be registered is a certified wallet application. One token per wallet deployment, not per user: it carries nothing about the user, so registering reveals nothing about them to the router. Added 2026-11-08.

```json
{
  "token": {
    "app_card":        "<base64url — the wallet's app card pointer>",
    "app_card_pubkey": "<base64url — ML-DSA-44 public key, 1312 bytes raw>",
    "expires_at":      "<ISO 8601 — at most 1 year after issued_at>",
    "handler_url":     "<https URL — the wallet's login handler; the router navigates to handler_url#request_uri=…>",
    "icon":            "<data: URI, image/png or image/svg+xml, at most 16 KB — optional>",
    "issued_at":       "<ISO 8601>",
    "name":            "<text — wallet name shown in the router's picker>",
    "router_origin":   "<origin of the login router this token is for>",
    "version":         "1"
  },
  "signature": "<base64url — ML-DSA-44 signature by app_card over canonical token>"
}
```

| Field | Type | Required | Notes |
|---|---|---|---|
| `token.app_card` | `card-pointer` | Yes | Must be a wallet card (wallet branch). The router checks this against its build-time list of certified wallets (`login_router.md §5`). |
| `token.app_card_pubkey` | `base64url` | Yes | Binding check as §8. |
| `token.expires_at` | `timestamp` | Yes | Router rejects expired tokens. |
| `token.handler_url` | `text` | Yes | `https:` URL. For a native wallet, a universal/app link. |
| `token.icon` | `text` | No | Inline only, so displaying it makes no network request. |
| `token.issued_at` | `timestamp` | Yes | |
| `token.name` | `text` | Yes | |
| `token.router_origin` | `text` | Yes | MUST equal the router's own origin, so a token can't be replayed against a different router. |
| `token.version` | `text` | Yes | `"1"`. |
| `signature` | `base64url` | Yes | |

---

## Notary Objects — Conventions (§20–§34)

> **Not in alpha (2026-12-31):** notaries are frozen for alpha unless a community needs derived cards (Phase 0 decision 1). Chain and IPFS reads in §20-§34 are legacy; card ids here follow the DID model when notaries are revived.

*Added 2026-11-11 (ADR-013).* §20–§34 define the objects used by notaries.
- Processes: `process_specs/notary_lifecycle.md`, `process_specs/notary_replication_and_recovery.md`, `process_specs/derived_card_revocation_propagation.md`.
- Enclave and host behaviour: `object_specs/notary_runtime.md` and `object_specs/notary_host.md`.
- **Terminology:** "the enclave" means an AWS Nitro Enclaves enclave, and "enclave attestation" means the AWS Nitro Enclaves attestation document (`ARCHITECTURE.md`, terminology note).

Rules that apply to every notary object:

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (the public key derives the address or decrypts the card; `ancestry_pubkeys`; `PressIssuanceRecord`). Authoritative: `private_card_format.md` (the public key only verifies; the content key is separate and sealed).

- **Serialization.** Canonical RFC 8785 JSON. Absent optional fields are omitted, never `null`.
- **Unknown fields.** A reader rejects a notary object (§21–§34) that has a field its `type` version doesn't define. A new field means a new `type` version. Card documents, including the notary card (§20), follow the CardDocument rules instead.
- **Hash.** `H(x) = SHA-256(RFC 8785 JSON of x)`, encoded base64url. A public notary object is pinned to IPFS as its raw canonical bytes (CIDv1, `raw` codec, sha2-256), so its CID's digest equals `H(object)`.
- **Domain separation.** Every signed notary object has a `type` field naming the object and its version (e.g. `"notary.job.v1"`). One key signs several object kinds, so verifiers reject an object whose `type` isn't the one they expect.
- **Signatures.** Each is a `SignatureEntry` over the canonical JSON of the object without that signature field, unless a section says otherwise. The signer's address is `keccak256(public_key)` and must equal the card pointer the object names.
- **Time.** Wherever a time decides an outcome, chain time (a block timestamp) is used.
- **Notary keys.** Each section names the signing key:

| Key | Algorithm | Held by | Signs |
|---|---|---|---|
| Notary identity key `K_id` | ML-DSA-44 | Enclaves of one notary card only | The notary card's `holder_signature`; derived cards; announcements, receipts, notarizations, job log records |
| Notary chain key `K_chain` | secp256r1 | Same as `K_id` | On-chain write payloads for derived cards |
| Instance key `K_inst` | ML-DSA-44 | One enclave boot | Heartbeats, handoffs, cosignatures, job log records |
| Job key `K_job` | X-Wing (ML-KEM-768 + X25519, draft-06) | The enclaves holding one job, per epoch | Nothing. It decrypts inputs. |
| Operator host key `K_host` | ML-DSA-44 | The operator's host | Host receipts |

---

## 20. Notary Card and Genesis Request

**Stored on:** IPFS (the notary card is a `CardDocument`)
**Signed by:**
- Issuer: the policy card it serves. For a template policy, that is the template's holder.
- Holder: `K_id`, inside the enclave.
- Press: an approved press for `NotaryCardPolicy`.

**Serialized for signing:** as `CardDocument` (§1).

A notary card authorizes one operator to serve one notary policy, and is listed in that policy's `approved_notaries`. Its `recipient_pubkey` is the **notary identity key** `K_id`. That key is generated inside an enclave, never leaves enclaves, and moves between them only by attested handoff (`notary_replication_and_recovery.md`). The enclave makes the `holder_signature`. The operator's host never holds `K_id`.

Every notary card has `policy_id` = **`NotaryCardPolicy`**, a single governance-registered policy held by the PressRegistryBody whose `field_definitions` are the fields below. Its `issuer_card` is the notary policy it serves. A verifier walks notary card → issuer (the notary policy) → that policy's chain.

```json
{
  "chain_pubkey":         "<base64url — K_chain, secp256r1 x||y, 64 bytes>",
  "genesis_attestation":  "<cid — enclave attestation, purpose 0x01 (§33)>",
  "genesis_request":      "<cid — the pinned genesis request>",
  "issuer_card":          "<card-pointer — the notary policy this card serves>",
  "operator_card":        "<card-pointer — the operator's own card>",
  "operator_host_pubkey": "<base64url — K_host, ML-DSA-44, 1312 bytes>",
  "platform":             "aws-nitro-enclaves",
  "policy_id":            "<cid — NotaryCardPolicy>",
  "recipient_pubkey":     "<base64url — K_id, ML-DSA-44, 1312 bytes>",
  "...":                  "<other CardDocument fields>"
}
```

| Field | Type | Required | Update policy | Notes |
|---|---|---|---|---|
| `operator_card` | `card-pointer` | Yes | immutable | The accountable operator, and the messaging address for the policy holder |
| `operator_host_pubkey` | `base64url` | Yes | `{ "is_issuer": true }`, code 300 | `K_host`. Rotated by the policy holder at the operator's request. |
| `chain_pubkey` | `base64url` | Yes | immutable | `K_chain`. For a template policy, the same key is registered by `AuthorizePress(T, <notary card address>, chain_pubkey, keccak256(K_id))`. |
| `platform` | `text` | Yes | immutable | `"aws-nitro-enclaves"` or `"simulator"` (accepted only by verifiers configured for the simulator) |
| `genesis_attestation` | `cid` | Yes | immutable | Purpose `0x01` (§33). Binds `keccak256(K_id)`, `SHA-256(chain_pubkey)` and the genesis request below. Verifiers of derived cards check it against the accepted-runtime list as of the card's `issued_at`. |
| `genesis_request` | `cid` | Yes | immutable | The genesis request below, pinned with the `raw` codec. Later verifiers fetch it to recompute the genesis attestation's nonce (`notary_lifecycle.md` A.3). |

**Genesis request.** The operator sends this to the policy holder before the notary card is issued. `H(genesis request)` is the genesis attestation's `nonce`, so the attestation can't be reused to bind someone else's operator card or host key. The random `nonce` field makes every request, and so every attestation, unique. The enclave pins it (`notary_runtime.md §9`, `genesis_ready`), and the notary card names it in `genesis_request`.

```json
{
  "chain_pubkey":         "<base64url>",
  "id_pubkey":            "<base64url — K_id>",
  "nonce":                "<base64url — 16 random bytes>",
  "operator_card":        "<card-pointer>",
  "operator_host_pubkey": "<base64url>",
  "platform":             "aws-nitro-enclaves",
  "policy_id":            "<cid — the notary policy>",
  "requested_at":         "<ISO 8601>",
  "type":                 "notary.genesis_request.v1"
}
```


---

## 21. NotaryJob

**Stored on:** IPFS (public); also embedded in every `JobAnnouncement`
**Signed by:** The job requester's card (`requester_signature`). Must satisfy `notary.job_requester_predicate` if present.
**Serialized for signing:** Canonical RFC 8785 JSON of all fields except `requester_signature`
**Identity:** `job_hash = H(complete NotaryJob including requester_signature)`. This is also the attestation `nonce` for the job.

```json
{
  "closes_at":           "<ISO 8601 — aggregate mode>",
  "created_at":          "<ISO 8601>",
  "ends_at":             "<ISO 8601 — per_input mode>",
  "key_period":          "<ISO 8601 duration — per_input mode>",
  "kem":                 "x-wing-draft-06",
  "min_live":            2,
  "nonce":               "<base64url — 16 random bytes>",
  "opens_at":            "<ISO 8601>",
  "parameters":          { "<name>": "<value validated against notary.parameter_bounds>" },
  "policy_id":           "<cid — notary policy genesis CID>",
  "policy_state_cid":    "<cid — the policy's log head when the job was signed>",
  "replica_set":         [ { "instances": 2, "notary_card": "<card-pointer>" } ],
  "requester_card":      "<card-pointer>",
  "requester_pubkey":    "<base64url — ML-DSA-44, 1312 bytes>",
  "requester_signature": { "public_key": "<base64url>", "signature": "<base64url>" },
  "output_recipient_keys": { "<card pointer>": "<base64url — ML-DSA-44 public key of that card, 1312 bytes raw>" },
  "requester_text":      "<optional — shown only as labelled requester text>",
  "type":                "notary.job.v1"
}
```

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (the public key derives the address or decrypts the card; `ancestry_pubkeys`; `PressIssuanceRecord`). Authoritative: `private_card_format.md` (the public key only verifies; the content key is separate and sealed).

| Field | Type | Required | Notes |
|---|---|---|---|
| `type` | `text` | Yes | `"notary.job.v1"` |
| `policy_id` | `cid` | Yes | |
| `policy_state_cid` | `cid` | Yes | Wallets require the `notary` section and `approved_notaries` at this state to equal those at the current head |
| `requester_card` | `card-pointer` | Yes | |
| `requester_pubkey` | `base64url` | Yes | Untrusted hint. `keccak256(requester_pubkey)` MUST equal `requester_card`. |
| `replica_set` | array | Yes | `[{ "notary_card", "instances" ≥ 1 }]`. Every `notary_card` must be in `approved_notaries`. Several entries give replicas run by different operators. **N** = sum of `instances`. |
| `min_live` | `integer` | Yes | Must satisfy q ≤ `min_live` ≤ N, where q = ⌊N/2⌋ + 1 is the quorum. Default 2 of 3. |
| `kem` | `text` | Yes | `"x-wing-draft-06"`, the only v1 value |
| `parameters` | object | Yes | Validated against `notary.parameter_bounds`. `{}` if the job takes no parameters. |
| `opens_at` | `timestamp` | Yes | Inputs whose `chain_ref` is earlier are rejected |
| `closes_at` | `timestamp` | Aggregate | The job finalizes only when chain time **and** the enclave's hardware clock are both ≥ `closes_at` |
| `key_period` | duration | Per-input | Interval at which the job key rotates; each rotation starts a new epoch |
| `ends_at` | `timestamp` | Per-input | At most one year after `opens_at` |
| `output_recipient_keys` | object | If `notary.output_recipients.cards` is non-empty | Maps each listed recipient card pointer to that card's ML-DSA-44 public key. The key is what lets the enclave read the recipient's card, find its sub-cards and encrypt to their `kem_pubkey`. `keccak256(key)` MUST equal the pointer, so the key is self-authenticating and the host can't substitute one. Exactly the policy's `output_recipients.cards`, no others. Absent otherwise. |
| `requester_text` | `text` | No | At most 1,000 characters. Never part of the consent content. |
| `created_at` | `timestamp` | Yes | |
| `nonce` | `base64url` | Yes | 16 random bytes |
| `requester_signature` | SignatureEntry | Yes | |

---

## 22. JobAnnouncement

**Stored on:** Notary host (`GET /jobs/{job_hash}/announcement`, reached through oblivious transport); every version also pinned to IPFS
**Signed by:** `K_id` of a notary card in the job's `replica_set` (`notary_signature`)
**Serialized for signing:** Canonical RFC 8785 JSON of all fields except `notary_signature`

Tells wallets how to submit to a job in a given epoch. There is at least one per epoch. Within an epoch it is re-issued about every 6 hours with fresh attestations: same `epoch`, later `issued_at`. Wallets use the newest announcement for the highest epoch they can find. Share link: `mcard://notary-job?j=<job_hash>&h=<relay target_id>`.

```json
{
  "attestations":      ["<cid — purpose 0x02 enclave attestation, one per live replica>"],
  "epoch":             0,
  "epoch_reason":      "<key_period | total_loss — epoch > 0 only>",
  "issued_at":         "<ISO 8601>",
  "job":               { "<NotaryJob, §21>": "..." },
  "job_public_key":    "<base64url — X-Wing public key, 1216 bytes>",
  "notary_signature":  { "public_key": "<base64url — K_id>", "signature": "<base64url>" },
  "prev_announcement": "<cid — epoch > 0 only>",
  "transport":         { "key_config_url": "<https URL>", "relay_target_id": "<text>" },
  "type":              "notary.announcement.v1"
}
```

| Field | Type | Required | Notes |
|---|---|---|---|
| `type` | `text` | Yes | `"notary.announcement.v1"` |
| `job` | NotaryJob | Yes | |
| `epoch` | `integer` | Yes | Starts at 0. Wallets never accept a lower epoch than one they have seen. |
| `job_public_key` | `base64url` | Yes | `SHA-256(job_public_key)` must equal the attestations' `public_key`. The key itself is larger than that attestation field allows. |
| `attestations` | array of `cid` | Yes | Purpose `0x02` (§33). A wallet must verify at least one. The list also shows how many replicas are live. |
| `prev_announcement` | `cid` | If epoch > 0 | |
| `epoch_reason` | `text` | If epoch > 0 | `"key_period"` or `"total_loss"`. On `total_loss`, wallets tell users their input was resent. |
| `issued_at` | `timestamp` | Yes | |
| `transport` | object | Yes | Untrusted routing hints. A wrong value can only cause denial of service. |
| `notary_signature` | SignatureEntry | Yes | |

---

## 23. NotaryInput

**Stored on:** Nowhere in plaintext outside an enclave. It is the HPKE plaintext of a `SealedInput` (§24).
**Signed by:** The contributor's sub-card (`contributor_signature`). The sub-card's `capabilities` (§16) must include the message type `"notary_input"`.
**Serialized for signing:** Canonical RFC 8785 JSON of all fields except `contributor_signature`

The signature covers `job_hash`, not the epoch. After a new epoch the wallet re-encrypts the same signed input to the new key without re-signing.

```json
{
  "chain_ref":               { "block_hash": "<base64url>", "block_number": 0 },
  "contributor_card":        "<card-pointer — primary card>",
  "contributor_card_pubkey": "<base64url — ML-DSA-44, 1312 bytes>",
  "contributor_signature":   { "public_key": "<base64url — sub-card key>", "signature": "<base64url>" },
  "evidence":                [ { "bytes": "<base64url>", "cid": "<cid>" } ],
  "job_hash":                "<base64url>",
  "payload":                 { "<validated against notary.input_schema>": "..." },
  "revision":                0,
  "signed_at":               "<ISO 8601>",
  "type":                    "notary.input.v1"
}
```

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (the public key derives the address or decrypts the card; `ancestry_pubkeys`; `PressIssuanceRecord`). Authoritative: `private_card_format.md` (the public key only verifies; the content key is separate and sealed).

| Field | Type | Required | Notes |
|---|---|---|---|
| `type` | `text` | Yes | `"notary.input.v1"` |
| `job_hash` | `base64url` | Yes | |
| `contributor_card` | `card-pointer` | Yes | The primary card, or the presented source card for a derived-card job. Must equal the signing sub-card's `holder_primary_card`. |
| `contributor_card_pubkey` | `base64url` | Yes | Untrusted hint; binding check as §16 |
| `payload` | object | Yes | For a derived-card job: `{ "derived_recipient_pubkey": base64url, "target_period": integer }` |
| `revision` | `integer` | Yes | ≥ 0. Under `latest_wins` the highest `revision` per contributor counts. The same `revision` with different content is rejected (`REVISION_CONFLICT`). Under `reject_duplicates` it must be 0. Ordering never uses arrival order. |
| `chain_ref` | object | Yes | A recent block the wallet has seen. The enclave never processes against chain state older than the newest `chain_ref` it has accepted. |
| `evidence` | array | Yes | `[{ "cid", "bytes" }]`: every IPFS object needed to check the contributor (genesis document and current head of the primary card, its sub-card document, and its ancestors). Each is verified against its CID, so the enclave never asks its host for a card by address. |
| `signed_at` | `timestamp` | Yes | Informational |
| `contributor_signature` | SignatureEntry | Yes | |

### 23.1 NotaryCountersign

For derived-card jobs only. The holder's countersignature on the derived card offer that the enclave returned in the validation receipt (§26 `derived_offer`). It is sealed and sent exactly like an input.

```json
{
  "holder_signature": "<base64url — ML-DSA-44 signature by the derived key, as CardDocument holder_signature>",
  "job_hash":         "<base64url>",
  "offer_hash":       "<base64url — H(offer as returned)>",
  "type":             "notary.countersign.v1"
}
```

---

## 24. SealedInput

**Transmitted:** Inside the oblivious-transport envelope to the notary host (`{ "path": "/jobs/{job_hash}/inputs", "method": "POST", "body": <SealedInput> }`), then relayed by the host to its enclave
**Signed by:** None. It is authenticated encryption to the job key.

**Inner HPKE** (RFC 9180), base mode, with KEM X-Wing draft-06, KDF HKDF-SHA256 and AEAD ChaCha20-Poly1305:

```
info = "card-notary-input-v1" || 0x00 || job_hash (32 bytes) || epoch (8 bytes, big-endian) || UTF-8 "x-wing-draft-06"
aad  = RFC 8785 JSON of { "epoch", "job_hash", "kem", "type" } from this object
pt   = RFC 8785 JSON of the NotaryInput (§23) or NotaryCountersign (§23.1)
```

```json
{
  "ct":       "<base64url — AEAD ciphertext>",
  "enc":      "<base64url — X-Wing encapsulation, 1120 bytes>",
  "epoch":    0,
  "job_hash": "<base64url>",
  "kem":      "x-wing-draft-06",
  "type":     "notary.sealed_input.v1"
}
```

- **Size.** At most 256 KiB.
- **Identity.** `input_hash = H(SealedInput)` identifies the input in receipts and in the input commitment.
- **Response.** The host answers through the outer envelope with `{ host_receipt, receipt_sealed }`. `receipt_sealed` is the ValidationReceipt (§26), encrypted with ChaCha20-Poly1305 under `Export("card-notary-receipt-v1", 32)` from the **inner** HPKE context, so the host can't read it. The nonce is 12 zero bytes, which is safe because the key is used once per HPKE context. The aad is the RFC 8785 JSON of `{ "input_hash", "job_hash", "type": "notary.validation_receipt.sealed.v1" }`.
- **Cross-language test vectors** for the X-Wing suite are required (`notary_runtime.md`).

---

## 25. HostReceipt

**Delivered to:** The contributor, in the response to their submission
**Signed by:** `K_host` (`operator_host_pubkey` on the notary card, §20)
**Serialized for signing:** Canonical RFC 8785 JSON of all fields except `host_signature`

Proof that the operator received the ciphertext. If the input later goes missing, the loss is attributable to that operator.

```json
{
  "epoch":          0,
  "host_signature": { "public_key": "<base64url — K_host>", "signature": "<base64url>" },
  "input_hash":     "<base64url>",
  "job_hash":       "<base64url>",
  "notary_card":    "<card-pointer>",
  "received_at":    "<ISO 8601>",
  "type":           "notary.host_receipt.v1"
}
```

---

## 26. ValidationReceipt

**Delivered to:** The contributor only, sealed (§24)
**Signed by:** `K_id` (`notary_signature`)
**Serialized for signing:** Canonical RFC 8785 JSON of all fields except `notary_signature`

| Field | Type | Required | Notes |
|---|---|---|---|
| `type` | `text` | Yes | `"notary.validation_receipt.v1"` |
| `job_hash`, `epoch`, `input_hash` | | Yes | |
| `status` | `text` | Yes | `"accepted"`, `"rejected"` or `"superseded"` |
| `reject_reason` | `text` | If rejected | An `INPUT_*`, `REVISION_CONFLICT` or `DERIVE_*` code (`notary_runtime.md`) |
| `revision` | `integer` | Yes | Echoed from the input |
| `instance` | `base64url` | Yes | `SHA-256(K_inst)` of the replica that validated |
| `acks` | `integer` | Yes | Replicas holding the input when the receipt was issued. Always ≥ the quorum q. |
| `processed_at` | `timestamp` | Yes | Chain time of the newest block the enclave has accepted |
| `derived_offer` | object | Derived-card jobs, if accepted | The offer-phase derived `CardDocument` (§2.2) for the holder to countersign (§23.1) |
| `notary_signature` | SignatureEntry | Yes | |

A receipt never names the contributor's card. If a contributor shares it, it shows only that some input with this hash was accepted.

```json
{
  "acks": 2,
  "epoch": 0,
  "input_hash": "<base64url>",
  "instance": "<base64url>",
  "job_hash": "<base64url>",
  "notary_signature": { "public_key": "<base64url — K_id>", "signature": "<base64url>" },
  "processed_at": "<ISO 8601>",
  "revision": 1,
  "status": "accepted",
  "type": "notary.validation_receipt.v1"
}
```

---

## 27. Notarization

**Stored on:** IPFS, public, as raw canonical bytes
**Signed by:**
- `K_id` of the closing replica (`notary_signature`)
- at least q replicas' `K_inst` (`cosignatures`), where q = ⌊N/2⌋ + 1

**Serialized for signing:** Define the **body** as the notarization without `cosignatures` and `notary_signature`. Each cosignature is over the 32 raw digest bytes of `H(body)`, not their base64url text. `notary_signature` covers everything except `notary_signature`, cosignatures included.

The signed result of a `statement` job. Anyone can verify it from CIDs and chain data alone (`card_verifier.md`, notarization verification).

```json
{
  "accepted":                 42,
  "attestation":              "<cid — closing replica's purpose 0x02 attestation for final_epoch>",
  "chain_state":              { "block_hash": "<base64url>", "block_number": 0, "block_timestamp": "<ISO 8601>", "state_root": "<base64url>" },
  "close_quorum":             2,
  "closed_at":                "<ISO 8601 — equals chain_state.block_timestamp>",
  "cosignatures":             [ { "attestation": "<cid>", "instance_signature": { "public_key": "<base64url — K_inst>", "signature": "<base64url>" } } ],
  "contributor_policies":     [ { "policy_id": "<cid>", "snapshot_block": 0, "state_cid": "<cid>" } ],
  "counted_inputs":           "<cid — sorted list of counted input_hash values>",
  "dropped_after_acceptance": 0,
  "final_epoch":              0,
  "input_commitment":         "<base64url — Merkle root>",
  "job_cid":                  "<cid>",
  "job_hash":                 "<base64url>",
  "job_log_head":             "<cid>",
  "notary_card":              "<card-pointer>",
  "notary_signature":         { "public_key": "<base64url — K_id>", "signature": "<base64url>" },
  "output":                   { "public": { "abstain": 3, "no": 12, "yes": 27 } },
  "output_hash":              "<base64url>",
  "platform":                 "aws-nitro-enclaves",
  "policy_id":                "<cid>",
  "policy_state_cid":         "<cid>",
  "program_cid":              "<cid>",
  "rejected":                 4,
  "suppressed":               false,
  "type":                     "notary.notarization.v1"
}
```

| Field | Type | Required | Notes |
|---|---|---|---|
| `type` | `text` | Yes | `"notary.notarization.v1"` |
| `job_hash`, `job_cid` | | Yes | |
| `policy_id`, `policy_state_cid`, `program_cid`, `platform` | | Yes | Copied from the job and policy |
| `notary_card` | `card-pointer` | Yes | |
| `final_epoch` | `integer` | Yes | |
| `attestation` | `cid` | Yes | |
| `chain_state` | object | Yes | Host-supplied chain state the enclave closed on. Verifiers check it against the chain. |
| `input_commitment` | `base64url` | Yes | Merkle root over the sorted counted `input_hash` values, sorted by their raw bytes. Leaf = `SHA-256(0x00 ‖ input_hash)`, node = `SHA-256(0x01 ‖ left ‖ right)`, and an odd node is promoted unchanged. The root of an empty list is `SHA-256("")` (the RFC 6962 convention). |
| `contributor_policies` | array | Yes | The policies whose cards were counted, and the state each was read at: `[{ "policy_id": cid, "snapshot_block": integer, "state_cid": cid }]`, sorted by `policy_id`. It lists exactly the policies the policy's `contributor_predicate` names (see `notary_runtime.md §6`, A12), with parameter references resolved from the job's `parameters`. `snapshot_block` is the block of the newest snapshot or update the enclave applied for that policy before it closed. `state_cid` is the policy card's head the snapshot was built against. Verifiers compare the set (`NOT_CONTRIBUTOR_POLICIES_MISMATCH`) and read each state from the chain (warning `NOTARIZATION_CONTRIBUTOR_POLICIES_UNVERIFIED`). |
| `counted_inputs` | `cid` | Yes | The counted `input_hash` values, in the same order as for `input_commitment`, as an RFC 8785 JSON array of base64url strings, pinned with the `raw` codec. Contributors use it to check inclusion. |
| `accepted` | `integer` | Yes | Distinct contributors counted |
| `rejected` | `integer` | Yes | Inputs rejected in any epoch, including those excluded when re-checked at close |
| `dropped_after_acceptance` | `integer` | Yes | Accepted inputs whose ciphertext was not supplied at close. Attributable to the operator through receipts. |
| `suppressed` | `boolean` | Yes | `accepted < privacy.k_min`. The output is then `{ "insufficient_participation": true }`. |
| `output` | object | Yes | `{ "public": <value> }` if `output_recipients.public`. Otherwise `{ "recipients": card-pointer-array }`, and the value is sent to each recipient as a `notary_output` card message signed by `K_id`. |
| `output_hash` | `base64url` | Yes | `H(output value)` |
| `job_log_head` | `cid` | Yes | The last job log record (§28) before the notarization |
| `close_quorum` | `integer` | Yes | q |
| `cosignatures` | array | Yes | At least q entries from distinct instances. Each `attestation` is that replica's purpose-`0x02` attestation for this job and `final_epoch`. |
| `closed_at` | `timestamp` | Yes | |
| `notary_signature` | SignatureEntry | Yes | |

---

## 28. JobLogRecord

**Stored on:** IPFS. Each record of an anchored kind is also anchored by an EAS attestation on Arbitrum One (ADR-008), with schema `bytes32 job_hash, uint64 seq, string record_cid`. `job_hash` is the record's `job_hash` field as its raw 32 bytes. For an identity log, that is the notary card address. EAS doesn't index attestation data, so readers find a log's anchors by filtering the schema's attestations on `job_hash`, either themselves or through an EAS indexer. A missing anchor shows up as a `seq` gap.
**Signed by:** `K_id` (`notary_signature`) and `K_inst` (`instance_signature`) of the job's leader replica
**Serialized for signing:** Canonical RFC 8785 JSON of all fields except both signatures

The public, hash-chained history of a job. An enclave refuses to sign record `seq + 1` until it has seen the anchor for record `seq`, so a host can't skip a record without stopping the job.

| Field | Type | Required | Notes |
|---|---|---|---|
| `type` | `text` | Yes | `"notary.job_log.v1"`, or `"notary.identity_log.v1"` for a notary card's identity log (handoffs of `K_id`, keyed by the card address instead of `job_hash`) |
| `job_hash` | `base64url` | Yes | The notary card address, for the identity log |
| `seq` | `integer` | Yes | 0, 1, 2, … with no gaps |
| `prev` | `cid` | If `seq` > 0 | |
| `kind` | `text` | Yes | `opened`, `epoch_started`, `handoff`, `replica_lost`, `replicated`, `notarized`, `issued`, `aborted` |
| `body` | object | Yes | Per kind, listed below |
| `at` | `timestamp` | Yes | The enclave's attested time when it signed the record. Not chain time: the enclave's chain view is hash-linked headers from the host, and the attested clock is AWS-signed (assumption T9). No verifier decision reads `at`. |
| `instance` | `base64url` | Yes | `SHA-256(K_inst)` |
| `notary_signature`, `instance_signature` | SignatureEntry | Yes | |

**Anchored kinds:** `opened`, `epoch_started`, `handoff`, `replica_lost`, `notarized`, `issued`, `aborted`.

**Bodies:**
- `opened`: `{ "attestations": [cid] }`. In an identity log, this is `seq` 0 and holds exactly the notary card's `genesis_attestation`.
- `epoch_started`: `{ "epoch", "epoch_reason" }`. `epoch_reason` is one of `"key_period"`, `"total_loss"`, `"runtime_migration"` or `"key_exposure"` (`notary_replication_and_recovery.md` §7).
- `handoff`: a HandoffRecord (§29)
- `replica_lost`: `{ "instance" }`
- `replicated`: `{ "instance", "attestation": cid }`
- `notarized`: `{ "notarization": cid, "accepted", "rejected", "input_commitment" }`
- `issued`: `{ "count", "period", "batch_boundary" }`, for derived-card batches. A count only.
- `aborted`: `{ "reason" }`

```json
{
  "at": "<ISO 8601>",
  "body": { "accepted": 42, "input_commitment": "<base64url>", "notarization": "<cid>", "rejected": 4 },
  "instance": "<base64url>",
  "instance_signature": { "public_key": "<base64url — K_inst>", "signature": "<base64url>" },
  "job_hash": "<base64url>",
  "kind": "notarized",
  "notary_signature": { "public_key": "<base64url — K_id>", "signature": "<base64url>" },
  "prev": "<cid>",
  "seq": 7,
  "type": "notary.job_log.v1"
}
```

---

## 29. HandoffRecord

**Stored on:** Inside a `handoff` JobLogRecord (§28)
**Signed by:** The receiving replica's `K_inst` (`receiver_signature`). The sending side signs the enclosing record.
**Serialized for signing:** Canonical RFC 8785 JSON of all fields except `receiver_signature`

| Field | Type | Required | Notes |
|---|---|---|---|
| `type` | `text` | Yes | `"notary.handoff.v1"` |
| `scope` | `text` | Yes | `"job"` (the job key for one epoch, and job state), `"identity"` (`K_id`, `K_chain` and the sealed-link state key), or `"template"` (the template's `dup_tag` key) |
| `job_hash`, `epoch` | | If `job` | |
| `from_instance`, `to_instance` | `base64url` | Yes | `SHA-256(K_inst)` of each side |
| `from_attestation`, `to_attestation` | `cid` | Yes | Each side's purpose-`0x03` attestation for this handoff |
| `to_notary_card` | `card-pointer` | Yes | |
| `pcr0_from`, `pcr0_to` | `base64url` | Yes | They may differ only if both are on the accepted-runtime list (a runtime upgrade). For `job` scope, both must also have the same `close_compat` (§34). For `identity` scope, `pcr0_to` is part of the notary card's public key lineage (algorithm E, `notary_lifecycle.md` Appendix A.6). |
| `key_generation` | `integer` | If `template` | The generation of the template's `dup_tag` key chain. Starts at 0 and increases when the chain is re-seeded after a key exposure (`derived_card_revocation_propagation.md` §1). |
| `state_version`, `state_hash` | | Yes | The receiver refuses a version lower than any it has seen |
| `at` | `timestamp` | Yes | |
| `receiver_signature` | SignatureEntry | Yes | |

---

## 30. Heartbeat

**Transmitted:** Enclave to enclave, relayed by hosts. Never published.
**Signed by:** `K_inst` (`instance_signature`)

| Field | Type | Required | Notes |
|---|---|---|---|
| `type` | `text` | Yes | `"notary.heartbeat.v1"` |
| `instance` | `base64url` | Yes | |
| `jobs` | array | Yes | `[{ "job_hash", "epoch", "state_version" }]` |
| `identity_state_version` | `integer` | If it holds `K_id` | |
| `identity_states` | array | No | `[{ "notary_card", "version", "header_cid"?, "serving", "holders" }]`: per identity held, its state blob version and header, whether this holder serves the card's derived-card jobs, and the holders it knows. *Added 2026-11-19 (6.5), for David's review.* |
| `list_versions` | object | Yes | `{ "accepted_runtimes": integer, "program_allowlist": integer }`: the highest governance list versions verified (§34) |
| `peers_seen` | array of `base64url` | Yes | |
| `chain_head` | object | Yes | `{ "block_number", "block_hash" }` |
| `seq` | `integer` | Yes | Per instance, increasing |
| `instance_signature` | SignatureEntry | Yes | |

---

## 31. StateBlobHeader

**Stored on:** IPFS or operator storage. The header is public. The body it points to is encrypted under a state key that exists only inside enclaves.
**Signed by:** `K_id` (`notary_signature`)

The versioned header of a notary card's sealed-link and nullifier state. The current version and hash travel in heartbeats and handoffs. There is no on-chain anchor.

| Field | Type | Required | Notes |
|---|---|---|---|
| `type` | `text` | Yes | `"notary.state_blob.v1"` |
| `notary_card` | `card-pointer` | Yes | |
| `version` | `integer` | Yes | Strictly increasing |
| `prev_hash` | `base64url` | If `version` > 0 | |
| `body_hash` | `base64url` | Yes | SHA-256 of the encrypted body |
| `body_cid` | `cid` | Yes | |
| `at` | `timestamp` | Yes | |
| `notary_signature` | SignatureEntry | Yes | |

---

## 32. PropagationBatch

**Transmitted:** Enclave to its own host. Not published; its public effect is a `BatchUpdateCardHeads` transaction under the template policy, plus the revocation `LogEntry`s that transaction points to.
**Signed by:** `K_chain`, over the chain payload only (`registry_contract.md §4.15`)

| Field | Type | Required | Notes |
|---|---|---|---|
| `type` | `text` | Yes | `"notary.propagation_batch.v1"` |
| `notary_card` | `card-pointer` | Yes | |
| `policy_id` | `cid` | Yes | The template policy |
| `batch_seq` | `integer` | Yes | |
| `release_not_before` | `timestamp` | Yes | Chain time |
| `entries` | array | Yes | `[{ "card_address", "log_entry_cid", "prev_log_cid" }]`, in shuffled order |
| `chain_payload` | object | Yes | The `BatchUpdateCardHeadsPayload` |
| `chain_signature` | `base64url` | Yes | secp256r1 r‖s |

Each revocation `LogEntry` has:
- `code` 820 or 920, or the policy's fixed `derived_code`;
- `intent_signature` and `press_signature` both by `K_id`;
- no `revocation.note`;
- `effective_date` equal to the release time.

---

## 33. Enclave Attestation Binding

**Format:** AWS Nitro Enclaves attestation document (COSE_Sign1, ES384). Only the platform verifier module parses the format (`notary_runtime.md`, attestation backends).
**Binding fields:** `user_data`, `public_key` and `nonce`, which every notary attestation sets as follows.

```
user_data (181 bytes) =
  "CARDNOTARY" (10 bytes ASCII) || layout_version 0x01 (1)
  || purpose (1): 0x01 genesis | 0x02 job | 0x03 instance | 0x04 admitted
  || id_key_hash    (32)  keccak256(K_id)          0x01, 0x02, 0x04; else zeros
  || chain_key_hash (32)  SHA-256(K_chain)          0x01 only; else zeros
  || inst_key_hash  (32)  SHA-256(K_inst)           all purposes
  || program_hash   (32)                            0x02, 0x04; else zeros
  || job_hash       (32)                            0x02, 0x04; else zeros
  || epoch          (8, big-endian)                 0x02, 0x04; else zeros
  || isolation      (1)   0x01 shared | 0x02 dedicated   0x02, 0x04; else 0x00

public_key = SHA-256(job public key)                for 0x02
           = SHA-256(ephemeral handoff key)         for 0x03 and 0x04 made during a handoff
           = absent                                 otherwise
nonce      = job_hash                               for 0x02
           = H(genesis request)                     for 0x01 (§20)
           = a fresh 32-byte challenge from the verifying enclave   for 0x03 and 0x04
```

| Purpose | Made when | Verified by |
|---|---|---|
| `0x01` genesis | A notary identity is created | The policy holder before issuing the notary card; derived-card verifiers |
| `0x02` job | A job's key is generated, and on each re-attestation | Wallets before encrypting; notarization verifiers |
| `0x03` instance | Enclave boot, and each handoff | The handoff peer |
| `0x04` admitted | A handoff receiver has admitted the job's program but has no job key yet | The handoff sender |

PCR0 must be on the accepted-runtime list (§34). PCR0, PCR1 and PCR2 all being zero means debug mode, which is always rejected.

---

## 34. Notary Governance Lists

**Stored on:** IPFS, as the card state of two governance-held cards whose addresses verifiers, wallets and runtimes are configured with. Each is under a PressRegistryBody "notary runtime list" policy.
**Signed by:** As any `CardDocument` / `LogEntry`. Changes are code-300 entries by the list card's holder. **In addition**, every version of a list must carry a `list_approval` (below) signed by PressRegistryBody members. The holder's key alone can publish a list but can't make one valid. *(Member approval added 2026-11-12 at CP3.)*

The **accepted-runtime list** card has field `accepted_runtimes`:

```json
[
  {
    "accepted_from":    "<ISO 8601>",
    "build_recipe_cid": "<cid>",
    "close_compat":     "<text>",
    "pcr0":             "<base64url — 48 bytes>",
    "platform":         "aws-nitro-enclaves",
    "retire_reason":    "<superseded | vulnerable — optional>",
    "retired_at":       "<ISO 8601 — optional>",
    "source_commit":    "<text>",
    "version":          "<text>"
  }
]
```

The **program allowlist** card has field `program_allowlist`:

```json
[
  {
    "accepted_from":    "<ISO 8601>",
    "audit_report_cid": "<cid>",
    "name":             "<text>",
    "program_cid":      "<cid>",
    "retire_reason":    "<superseded | vulnerable — optional>",
    "retired_at":       "<ISO 8601 — optional>",
    "source_commit":    "<text>",
    "toolchain":        "<text>",
    "version":          "<text>"
  }
]
```

Each list card also has a field **`list_approval`**, replaced on every update. It is a `text` field holding RFC 8785 canonical JSON, as with `projected` (§2.2):

```json
{
  "type":               "notary_list_approval",
  "list":               "<accepted_runtimes | program_allowlist>",
  "list_card":          "<list card address>",
  "list_version":       <integer — 1 for the first list, then +1 per update>,
  "list_hash":          "<base64url — H(JCS(the list field's new value))>",
  "prev_list_hash":     "<base64url — H(JCS(the previous value)); absent when list_version is 1>",
  "kind":               "<standard | emergency_retirement>",
  "governance_version": <uint32 — GovernanceKeysets[PressRegistryBody].version the signers belong to>,
  "single_operator_quorums": "<allowed | refused — program_allowlist only; optional, absent = allowed>",
  "signatures": [
    { "key_index": <integer — index into that keyset's keys>, "signature": "<base64url>" }
  ]
}
```

- **What is signed.** Each member signs the 32 raw digest bytes of `H(JCS(list_approval without "signatures"))`, not their base64url text, with their governance key, using the keyset's `key_scheme`:
  - scheme 0, ECDSA secp256r1 (raw 64-byte `r‖s`): the 32 bytes are the ECDSA message hash and aren't hashed again. That equals ECDSA-SHA256 over the canonical JSON, and it is what an HSM that signs a digest produces.
  - scheme 1, ML-DSA-44: the 32 bytes are the message.

  The governance script shows each member the change from the previous list before they sign. These are the same HSM-held keys members use for on-chain actions (`registry_contract.md §3.6`).
- **Thresholds.** `kind: "standard"` needs signatures from at least `GovernanceKeysets[PressRegistryBody].quorum` distinct keys (4 of 5 today). `kind: "emergency_retirement"` needs at least **2** (`EMERGENCY_RETIREMENT_THRESHOLD`, a protocol constant) and is valid only for a removal-only change (rule E below).
- **Rule E (removal only).** Compared with the previous list, an emergency update has the same entries in the same order, and (for the program allowlist) the same `single_operator_quorums` value. Entries are matched by `pcr0` or `program_cid`. Every changed entry differs only by `retire_reason` becoming `"vulnerable"` and `retired_at` being added or moved earlier, and at least one entry changes. Anything else, including reversing an emergency retirement, needs `"standard"`.
- **`single_operator_quorums`** *(program allowlist only; added 2026-11-12)*. Whether jobs whose quorum one operator can reach alone (`notary_lifecycle.md` L4) may run. Absent means `"allowed"`, the bootstrap allowance for early deployment. When enough operators are active, the body sets it to `"refused"` by a standard update. An emergency update must carry the same value as the version it follows (rule E). Readers take the value from the verified head. Wallets then refuse new single-operator jobs (W7), and verifiers reject single-operator notarizations closed at or after the change (algorithm N). Enclaves don't check, because they could only read notary cards from host-supplied data (`notary_lifecycle.md` L4, Appendix A.4).
- **Verification.** Algorithm L (`notary_lifecycle.md` Appendix A.5) verifies the approval of a list's head version. If the head is an emergency update, it also verifies the earlier versions back to the most recent standard one, so two members can't use an emergency update to approve a list that never reached the quorum.
- **Key rotation.** An approval is valid only under the keyset version it names, and verifiers accept only the **current** version. After `RotateGovernanceKeys`, the body re-approves the unchanged head with a `"standard"` update under the new keyset. Members can sign it in advance, because they know the next version number. Until it is published, verifiers fail closed.

**`close_compat`** *(added 2026-11-12)*. Two runtimes with the same value validate inputs, apply transforms and compute close identically, so their replicas can share a job (handoff check P4, `notary_replication_and_recovery.md` §3). Governance assigns it at acceptance. A new runtime keeps its predecessor's value only if its ABI, card-check vector set (`plans/notary-code-plan.md` §7.5), input checks B1–B11, output transforms and close computation are all unchanged (`governance/PressRegistryBody/notary_certification.md`). Otherwise it gets a new value, and jobs move to it through a migration epoch rather than a handoff.

**Acceptance rule.** An entry is accepted at time `t` iff `accepted_from ≤ t` and (`retired_at` is absent or `t < retired_at`). Entries are retired, never deleted.

**Using the rule:**
- Wallets evaluate it at the current chain time and never encrypt to a runtime retired as `"vulnerable"`.
- Notarization verifiers evaluate it at the job's `closes_at`, and report a later `"vulnerable"` retirement as a warning.
- Every reader checks the list with algorithm L first. Wallets and verifiers check it against the current on-chain `GovernanceKeysets[PressRegistryBody]`. Runtimes check it against member keys built into the image, and refuse any version older than one they have seen (`notary_runtime.md` §12).

---

## 35. PeerEnvelope

*Added 2026-11-14 (6.3). David approved 2026-11-14 (`plans/notary-questions-phase-6.md`, Q5–Q9).*

**Transmitted:** Enclave to enclave. The sending enclave hands the bytes to its host (`peer_send`), the host relays them to the receiving instance's host (`POST /peer`), which gives them to its enclave (`peer_message`). Hosts never parse them. Never published.
**Signed by:** The sender's `K_inst` (`instance_signature`)
**Serialized for signing:** Canonical RFC 8785 JSON of all fields except `instance_signature`

```json
{
  "body":               { "<per kind>": "..." },
  "from":               "<base64url — SHA-256(sender K_inst)>",
  "instance_signature": { "public_key": "<base64url — K_inst>", "signature": "<base64url>" },
  "kind":               "<kind>",
  "to":                 "<base64url — SHA-256(receiver K_inst)>",
  "type":               "notary.peer.v1"
}
```

| Field | Type | Required | Notes |
|---|---|---|---|
| `type` | `text` | Yes | `"notary.peer.v1"` |
| `kind` | `text` | Yes | One of the kinds below |
| `from`, `to` | `base64url` | Yes | Instance ids. A receiver checks `SHA-256(instance_signature.public_key) == from` and that `to` is itself. |
| `body` | object | Yes | Per kind |
| `instance_signature` | SignatureEntry | Yes | |

**Kinds** (`notary_replication_and_recovery.md`):

| `kind` | Step | Body |
|---|---|---|
| `handoff_offer` | §3 step 5 (S → R) | `{ handoff_id, scope, challenge, from_card, job?, epoch?, card?, template? }` |
| `hello` | §3 steps 5–6 (R → S) | `{ handoff_id, challenge, handoff_pubkey, attestation, admitted_attestation?, id_pubkey?, id_proof?, abi }` |
| `handoff_payload` | §3 step 8 (S → R) | `{ handoff_id, attestation, id_pubkey, id_proof, job_attestation?, enc, ct, ct_signature }` |
| `handoff_ack` | §3 step 9 (R → S) | `{ handoff_id, record: HandoffRecord (§29), job_attestation? }` |
| `input_forward` | §4 step 12 | `{ job_hash, sealed_input }` |
| `input_ack` | §4 step 12 | `{ job_hash, input_hash, status, revision, instance }` |
| `close_body` | §5 step 17 | `{ job_hash, body, counted }` |
| `close_cosign` | §5 step 17 | `{ job_hash, body_hash, attestation, signature }` |
| `close_mismatch` | §5 step 19 | `{ job_hash, counted_hash }` |
| `heartbeat` | §6 step 20 | a Heartbeat (§30) |
| `replica_gone` | §6 | `{ instance, job_hash? }` |

A message's sender is authenticated by its signature. Handoff kinds come with attestations that algorithm P checks. Every other kind is accepted only from a replica the anchored job log names. The body field lists are as shown, approved by David 2026-11-15 with `plans/notary-questions-6.3.md`.

---

## 36. HolderDetailsAttachment

**Transmitted via:** Inside an E2E-encrypted `SignedMessageEnvelope` (as `holder_details`) or `AuthenticationResponse` (as `holder_details`)
**Stored on:** Never stored by the protocol. Recipients may cache it locally. The holder's source profile lives on device, with an encrypted backup alongside the keyring (`card_protocol_spec.md §3`)
**Signed by:** The same sub-card key that signed the envelope it accompanies
**Serialized for signing:** Canonical RFC 8785 JSON of all fields except `signature` (i.e. `fields`, `message_id`, `public_key`, `shared_at`)

Holder-supplied, self-asserted details (name, photo, unit number, etc.) shared with one message's recipients. The attachment is outside the envelope's signed payload, so it can be stripped without affecting the message. It is bound to the message by `message_id` and by its own signature. See `holder_details.md`.

```json
{
  "message_id": "<base64url — message ID (hash of canonical payload) of the envelope this accompanies>",
  "fields": {
    "display_name": "<text>",
    "photo": {
      "url":    "<HTTPS URL of the encrypted image blob on the holder's wallet service>",
      "key":    "<base64url — AES-256-GCM key for this photo version>",
      "sha256": "<base64url — SHA-256 of the plaintext image>",
      "type":   "image/jpeg | image/webp"
    },
    "pronouns": "<text>",
    "unit":     "<text>",
    "phone":    "<text — E.164>",
    "email":    "<text>",
    "note":     "<text>",
    "x-<custom>": "<value per the requesting policy's declared type>"
  },
  "shared_at":  "<ISO 8601 timestamp>",
  "public_key": "<base64url — ML-DSA-44 public key; MUST equal a public_key in the envelope's signatures>",
  "signature":  "<base64url — ML-DSA-44 sig over canonical RFC 8785 JSON of all fields except signature>"
}
```

| Field | Type | Required | Notes |
|---|---|---|---|
| `message_id` | `base64url` | Yes | Binds the attachment to one envelope; a mismatch means the attachment is discarded |
| `fields` | object | Yes | Only the fields the holder left checked for this use; never empty (an attachment with no fields is omitted) |
| `shared_at` | `timestamp` | Yes | When the holder shared these details |
| `public_key` | `base64url` | Yes | Must match a signer of the accompanying envelope |
| `signature` | `base64url` | Yes | Covers all fields except itself |

**Verifier usage:** after the envelope verifies, confirm `message_id`, confirm `public_key` is among the envelope's signers, verify `signature`, and validate standard fields against their types. On any failure, discard the attachment; the message remains valid. For `photo`, fetch the blob, decrypt with `key`, and check `sha256` before display. Clients label all fields as holder-provided, never as issuer-attested.

---

## Object Relationship Summary

```
PolicyCardDocument (IPFS)
  └── preferred_services → [{ origin, name, ... }] → LoginServiceMetadata (HTTPS /.well-known/membership-login)
  └── approved_presses → [CardDocument (press sub-card)] (IPFS)
  └── auditors → [CardDocument (auditor card)] (IPFS)
  └── issuance records → [PressIssuanceRecord] (E2E message to auditors, issuer_card, and policy card holder; kept locally by each)
       └── card_cid → CardDocument (issued card) (IPFS)
       └── scip_cid → SCIP (IPFS)

CardDocument (IPFS)
  └── policy_id → PolicyCardDocument (IPFS)
  └── press_card → CardDocument (press sub-card) (IPFS)
  └── card log → [LogEntry (IPFS, chained via prev_log_root)]
  └── sub-cards → SubCardRegistration (Arbitrum One) → SubCardDocument (IPFS)
       └── sub-card keys → SignatureEntry (in SignedMessageEnvelope / AuthRequest / LogEntry)

SignedMessageEnvelope / AuthenticationResponse (in-transit, E2E encrypted)
  └── holder_details → HolderDetailsAttachment (optional, detachable; message_id → envelope payload)
       └── fields.photo.url → encrypted photo blob (holder's wallet service)

SubCardDocument (IPFS)
  └── holder_primary_card → CardDocument (holder's primary card) (IPFS + Arbitrum One)
  └── app_card → CardDocument (app's card) (IPFS + Arbitrum One)
       └── policy_id → app-certification PolicyCardDocument (governance root) (IPFS)
       └── app-certification chain walk: performed by the PRESS at registration and again by every runtime verifier (card_verifier.md §7.2 step 16)
  └── on-chain registration → SubCardEntry (Arbitrum One)
       └── primary_card_address → holder's primary card (Arbitrum One)
       └── sub_card_doc_cid → SubCardDocument (IPFS) [this document — the CID pointer back to here]

OpenCardOffer (HTTPS / IPFS)          — issuer-side
  └── policy_id → PolicyCardDocument (IPFS)
  └── press_card → CardDocument (press sub-card) (IPFS)
  └── issuer_card → CardDocument (issuer's primary card) (IPFS)
  └── claimed via → OpenOfferClaimSubmission (in-transit to press)
       └── → CardDocument (issued card) (IPFS, assembled by press)
       └── → offer_id entry in openOfferUseCounts (Arbitrum One)

CardEntry (Arbitrum One)
  └── log_head_cid → CardDocument | LogEntry (IPFS, current head)
  └── policy_address → policy CardEntry (Arbitrum One)
  └── last_press_address → press sub-card CardEntry (Arbitrum One)
  └── OpenOfferUseCounts[offer_id] → acceptance counter

PolicyCardDocument with a notary section (IPFS)          — notaries (§2.1, §20–§34)
  └── approved_notaries → [Notary card (CardDocument, policy_id = NotaryCardPolicy)] (IPFS)
       └── genesis_attestation → enclave attestation, purpose 0x01 (§33)
  └── jobs → NotaryJob (§21) → JobAnnouncement per epoch (§22; host + IPFS)
       └── attestations → enclave attestations, purpose 0x02 (§33)
       └── SealedInput (§24) ⊃ NotaryInput (§23) → HostReceipt (§25), ValidationReceipt (§26)
       └── job log → [JobLogRecord (§28; IPFS, EAS-anchored)] ⊃ HandoffRecord (§29)
       └── Notarization (§27; IPFS) → counted_inputs, cosignatures, job_log_head
  └── template policies only (§2.2): derived cards (CardDocument, policy_id = template)
       └── issuer_card = press_card = notary card; revocations via PropagationBatch (§32)
       └── sealed links → StateBlobHeader (§31)
Accepted-runtime list card, program allowlist card (§34; PressRegistryBody)
```

---

## Serialization Quick Reference

Objects marked **RFC 8785-signed** use canonical RFC 8785 JSON per Appendix A of `card_protocol_spec.md` as the byte sequence over which signatures are computed. Objects marked **JSON** use standard JSON (no canonical form required).

| Object | Storage | Signing serialization |
|---|---|---|
| CardDocument | IPFS | RFC 8785-signed (offer phase, then complete); `ancestry_pubkeys` is in the signed payload for all three signatures |
| PolicyCardDocument | IPFS | RFC 8785-signed (same as CardDocument); `ancestry_pubkeys` is required and in the signed payload |
| LogEntry | IPFS | RFC 8785-signed (`intent_signature` over UpdateIntentPayload; `press_signature` over complete LogEntry) |
| UpdateIntentPayload | In-transit | RFC 8785-signed |
| SignedMessageEnvelope | In-transit | RFC 8785-signed (payload only); optional `holder_details` sibling is signed separately |
| HolderDetailsAttachment | In-transit (inside envelope) | RFC 8785-signed (all except `signature`), by the envelope's signing sub-card key |
| OpenCardOffer | HTTPS / IPFS | RFC 8785-signed (all except `issuer_signature`) |
| OpenOfferClaimSubmission | In-transit (HTTPS POST to press) | `recipient_signature` covers canonical RFC 8785 JSON of `claim_payload`; `claim_payload.offer.issuer_signature` separately verified by press |
| AuthenticationRequest | HTTPS (`request_uri`) | RFC 8785-signed by the server card (all except `request_signature`) |
| AuthenticationResponse | `form_post` / `mcard_message` | Not signed as a whole; contains a SignedMessageEnvelope |
| SCIP | In-transit / IPFS | RFC 8785-signed (all except `press_signature`) |
| PressIssuanceRecord | Delivered by message to auditor card addresses | Not signed separately; delivered E2E encrypted via normal message routing layer |
| CardEntry | Arbitrum One | On-chain; write authorized by secp256r1 sig verified via RIP-7212 precompile against `PressAuthorizations` table |
| SubCardRegistration | Arbitrum One | On-chain; stores `primary_card_address`, `registration_log_head`, `sub_card_doc_cid` (CID of IPFS SubCardDocument). Write authorized by press secp256r1 sig (§6.1 write gate); primary card holder ML-DSA-44 sig verified off-chain by press; app-certification chain walk also performed off-chain by press before submission. |
| SubCardDocument | IPFS | RFC 8785-signed (`app_signature` over all fields except both signature fields; `holder_signature` over all fields including `app_signature`); `holder_primary_card_pubkey` and `app_card_pubkey` are present and covered by both signatures |
| DomainBindingAttestation | IPFS (in login service card's `domain_binding`) | RFC 8785-signed by the full-domain DNS admin card (all except `admin_signature`) |
| LoginServiceMetadata | HTTPS (`/.well-known/membership-login`) | RFC 8785-signed by the server card (`metadata` only) |
| Notary card | IPFS | As CardDocument; `holder_signature` by `K_id` in the enclave |
| Genesis request | IPFS (`raw`), named by the notary card's `genesis_request` | Not signed; `H(genesis request)` is the genesis attestation's nonce |
| NotaryJob | IPFS | RFC 8785-signed by the requester card (all except `requester_signature`); `job_hash` = SHA-256 of the complete object |
| JobAnnouncement | Notary host + IPFS | RFC 8785-signed by `K_id` (all except `notary_signature`) |
| NotaryInput, NotaryCountersign | Inside HPKE only | NotaryInput: RFC 8785-signed by the contributor sub-card (all except `contributor_signature`). Countersign: `CardDocument` `holder_signature` rules. |
| SealedInput | In transit; host storage | HPKE (X-Wing draft-06, HKDF-SHA256, ChaCha20-Poly1305); not signed |
| HostReceipt | To contributor | RFC 8785-signed by `K_host` |
| ValidationReceipt | To contributor, sealed | RFC 8785-signed by `K_id` |
| Notarization | IPFS | Cosignatures by ≥ q `K_inst` over `H(body)`; `notary_signature` by `K_id` over all except itself |
| JobLogRecord | IPFS + EAS anchor | RFC 8785-signed by `K_id` and `K_inst` (all except both signatures) |
| HandoffRecord | Inside a JobLogRecord | `receiver_signature` by receiver `K_inst` |
| Heartbeat | Enclave to enclave | RFC 8785-signed by `K_inst` |
| StateBlobHeader | IPFS / operator storage | RFC 8785-signed by `K_id` |
| PropagationBatch | Enclave to host | `K_chain` secp256r1 over the `BatchUpdateCardHeadsPayload` |
| Notary governance list cards | IPFS | As CardDocument / LogEntry |
| WalletRegistrationToken | Login router fragment | RFC 8785-signed by a wallet card (`token` only) |
