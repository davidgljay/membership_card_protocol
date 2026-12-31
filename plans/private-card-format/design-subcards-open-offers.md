# Design: Sub-Cards and Open Offers in the Private Card Format

**Status:** Phase 2 design, **revision 7** (spec writing only; no code). Revision 2 followed the Opus review `review-phase2-design.md` and the owner's decisions. Revision 3 applied the Phase 3 security review (`security-review.md`) and the owner's Phase 3 answers (`plans/milestones/private-card-3-decisions.md`); the changes are listed in §0.5. **Revision 4 applied the second security review (`security-review-2.md`) and the owner's answers to it; the changes are listed in §0.6. Revision 5 applies the third security review (`security-review-3.md`), the consistency scan and the owner's third answers; the changes are listed in §0.7. Revision 6 applies the fourth security review (`security-review-4.md`) and the owner's fourth answers; the changes are listed in §0.8. Revision 7 applies the fifth targeted check (`security-review-5.md`) and the owner's fifth answers; the changes are listed in §0.9.** **This document is authoritative for sub-cards and open offers.** `specs/private_card_format.md` 0.8 and `specs/press_registry.md` 0.8 are authoritative for the hash inputs (PCF §4.0), the certificate (PR §5.7) and the governance record (PR §8.1).
**Date:** 2026-12-31
**Inputs:** `specs/private_card_format.md` (PCF), `specs/press_registry.md` (PR), Phase 0 and Phase 1 summaries, reviews 1, 2, 4 (findings 19, 24-27), `review-phase2-design.md`, `standards-matrix.md` (KERI/ACDC rows), `specs/subcards.md`, the open-offer and offering process specs, `protocol-objects.md` §6, §7, §15, §16, `messaging_protocol.md`, `message_routing.md`, the Matrix specs, and the ACDC spec (read only for ideas, §0.3).

## 0. Scope, binding decisions, conventions

### 0.1 Binding decisions applied (not reopened)

| # | Decision | Where it bites here |
|---|---|---|
| B1 | Sub-card documents travel with the signer. The registry holds a hash-only entry (active or deregistered). No `active_subcards` directory in the primary card | §1 |
| B2 | Open-offer links carry ancestor keys, so the link discloses the community policy and issuer card | §2.3, §2.4 |
| B3 | Card id is the hashed DID identifier everywhere | Registry keys (§1.3, §2.2) are separate namespaces; the *card* id is `H("mcp/card/v1/id", scid)` (PCF §4.0) |
| B4 | Fetch token required | Offer blobs (§2.5), delivery manifests (§1.12) |
| B5 | The latest version of any card is never deletable | Sub-card entries carry no deletable content. A revoked offer's package is the owner-approved exception (§2.6) |
| B6 | Revoked cards never reactivate, but may point to a new active card | Recovery (§1.8): sub-cards are never carried to the successor |
| B7 | Key envelopes live in the blob header; presses never keep content keys | Offer and card headers (§2.5, §2.7); keys reach readers only inside requests |
| B8 | Alpha is one press, `n=1, f=0`, on a Durable Object | Atomic claim (§2.7), private counters (§2.9) |
| B9 | Deregistration of a sub-card is permanent and cannot be erased by deletion | §1.7 |
| B10 | No gas, no chain, no block numbers | Spam control (§1.13, §2.10), time (§2.9) |

### 0.1b Owner decisions applied (final, this revision)

| Owner Q (this document's own numbering, **DSO Qn**; not the Phase 3 or Phase 3.5 numbers) | Decision | Where |
|---|---|---|
| DSO Q1 | Holder, sub-card key and app may deregister, with limits: the app role only for sub-cards whose document names that app card, needs the app card's **current** key, and the wallet notifies the holder. The wallet's own device sub-cards are holder-only (their own key may also remove them) | §1.6 D1-D6, §1.7 |
| DSO Q2/Q10 | `subcard_epoch` (u32, holder-only, never decreases). A bump invalidates sub-cards registered under older epochs and their past signatures; apps re-register | §1.8 |
| DSO Q3 | App-certification branch is public-read, **no registry exception**. Its DIDs and content keys are published through the governance record as a keyring list signed by a **separate limited app-list key** (not the press key, not the committee root; it cannot change presses, roots or the committee; the list has a version and an expiry; Phase 3 Q3). Key changes on that branch are forbidden | §1.13 |
| DSO Q4/Q6 | Offer counters (`max`, `claims`, `expires`) are **private to the single press**. A claim writes only the new card entry. Beta shared count is a Phase 4 decision. Counters are in the off-site backup; a restore must not allow extra claims. No jitter | §2.5, §2.8, §2.9, §2.14 |
| DSO Q5 | Policy `max_active_subcards`, `subcard_max_validity_days`, `open_offer_limits`, kill switch `allow_open_offers`, with fixed defaults | §1.13, §2.10 |
| DSO Q7 | First device sub-card deferred until the wallet holds a first card. Separate wallet account id. One binding per (device, card), signed by that card's key | §1.8 |
| DSO Q8 | A revoked offer's package may be deleted | §2.6 |
| DSO Q9 | Cards never contain PII. Leaked-link readers keep read access to later policy and issuer versions until keys change. Cards never contain personal details, so an exposed issuer card reveals only its standing and DID. Rotation stops new claims only. Claim code dropped from v1 | §2.3, §2.6, §2.10 |
| DSO Q11 | Beta claim voting decided after modelling | §2.14 |

### 0.2 Conventions

- Hash: `H(label, p1, p2, ...) = SHA3-256(u32be(len(label)) || label || for each part: u32be(len(p)) || p)`, as in `spikes/private-card-format/crypto/src/util.ts`. Output is 32 bytes, written lowercase hex in JSON.
- Signatures: ML-DSA-44 (FIPS 204) over `RFC8785(object without signature fields)`. The FIPS 204 **context string** is the domain label, so a signature made for one purpose cannot be replayed for another. **Every signed object carries `net`** (L1).
- Labels start `mcp/<area>/v1/`. They are proposals; Phase 4 may rename them but must keep them distinct.
- "Certified time" is the certificate time of PR §10 (alpha: the press clock with a monotonic check). Entries carry **no time field**; the certificate does (review-4 finding 22).
- `scid` is the DID identifier (the webvh self-certifying id). `key_ref` is a did:webvh log `versionId`. Card id (B3) is `H("mcp/card/v1/id", scid)` hex, the labelled form of PCF §4.0.
- Entry digest is `H("mcp/registry/v1/entry", RFC8785(entry))`, as PR §2 and PCF §4.0. Entries are append-only; `prev` is the previous entry digest, `00..00` at version 0.
- Every new entry kind carries `kind` and `net`.
- **Current-key rule (M1, review-2 H5).** At certification a signing `key_ref` must be the **current** key of that DID, checked inside the transaction, **together with "the signer's card is not revoked"**. The rule now covers every signed request, as PCF §4.0 states, not only sub-cards and offers. Exceptions are stated per check (one: an open offer, §2.11 P2). Verifiers of earlier-certified objects accept historic keys, because the entry proves the check was made then.
- **Names (review-2 L7).** A **fetch proof** is the signature that downloads a card (PCF §6.3). A **fetch token** is the hash-derived value that fetches an offer (§2.2) or a delivery manifest (§1.12). They are different things and each keeps its name.
- **Key commitment (review-2 L1).** Offer packages use the PCF §4.0 commitment, including the AAD hash: `H("mcp/blob/v1/commit", k, nonce, label, aad_hash)`.
- **Inner version rule (M5).** Wherever a card is opened (readers, verifiers, wallets) the inner DID, inner version and inner `prev` must equal the registry entry's, and content missing on the latest version is a failure (crypto review H1, H2). This applies to every ancestor and app card too.
- Error codes are `UPPER_SNAKE` strings in `{ok:false, code, detail?}`. Existing codes are reused where they exist. No UX text. **Relation to the verifier results (scan 4.3):** the codes named in the V-checks (`CARD_REVOKED`, `CARD_UNREADABLE`, `CHAIN_NOT_TRUSTED`, ...) are the `reason` carried inside the results of PCF §7.1: `CARD_REVOKED` is returned as the result `revoked`, `CARD_UNREADABLE` as `unreadable`, and `CHAIN_NOT_TRUSTED`, `SIGNATURE_INVALID` and similar as `invalid` with that reason. `CHAIN_NOT_TRUSTED` is the one name for "does not reach a root".
- **Review ids (scan 1.4).** Ids such as H5 or M14 are prefixed with their review when ambiguous: `P2-` for the Phase 2 design review (§0.4), `P3-` for the Phase 3 review (§0.5), `P3.5-` for review 2 (§0.6) and `P3.7-` or `R3-` for review 3 (§0.7). An id written without a prefix in a section of this document means the review of that section's own table; where two readings are possible, the inline tag next to it names the review (for example "H5" in §1.9 V0 is `P3-H5`, verifier binding, and "H5" in §0.4 is `P2-H5`, the claim code).
- **Placeholders.** `<network id>` stands for the governance record's `net`. The 0.4 name `network_id` is retired.

### 0.3 What ACDC offers that could simplify us (read, not adopted)

| ACDC idea | Where it maps | Effect on this design |
|---|---|---|
| Compact then partial then full disclosure | Offer: public entry fields, then sealed package opened by the link key | Confirms the split in §2.4. No new mechanism |
| Metadata ACDC: commit to an undisclosed object with no correlation point | The old claim commitment | Not needed any more: claims write no public entry (§2.8) |
| Bulk-issued private ACDCs | Possible later "ticket mode" (N link keys from one seed, press records spent tickets) | Listed as an abuse option in §2.10 only |
| Chain-link confidentiality terms | Optional `terms` text in the offer details | Courtesy only |
| Delegation, TEL issued/revoked | Sub-card document plus entry | Same one-way state shape. Nothing to adopt |

### 0.4 Review resolution table

All 8 high findings are fixed. Mediums and lows are fixed unless listed under "Deferred".

| Finding | Resolution | Section |
|---|---|---|
| H1 | `sub_signature` by the sub-card key; attestation bound to holder, nonce, keys; statements sign holder id; fresh key per registration | §1.4, §1.10, §1.9 V3b |
| H2 | Manifest endpoint requires a delivery token derived from the card content key; returns only a signed manifest | §1.12 |
| H3 | Primary-signed delivery manifest with epoch and seq; senders hold the content key and run V6, V7 | §1.12 |
| H4 | `head_attestation`; staple needs attestations; bare active certificate is never proof of current state | §1.9 |
| H5 | `claim_code_hash` dropped from v1 | §2.5, §2.10 |
| H6 | Private counters: claim writes only the card entry; honest residual stated; jitter removed; sub-cards created on first use | §2.8, §1.8 |
| H7 | Issuer-sealed envelope in the notice plus header-only fetch with opaque tag authenticated by the recipient's DID key | §1.11, §2.7 step 14, §2.6 |
| H8 | Offer split into signed core (proof part) and details (content part); revoked offer package deletable | §2.5, §2.6 |
| M1 | Current-key rule | §0.2, R2, R3, D2, D3, P2 |
| M2 | Epoch rules E1-E4 | §1.8 |
| M3 | Backdated statements rejected by default | §1.9 |
| M4 | Mailbox rules (no early delete, separate queues, `offer_published`) | §1.11 |
| M5 | Inner version rule | §0.2, R5, V6, C8 |
| M6 | Key changes forbidden on app branch; keys from governance keyring | §1.13 |
| M7 | Journal every entry and every counter; outbox; restore gate | §1.7, §2.9 |
| M8 | Re-seed needs the version 0 entry | §1.7 |
| M9 | Privacy table corrected; `doc_hash` kept in encrypted parts; what the press keeps stated | §1.14, §1.12 |
| M10 | Rotation wording corrected | §2.3, §2.6 |
| M11 | Token-gated rate counting, retry-after, new defaults, issuer-set field | §2.10 |
| M12 | `max` consistency check removed (counters private); rotation keeps same core; single order object; orders name version | §2.6, §2.12 |
| M13 | Re-read and compare inside the transaction; heavy checks in the Worker | §2.7 |
| M14 | Idempotent claim, register, deregister | §2.7, §1.4 |
| M15 | Opaque recipient tags | §2.5 |
| M16 | Not chosen. Requirements recorded | §2.14 |
| L1-L4, L6-L10 | Fixed in place (see sections) | §0.2, §2.5, §2.3, §1.13, §1.6, §2.11 |
| L5 | Deferred with domains; DNS-admin primaries refused until then | §1.4 |

### 0.5 Phase 3 changes (revision 3)

| Finding or decision | Change | Section |
|---|---|---|
| H5 | V0: presentation bound to the verifier | §1.9 |
| H6 | Key-change notice sealed to the previous receiving key; wallet service alert | §1.11 |
| H9 | Device sub-card collects notices; notices sealed to device keys; manifest signed only on change; 24-hour rule dropped | §1.11, §1.12 |
| M6 | `wallet_id` random, account key replaceable; replaced on full recovery | §1.2, §1.8 |
| M4 | Claim receipt | §2.7 step 14 |
| M7 | Rotation marked compromised freezes open offers; list my offers | §2.6, §3.1 |
| M10 | Journal encrypted before it leaves the press | §2.5 |
| M14 | Attestation bound to nonce, holder and key at the signing server; app list expiry | §1.13 |
| M16 | Recipient tag from the sealed secret | §2.5 |
| L1 | No automatic bulk deregistration | §1.8 |
| H1/Q1, H3/Q4 | Same-DID recovery; links never carry sub-cards or offers | §1.8 |
| Q3 | App list signed by a separate limited key, not the committee | §1.13 |
| Card id | Labelled hash `H("mcp/card/v1/id", scid)`; entry digest labelled | §0.2 |
| Q7 | No redaction power; a revoked offer's package may still be deleted (Q8, unchanged) | §2.6 |

### 0.6 Phase 3.5 changes (revision 4)

Review-2 findings and owner answers that touch this document. Everything else in review-2 is in PCF and PR.

| Finding or answer | Change | Section |
|---|---|---|
| H1, H4 | Recovery key keeps the DID and the recovery receiving key reopens cards; the recovery key may change the epoch; sub-cards still invalid after recovery | §1.8 |
| H3 | Successor link must be in both cards and has a notice; links never carry sub-cards or offers (unchanged) | §1.8, §1.11 |
| H5 | Current-key rule applies to all requests | §0.2 |
| H8, M2 | `card_frozen` notice; people named in `key_recipients` may freeze | §1.11 |
| M7 | Primary-signed mailbox recipient list stored by the press; privacy table corrected | §1.11, §1.14 |
| M10 | Offer key rule changed; `action: "confirm"`; every recovery rotation counts as compromised | §2.6, §2.11, §2.12 |
| M13, L2 | Header fetch needs an allowed recipient; the claim request carries the fetch public key | §1.11, §2.12 |
| M5 | App list gains `prev`; the record gives a minimum version | §1.13 |
| M12, L1 | Offer package hash and key use the completed table; AAD hash in the commitment | §0.2, §2.5 |
| L5, L6, L7 | `OFFER_FROZEN` reason; freshness stamp; wrong cross references fixed; "fetch proof" and "fetch token" separated | §0.2, §1.12, §2.11, §2.12 |
| Phase 3.5 answer on the committee (accepted) | Committee 2-of-3, no longer pending. (This was called "Q2" here; it is not DSO Q2, the epoch.) | `press_registry.md §8.1` |
| Tests | New tests 130 onward are in PCF §12 | §3.3 |

### 0.7 Phase 3.7 changes (revision 5)

Review 3 (`security-review-3.md`, ids `R3-`), the consistency scan and the owner's third answers. Everything else of review 3 is in PCF and PR.

| Finding or answer | Change | Section |
|---|---|---|
| R3-H4 | Issued-card index sealed to the issuer's recovery receiving key; `card_issued` notices also sealed to it; not compacted until the issuer confirms a backup | §1.11, §3.1 |
| R3-H5 | `card_near_limit` notice | §1.11 |
| R3-H3 | The epoch rises by at most 1 per version | §1.8 |
| R3-M12 | Notices encrypted once with a notice key wrapped per device; overflow stubs; queue-full rule | §1.11 |
| R3-L9 | `(epoch, seq)` compared together for manifests and mailbox lists | §1.11, §1.12 |
| R3-L4 | Revoked primary's last key may deregister its sub-cards | §1.6 D2 |
| Scan 3.1 | Head attestation points to `press_registry.md §7` | §1.9 |
| Scan 3.2 | Offer AAD defined; `offer_enc_key` includes the AAD hash | §2.2, §2.5 |
| Scan 3.3, 3.13 | `mcp/gov/v1/app-list` context; app list has `v` | §1.13 |
| Scan 3.6 to 3.8 | `sealed_keys` and `sealed` spelling; `v` and `kind` on orders and `ClaimRequest` | §1.5, §2.5, §2.12 |
| Scan 4.4 | `STATEMENT_HOLDER_MISMATCH` split from `SUBCARD_HOLDER_MISMATCH` | §1.9 |
| Scan 2.1 | Test 48 points to PR test 11 | §3.3 |
| Phase 3.7 staples | Stapled certificates deferred; alpha makes a live head lookup | §1.9, test 37 |
| Tests | New tests 170 to 207 are in PCF §12 | §3.3 |

### 0.8 Phase 3.9 changes (revision 6)

Review 4 (`security-review-4.md`, ids `R4-`) and the owner's fourth answers. Everything else of review 4 is in PCF and PR.

| Finding or answer | Change | Section |
|---|---|---|
| R4-H1 | The committed recovery key can fetch its own card's header; recovery needs only the DID and the two paper keys | §1.11, §3.1 |
| R4-H2, answer 1 | Only the card above (since 0.8: the date-setting party) may backdate the revocation of a card that has issued others; the offer's issuer revocation uses the same rule | §2.6 |
| R4-H3, answer 5 | Members stay valid by the version 0 certificate time; frozen issuer's existing members valid; `frozen_since` in the pending answer | §1.8, §2.6, §2.11 |
| R4-H4 | The press publishes its own sealing keys (`GET /v1/press/sealing-keys`) | §3.1 |
| R4-M2, answer 2 | Policy lists several revokers; offers and links after an issuer is revoked: a named party may act; policy-party link signer | §1.8, §2.6 |
| R4-M5 | `issued-ack` is signed by the recovery key | §1.11 |
| R4-M7, R4-M13 | Combined `status` lookup and `entries` endpoint for cards | §3.1 |
| R4-M9 | The open-offer card has the `offer` form of the issuance block (PCF §4.8) | §2.7 step 10, §2.11 |
| R4-M11 | A revocation is accepted during a hold; no holder deletion during a freeze | §1.11 |
| Tests | New tests 208 to 238 are in PCF §12 | §3.3 |

**Deferred (with reason).** M5 of review 3 (issuer-signed fields; PCF §11 item 5, required before beta); the beta carrying of the issuing flag; M16 beta claim vote and the beta shared offer count (needs the voting library and model check); cross-press approximate sub-card counts in beta (no enforceable design that keeps privacy); L5 domain-admin signature (domains are not in the private format yet).

### 0.9 Phase 3.11 changes (revision 7)

Review 5 (`security-review-5.md`, ids `R5-`) and the owner's fifth answers (`plans/milestones/private-card-3-decisions.md`, "Fifth targeted check answers"). Everything else of review 5 is in PCF and PR.

| Finding or answer | Change | Section |
|---|---|---|
| R5-H1, answer 1 | The date-setting party is the card above, or the next card up that is not revoked; a higher card may correct a date with its recovery key; an offer's issuer revocation follows the same rule | §2.6 |
| R5-H2, answer 2 | Permission to revoke gives no power to sign a successor link or to be the issuer of the new card; those are separate listed powers (`parties.link_signers`) | §1.8 |
| R5-M1, answer 3 | Shutting out a revoked issuer is optional; revoking an issuer rotates no key | §2.6 |
| R5-M6 | Three older specs still state the old chain-date rule and are on the Phase 4 change list | §3.2 |
| R5-L8 | An open offer is refused when **any** ancestor of its issuer is revoked, even though that issuer's existing members stay valid | §2.11 |
| Tests | New tests 239 to 257 are in PCF §12 | §3.3 |

---

# Part 1. Sub-cards

## 1.1 What exists

A sub-card is a **signed document plus a one-way registry entry**. It has **no DID, no DID log, no content key, no encrypted blob and no press-hosted copy.**

| Piece | Where it lives | Who can read it |
|---|---|---|
| `SubCardDocument` v2 (§1.10) | With the signer: the app's storage, the wallet's encrypted backup, and inside the encrypted part of statements it signs | Whoever the signer shows it to. It is not encrypted. It names the primary DID and the app card |
| Registry entry, `kind:"subcard"` (§1.3) | Every press, public log | Anyone. Contains only hashes and a state flag |
| Registration certificate and head attestations | Returned to the wallet; kept by wallet and app (stapling to presentations is deferred, §1.9) | Anyone who gets them |
| Delivery manifest (§1.12) | Wallet service, behind a delivery token | Parties shown the primary card |
| Notice mailbox item (§1.11) | At the press, sealed to the primary card's receiving key | Primary holder |

The sub-card key is fresh for every registration (H1) and device-bound with no rotation. The document is not secret from anyone who sees a statement it signed, because that party must learn the primary DID anyway.

**Consequence the owner should know:** a verifier of a sub-card statement needs the primary card opened (revocation, epoch, chain). The signer therefore presents `{statement, SubCardDocument, sealed primary content key}`, exactly like showing a card (PCF §2.2).

## 1.2 Identifiers

| Name | Definition | Used for |
|---|---|---|
| `sub_obj` | `H("mcp/subcard/v1/reg-key", utf8(holder.scid), sub.pubkey)` | Registry object id. Not guessable from the registry |
| `route_id` | `H("mcp/subcard/v1/route", sub.pubkey)` | Message routing (replaces `keccak256(subcard_pubkey)`). Different label from `sub_obj`. Whoever holds the document or the manifest can compute both (M9); a relay with only `route_id` cannot |
| `doc_hash` | `H("mcp/subcard/v1/doc", RFC8785(complete document))` | The `doc` field of the entry |
| `dereg_hash` | `H("mcp/subcard/v1/dereg", RFC8785(DeregistrationOrder))` | The `dereg` field of the final entry |
| `wallet_id` | **A random 32-byte value** chosen at account creation (M6), bound to a replaceable `account_pubkey` at the wallet service | Wallet service account and backup namespace only. **Not a card id, never a holder, never registered** (§1.8) |

## 1.3 Registry entry

```json
{
  "kind":    "subcard",
  "net":     "<network id>",
  "obj":     "<sub_obj, hex32>",
  "version": 0,
  "state":   "active",
  "doc":     "<doc_hash, hex32>",
  "dereg":   null,
  "prev":    "<hex32, zero at version 0>"
}
```

| Field | Type | Rule |
|---|---|---|
| `kind`, `net` | text | `"subcard"`; must equal the governance record's `net` |
| `obj` | hex32 | `sub_obj` |
| `version` | u32 | `0` registered, `1` deregistered. **No version above 1 exists** |
| `state` | `"active"` or `"deregistered"` | Plaintext so non-reader presses can enforce permanence (§1.7) |
| `doc` | hex32 | Identical in both versions |
| `dereg` | hex32 or null | Null at version 0; `dereg_hash` at version 1 |
| `prev` | hex32 | Digest of version 0 entry at version 1 |

Registered and deregistered times are the **certificate times**. `doc` is a public field: it is never used as a message reference outside encrypted parts (M9).

## 1.4 Creation flow

Actors: **App** (holds an app card), **Wallet** on the holder's device (holds the primary card key through the keyring), **Press** (alpha: one press is submitting press and both readers).

| Step | Actor | Action |
|---|---|---|
| 1 | Wallet | Starts the request by sending the app a `holder` block `{scid, key_ref, epoch}` for the primary card the user chose, `net`, a random `nonce`, and `purpose` (`app`, or `device` for the wallet's own device binding). The user, not the app, picks the card. Wallets refuse a primary that is a DNS-admin card (domain-admin signature deferred with domains, L5) |
| 2 | App | Generates a **fresh** sub-card ML-DSA-44 key (and ML-KEM-768 key if it receives messages), device-bound. Obtains attestation (T2) bound to `H("mcp/subcard/v1/attest", net, holder.scid, nonce, sub.pubkey, kem_pubkey)`; none for T1/S1. Keys are never reused across registrations or holders |
| 3 | App | Builds the document and signs in order: `sub_signature` (sub-card key, proof of possession, ctx `mcp/subcard/v1/pop`) over the document without signatures; then `app_signature` (app card key, ctx `mcp/subcard/v1/app`) over the document with `sub_signature`. Sends to the wallet |
| 4 | Wallet | Checks (all fail closed): all signatures; app card key at `app.key_ref` is the app card's **current** key; app scid is in the governance keyring and app card opens, latest version not revoked; annotation board; attestation per `subcards.md` Step 2.6 including the binding above; login-service scope rule; `capabilities` within the primary policy's `subcard_capabilities`; `valid_until` within `subcard_max_validity_days`; `holder.key_ref` is the primary's current key and `holder.epoch` current; nonce matches |
| 5 | Wallet and user | Consent screen. **Skipped only for `purpose: device`.** The user may shorten `valid_until` or reduce capabilities. Any change means the app must re-sign (back to step 3). The wallet never edits a document the app signed |
| 6 | Wallet | Countersigns with the primary card key (ctx `mcp/subcard/v1/holder`) over the document including both earlier signatures: the **primary-signed binding** |
| 7 | Wallet | Builds `SubCardRegisterRequest` (§1.5) with `net`, `expires_at` (at most 10 minutes), the primary's `scid` and latest version, the primary content key sealed to the reader presses, and `request_signature` by the primary key. Sends to a random press |
| 8 | Press (readers) | Run R1-R14 (§1.6). Alpha: one transaction, with a re-read of everything relied on inside it (§2.7 M13) |
| 9 | Press | Appends entry version 0, certificate, log record, and a `subcard_registered` notice (§1.11). Keeps only what §1.14 lists. Returns `{entry, cert, head_attestation}`. **Idempotent:** the same request digest returns the stored result (M14) |
| 10 | Wallet | Verifies `cert`; recomputes `doc_hash`, `sub_obj`. Stores document and certificate in its encrypted sub-card list (in the keyring backup) |
| 11 | Wallet to App | Returns the completed document and certificate |
| 12 | Wallet | Publishes a new delivery manifest (§1.12) signed by the primary key |

**No update to the primary card** happens at any step.

**Server cards (S1)**: holder equals app, consent skipped, signatures by the login service card key, as in `subcards.md` §Server Cards.

**Mid-flow failure.** If step 7 never happens, nothing exists. The countersigned document is useless without registration (R4 rejects registration later than `max_registration_delay`, default 1 hour) and without `request_signature` a third party cannot activate it.

## 1.5 Wire objects

`SubCardRegisterRequest` (HTTPS, OHTTP allowed):

```json
{
  "v":        1, "kind": "subcard-register",
  "net":      "<network id>",
  "document": { "<complete SubCardDocument v2>" },
  "primary":  { "scid": "<text>", "version": 7 },
  "sealed_keys": [ { "press": "<press id>", "sealed": "<base64url hybrid-HPKE of the primary content key>" } ],
  "expires_at": "<ISO 8601, at most 10 minutes after sent_at>",
  "sent_at":  "<ISO 8601>",
  "request_signature": "<base64url ML-DSA-44, ctx mcp/subcard/v1/register>"
}
```

`DeregistrationOrder`:

```json
{
  "v":          1, "kind": "subcard-dereg",
  "net":        "<network id>",
  "obj":        "<sub_obj>",
  "doc":        "<doc_hash>",
  "document":   "<the signed SubCardDocument; covered by the signature (rev 7a, W107)>",
  "version":    0,
  "role":       "holder | app | subcard",
  "key_ref":    "<versionId; for holder and app; absent for subcard>",
  "reason":     800,
  "ordered_at": "<ISO 8601, informational>",
  "signature":  "<ML-DSA-44, ctx mcp/subcard/v1/dereg>"
}
```

`version` names the head being replaced. `reason` uses the 8xx codes (800, 801, 810, 811); only `dereg_hash` is stored. **Rev 7a (owner request, W107):** the document travels inside the signed order, and the press keeps **no private record** of the sub-card (no key, holder card, app card or purpose). It compares `H(document)` with the entry and reads the parties from the document. Cost: whoever deregisters must hold the document; after a recovery the new primary has none of the old documents, so only the app (purpose `app`) and the sub-card key can deregister those (already so, §1.8).

## 1.6 What the presses check

**Reader checks at registration.**

| # | Check | Error |
|---|---|---|
| R1 | `net` and governance version current; request not expired; document `v == 2`; all fields present and typed; `purpose` valid | `SUBCARD_DOC_MALFORMED` |
| R2 | `sub_signature` verifies under `sub.pubkey`; `app_signature` verifies under the app card key at `app.key_ref`, which is the app card's **current** key | `SUBCARD_SUB_SIGNATURE_INVALID`, `SUBCARD_APP_SIGNATURE_INVALID` |
| R3 | `holder_signature` verifies under the primary key at `holder.key_ref`; `key_ref` is the primary's **current** key; `request_signature` verifies under it | `SUBCARD_HOLDER_SIGNATURE_INVALID` |
| R4 | `sub_obj` unused; `|certified_time - issued_at| <= max_registration_delay`; `valid_until`, if present, after certified time | `SUBCARD_ALREADY_REGISTERED`, `SUBCARD_STALE_REQUEST`, `SUBCARD_EXPIRED` |
| R5 | The primary's latest entry opens with the sealed key (PCF §2.3 steps 3-6, with the inner version rule): not revoked; the opened card's DID is the one the document names | `CARD_UNREADABLE`, `CARD_REVOKED`, `SUBCARD_HOLDER_MISMATCH` |
| R6 | Primary chain reaches a recognized root | `CHAIN_NOT_TRUSTED` |
| R7 | `holder.epoch == primary.subcard_epoch` | `SUBCARD_EPOCH_STALE` |
| R8 | `capabilities` within the policy `subcard_capabilities`; `valid_until` within `subcard_max_validity_days` | `SUBCARD_SCOPE_EXCEEDED` |
| R9 | `app.scid` is in the governance app keyring (§1.13), the app card opens with the keyring key and is not revoked; for `purpose: device` the app card is on the wallet branch | `APP_CARD_CHAIN_NOT_TRUSTED` |
| R10 | Login-service scope rule: if the app is on the login-service branch, `app.scid == holder.scid` | `LOGIN_SERVICE_SCOPE` |
| R11 | Attestation: T2 proof verifies against the platform and the binding of step 2; T1 only if the policy accepts it; S1 only in server-card shape. **Readers verify the proof** (L10); later verifiers rely on the certified entry and check the level | `ATTESTATION_LEVEL_INSUFFICIENT` |
| R12 | Rates: registrations by this primary in the last 24 h of certified time below `subcard_register_rate` (default 30); active count below `max_active_subcards` (default 64 when the policy is silent). Exact in alpha, approximate in beta | `SUBCARD_RATE_LIMITED`, `SUBCARD_LIMIT_REACHED` |
| R13 | `limitations` parse in the existing grammar; every regex is accepted by a linear-time engine and is at most 256 characters (L7) | `SUBCARD_DOC_MALFORMED` |
| R14 | Fail closed on unknown policy predicate types or fields governing sub-cards | `POLICY_UNEVALUABLE` |

After the checks the reader discards the content key, the decrypted card and the document.

**Non-reader checks (beta; alpha has none).**

| # | Check |
|---|---|
| N1 | Entry shape for `kind:"subcard"`; `net` and governance version current |
| N2 | Both reader approvals over the same entry digest, both readers on the list |
| N3 | Version chain: no head and `version == 0`, `state == "active"`, `prev` zero; or head active and `version == 1`, `deregistered`, `doc` unchanged, `dereg` non-null |
| N4 | **Permanence:** a head with `state: deregistered` refuses every further entry for the `obj` (`SUBCARD_TERMINAL`) |
| N5 | Voting rules (PR §5.5) |

Non-readers check no signature (they cannot know the primary); the readers' approvals attest R1-R14. This is an intended change to PR §6.3 item 5.

**Deregistration checks (readers).**

| # | Check | Error |
|---|---|---|
| D1 | Head exists, `state == active`, `order.version == head.version`, `H(order.document) == head.doc == order.doc`, `obj == sub_obj(document.holder.scid, document.sub.pubkey)` (no private record is read; W107) | `SUBCARD_NOT_REGISTERED`, `SUBCARD_DOC_MISMATCH`, `SUBCARD_TERMINAL` |
| D2 | `role == holder`: signature under the primary's **current** key (`key_ref` current). If the primary is revoked, its last key is accepted (the revoked-signer exception of PCF §4.0, R3-L4). The primary card need not open | `SUBCARD_DEREG_SIGNATURE_INVALID` |
| D3 | `role == app`: allowed only if `document.purpose == app`, the order key is the **current** key of `document.app.scid`, and the app card is the one the document names. Refused for `purpose: device` (`SUBCARD_DEREG_ROLE_FORBIDDEN`). The press posts `subcard_deregistered_by_app` to the primary's security queue | same |
| D4 | `role == subcard`: signature under `document.sub.pubkey`. Allowed for every purpose | same |
| D5 | `reason` is an 8xx code | `SUBCARD_DEREG_REASON_INVALID` |
| D6 | Re-read the head inside the transaction; the same order digest again returns the stored certificate (idempotent) | n/a |

Rationale for Q1: the wallet's own app card is the `app` on every device sub-card, so a stolen vendor key must not kill every user's devices. The limits make the app role a cleanup path for apps it owns, with the holder always told and able to re-register. A compromised app is still stopped by revoking the app card.

## 1.7 Deregistration flow and permanence

1. **Triggers.** User removes an app or device (holder, 801). App uninstalls (subcard or app role, 811). Device lost (holder, 811). Key suspected compromised (holder, 810). Blocking annotation on the app card (wallet auto). Recovery or epoch bump (§1.8).
2. The requester builds `DeregistrationOrder`, sends `{order, document}` to a random press. No content key is needed.
3. Readers run D1-D6. Entry version 1 (`deregistered`) is certified; the certificate time is `deregistered_at`.
4. The press posts `subcard_deregistered` (or `subcard_deregistered_by_app`) to the primary's security queue. The wallet publishes a new manifest without the device.
5. The wallet keeps the order and certificate. The app deletes its key and document.

**How it stays permanent (B9).**

- A sub-card object consists of its entry only. Entries are never deleted (PR §8.4). Content deletion orders name blobs of card versions only; an order naming a `kind:"subcard"` object returns `DELETION_TARGET_INVALID`.
- Every press refuses any entry after `deregistered` (N4). A new registration needs a new key and so a new object.
- PR §8.4 gains a line: "an entry with `state: deregistered` is final; a later entry for the same `obj` is a protocol violation and the verifier reports `PRESS_RULE_VIOLATION`."
- **Rollback by restoring an old press store (M7).** Alpha rule: **every** entry, certificate and every private counter change (§2.9) is written to an **outbox row in the same transaction**. After commit, the press ships outbox rows to the off-site journal and **returns success to the client only after the off-site store confirms**. (Nothing is awaited inside the transaction, as Phase 1.3 requires; the wait happens after commit and before the response.) After a restore, the press **refuses all writes until the journal is replayed to its last known head**. If the journal is unavailable the press stays read-only, counted offers stay frozen (§2.9), and operators must act. **The journal also holds blobs, DID logs, freezes, deletion orders, fetch public keys, mailbox items and the adopted governance version, replays in order, is compared with the published hourly checkpoint, and sits in a separate account (PR §10.1, H10).**
- **Beta re-seed (M8).** A press may be re-seeded by a holder presenting a deregistration certificate only together with the version 0 entry it extends, and only if the pair is covered by the governance-signed alpha cut-over log head or carries the required beta signatures. A single stolen alpha press key cannot therefore forge a backdated deregistration for an arbitrary object.
- A deregistration certificate is **conclusive proof** that the sub-card is dead (the state is terminal). An `active` certificate proves only that it was active at its time (§1.9).

## 1.8 Interaction with key change, revocation, recovery, epoch and the wallet account

| Event | Effect on sub-cards | Mechanism |
|---|---|---|
| **Routine signing-key rotation** of the primary | Existing documents stay valid. New registrations and deregistrations use the new key (current-key rule) | `holder_signature` names `key_ref`; the old key stays in the DID log |
| **Content key change** of the primary | None to documents. Verifiers without the new key see "does not open" | The signer presents the current sealed key |
| **Primary revoked** | All its sub-cards stop being valid at once | V6 finds it revoked. Entries stay `active`. **Bulk deregistration is not done automatically** (L1): it would show a public burst of deregistrations that signals a revocation. The wallet may deregister one at a time later |
| **Suspected compromise** | All sub-cards under an older epoch stop being valid | `subcard_epoch`, rules E1-E4 below |
| **Recovery with the committed recovery key** (same DID, Phase 3 Q1; PCF §3.5) | The DID is unchanged, so the epoch must be bumped in the same step (E4), **and the recovery key may do it (E2, review-2 M16)**. Every older sub-card is invalid; the wallet re-registers. The recovery key and the recovery receiving key are offline and are not in the keyring. Recovery after theft also changes the card's content and receiving keys (PCF §3.5) |
| **Recovery to a new DID** (last resort, Phase 0 Q7) | Sub-cards of the old DID are not carried over. Old documents fail V6 | New primary starts at epoch 0; wallet creates bindings on first use. **A device key is never reused** (fresh key per registration, H1): reuse would undo an 810 deregistration and give old and new cards the same `route_id`. T2 attestations are bound to holder and nonce, so an old one is unusable |
| **Successor link** (PCF §7.3, H3) | Counts only when both cards carry it. **If the issuer's card is revoked, a party the policy lists as a link signer (`parties.link_signers`) may sign it (`policy_party`) and be the issuer of the new card (R4-M2, R5-H2); permission to revoke alone gives neither.** Sub-cards, issuer rights and offers **never follow** an issuer-signed link to a new card. They are registered fresh on the new card. A `successor_link` notice goes to the old card's `security` queue |
| **DID key change** (PCF §3.2) | A notice sealed to the previous receiving key is posted (H6, §1.11) |
| **Old sub-cards after recovery to a new DID** | Cannot be deregistered by the new primary | App role (if purpose `app`) and sub-card key can. Harmless otherwise |
| **Primary lost, never recovered** | Sub-cards stay valid | As today |

### `subcard_epoch` (Q2/Q10)

A u32 in the primary card's **proof part**, default 0. Rules:

- **E1** It never decreases, and it rises by **at most 1 per version** (R3-H3: a jump to the top of the range cannot use the counter up). Readers refuse any card update whose epoch is lower than the previous version's or more than 1 higher.
- **E2** Only the holder's current key, **or the committed recovery key**, may change it, whatever the community's `update_policy` says. An update signed by an issuer or community admin must carry it unchanged.
- **E3** A bump is always allowed for a live card.
- **E4** A bump for compromise must be in the same card version as, or after, a signing-key rotation since the last bump. Otherwise the thief re-registers at the new epoch.

Effects: documents carry `holder.epoch`; readers and verifiers require equality. **A bump invalidates all earlier sub-cards and all their past signatures.** Apps and devices must re-register. Complexity added: one u32, four read-time checks, one test class. A relying party with its own trusted record of having received a statement before the bump may keep honouring that record (§1.9 M3).

### Device bindings and the wallet account (Q7)

- The wallet account (`wallet_id`, §1.2) exists before any card. It is **not a card, never a sub-card holder and is never registered**. This supersedes the Phase 0 statement that the account equals the card id; Phase 4 must edit it.
- **The account key can be replaced (M6).** `wallet_id` is a random value, not a hash of the key, so a thief who saw the account key does not keep the account for good. Every full recovery replaces the account key. Each approval and cancellation rule in `wallet_backup_and_recovery.md` is restated for the account key and kept separate from card keys: the earlier text used the primary card key, and nothing else existed to replace it.
- **A device sub-card (`purpose: device`) is a binding between one device and one card.** A device gets one binding per card, each with its own fresh key, each countersigned by **that card's own key**. There is no "main card" for the wallet. Revoking card A (even by its issuer) ends only A's bindings; the other cards are untouched.
- Bindings are created on **first use** of that card on that device, not when the card is registered and not in bulk. A first card claimed by a new wallet gets its binding at the first login or message use. This also avoids registering 20 sub-cards at once for a holder with 20 cards (H6).
- Until the first binding exists, the manifest for that card lists no device and senders get `NO_DEVICE` and retry.

## 1.9 How a verifier checks a sub-card statement

Input: statement `S` signed by a sub-card key; presentation `P = { document, entry_cert?, head_attestations?, sealed_keys }` where `sealed_keys` holds the primary's content key sealed to the verifier. Document and statement travel inside the encrypted part of the message; only `route_id` appears in routing headers (M9).

| # | Check | Error |
|---|---|---|
| V1 | `S.type` is in `document.capabilities`; every `limitations` entry whose `applies_to` matches passes | `CAPABILITY_NOT_GRANTED`, `LIMITATION_VIOLATED` |
| V2 | `valid_until` not passed; statement time within the caller's freshness window | `SUBCARD_EXPIRED`, `STATEMENT_STALE` |
| V3 | `S.signature` verifies under `document.sub.pubkey` | `SIGNATURE_INVALID` |
| V3b | **Every statement signs the holder identifier or `sub_obj`**, and it equals `document.holder.scid` (or the recomputed `sub_obj`) | `STATEMENT_HOLDER_MISMATCH` |
| V4 | `sub_signature`, `app_signature` and `holder_signature` verify; `key_ref`s exist in the respective DID logs (historic keys accepted: the entry proves the then-current check) | `SUBCARD_*_SIGNATURE_INVALID`, `KEY_REF_UNKNOWN` |
| V5 | **Membership test.** Compute `sub_obj`; obtain the latest head from enough presses (alpha: one; beta: four of six) as `{entry, cert, head_attestation}`; `kind == subcard`; `H(document) == entry.doc`; `state == active`. If deregistered, return `deregistered_at` | `SUBCARD_NOT_REGISTERED`, `SUBCARD_DOC_MISMATCH`, `SUBCARD_DEREGISTERED`, `CERT_STALE` |
| V6 | Open the primary with the sealed key (PCF §2.3 steps 2-6, inner version rule): not revoked. **If it does not open, stop** | `CARD_UNREADABLE`, `CARD_REVOKED`, `SUBCARD_HOLDER_MISMATCH` |
| V7 | `holder.epoch == primary.subcard_epoch` | `SUBCARD_EPOCH_STALE` |
| V8 | Primary chain reaches a recognized root; policy compliance | `CHAIN_NOT_TRUSTED` |
| V9 | `capabilities` within the policy `subcard_capabilities` | `SUBCARD_SCOPE_EXCEEDED` |
| V10 | App: `app.scid` in the governance keyring; app card opens and is not revoked; login-service scope rule; attestation level accepted by the policy (readers verified the proof, L10) | `APP_CARD_CHAIN_NOT_TRUSTED`, `LOGIN_SERVICE_SCOPE`, `ATTESTATION_LEVEL_INSUFFICIENT` |
| V0 | **Verifier binding (H5).** The statement travels in a presentation that names this verifier, a verifier nonce and the purpose, and hashes the sealed key (PCF §2.2). A wrong verifier, an unknown or reused nonce or a stale `issued_at` is refused. A one-way message with no nonce signs its recipients and is never accepted as live proof | `PRESENTATION_INVALID`, `NONCE_UNKNOWN` |

**Result.** `{valid, holder: scid, sub_obj, deregistered_at?, as_of, primary_version, checks[]}`. It never falls back to an older primary version, and uses the results of PCF §7.1 with the codes as `reason` (§0.2). `SUBCARD_HOLDER_MISMATCH` (R5, V6) means the opened primary is not the holder the document names; `STATEMENT_HOLDER_MISMATCH` (V3b) means the statement signs another holder.

**Head attestation (H4).** A certificate is made once when an entry is certified, so it cannot show that an entry is still the latest. A press returns a signed head attestation with every head lookup, for every object kind. **The one definition is `press_registry.md §7` (fields `v, net, kind, obj, version, entry_digest, as_of, gov_version, press, tree_size, root, signature`; context `mcp/registry/v1/head`).** `as_of` there is the time the press last read the head from the Durable Object, not a certified time, and the attestation carries the log size and root (scan 3.1). Rules:

- **Stapled certificates are deferred and not in alpha (Phase 3.7).** A staple (a certificate plus head attestations) would let a verifier skip the live lookup; no verifier accepts one in alpha, and every check makes a live head lookup. The `max_age` values below apply when staples are designed, and until then to the live attestation's `as_of`.
- A bare certificate is **never** proof of current state. It proves only "registered at time t" (and, for a deregistered entry, that the sub-card is dead).
- Suggested `max_age`: login 5 minutes, message signatures 1 hour, anything compromise-sensitive (including responses to code 810) 0. A cached head can still hide a deregistration for up to `max_age`; state this to integrators.

**Backdated statements (M3).** Statement time is chosen by the key holder. By default a statement is rejected if the sub-card is deregistered, the primary revoked or the epoch advanced. A relying party may accept an older statement **only** on its own trusted record that it received the statement before the event (for example a log of received messages). The same rule applies to V6 and V7, and §1.8 states that an epoch bump invalidates the holder's past signatures.

**Cost.** A document is about 11 KB raw (three ML-DSA signatures 7.3 KB, public keys 1.3 KB, `kem_pubkey` 1.2 KB, attestation). Senders send the full presentation on first contact and a reference afterwards, inside the encrypted part.

## 1.10 Object format: `SubCardDocument` v2

Canonical form: RFC 8785.

```json
{
  "v": 2,
  "net": "<network id>",
  "purpose": "app | device | server",
  "holder": { "scid": "<text>", "key_ref": "<versionId>", "epoch": 0 },
  "app":    { "scid": "<text>", "key_ref": "<versionId>" },
  "sub":    { "pubkey": "<base64url ML-DSA-44, 1312 bytes>", "kem_pubkey": "<base64url ML-KEM-768, 1184 bytes, optional>" },
  "capabilities": ["<message type>"],
  "limitations":  [ { "applies_to": ["..."], "field_requirements": [ { "field": "<path>", "regex": "<pattern>" } ] } ],
  "dns_path_scope": "<regex, optional>",
  "issued_at":   "<ISO 8601, informational>",
  "valid_until": "<ISO 8601, optional>",
  "attestation_level": "T2 | T1 | S1",
  "attestation_proof": "<base64url, T2 only>",
  "nonce": "<base64url 16 bytes>",
  "sub_signature":    "<ML-DSA-44, ctx mcp/subcard/v1/pop>",
  "app_signature":    "<ML-DSA-44, ctx mcp/subcard/v1/app>",
  "holder_signature": "<ML-DSA-44, ctx mcp/subcard/v1/holder>"
}
```

| Field | Notes |
|---|---|
| `v`, `net` | `v == 2`; `net` equals the governance network id |
| `purpose` | `device`: the wallet's own binding, consent skipped, app role may not deregister. `app`: third-party app. `server`: S1 |
| `holder.scid`, `holder.key_ref`, `holder.epoch` | Primary DID identifier, the version whose key made `holder_signature`, the epoch at registration |
| `app.scid`, `app.key_ref` | App card and key version. **No `app.chain`**: app-branch keys come from the governance keyring (§1.13). This removes the stale-key problem (M6) |
| `sub.pubkey`, `sub.kem_pubkey` | Fresh per registration. Covered by `sub_signature` and by the T2 attestation binding |
| `nonce` | From the wallet's request. Stops an app signature being reused for a different request |
| `sub_signature` | Over the document without any signature. Proves possession (H1) |
| `app_signature` | Over the document without `app_signature` and `holder_signature` (includes `sub_signature`) |
| `holder_signature` | Over the document without itself (includes both) |

`doc_hash` uses the complete document.

## 1.11 Notice mailbox

The press cannot enumerate sub-cards, so the old sibling alert (`subcards.md` Step 5c) is replaced by a mailbox keyed by the primary card id.

- **Content.** On registration and deregistration, `offer_published`, `card_issued`, `card_near_limit` (PCF §4.6, R3-H5) and community key-change copies (PCF §10.2), the reader press appends a notice sealed to the primary's (or recipient's) receiving key. **For `card_issued` the notice carries the sealed envelope itself plus `card_obj`, the blob hash and the recipient tag (H7)**, so the issuer gets `K` without needing a fetch token. **`card_issued` is also sealed to the issuer's recovery receiving key, and the press adds the new card id to the issuer's issued-card index, sealed the same way (PCF §3.5, R3-H4).** The index is read by `GET /v1/issued/{card_id}?after=` with a challenge signed by the issuer's current key, and its items are not compacted until the issuer sends the signed `issued-ack` (context `mcp/issued/v1/ack`), **signed by the issuer's recovery key, not the daily key (R4-M5)**.
- **Queues (M4).** Three queues per card: `security` (sub-card registered, deregistered, deregistered by app, offer published, **`successor_link`, `card_frozen`**), `issuance` (`card_issued`), and `keys` (community key changes). A queue never drops items to make room for another.
- **Retention.** Notices cannot be deleted early: acknowledgement only moves a read cursor, and items stay at least 30 days. Each device keeps its own cursor. `security` and `keys` are bounded at 4096 items; `issuance` is unbounded for open-offer issuers (one item per claim, bounded by offer limits) and is compacted after 180 days **except the issued-card index items, which stay until the issuer confirms a backup (R3-H4)**.
- **Collecting (H9).** `GET /v1/mailbox/{card_id}/{queue}?after=` is authenticated by a **device sub-card** with the narrow capability `mailbox_collect` (a statement signed by the sub-card key over a fresh challenge), so the primary key is not needed every day. Cursor moves use the same capability. Collection by the primary's current key remains allowed. A thief with a device sub-card still cannot delete notices early.
- **Sealing (H9, R3-M12).** Each notice body is **encrypted once** under a random notice key, and that key is sealed to the primary's receiving key **and** to each active device sub-card's `kem_pubkey`, so devices can read it without the primary's receiving secret and a notice for 64 devices costs one body plus 64 small wraps (not 80 KB). A new device sees only notices posted after it registered. **Queue full (R3-M12):** a security notice is never dropped and a revocation is never blocked; when a queue is full the notice is stored as a compact stub from the reserve of PR §10.2 and the operator is alarmed.
- **The press learns the device keys from a signed list (M7).** The press keeps no sub-card list (§1.14), so it could not know which device keys to seal to. The **primary signs a mailbox recipient list** `{v: 1, kind: "mailbox-recipients", net, scid, seq, epoch, recipients: [{sub_obj, kem_pubkey, epoch}], signature}` (context `mcp/mailbox/v1/recipients`) whenever devices, keys or the epoch change, and stores it at the press. The press checks the signature under the primary's current key and that the epoch equals the card's, and compares `(epoch, seq)` together, never `seq` alone (R3-L9: a thief's very high `seq` at an old epoch cannot hide the owner's later list), and seals notices to the listed keys. **Privacy consequence, stated:** the press now knows each card's device keys (not their documents); §1.14 is corrected. A wallet may instead have its wallet service pass notices on, at the cost of trusting that service.
- **Key-change notice (H6).** Any change to the card's DID keys posts a notice to the `security` queue **sealed to the previous receiving key and collectable with the previous signing key for 30 days** (PCF §3.2). The wallet service also alerts the holder's other channels when a card's DID log changes. A thief who rotates first cannot silence the owner's warning.
- A notice about a sub-card the wallet did not create is the compromise signal. A compromised press can suppress it; there is no independent detector (Part 5).
- `messaging_protocol.md` §9-§11 stay as advisory wallet-originated messages; code 512 and `subcard_sibling_rotated` are dropped.

**Header-only fetch (H7, review-2 M13, R3-H1).** `GET /v1/card/{card_id}/header` (and the offer equivalent in §2.5) returns only the blob header, **and only to an allowed recipient**, and always to the signer of a valid freeze (PCF §7.2 item 4). The readers refuse any update whose list omits the issuer, the issuer's recovery receiving key holder, a `key_recipients` entry or an auditor (PCF §4.3). The 0.3 text served any holder of any DID key, which let a scanner collect every envelope of every card. Now, with each version the updater gives the press a **private allowed-recipient list** of values `H("mcp/blob/v1/allow", allow_nonce, recipient card id)`, stored encrypted at rest. The requester proves its card id with a challenge signed by that card's **current** key; the press recomputes the value and compares (PCF §4.3). **A card's own header is also served, whatever the list says, to a challenge signed by the card's committed recovery key (`signer: "recovery"`), so an owner who lost every key but the two paper keys can start recovery (PCF §4.3, §3.5; R4-H1).** Rates are limited by card and by network address. Beyond that, an issuer recovers the key from the `card_issued` notice. Test 56 now matches this rule.

## 1.12 Message delivery without a directory

`message_routing.md` §Sender-Side Fan-out read `active_subcards` from the recipient's card. That field is gone. Replacement:

1. **Delivery manifest**, signed by the primary's **current** key, published by the wallet to its wallet service:

```json
{ "v": 1, "kind": "delivery-manifest", "net": "...", "scid": "<text>", "epoch": 0, "seq": 17, "issued_at": "<ISO 8601>",
  "devices": [ { "sub_obj": "<hex32>", "route_id": "<hex32>", "kem_pubkey": "<b64u>", "doc_hash": "<hex32>" } ],
  "signature": "<ML-DSA-44, ctx mcp/delivery/v1/manifest>" }
```

2. **Access (H2).** `GET /v1/delivery/{card_id}` requires `Authorization: <delivery_token>` where `delivery_token = H("mcp/delivery/v1/token", K, service_id)`, `K` the primary's content key. The wallet registers `H("mcp/delivery/v1/check", token)` with its manifest; the service stores only that. Anyone shown the card has `K` and can derive the token; a registry scanner cannot. A missing or wrong token returns an identical `401` whether or not the card id exists (no oracle). The response is the manifest only: no documents, no DIDs beyond the `scid` the caller already has.
3. **Sender checks (H3).** Verify the manifest signature under the primary's current DID key; require `epoch == primary.subcard_epoch` and no lower `(epoch, seq)` than previously seen (compared together, R3-L9); run V6 (primary opens and is not revoked, inner version rule) and V7; check V5 for each `sub_obj` (`active`, `doc == doc_hash`). Because the token needs `K`, every sender has the key and can run V6 and V7. Encrypt one copy per device to `kem_pubkey`, address by `route_id`.
4. After a key rotation or epoch bump the wallet **must publish a new manifest before anything else**. A thief's old manifest fails the key and epoch checks; a rogue device registered under the old key does not appear in the new manifest and is below the new epoch.
5. The service can withhold a manifest but cannot forge one. **The primary signs a manifest only when devices, keys or the epoch change (H9).** Senders already check the epoch, `seq` and each device's registry state (V5), so **the 24-hour refresh rule is dropped**: a stale manifest cannot hide a deregistered or revoked device. A device sub-card with the capability `manifest_freshness` may sign a freshness stamp `{v: 1, kind: "manifest-freshness", net, scid, seq, issued_at, sub_obj, signature}` (context `mcp/delivery/v1/freshness`) for the same `seq`; it can never add or remove a device (L6).
6. Honest statement: the service sees `sub_obj` and `route_id` together in the manifest and so can link them (M9); it still cannot link either to a registry scan without the token.

Alternatives not chosen: one shared receiving key on the DID document (drops per-device encryption); a delivery list in the DID log (churn).

## 1.13 Limits, capabilities and the app branch

| Control | Where enforced | Notes |
|---|---|---|
| `capabilities` whitelist | V1 | Unchanged |
| `limitations` | V1 | Stateless; no count limits; linear-time regex only (L7) |
| Policy `subcard_capabilities` | Wallet, R8, V9 | Unchanged (D25) |
| Policy `subcard_max_validity_days` | Wallet, R4/R8 | Optional; **absent means no limit**. Rejects documents with no `valid_until` or a longer one |
| Policy `max_active_subcards` | Wallet; readers (R12) | Optional; **absent means the governance default 64**. Not a verifier invariant. Exact in alpha, approximate in beta |
| `subcard_register_rate` | Readers R12 | Governance default 30 per 24 h per primary. Spam needs a valid primary signature by an issued card |
| Kill switch | `allow_open_offers` for offers (§2.10) | Policy-level |
| Attestation tiers | R11 | Unchanged |

**App certification branch (Q3, M6).** Cards under `appCertificationRoot` (wallet, app, login-service branches) are **public-read**. There is **no exception in the registry**: their entries remain hash-only like all others. Instead, the governance record references a keyring list (`app_list`) signed by the **separate limited app-list key** named in the record (PR §8.1; Phase 3 Q3). That key is not the press key and not the committee root, and it **cannot change presses, roots, the committee or any other part of the record**:

```json
{ "v": 1, "net": "...", "list_version": 41, "gov_version": 12, "prev": "<hash of version 40, H('mcp/gov/v1/app-list', ...)>",
  "apps": [ { "scid": "<text>", "branch": "wallet | app | login", "parent": "<scid>", "content_key": "<b64u 32 bytes>" } ],
  "expires_at": "<ISO 8601, at most the record's max_age_days>",
  "signature": "<ML-DSA-44 by the app-list key, ctx mcp/gov/v1/app-list>" }
```

The governance record carries the list's **minimum** version and hash (`min_version`, `min_hash`; PR §8.1, M5), not a strict pin: the list is a separate object signed by the app-list key so a new app does not need a full governance version or a committee signature. The current version is also published through the independent holder, and a press that serves an older list than the holder's is not trusted. **Verifiers refuse an expired list or one below the minimum** (M14: a press cannot serve an old one). **An app counts only if its own card signatures chain to the root**, not because `parent` says so. Verifiers and readers resolve an app by `scid` in the list, open its card with the listed key, and follow `parent` to the root. **Content-key changes and recovery on this branch are forbidden by certifier policy**; a change is a new `scid` added to the list. This replaces the `app.chain` keys in documents (M6). The certifier policy must say so. The list is in the governance schema (PR §8.1).

**Attestation and the vendor's server (M14).** An app cannot hold its card key safely on every phone, so in practice a server signs for any client that asks, and only platform attestation separates the real app from a copy. This includes the wallet vendor. **The server must check attestation bound to the same nonce, holder and key before it signs.** Sub-cards at T1 are shown as "app not verified" by wallets and verifiers.

## 1.14 Privacy: what each party sees

| Party | Sees about sub-cards |
|---|---|
| Registry scanner | Unlinkable `sub_obj`; when each was registered and deregistered; active vs deregistered counts. No DID, no primary, no app |
| Press that did not read | Entry and readers' approval. Same as the scanner |
| Reader press (alpha: the only press) | The document, primary DID, app DID, capabilities and the primary card (transiently), and every verification query by `sub_obj`. **What the press keeps:** per primary card id, a counter of active sub-cards and a rolling 24-hour registration count (no list of objects), the mailbox items, **and the primary-signed mailbox recipient list, which names each device's `sub_obj` and receiving key (M7, review-2). The press therefore knows each card's devices, though not their documents.** It discards the document and the content key (M9) |
| Verifier | The document and primary card; `deregistered_at` |
| App | The primary DID (the user chose the card) |
| Wallet service | Manifest: `sub_obj` and `route_id` together, hence the link. Not the document or primary content |
| Relay | `route_id` only. Cannot join it to `sub_obj` |
| Other devices of the holder | Everything, via the encrypted list |
| Anyone with only a card id or DID | Nothing about sub-cards: no directory, and the manifest needs the delivery token |
| Someone shown the primary card | Can fetch the manifest: no worse than today, when the card's `active_subcards` was visible to anyone who opened it |

## 1.15 Where sub-cards are used in messaging and Matrix, and which assumptions break

| # | Source | Assumption | Status |
|---|---|---|---|
| A1 | `message_routing.md` §Sender-Side Fan-out | Sender reads `active_subcards`, derives KEM keys by HKDF | Broken; replaced by §1.12. Use `kem_pubkey` |
| A2 | Envelope `subcard_hash = keccak256(pubkey)` | Hash of public key | Replace with `route_id` |
| A3 | `messaging_protocol.md` §9-§11 | Press sends sibling messages on 510/511/512 | Broken (§1.11) |
| A4 | Envelope `signatures`, `senders` | `signatures` carry the pubkey; recipient resolves the primary | Each signature entry gains `subcard: { document or doc_hash }` **inside the encrypted part**, never in routing headers |
| A5 | `card_signing.md` | Device sub-card signs; `senders` lists the primary | Unchanged, plus V3b |
| A6 | `matrix_join_attestation_and_revocation.md` | Module derives `card_hash` from a key and watches public `CardHeadUpdated` events | Broken by the format itself. A device sub-card attestation needs V1-V10, a sealed primary key and periodic re-check by `max_age` |
| A7 | `card_login.md`, `messaging_protocol.md` §14 | `auth_response` signed by a device sub-card | Presentation per §1.9, `max_age` 5 minutes |
| A8 | `messaging_protocol.md` §24 notary | Encrypts to `kem_pubkey` of a verified document | Verification includes V5, so the enclave needs registry reads |
| A9 | Matrix posts | Rely on the module's membership registry | No sub-card dependency |

---

# Part 2. Open offers

## 2.1 Summary of the design

An open offer is **one signed core** (limits and commitments) plus **details** (all text and fields), both inside an **encrypted offer package** that the press hosts under a fetch token, plus **one public registry object** that shows only existence, state, epoch and blob hash. The key to the package, `k`, is the secret in the claim link's fragment. The **counters (`max`, `claims`, `expires`) are private to the single press** (alpha). A claim is **one atomic request** that writes **only the new card's entry**; the public entries contain no identifier that links an offer to a card.

## 2.2 Identifiers

| Name | Definition |
|---|---|
| `offer_id` | `H("mcp/offer/v1/id", RFC8785(OfferCore including issuer_signature))`, 32 bytes. Computed over the **core only** (H8) |
| `offer_obj` | `H("mcp/offer/v1/reg-key", offer_id)`. Registry object id and the `o` value in the link |
| `k` | 32 random bytes, the offer key. Never stored by a press; sealed to readers at publish and rotate only |
| `fetch_token` | `H("mcp/offer/v1/fetch", k, offer_obj, press_id)`. Per press and per offer (L2). A press stores `H("mcp/offer/v1/fetch-check", fetch_token)` only and recomputes the check on each request |
| `offer_aad` | `lp(net) ‖ lp(offer_obj, 32 bytes) ‖ lp(version, u64be) ‖ lp("offer")` with `lp(x) = u32be(len(x)) ‖ x`; `version` is the registry entry version the package belongs to (0 at publication, +1 per rotation); `offer_aad_hash = H("mcp/blob/v1/aad", offer_aad)` (scan 3.2) |
| `offer_enc_key` | `HKDF-SHA3-256(k, salt = nonce, info = "mcp/offer/v1/enc" ‖ offer_aad_hash)`, same AEAD and key commitment as card blobs, with `offer_aad_hash` in the commitment: `H("mcp/blob/v1/commit", k, nonce, "offer", offer_aad_hash)` |

## 2.3 The link

```
https://<router>/offer#o=<offer_obj hex>&k=<k base64url>&p=<press origin>&w=<wallet service origin>&h=<wallet_hint card scid>
```

| Part | Where | What it discloses |
|---|---|---|
| Path `/offer` and host | Sent to the router | That an offer link was opened |
| `o` | Fragment | An opaque object id |
| `k` | Fragment | **The capability.** Opens the package: offer core and details, issuer card, community policy keys (B2) |
| `p`, `w`, `h` | Fragment | As today. **The wallet checks `p` against the governance press list before connecting** (L3) |

All parameters are in the fragment, so the router host and proxies do not receive them. This assumes the router's own page script is honest: that script reads the fragment, and it now carries a real capability. The inline `mcard://claim?o=<whole offer>` form is retired (3-6 KB, over a QR code's comfortable limit); the QR form carries the same short fragment.

**What a link holder can do and see**

| Holder | Can |
|---|---|
| Anyone with the full link | Read the offer terms, the issuer card, the policy and everything above it (B2); claim a card (subject to limits) |
| Anyone with only `o` | Fetch the public entry and certificate. Cannot fetch or read the package and cannot make a valid claim |
| A press | See `o` in lookups. Reads the package only at publish and rotate, from a sealed copy of `k`, and discards it |
| Someone who saw the link in a log | Same as a link holder |

**Lasting read access (Q9, stated plainly).** `k` gives the holder the content keys of the issuer card, the policy card and every ancestor **at the versions in the bundle**, and those keys also open **later versions of the same cards until each card changes its content key**. A reader of a leaked link therefore keeps read access to later policy and issuer versions. **Rotation (§2.6) stops new claims only; it does not cut off anyone who already opened the link.** Ending read access takes a content-key change on each card concerned. Cards are never transferable and never contain PII; the issuer card an offer discloses must be one whose full contents the community is willing to show to every link holder.

## 2.4 Public part and private part

| | Public (registry entry) | Private to the press (alpha) | In the encrypted package |
|---|---|---|---|
| Existence, state | `offer_obj`, `state`, `epoch`, `version` | | |
| Package binding | `blob` hash | | |
| Capacity and expiry | | `max`, `claims`, `expires`, claim rate | `max_acceptances`, `expires_at` in the core |
| Issuer, policy | | issuer scid, policy scid, `offer_id` | Issuer DID, policy DID and version, ancestor bundle |
| Text and fields | | | Details: `proposed_fields`, `display_message`, `redirect_url`, `terms` |

A scanner learns **that** an anonymous offer exists and whether it is open or revoked. It learns neither size, age, progress, issuer, community, policy nor claimants.

## 2.5 Objects

### Offer core (signed by the issuer) and details

```json
{
  "v": 2, "net": "<network id>", "offer_type": "open",
  "issuer":  { "scid": "<text>", "key_ref": "<versionId>" },
  "policy":  { "scid": "<text>", "version": 12 },
  "max_acceptances": 100,
  "expires_at": "<ISO 8601 or null>",
  "claim_rate_per_minute": 300,
  "details_hash": "<hex32>",
  "offer_nonce": "<base64url 16 bytes>",
  "issuer_signature": "<ML-DSA-44, ctx mcp/offer/v1/issuer>"
}
```

```json
{ "details_salt": "<base64url 16 bytes>",
  "proposed_fields": { "<field>": "<value>" },
  "display_message": "<text, optional>", "redirect_url": "<URL, optional>", "terms": "<text, optional>" }
```

`details_hash = H("mcp/offer/v1/details", details_salt, RFC8785(details without details_salt))`. The core has **no free text** (H8). Fields:

| Field | Notes |
|---|---|
| `issuer.scid`, `issuer.key_ref` | The key must be the issuer card's current key at publication (M1). **Later checks accept the key that was current when the offer was published** (§2.11 P2, review-2 M10), so a routine issuer rotation does not break open offers. The **card's own key** signs offers, not a sub-card (L6); each offer needs the primary key |
| `policy.scid`, `policy.version` | The policy snapshot the fields were checked against |
| `max_acceptances` | u32 or null (null means uncounted) |
| `expires_at` | ISO or null. Compared with certified time. No block numbers |
| `claim_rate_per_minute` | Optional; at most the policy's `claim_rate_cap_per_minute` |
| `details_hash`, `offer_nonce` | Binds the details and makes equal offers distinct |
| `claim_code_hash` | **Removed in v1 (H5).** A short code stored with its salt inside a package every link holder can open falls to offline search. If a second channel is wanted later it must be a generated secret of at least 128 bits, which is just a second link. Readers reject an unknown field |
| `press_card`, `approved_presses` | Removed (one network press list) |

Both-null (`max_acceptances` and `expires_at`) is refused unless the policy's `open_offer_limits.allow_unbounded` is true and the tool recorded the acknowledgment.

### Offer package (encrypted at the press)

```
blob header:  ver | label | nonce | key_commitment(k)
              envelopes: [ { tag: "<H("mcp/blob/v1/rcpt", nonce, ss)>", sealed_k: "<hybrid HPKE of k to the issuer receiving key>" } ]   (at most 12; the issuer's own envelope is `sealed_k`)
body (AEAD under offer_enc_key, label = offer):
{ "core": { "<OfferCore>" }, "details": { "<details>" },
  "bundle": { "issuer_chain": [ AncestorRef ], "policy_chain": [ AncestorRef ] } }
AncestorRef = { "scid": "<text>", "version": 4, "blob": "<hex32>", "key": "<base64url 32 bytes>" }
```

- **Ancestor-key bundle:** the issuer card, the policy card and every card up to a root in `root_policies`, deduplicated, each with the version relied on, its blob hash and content key (PCF §10.1).
- **Opaque recipient tags (M15).** Headers do not name the recipient. **The tag is derived from the sealed secret, not from the public DID (M16):** `H("mcp/blob/v1/rcpt", blob_nonce, ss)`, where `ss` is the KEM shared secret of that envelope. The recipient finds its envelope by trying each one (a header holds at most 12). A party with stored blobs and a known community DID can therefore not group its cards, and the tag differs per blob. Card blobs use the same rule (PCF §4.0).
- **Issuer recovery (H7).** An issuer who lost the link fetches the header with `GET /v1/offer/{obj}/header`, rate limited by a challenge signature (§1.11), and unseals `k` with its receiving key by trying each envelope. `k` is also kept in the issuer's keyring backup.
- The key commitment covers the body, every envelope and the AAD hash (`H("mcp/blob/v1/commit", k, nonce, "offer", offer_aad_hash)`, §2.2). The package hash is `H("mcp/offer/v1/pkg", header core, ciphertext)`.

### Registry entry (public)

```json
{ "kind": "offer", "net": "<network id>", "obj": "<offer_obj>",
  "version": 1, "state": "open", "epoch": 0,
  "blob": "<hex32 hash of the encrypted package>", "prev": "<hex32>" }
```

| Field | Rule |
|---|---|
| `version` | `0` at publication; `+1` per rotation and revocation. **A claim never changes it** |
| `state` | `open` or `revoked`; `revoked` is terminal (no entry after it) |
| `epoch` | `0` at publication; `+1` on rotation. A claim must name the current epoch |
| `blob` | Hash of the current package. Old packages may be deleted; the latest may not, **except a revoked offer's package, which may be deleted** (§2.6) |

`max`, `claims`, `expires` and the claim commitment of the earlier draft are **removed from the registry**.

### Private offer record (alpha press store)

`{offer_obj, offer_id, issuer_scid, policy_scid, max, claims, expires, claim_rate, token_check, claim_log}` where `claim_log` holds `{card_obj, request_digest, certificate}` per claim (for idempotency and audit). It is written at publish, updated in the claim transaction, and shipped to the off-site journal (§1.7, §2.9) **encrypted before it leaves the press, with a key kept elsewhere** (M10). One leaked file would otherwise map every open-offer member to a community. `claim_log` detail is dropped once it is no longer needed for retries. The press can read it because it is the single reader (B8); it is not in any public log.

## 2.6 Lifecycle operations

**Publish.** `POST /v1/offer` with `{v: 1, kind: "offer-publish", net, entry_draft, package_blob, sealed_keys, header_signature}`, where `sealed_keys: [{press, sealed}]` holds `k` sealed to each reader. Readers run P1-P11 (§2.11), record the private offer record, and certify entry version 0. Publication is explicit (no lazy creation). The press posts an `offer_published` notice to the issuer's `security` queue (M4), so a rogue offer signed with a stolen issuer key raises an alarm.

**Rotate (stops new claims on the old link).** `OfferUpdateOrder` (§2.12) with `action: "rotate"`, signed by the issuer only, naming the current version, with a new `k2`, the new package and `sealed_keys` for the readers. Readers verify the signature (current issuer key), that the new package **contains the same signed core** (the recomputed `offer_obj` must equal the old one), a freshly built bundle, and that `k2` opens the package. Result: `epoch + 1`, new `blob`, new fetch-token check.

**A rotation marked "compromised" (M7, review-2 M10).** When the issuer's key was stolen, a thief may have published offers that survive an ordinary rotation. A rotation of the issuer's key whose proof part says `rotation_kind: "compromised"` or `"recovery"` (PCF §4.2; only the recovery key can set it) **freezes every open offer signed by an older key until the new key confirms each one** (`OFFER_FROZEN`, reason `compromised_rotation`). **Every recovery-key rotation is treated as `compromised` automatically.** The new key confirms each offer with an `OfferUpdateOrder` of `action: "confirm"` (§2.12): it keeps the same signed core and the old issuer signature, names the current version, bumps the version and unfreezes the offer. An ordinary (routine) rotation freezes nothing: an offer signed by the key that was current at publication stays valid. The same holds for pending targeted offers. The issuer can see what exists through an authenticated **list my offers** request (`GET /v1/offers`, signed by the issuer's current key).

After rotation:

- the old token no longer fetches (`OFFER_LINK_STALE`) and a claim naming the old epoch is refused (`OFFER_EPOCH_STALE`);
- old packages are deleted as old versions;
- **anyone who already opened the old link keeps whatever they read, including the right to read later versions of the policy and issuer cards until those cards change keys (§2.3).** Rotation is a tool to stop new claims and to refresh a stale bundle, not a way to revoke read access.

Rotation is also the answer to a community **content-key change** (PCF §10.2): the bundle holds stale keys, so the issuer rebuilds it. Private counters carry over.

**Revoke.** `OfferUpdateOrder` with `action: "revoke"`, signed by the issuer **or** by the policy card's holder. Version `+1`, `state: revoked`, terminal. Later claims get `OFFER_REVOKED`. Cards already issued stay valid. The end of the issuer's card (revoked or chain failure) also ends the offer for new claims: claim checks run against the issuer's **current** card. **Cards already issued stay valid if they were certified before the issuer's revocation effective date; a 9xx date makes later ones suspect; a revocation carries only an effective date, only the date-setting party (the card above, or the next card up that is not revoked) may backdate it, and it or a higher card that is not revoked may correct it with its recovery key (PCF §7.1, R3-M8, R4-H2, R4-H3, R5-H1). Revoking the issuer needs no key change (R5-M1). A card is compared by its version 0 certificate time, and a frozen issuer's existing members stay valid.** **The revoked offer's package and private details may be deleted** (owner decision Q8): its revocation is public and permanent, so deletion cannot stand in for it, and the "latest version" rule exists for cards. Harmful text in an offer can therefore be removed after revocation.

**What the registry shows after each:**

| Event | Entry change visible to anyone |
|---|---|
| Publish | New opaque object, `state: open`, `epoch: 0` |
| Claim | **Nothing on the offer object.** A new card entry appears elsewhere, unrelated |
| Rotate | `epoch` and `blob` change |
| Revoke | `state: revoked` |

## 2.7 Claim flow for an unknown acceptor

### Common steps (new wallet and existing wallet)

| Step | Actor | Action |
|---|---|---|
| 1 | Acceptor wallet | Router forwards the link as `#offer=...` (`login_router.md` §3a). The wallet reads `o`, `k`, `p`, `w`; refuses `p` not in the governance press list |
| 2 | Wallet | `GET <p>/v1/offer/{o}` with `X-Fetch-Token: H("mcp/offer/v1/fetch", k, o, press_id)`, through OHTTP where offered. Gets `{entry, cert, head_attestation, blob}` |
| 3 | Wallet | Checks the certificate and governance chain; `entry.kind == offer`, `net`; `H(blob) == entry.blob`; the blob opens under `k`; `offer_obj` recomputed from the core equals `o` (`OFFER_ID_MISMATCH`); `details_hash` matches the details |
| 4 | Wallet | Offer checks A1-A8 (§2.11): issuer signature under the issuer's current key; bundle entries match registry entries and open (inner version rule); chains reach a root in `root_policies`; issuer and ancestors not revoked; policy `allow_open_offers` true; issuer meets `requester_predicate`; `state` open; `epoch` matches. **A failure rejects the offer before anything is displayed** |
| 5 | Wallet | `GET /v1/offer/{o}/status` with the fetch token returns remaining places and expiry with a signed press time. Advisory (only link holders can see it; the counters are private) |
| 6 | Wallet | Shows issuer identity and chain summary, `proposed_fields`, remaining places, expiry, `redirect_url`, `terms` |
| 7 | Acceptor | Reviews and accepts, or ends the flow with no registry change |

### New wallet only

| Step | Action |
|---|---|
| 8N | Wallet setup (passkey, `service_secret`, keyring key, account key, `wallet_id`) as `open_offer_acceptance_new_wallet.md` steps 5-7 |
| 9N | **The first device sub-card is deferred** until the wallet holds a first card, and then created on first use (§1.8). The account key is not a card |
| 10N | `w` names the wallet service the new wallet is set up with |

### Existing wallet only

| Step | Action |
|---|---|
| 8E | Confirm which wallet and, if the holder has several, which keyring receives the card |

### Card build and claim (both)

| Step | Actor | Action |
|---|---|---|
| 9 | Wallet | Generates the new card's keys and content key `K`; builds the DID and log. **Writes all of them to the keyring and waits for the wallet service to confirm** before signing |
| 10 | Wallet | Builds card version 0. **Proof part:** DID, version 0, `policy` reference, issuer, `subcard_epoch: 0`, the **issuance block in its `offer` form** (PCF §4.8: the version 0 terms with the `offer_id`, the holder's signature over them, and the issuer-signed **offer core**, no free text; the issuer signs only the core, so no issuer signature over the terms exists and the card is not `invalid` for lacking one, R4-M9), the ancestor list, holder signature. **Content part (deletable):** the offer details with their salt, plus `proposed_fields` and holder-chosen fields. **Cards never contain PII; issuer-controlled fields come from the offer, holder-chosen fields are the holder's own.** Header envelopes carry opaque tags to the issuer, the policy holder if required, and each `policy.auditors` entry. Computes `blob`, entry draft, digest `d0` |
| 11 | Wallet | Signs `ClaimRequest` (§2.12) with the **new card's** key |
| 12 | Wallet | Sends to a random press: `net`, `expires_at`, offer `obj` and `epoch`, the `fetch_token`, and the card submission of PCF §2.1 step 3 with `K` sealed to the readers. There is no sealed `k`, no claim code, no commitment and no salt: the press does not need `k` at claim |
| 13 | Press | **Alpha, atomic.** In the Worker (outside the single object): signature, chain, envelope, field and attestation checks C1-C14. Then **inside one Durable Object transaction (M13):** re-read and compare every state relied on (offer head and private record, issuer card head, policy head and ancestor heads, the epoch, `scid` unused, counter, certified time); if anything changed, re-validate; write the **card entry only** (entry, certificate, blobs, DID log, log record), increment the private `claims`, append to `claim_log`, write the outbox rows. **No offer entry is written.** A failure writes nothing |
| 14 | Press | After the off-site store confirms (§1.7), returns `{card_cert}`. Posts a `card_issued` notice to the issuer's `issuance` queue **carrying the sealed envelope** (H7), `card_obj`, blob hash and tag, and likewise to the policy holder and each auditor. **Claim receipt (M4):** the press signs a private receipt `{net, offer_id, card_obj, claim_no}` (context `mcp/offer/v1/receipt`) for the holder and the issuer, and the issuer compares it with its `card_issued` notices. Two cards with one number, or a number above the limit, prove misconduct; nothing public is added. A hostile press can still issue past a limit undetected if it also withholds receipts (disclosed). **Idempotent (M14):** a retry with the same request digest returns the stored certificate and receipt instead of `SCID_IN_USE`, with one card and one place used |
| 15 | Wallet | Verifies the certificate; recomputes `card_obj`, `d0`. Marks the card live. Creates sub-card bindings on first use |
| 16 | Wallet | Optional `holder_details` message to the issuer. Shows `redirect_url`; router registration for a new wallet |

**Why a claim cannot lose a tie.** The card is built without knowing the offer's state; only the epoch is named. In beta a claim that loses a vote is retried by the press unchanged (§2.14).

**Garbage claims cannot burn slots.** Step 13 is validate-then-write in one transaction. Slots exist only as the private `claims` counter incremented in the same transaction that writes a fully valid card. An invalid card writes and consumes nothing. Junk requests without a valid fetch token are dropped **before** any rate counter is touched (§2.10), so outsiders who know only `o` cannot block an offer.

**Lost link, lost response.** The idempotent retry above covers a lost response. A press that drops a claim and claims for itself (it sees the card contents) cannot be prevented with one press; state it.

## 2.8 What the public logs show, and the remaining timing correlation

PR §9.1 made each claim name the new card and bump a public counter. That is gone. The public records after this design:

| Leak in the earlier draft | State now |
|---|---|
| Offer names policy or issuer | The entry has neither; they are in the package and the private record |
| Claim names the card | **There is no claim entry.** The offer entry is not written by a claim. The commitment, salt and claim-lookup endpoint are removed |
| Count reveals community size | Counters are private to the press. A scanner sees no size, no progress, no expiry |
| Offer bump and new card in one transaction (the timing link of H6) | **Removed.** Only the card entry is written |
| Non-readers cannot check capacity | Alpha has one press, which holds the counter. Beta is an open point (§2.14) |

**The remaining timing correlation, stated honestly.**

- No public entry joins an offer to a card, and no jitter is used. A card entry certified while an offer was open is a **candidate** member of that offer's community. On a quiet registry with a short-lived offer this narrows the candidates and, for a burst of claims, groups cards by time. We do not claim otherwise. Counted versus uncounted no longer matters for this.
- The offer's public life (publish certificate time to revoke time, or until the last rotation) is visible. Its size is not.
- A new wallet's first sub-card is registered at first use, which for a first card is usually the first login or message: close in time to the card. Disclosed.
- The press operator sees everything it reads (claims, cards, `k` at publish) and can correlate. Alpha has one press.
- Anyone shown a card learns its offer core (`max_acceptances`, expiry), because the proof part contains it.

PCF test 1 (no DID and no link to a stored card) holds for offers and sub-cards apart from the timing candidates above. Communities with a strong need for unlinkability should use short-lived offers during busy periods.

## 2.9 Use counts and expiry

- **Counted** (`max_acceptances` set): the press keeps a **private** `claims` counter in its private offer record. A claim is certified only if `claims < max` at the transaction. One counter is incremented in one transaction, so two claimants for the last place cannot both succeed.
- **Uncounted** (`max_acceptances` null): no counter; the press checks state, epoch, expiry and limits.
- Both kinds write **only the card entry**. The claim time is the **card version 0 certificate time**. A later verifier checks `card.cert_time < core.expires_at` (the core is in the card's proof part) and that the offer was not revoked before that time (`CARD_ISSUED_AFTER_OFFER_REVOKED`, from the public revoked entry's certificate time). A later verifier **cannot check the count** from public data: in alpha it trusts the press's enforcement. The card's certificate is the evidence that the press accepted it.
- **Expiry** is against certified time (alpha: press clock; earlier-than-previous times are refused for ordinary writes). **Clock faults (L8):** the monotonic rule must not block revocations and deregistrations. For those the press clamps to the last certified time and raises an operator alarm instead of refusing.
- **Backup requirement (M7).** The private offer record, **including `claims`**, goes into the off-site journal with every transaction (§1.7). Restore rule: after a restore, **counted offers are frozen** (claims refused with `OFFER_FROZEN`) until the journal replay brings each counter to its last journaled value. If replay is impossible the offers stay frozen and issuers republish. A restore must never reopen an offer with places that were already used.
- **Both null:** allowed only if `open_offer_limits.allow_unbounded` is true.

## 2.10 Abuse and spam limits (no gas)

| Threat | Control |
|---|---|
| Leaked link used by strangers | Small `max_acceptances`; short `expires_at`; rotate (stops new claims on the old link; does not cut off read access, §2.3); revoke |
| Bots filling an offer with valid cards | Per-offer token bucket: burst 200, refill `claim_rate_per_minute` (default 300; the document may be stricter, never above the policy cap). Overflow returns `retry-after`, not an error. The issuer sees `issuance` notices arriving and can revoke |
| Junk requests from people who know only `o` | A request without a valid fetch token is dropped **before** any counter is touched, so it neither consumes capacity nor blocks real claimants (M11) |
| Many offers from one issuer | `max_active_offers_per_issuer` counted by the readers (exact in alpha) |
| Garbage claims | Consume nothing (§2.7); CPU cost only. Heavy checks run in the stateless Worker so the single object is not blocked |
| One person claiming many cards | Not preventable for an open link; `max_acceptances` bounds it. Targeted offers exist for per-person control |
| Second-channel code | Not in v1 (H5) |
| Hashcash | Not recommended |
| Single-use tickets (ACDC bulk idea) | Possible later; out of scope |

**Policy fields and fixed defaults (Q5).** `allow_open_offers` (boolean, existing) is the kill switch; absent means false. New optional fields:

```json
"open_offer_limits": {
  "max_acceptances_cap": 1000,
  "max_validity_days": 90,
  "allow_unbounded": false,
  "max_active_offers_per_issuer": 20,
  "claim_rate_cap_per_minute": 1200
},
"subcard_max_validity_days": 365,
"max_active_subcards": 64
```

The values shown for `open_offer_limits` and `max_active_subcards` are the **governance defaults**. They apply when the policy omits the field or the whole object (this resolves L4: "absent means no limit" is not used for offers). `subcard_max_validity_days` is the one exception: absent means no limit; the value 365 above is only an example. An offer may be stricter than the policy, never looser. Readers check the offer-time policy snapshot for field validity and the **current** policy version for `allow_open_offers` and the caps. A community that switches `allow_open_offers` off stops further claims on every outstanding offer (`OFFER_POLICY_DISABLED`); cards already issued are unaffected.

## 2.11 Exact checks

**Publish (readers), P1-P11**

| # | Check | Error |
|---|---|---|
| P1 | Core `v == 2`, `net`, types, `offer_type == open`, size caps, no unknown fields (so no `claim_code_hash`) | `OFFER_MALFORMED` |
| P2 | At publication, `issuer_signature` verifies under the issuer's **current** key at `issuer.key_ref` (and the issuer card is not revoked). **Afterwards the key that was current at publication stays acceptable** provided the offer is not frozen (review-2 M10) | `OFFER_SIGNATURE_INVALID` |
| P3 | `offer_obj` unused | `OFFER_ALREADY_REGISTERED` |
| P4 | Package opens under `k` (key commitment); `sealed_k` to the issuer opens to `k`; core in the package equals the signed core; `details_hash` matches | `ENVELOPE_INVALID` |
| P5 | Bundle: every entry hashes to a certified entry, opens with its key (inner version rule), chains reach `root_policies`; issuer and ancestors not revoked (**R5-L8: an open offer is refused if any ancestor is revoked, so a staff change higher up stops new offers from every issuer below it, while their existing members stay `valid`; this is safe and intended**) | `CHAIN_NOT_TRUSTED`, `CARD_REVOKED` |
| P6 | Policy at `policy.version` and current: `allow_open_offers`, `requester_predicate`, `open_offer_limits` | `OFFER_POLICY_DISABLED`, `PREDICATE_FAILED`, `OFFER_LIMIT_EXCEEDED` |
| P7 | `proposed_fields` satisfy `field_definitions` | `FIELD_INVALID` |
| P8 | `expires_at` after certified time; `max_acceptances` positive; `claim_rate_per_minute` within the cap | `OFFER_EXPIRED`, `OFFER_MALFORMED` |
| P9 | Issuer's active offers below the cap | `OFFER_LIMIT_EXCEEDED` |
| P10 | Fail closed on unknown predicate types | `POLICY_UNEVALUABLE` |
| P11 | Re-read heads inside the transaction (M13) | n/a |

**Acceptor (wallet) A1-A8**, before display: P2, P4-P8 as a verifier; entry certificate and head attestation; `offer_obj == o`; `state == open`; `epoch` matches; `blob` hash. Errors as above plus `OFFER_ID_MISMATCH`, `OFFER_REVOKED`, `OFFER_EXPIRED` and `OFFER_FULL` (advisory), `KEY_STALE`.

**Claim (readers), C1-C14**

| # | Check | Error |
|---|---|---|
| C1 | Fetch-token check value matches for this offer and press. **Requests that fail here touch no counter** | `OFFER_LINK_STALE` |
| C2 | Offer entry `state == open`; `request.epoch == entry.epoch`; not frozen | `OFFER_REVOKED`, `OFFER_EPOCH_STALE`, `OFFER_FROZEN` (with a `reason`: `restore` or `compromised_rotation`, L5) |
| C3 | Certified time `< expires` (private record); the card's offer core equals the stored core hash (`offer_id`) | `OFFER_EXPIRED`, `OFFER_ID_MISMATCH` |
| C4 | Counted: `claims < max` | `OFFER_FULL` |
| C5 | Token bucket and per-issuer limits | `OFFER_RATE_LIMITED` (with retry-after) |
| C6 | Issuer's **current** card opens, is not revoked (nor revoked at the claim time, L9); issuer and policy chains reach roots; policy still `allow_open_offers` | `CARD_REVOKED`, `CHAIN_NOT_TRUSTED`, `OFFER_POLICY_DISABLED` |
| C7 | Reserved (was claim code) | n/a |
| C8 | Every card-creation check of PCF §2.1 and PR §6.1: DID log valid, blob hash, key commitment, holder signature, `scid` unused, inner version rule; issuer-controlled fields in the content part equal the offer details (readers check `H(details_salt, details) == core.details_hash` and compare fields); holder-chosen fields within `field_definitions`; the ancestor list is a valid current chain; envelopes for issuer and each required auditor open to `K` and match the commitment | `CARD_INVALID`, `ENVELOPE_INVALID`, `SCID_IN_USE`, `FIELD_INVALID` |
| C9 | The card's `offer_core` signature verifies; `H(core) == offer_id`; `obj` recomputes | `OFFER_ID_MISMATCH` |
| C10 | Reserved (was claim commitment) | n/a |
| C11 | `claim_signature` verifies under the new card's key at its first DID version; `net` and `expires_at` valid | `CLAIM_SIGNATURE_INVALID` |
| C12 | `K` discarded after the check | n/a |
| C13 | `recipient_predicate` evaluated on the new card's own chain only; publish refuses a policy whose `recipient_predicate` needs a prior card | `PREDICATE_FAILED` |
| C14 | Alpha: transactional write with re-read (M13). Beta: not chosen (§2.14) | `TIE_LOST` (beta only) |

**Later verification of a card issued under an offer (V-O1..V-O5)**

| # | Check | Error |
|---|---|---|
| V-O1 | Card opens, chain and policy as any card | as PCF §2.3 |
| V-O2 | `offer_core`: signature, `offer_id`, `policy.version` matches the card's policy reference | `OFFER_ID_MISMATCH` |
| V-O3 | Card version 0 certificate time `< core.expires_at` | `OFFER_EXPIRED` |
| V-O4 | The count is **not** publicly checkable; alpha trusts the press's enforcement and the certificate | n/a |
| V-O5 | Offer entry not revoked before the card's version 0 certificate time | `CARD_ISSUED_AFTER_OFFER_REVOKED` |

## 2.12 Wire objects

`ClaimRequest` (over OHTTP where available):

```json
{
  "v": 1, "kind": "offer-claim",
  "net": "<network id>", "expires_at": "<ISO 8601, at most 10 minutes ahead>",
  "offer": { "obj": "<hex32>", "epoch": 0, "fetch_token": "<hex32>" },
  "card": {
    "blob": "<base64url encrypted card>", "did_log": "<webvh log bytes or delta>",
    "update_header": { "...": "PCF §4.4" },
    "fetch_pubkey": "<base64url ML-DSA-44 fetch public key derived from K, PCF §6.3; its hash is covered by the update header>",
    "sealed_keys": [ { "press": "<id>", "sealed": "<base64url>" } ]
  },
  "claim_signature": "<base64url ML-DSA-44 by the new card key, ctx mcp/offer/v1/claim>"
}
```

`claim_signature` covers the request minus itself. The request digest is the idempotency key.

`OfferUpdateOrder` (one definition, replacing the two in the draft):

```json
{ "v": 1, "kind": "offer-update", "net": "<network id>", "obj": "<hex32>", "action": "rotate | revoke | confirm",
  "version": 1, "prev": "<hex32 entry digest of the head being replaced>",
  "epoch": 1, "blob": "<hex32 or null>", "sealed_keys": [ { "press": "<id>", "sealed": "<base64url>" } ],
  "role": "issuer | policy_holder", "key_ref": "<versionId, current>",
  "ordered_at": "<ISO 8601, informational>",
  "signature": "<ML-DSA-44, ctx mcp/offer/v1/update>" }
```

Rules: `rotate` requires `role: issuer`; `revoke` allows `issuer` or `policy_holder`; **`confirm` requires `role: issuer` and the issuer's current key, keeps the same signed core and unfreezes the offer (review-2 M10)**; `sealed_keys` is present only for `rotate` and is how `k2` reaches the readers; `version` and `prev` must equal the current head.

## 2.13 What changes for targeted offers (note only)

Targeted offers need the same `AncestorRef` bundle in place of `ancestry_pubkeys`, the three-party exchange of review-4 finding 19, and the same core and details split so no free text enters the proof part. The bundle travels in a message sealed to the recipient or in a short link with the §2.3 fragment rule. Not designed here.

## 2.14 Open points for Phase 4 (beta)

1. **Shared count across presses (Q4/Q6).** Private counters work for one press. With several presses the count must be shared or partitioned without writing a per-claim public entry. Candidate approaches to model: a designated counting press per offer (single point of failure), per-press quota slices of `max`, a threshold-signed private counter held by the readers, or public per-claim entries (which restore the timing link the owner removed). Decide in Phase 4 with the voting library.
2. **Claim voting (Q11, M16).** Decide after modelling. Two requirements are recorded now: **no place is taken before the card has been fully validated and stored**, and **one card can have only one version 0** (a card submitted to two offers must certify once). A pair vote keyed by `(offer_obj, version+1)` no longer fits, because claims do not change the offer entry.
3. **Backup of private counters** is an alpha requirement (§2.9); in beta the shared counter replaces it.
4. **Non-reader capacity check** is not possible with private counters; the collusion bound of two readers needs the Phase 4 design above.

---

# Part 3. Press interface and impact

## 3.1 Press endpoints and messages

| Method and path | Purpose | Authentication |
|---|---|---|
| `POST /v1/subcard/register` | Register (§1.5) | Request signatures |
| `POST /v1/subcard/deregister` | Deregister (§1.5) | Order signature |
| `GET /v1/obj/{obj}/head` | Latest `{entry, cert, head_attestation}` for `subcard` or `offer` objects | None |
| `GET /v1/obj/{obj}/entries?from=n` | History | None |
| `POST /v1/offer` | Publish | Issuer signature |
| `POST /v1/offer/{obj}/update` | Rotate or revoke | Order signature |
| `GET /v1/offer/{obj}` | Entry, certificate, package | `X-Fetch-Token` (per press and offer) |
| `GET /v1/offer/{obj}/status` | Remaining places, expiry, signed press time | `X-Fetch-Token` |
| `GET /v1/offer/{obj}/header` | Header only | Challenge signature by the issuer's current key, checked against the allowed-recipient list |
| `GET /v1/card/{card_id}/header` | Header only | Challenge signed by an allowed recipient's current key; the press recomputes the allowed-recipient value (PCF §4.3, M13). **Or, for the card's own header, a challenge signed by its committed recovery key (R4-H1)** |
| `PUT /v1/mailbox/{card_id}/recipients` | Store the signed mailbox recipient list (§1.11) | Primary's current key |
| `POST /v1/offer/{obj}/claim` | Claim (§2.12) | Fetch token, claim signature |
| `GET /v1/issued/{card_id}?after=` | Collect the issuer's issued-card index (PCF §3.5, R3-H4) | Challenge signed by the issuer's current key |
| `GET /v1/card/{card_id}/status` | One combined lookup for a card and every card above it: heads, certificates, attestations and the signed pending answers (PCF §2.3, R4-M7) | Fetch proofs in one header list; valid for its time window, no nonce |
| `GET /v1/obj/{card_id}/entries?from=n` | Registry entries of a card, so a verifier can date the issuer's keys (PCF §2.3 step 5, R4-M13) | None (entries are public) |
| `GET /v1/press/sealing-keys` | The press's published sealing keys, signed by its certificate key (`press_registry.md §8.1`, R4-H4) | None |
| `GET /v1/mailbox/{card_id}/{queue}` | Collect notices | Challenge signed by a device sub-card (`mailbox_collect`) or the primary key (H9) |
| `GET /v1/offers` | List my offers (M7) | Challenge signed by the issuer's current key |
| `POST /v1/mailbox/{card_id}/cursor` | Move a device read cursor (no deletion) | Same |
| `GET /v1/delivery/{card_id}` | **Wallet service**: signed manifest (§1.12) | Delivery token derived from `K` |
| `PUT /v1/delivery/{card_id}` | **Wallet service**: publish a manifest | Primary signature |

The earlier `GET .../claims?commit=` endpoint is removed.

Press-to-press (beta): `reader_approval` needs no new field, because the entry's `kind` is inside the entry digest it signs (PR §5.2; scan 1.7). The pair messages are withdrawn until §2.14 is decided.

**Alpha core.** One Durable Object for the **whole press** (L4), so the claim is a single `storage.transaction` with no `await` on outbound calls inside it (Phase 1.3). Heavy verification runs in the Worker before the transaction; the transaction re-reads and compares (M13). After commit the outbox ships to the off-site journal and the response is returned only after confirmation. Sharding objects across DOs later would require a different atomic design.

## 3.2 Impact on existing specs

| Spec | Change |
|---|---|
| `subcards.md` | Replace Steps 1-5c with §1.4; drop `active_subcards` and 510/511; rewrite §Authorization for Deregistration (holder, app with limits, sub-card key) and §Deregistration After Key Recovery; no key reuse; remove gas; add `purpose`, `sub_signature`, epoch; DNS-admin primaries refused (L5); update acceptance criteria |
| `process_specs/subcard_creation_policy.md` | Mechanism 3 rewritten around entries and §1.7; three roles with D3 limits |
| `protocol-objects.md` §1.1 | Remove `active_subcards`; add `subcard_epoch`. §15 `SubCardRegistration` replaced by §1.3. §16 `SubCardDocument` replaced by §1.10 (no chain keys, no pubkey fields). §6 `OpenCardOffer` by §2.5; §7 `OpenOfferClaimSubmission` by §2.12. §2 policy adds `open_offer_limits`, `subcard_max_validity_days`, `max_active_subcards`; retires `approved_presses`. Phase 0 "account id equals card id" replaced by `wallet_id` (§1.2) |
| `card_validation.md` Stage 2, `card_verifier.md` §7.2 steps 9, 13a, 16 | Replace with V1-V10 and V3b; remove directory check. **Stage 4 (revocation) matches PCF §7.1 and §10.2 exactly since 0.4 (R4-H3, R5-M6):** a revocation of an ancestor affects only cards issued on or after its effective date |
| `card_protocol_spec.md` ("Verification rule for revocations"), `card_verifier.md` ("the earliest `effective_date` across the whole chain governs"), `process_specs/card_updates.md` (no correction exception) | **Added by R5-M6.** Still apply an ancestor's date to everything below it; change to the table of PCF §7.1 (version 0 certificate time of the card below, date-setting party, the correction exception) |
| `message_routing.md`, `messaging_protocol.md` §9-§11 and envelope | §1.12 manifest and token, §1.11, A1-A4 |
| `key_rotation.md` §1 | Sub-card rotation and loss become deregistration orders and fresh keys; remove code 512 |
| `update_codes.md` | 510/511/512 retired for sub-cards; 8xx kept as deregistration reasons |
| `open_offer_creation.md`, both acceptance specs | Replace with §2.3-§2.7; link form; remove on-chain counter, `PressAuthorizations`, IPFS pin, `claim_code`; new-wallet device sub-card deferred |
| `card_offering_and_acceptance.md` | `ancestry_pubkeys` to `AncestorRef` bundle; `PressIssuanceRecord` to header envelopes plus `card_issued` notice with envelope |
| `card_protocol_spec.md` open-offer sections | Same; policy field list |
| `press_registry.md` | **Done (0.6):** §9 sub-card row and §9.1 rewritten (no public claim, no public counters); §6.3 non-reader note for `kind:"subcard"`; §7 head attestation for all kinds; §8.4 terminal rule; journal and restore gate for all entries; §11 tests 11-13 replaced. Still open: PR §12 item 6 (beta offer count and claim voting) |
| `private_card_format.md` | **Done (0.6):** §9 "not designed yet" replaced; §10.2 offer rotation (stops new claims only); recipient tags in headers; header-only fetch; proof-part rule (core only); `subcard_epoch`; §12 tests extended |
| Governance record spec | Done in `press_registry.md` §8.1: `app_list` and `login_sites` limited keys, `did_hosts`, `auditors`, `limits`. Forbidden key changes on the app branch; defaults for `max_active_subcards` and `open_offer_limits` |
| `press.md` §5.2, §5.4 | Rewritten (no gas, no CID, no chain) |
| `wallet.md`, `wallet_sdk.md`, `app_sdk.md`, `client_sdk.md` | Manifest and token; sub-card list in keyring backup; per-card bindings; offer verification and claim; `offerVerification.ts`; `wallet_id` |
| `matrix_join_attestation_and_revocation.md`, `matrix_synapse_module.md` | A6 |
| `card_login.md` | Presentation, `max_age` (A7) |
| `registry_contract.md` | Not carried forward |

## 3.3 Tests to add (continue the numbering of `private_card_format.md` §12)

Tests 19 to 84 are below. **New tests for revision 3 are numbered from 85 and live in `private_card_format.md` §12** (tests 85 to 129), so the numbering is in one place: H5 is test 105, H6 is 99 and 100, H9 is 127, M4 and M7 are 126, M6 is 128, L1 is 129, M10 is 123, M14 is 122. **Revision 4 tests (PCF 0.5) are 130 to 169 in the same place** (mailbox recipient list 155, offer key rotation and `confirm` 157, header fetch 160, fetch key in `ClaimRequest` 164, freshness stamp 167). **Revision 5 tests are 170 to 207** (issued-card index 177, notice storage 193, `(epoch, seq)` 202, staples deferred 205). **Revision 6 tests are 208 to 238** (recovery with the paper keys 208, the open-offer card with the `offer` form of the issuance block 229). **Revision 7 tests are 239 to 257** (the next card up corrects dates 239, an open offer refused under a revoked ancestor 256).

**Sub-cards**

19. After registration, a scan of all entries, certificates and logs shows no DID, card id, app id or link between a sub-card object and any card.
20. A sub-card statement verifies from `{statement, document, sealed primary key}` plus public registry data (and head attestation), with no contact with the app or the wallet.
21. A document whose `holder_signature` is made by a key not in the primary's DID log is rejected.
22. A document naming an app card not in the governance keyring fails (`APP_CARD_CHAIN_NOT_TRUSTED`); a document whose `app_signature` was made by another key fails.
23. A document whose hash differs from the entry's `doc` is rejected (`SUBCARD_DOC_MISMATCH`).
24. Routine rotation of the primary signing key leaves existing statements valid; new registrations need the new key.
25. A revoked primary makes every sub-card statement invalid with no per-sub-card entry change.
26. A primary whose content key changed, shown without the new key, gives "does not open"; no fallback to an older version.
27. Bumping `subcard_epoch` invalidates older documents and their past signatures and leaves registry entries unchanged; new documents at the new epoch verify; lowering the epoch, or an issuer changing it, is refused.
28. After recovery (new DID) old documents fail. A T2 attestation copied from an old document is refused under the new holder and nonce. No registration reuses a key.
29. After deregistration a verifier gets `SUBCARD_DEREGISTERED` with `deregistered_at`; a second entry is refused (`SUBCARD_TERMINAL`) and flagged `PRESS_RULE_VIOLATION`; a deregistration certificate is conclusive.
30. A content deletion order naming a sub-card object is refused (`DELETION_TARGET_INVALID`).
31. Restoring a stale press store: all entry kinds, card revocations, epochs and counters are current only after journal replay; writes are refused until then. A holder-presented deregistration certificate re-seeds a press only with the version 0 entry it extends.
32. Deregistration succeeds for the holder (current key), the sub-card key, and the app role only for `purpose: app` with the app card's current key; it fails for any other signer and for the app role on `purpose: device`; the holder is notified.
33. Two devices registering at the same moment both succeed and the primary card's version does not change.
34. A registration older than `max_registration_delay`, past its `expires_at`, with the wrong `net`, or without the wallet's `request_signature` is rejected.
35. A registration beyond `subcard_register_rate` or `max_active_subcards` (default 64) is refused; per-press counts in beta are reported.
36. The mailbox carries `subcard_registered` for a sub-card the wallet did not create; the wallet reports it as unknown.
37. A bare version 0 `active` certificate for a deregistered sub-card is refused as proof of current state; **stapled certificates are deferred and not accepted in alpha (Phase 3.7)**: the verifier makes a live head lookup, whose attestation `as_of` must be within `max_age`; `max_age = 0` uses live state.
38. A sender obtains the manifest with a valid token, checks signature, `(epoch, seq)`, V5 per device and V6/V7, and refuses a deregistered or stale device.
39. Capabilities and limitations: statements outside them are rejected; a sub-card outside `subcard_capabilities` is refused; a regex over 256 characters or not linear-time is refused.
40. A login-service-branch sub-card with a different holder is refused (`LOGIN_SERVICE_SCOPE`); a server card in its allowed shape registers.

**Open offers**

41. A scan of offer entries and card entries shows no issuer, no policy, no card id on any offer entry, no claim entry, no counter, and no card entry that names an offer.
42. A holder of only `o` fetches nothing; a wrong `k` fails the key commitment; a token for another press or another offer is refused.
43. A link holder verifies the offer from the package and bundle alone, with no other secret.
44. After rotation the old link fails fetch (`OFFER_LINK_STALE`) and the old epoch fails claim (`OFFER_EPOCH_STALE`); the new link works; counters carry over. A holder of the old link can still open later versions of cards whose keys have not changed (documented behaviour).
45. After a community content-key change and an issuer rotation, a claim succeeds; without rotation the claimer gets `KEY_STALE`.
46. 1,000 garbage claims leave `claims` unchanged and write no card.
47. Two claimants for the last place at once: exactly one card is created, the other gets `OFFER_FULL`.
48. An offer with `max_acceptances = N` allows exactly N cards under 25 concurrent claims at the Durable Object; record the time (replaces PR test 11, the `max_acceptances` test of `press_registry.md §11`).
49. An uncounted offer under 100 concurrent claims creates 100 cards and writes no offer entry; a counted offer likewise writes only card entries.
50. A claim after `expires_at` (certified time) is refused; a claim accepted before it whose card certificate falls after it is judged by the card's version 0 time (the press decides at claim time).
51. After revocation claims get `OFFER_REVOKED`; earlier cards verify; a card whose v0 time follows the revocation fails V-O5.
52. A policy that sets `allow_open_offers` false stops new claims; earlier cards still verify.
53. An offer exceeding `open_offer_limits` (or the governance defaults when the policy is silent) is refused at publish; per-issuer and per-offer rate limits fire with retry-after.
54. An offer core containing `claim_code_hash`, or a claim carrying a claim code, is rejected as unknown (claim code is out of v1).
55. After N counted claims the public offer entry is byte-identical to its published version, and the public log contains no per-claim entry for the offer.
56. The issuer recovers `k` via the header-only fetch after losing the link; readers verify the issuer envelope opens to `k` at publish; a party that is not an allowed recipient (holding any DID key, or only the card ids) cannot fetch the header (review-2 M13).
57. A 20-person simultaneous claim all finish within the rate limit; record elapsed time and DO CPU.
58. The issuer's card revoked (also revoked at the claim time): claims fail (`CARD_REVOKED`); earlier cards verify (certified before the effective date, PCF §7.1); a frozen issuer's existing cards verify and a card certified after the freeze began is `revocation_pending` (test 214).
59. The press holds no `k` and no `K` after a claim or publish (inspect the store); only the fetch-token check value, the private record and entries.
60. No jitter exists in the log writer. In a run of claims on a quiet offer record how often an observer pairing card entries by certified time with the offer's public life identifies the offer; expected high on a quiet registry; document.
61. Beta claim voting: not built; placeholder recording the two requirements (§2.14).

**Tests added for the review fixes**

62. (H2) Query the delivery endpoint for every public card id without a token: identical `401`, nothing returned, no oracle for existing ids.
63. (H3) After a key rotation and epoch bump a sender refuses the old manifest; a rogue device registered with the old key receives no message copy; the new manifest lists only wanted devices.
64. (M1) Rotated-out app, primary and issuer keys are refused for new registrations, new offers, rotations and app-role deregistrations; historic keys still verify old entries.
65. (H8) Delete the content part of an open-offer card: its proof part holds only the offer core, and no free text or fields remain.
66. (H8, Q8) A revoked offer's package is deletable; a non-revoked offer's latest package is not.
67. (H7) The issuer collects the `card_issued` envelope for a card claimed while it was offline, derives `K` and revokes that card.
68. (M11) Junk requests without a valid token do not consume the rate bucket or slow a valid claim.
69. (M14) Lose the reply to a claim and retry: same certificate, one card, one place used; the same for registration and deregistration.
70. (Q4/Q6, M7) Restore an old backup on a counted offer at 100 of 100: claims are refused (`OFFER_FROZEN`) until the journal replays the counter; no extra claim is accepted.
71. (M13) Change the issuer head between the Worker check and the transaction: the transaction re-validates and refuses.
72. (M16) The same new card submitted to two offers certifies one version 0.
73. (M4) Notices cannot be deleted early; a thief acknowledging items does not move another device's cursor; `offer_published` notices exist; filling the `security` queue does not drop `issuance` items.
74. (M5) A card re-encrypted with an older signed proof as the newest version is rejected on opening (inner version rule).
75. (Q1) An app-role deregistration notifies the holder; a `purpose: device` sub-card cannot be deregistered by its app.
76. (Q3, M6) A content-key change on the app branch is refused; verifiers reject an app card not in the app list; a list signed by any key other than the app-list key, or an expired list, is rejected; the app-list key cannot sign a governance record.
77. (M3) A backdated statement from a deregistered sub-card is rejected unless the relying party shows its own prior receipt record.
78. (L3) A link whose `p` is not in the governance press list is refused before any connection.
79. (L5) A DNS-admin primary is refused for sub-card registration.
80. (Q7) The account `wallet_id` has no registry entry; revoking card A ends only A's bindings; bindings appear on first use, not at card claim.
81. (L8) A clock that jumped ahead does not block a revocation or deregistration; an alarm is raised.
82. (H1) Register another holder's key with a copied document and attestation: refused (no valid `sub_signature` under the new holder and nonce, wrong attestation binding). A statement without the holder id or `sub_obj` is rejected (V3b).
83. (M9) A message routing header carries only `route_id`; `doc_hash` appears only in encrypted parts.
84. (M8) Re-seeding with a deregistration certificate lacking the version 0 entry is refused.

---

# Part 4. Open questions for the owner (2)

| # | Question | Options | Recommendation |
|---|---|---|---|
| P4-Q1 | *(Resolved, Phase 3 Q3: the separate limited app-list key signs each new list version on demand; no committee signature is needed. Original question follows.)* **How fast must a newly certified app become usable, and who signs the app keyring list?** The governance record now publishes the app branch's DIDs and content keys as a committee-signed list. Each new app certification needs a committee signature on a new list version | (a) committee threshold-signs each new list version on demand (minutes to hours); (b) batch daily; (c) a delegated signing key held by the app certifier with committee countersign weekly | (a) for alpha with a small committee; revisit before beta. It keeps the branch trust anchored in the committee with no registry exception |
| P4-Q2 | *(Resolved by David, 2026-12-30: there is no role-card type and no special rule. Cards are non-transferable, hold no personal details and verify one thing; a new person in a job gets a new card and the old one is revoked.)* | — | — |

All earlier questions are answered by the owner decisions in §0.1b. Remaining design decisions are Phase 4 notes in §2.14.

---

# Part 5. Things I could not resolve

1. **Where an app's card key lives.** `subcards.md` Step 1 has the app sign with its app card key, but a mobile app on many devices cannot hold one shared secret safely (likely a backend). Not fixed here.
2. **Matrix revocation watching.** The Synapse module reacts to public `CardHeadUpdated` events; with a hash-only registry that signal is gone for cards and sub-cards alike. Recommend periodic re-verification by `max_age`; needs its own decision.
3. **Beta voting and shared count.** §2.14. Needs the voting library and model check (PR §5.6).
4. **Cross-press counts.** `max_active_subcards`, `subcard_register_rate` and per-issuer offer counts are exact only in alpha.
5. **Trusted "now" for acceptor display.** The press-signed time in `status` is advisory and one press's clock until beta.
6. **Notice suppression.** A compromised press can suppress notices and the wallet service can withhold a manifest; no independent detector is designed.
7. **Press operator visibility.** The single alpha press sees claims and cards and could drop a claim and claim for itself. Inherent to `n=1`.
8. **ACDC edge cases.** IPEX and KERI TEL specifics beyond the matrix were not read.
9. **Existing code names.** `offerVerification.ts` and press routes are cited from review documents; code not re-read.
10. **Label and endpoint names** are placeholders to be unified in Phase 4 with the certificate schema.
