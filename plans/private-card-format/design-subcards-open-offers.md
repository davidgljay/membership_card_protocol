# Design: Sub-Cards and Open Offers in the Private Card Format

**Status:** Phase 2 design proposal (spec writing only; no code). For owner review.
**Date:** 2026-12-31
**Inputs:** `specs/private_card_format.md` (PCF), `specs/press_registry.md` (PR), Phase 0 and Phase 1 summaries, reviews 1, 2, 4 (findings 19, 24-27), `standards-matrix.md` (KERI/ACDC rows), `specs/subcards.md`, the open-offer and offering process specs, `protocol-objects.md` §6, §7, §15, §16, `messaging_protocol.md`, `message_routing.md`, the Matrix specs, and the ACDC spec (read only for ideas, §0.3).

## 0. Scope, binding decisions, conventions

### 0.1 Binding decisions applied (not reopened)

| # | Decision | Where it bites here |
|---|---|---|
| B1 | Sub-card documents travel with the signer. The registry holds a hash-only entry (active or deregistered). No `active_subcards` directory in the primary card | §1 |
| B2 | Open-offer links carry ancestor keys, so the link discloses the community policy and issuer card | §2.3, §2.4 |
| B3 | Card id is the hashed DID identifier everywhere | Registry keys (§1.3, §2.2) are separate namespaces; the *card* id is still `SHA3-256(SCID)` |
| B4 | Fetch token required | Offer blobs (§2.5) |
| B5 | The latest version of any card is never deletable | Offer and sub-card entries carry no deletable content; old offer blobs are deletable, the latest is not |
| B6 | Revoked cards never reactivate, but may point to a new active card | Recovery (§1.8): sub-cards are never carried to the successor |
| B7 | Key envelopes live in the blob header; presses never keep content keys | Offer blob header (§2.5); keys reach readers only inside requests |
| B8 | Alpha is one press, `n=1, f=0`, on a Durable Object | Atomic claim (§2.7) |
| B9 | Deregistration of a sub-card is permanent and cannot be erased by deletion | §1.7 |
| B10 | No gas, no chain, no block numbers | Spam control (§1.9, §2.10), time (§2.9) |

### 0.2 Conventions

- Hash: `H(label, p1, p2, ...) = SHA3-256(u32be(len(label)) || label || for each part: u32be(len(p)) || p)`, as in `spikes/private-card-format/crypto/src/util.ts`. Output is 32 bytes, written lowercase hex in JSON.
- Signatures: ML-DSA-44 (FIPS 204) over `RFC8785(object without signature fields)`. The FIPS 204 **context string** is the domain label, so a signature made for one purpose cannot be replayed for another. Contexts are listed per object.
- Labels start `mcp/<area>/v1/`. They are proposals; Phase 4 may rename them but must keep them distinct.
- "Certified time" is the certificate time of PR §10 (alpha: the press clock with a monotonic check). Entries carry **no time field**; the certificate does (review-4 finding 22).
- `scid` is the DID identifier (the webvh self-certifying id). `key_ref` is a did:webvh log `versionId`. Card id (B3) is `SHA3-256(scid)` hex as in PCF §4.1.
- Entry digest is `SHA3-256(RFC8785(entry))`, as PR §2. Entries are append-only; `prev` is the previous entry digest, `00..00` (32 zero bytes, hex) at version 0.
- Every new entry kind carries `kind` and `net` (network id). PCF §4.1's card entry becomes `kind:"card"` with the same fields plus `kind` and `net`. This resolves review-2 finding 1 for the two new kinds; Phase 4 must edit the card entry to match.
- Error codes are `UPPER_SNAKE` strings in a structured result `{ok:false, code, detail?}`. Existing codes are reused where they exist (`SUBCARD_SCOPE_EXCEEDED`, `APP_CARD_CHAIN_NOT_TRUSTED`, `LOGIN_SERVICE_SCOPE`, `CAPABILITY_NOT_GRANTED`, `SUBCARD_EXPIRED`, `ATTESTATION_LEVEL_INSUFFICIENT`, `CARD_UNREADABLE`, `KEY_STALE`, `CERT_STALE`). No UX text.

### 0.3 What ACDC offers that could simplify us (read, not adopted)

Read from `tswg-acdc-specification/spec/spec-body.md` (graduated disclosure, private ACDC, bulk-issued ACDC, edges, delegation, TEL). Ideas only:

| ACDC idea | Where it maps | Effect on this design |
|---|---|---|
| Compact then partial then full disclosure, with a salted commitment disclosed first | Offer: public entry fields, then sealed package opened by the link key | Confirms the split in §2.4. No new mechanism |
| Metadata ACDC: commit to a yet-undisclosed object with **no correlation point** | Fix for review-2 finding 27: claim entries carry a salted `claim` commitment instead of the new card id (§2.8) | Same idea, adopted in spirit |
| Bulk-issued private ACDCs: N copies with unique ids derived from one salt; one-time-use per recipient | An offer issuer who wants N single-use invitations could derive N link keys from one seed and have presses record spent ticket hashes | Possible later "ticket mode" for targeted distribution at scale. Not needed now; listed in §2.10 as an abuse option |
| Chain-link confidentiality: terms of use attached to a disclosure | Optional signed `terms` text in the offer document | Cheap (a text field). Not enforceable, so only a courtesy |
| Delegated identifiers and issuer-to-issuee edges (`DI2I`) | Sub-card as delegation from a primary | Our document + tombstone is a small version of "issued/revoked" state. Nothing to adopt |
| TEL "issued/revoked" state anchored in the issuer's log | Sub-card registry entry | Same shape: one-way state machine. Ours is public-state hash-only |

Nothing in ACDC removes a need here. The one simplification found is the "no correlation point" pattern, already used.

---

# Part 1. Sub-cards

## 1.1 What exists

A sub-card is a **signed document plus a one-way registry entry**. It has **no DID, no DID log, no content key, no encrypted blob and no press-hosted copy.**

| Piece | Where it lives | Who can read it |
|---|---|---|
| `SubCardDocument` v2 (§1.10) | With the signer: the app's storage, the wallet's encrypted backup, and attached to statements it signs. The wallet service may serve copies for message delivery (§1.12) | Whoever the signer shows it to. It is not encrypted. It names the primary DID and the app card |
| Registry entry, `kind:"subcard"` (§1.3) | Every press, public log | Anyone. Contains only hashes and a state flag |
| Registration certificate | Returned to the wallet; kept by wallet, app, and stapled to presentations | Anyone who gets it |
| Notice mailbox item (§1.11) | At the press, sealed to the primary card's receiving key | Primary holder |

Why no DID or content key: the sub-card key is device-bound with no rotation (`subcards.md` §Backup, `key_rotation.md` §1), so a DID log adds 19 KB of key history for a key that never changes. The document is not secret from anyone who sees a statement it signed, because that party must learn the primary DID anyway. This follows review-4 finding 24's "embedded document plus hash-only entry" option.

**Consequence the owner should know:** the primary card's content key is not a property of the sub-card. A verifier of a sub-card statement still needs the primary card opened (to check revocation and chain). The signer therefore presents `{statement, SubCardDocument, sealed primary content key}`, exactly like showing a card (PCF §2.2). The disclosure equals today's (the document carries the primary public key today).

## 1.2 Identifiers

| Name | Definition | Used for |
|---|---|---|
| `sub_obj` | `H("mcp/subcard/v1/reg-key", utf8(holder.scid), sub.pubkey)` | Registry object id. Not guessable from the registry; computable by anyone holding the document |
| `route_id` | `H("mcp/subcard/v1/route", sub.pubkey)` | Message routing and UUID pools (replaces `keccak256(subcard_pubkey)` in `message_routing.md`). A different label from `sub_obj`, so a relay cannot join routing records to registry entries |
| `doc_hash` | `H("mcp/subcard/v1/doc", RFC8785(complete document))` | The `doc` field of the entry. Binds entry to exactly one document |
| `dereg_hash` | `H("mcp/subcard/v1/dereg", RFC8785(DeregistrationOrder))` | The `dereg` field of the final entry |

Putting `holder.scid` in `sub_obj` has a purpose: a device-bound key can be registered again under a **new** primary DID after recovery (§1.8) without becoming the same registry object, and two primaries can never collide on one sub-card key.

## 1.3 Registry entry

```json
{
  "kind":    "subcard",
  "net":     "<network_id>",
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
| `kind` | text | `"subcard"` |
| `net` | text | Must equal the governance record's `network_id` |
| `obj` | hex32 | `sub_obj` |
| `version` | u32 | `0` registered, `1` deregistered. **No version above 1 exists** |
| `state` | `"active"` or `"deregistered"` | Plaintext so that non-reader presses can enforce permanence (§1.7). `active` at version 0, `deregistered` at version 1 |
| `doc` | hex32 | Identical in both versions |
| `dereg` | hex32 or null | Null at version 0; `dereg_hash` at version 1 |
| `prev` | hex32 | Digest of version 0 entry at version 1 |

Registered and deregistered times are the **certificate times** of the two entries.

**Why `state` is plaintext.** Non-reader presses never see the document, so without a plaintext state they could not apply the permanent rule "a deregistration cannot be undone". A scanner learns only that an unlinkable object exists and whether it is active (decided in B1: "active/deregistered").

## 1.4 Creation flow

Actors: **App** (requesting, holds an app card), **Wallet** on the holder's primary device (holds the primary card key through the keyring), **Press** (alpha: one press is submitting press and both readers; beta: submitting press plus second reader per PR §6.2).

| Step | Actor | Action |
|---|---|---|
| 1 | Wallet | Starts the request by sending the app a `holder` block: `{scid, key_ref, epoch}` for the primary card the user chose (or the only one), plus a random `nonce`. The user, not the app, picks which card (answers SM-SHARE-ALL by construction) |
| 2 | App | Generates the sub-card ML-DSA-44 key (and ML-KEM-768 key if it receives messages) device-bound (`subcards.md` §Non-Exportability). Obtains attestation scoped to `H(sub.pubkey)` (T2) or none (T1/S1) |
| 3 | App | Builds the document without signatures: `holder`, `app` (own card, `key_ref`, and `chain`, the ancestor list of §1.10), `sub`, `capabilities`, `limitations`, `issued_at`, `valid_until`, `attestation_*`, `nonce`. Signs it with its app card key (context `mcp/subcard/v1/app`) to produce `app_signature`. Sends it to the wallet |
| 4 | Wallet | Checks (all fail closed): `app_signature`; `app.chain` entries each hash to their registry entry's `blob` and open with the listed key; chain reaches `appCertificationRoot`; app card latest version not revoked; annotation board; attestation per `subcards.md` Step 2.6; login-service scope rule; `capabilities` within the primary policy's `subcard_capabilities`; `valid_until` within `subcard_max_validity_days` if the policy sets it; `holder.key_ref` is the primary's current key; nonce matches |
| 5 | Wallet and user | Consent screen (identity from the app card, capabilities, limitations, annotations, `valid_until`). **Skipped only for the wallet's own device sub-card**, as today. The user may shorten `valid_until` or reduce capabilities. Any change means the wallet cannot countersign the app's document as is: it sends the reduced request back and the app re-signs (step 3). The wallet never edits a document the app has signed |
| 6 | Wallet | Countersigns with the primary card key (context `mcp/subcard/v1/holder`) over the document including `app_signature` to produce `holder_signature`. This is the **primary-signed binding** the verifier checks later |
| 7 | Wallet | Builds `SubCardRegisterRequest` (§1.5): the complete document, the primary card's `scid` and latest version, the primary's content key sealed to the reader presses, and a `request_signature` by the primary key (context `mcp/subcard/v1/register`). Sends to a random press (`POST /v1/subcard/register`) |
| 8 | Press (readers) | Run checks R1-R14 (§1.6). Alpha: one transaction. Beta: both readers sign `reader_approval` with `kind:"subcard"`, then the PR §5.3 vote. Non-readers check the structural rules only (§1.6, N1-N5) |
| 9 | Press | Appends entry version 0, certificate, log record. Puts a `subcard_registered` notice in the primary's mailbox (§1.11). Discards the content key and document (it keeps `doc_hash` only, in the entry). Returns `{entry, cert}` |
| 10 | Wallet | Verifies `cert`; recomputes `doc_hash` and `sub_obj` and compares with the entry. Stores document and certificate in its encrypted sub-card list (included in the keyring backup, so a second device can list and deregister) |
| 11 | Wallet to App | Returns the completed document and certificate. The app stores both (device-bound with its key) |
| 12 | Wallet | Posts `subcard_added` to its wallet service delivery list (§1.12) so senders can encrypt to the new device |

There is **no update to the primary card** at any step. Several devices or apps can register at once without ties.

**Mid-flow failure.** If step 7 is never sent or fails, nothing exists. The countersigned document is useless without a registration (§1.6 R4 rejects registration later than `max_registration_delay` after `issued_at`, default 1 hour, a governance rule) and a verifier requires an entry (§1.9 V5). A document registered by someone other than the wallet needs the wallet's `request_signature`, so it cannot be activated by a third party who captured it.

**Server cards (S1)** follow the same flow with `holder.scid == app.scid`, consent skipped, both signatures by the login service card key, as in `subcards.md` §Server Cards.

## 1.5 Wire objects

`SubCardRegisterRequest` (to a press, HTTPS, OHTTP allowed):

```json
{
  "document":      { "<complete SubCardDocument v2>" },
  "primary":       { "scid": "<text>", "version": 7 },
  "readers":       [ { "press": "<press_id>", "sealed_key": "<base64url hybrid-HPKE of the primary content key>" } ],
  "sent_at":       "<ISO 8601, informational>",
  "request_signature": "<base64url ML-DSA-44, ctx mcp/subcard/v1/register, over request without this field>"
}
```

`DeregistrationOrder` (the signed statement a press verifies and the wallet keeps):

```json
{
  "obj":        "<sub_obj>",
  "doc":        "<doc_hash>",
  "role":       "holder | app | subcard",
  "key_ref":    "<versionId of the DID key that signs, for holder and app; absent for subcard>",
  "reason":     800,
  "ordered_at": "<ISO 8601, informational>",
  "signature":  "<ML-DSA-44, ctx mcp/subcard/v1/dereg>"
}
```

`reason` uses the 8xx codes of `update_codes.md` (800, 801, 810, 811). It is not stored in the entry; only `dereg_hash` is. A deregistration request is `{order, document}`: the document lets the readers check which key the role refers to.

## 1.6 What the presses check

**Reader checks at registration (alpha: the one press; beta: both readers, each independently).**

| # | Check | Error |
|---|---|---|
| R1 | `net` and governance version current; document `v == 2`; all required fields present and typed | `SUBCARD_DOC_MALFORMED` |
| R2 | `app_signature` verifies under the app card key at `app.key_ref` (app DID log fetched from any press) | `SUBCARD_APP_SIGNATURE_INVALID` |
| R3 | `holder_signature` verifies under the primary card key at `holder.key_ref`; `key_ref` is a version of the primary's DID log; `request_signature` verifies under the primary's **current** key | `SUBCARD_HOLDER_SIGNATURE_INVALID` |
| R4 | `sub_obj` is unused (no head for it); `|certified_time - issued_at| <= max_registration_delay`; `valid_until`, if present, is after certified time | `SUBCARD_ALREADY_REGISTERED`, `SUBCARD_STALE_REQUEST`, `SUBCARD_EXPIRED` |
| R5 | The primary's latest entry opens with the sealed key (PCF §2.3 steps 3-6): hash, DID log binding, inner DID equals `holder.scid`, not revoked | `CARD_UNREADABLE`, `CARD_REVOKED`, `SUBCARD_HOLDER_MISMATCH` |
| R6 | Primary chain reaches a recognized root from the ancestor list inside the primary | `CHAIN_NOT_TRUSTED` |
| R7 | `holder.epoch == primary.subcard_epoch` (§1.8) | `SUBCARD_EPOCH_STALE` |
| R8 | `capabilities` within the primary's policy `subcard_capabilities` (absent field limits nothing, D25) | `SUBCARD_SCOPE_EXCEEDED` (was `P-32`) |
| R9 | `app.chain` entries hash to certified entries, open with the listed keys, and reach `appCertificationRoot`; app card not revoked | `APP_CARD_CHAIN_NOT_TRUSTED` |
| R10 | Login-service scope rule: if the app chain passes through `loginServiceCertificationRoot`, `app.scid == holder.scid` | `LOGIN_SERVICE_SCOPE` |
| R11 | Attestation: T2 proof verifies against the platform and binds `H(sub.pubkey)`; T1 only if the policy accepts it; S1 only in the server-card shape | `ATTESTATION_LEVEL_INSUFFICIENT` |
| R12 | Rate limits: registrations by this primary in the last 24 h of certified time below `subcard_register_rate` (default 30); active count below policy `max_active_subcards` if set (counted by the reader's own store, exact in alpha, approximate in beta) | `SUBCARD_RATE_LIMITED`, `SUBCARD_LIMIT_REACHED` |
| R13 | `limitations` entries parse in the existing predicate grammar | `SUBCARD_DOC_MALFORMED` |
| R14 | Fail closed: unknown policy predicate types or unknown fields in the policy that govern sub-cards are rejected (PR §6.1) | `POLICY_UNEVALUABLE` |

After checks the reader discards the content key, the decrypted card and the document.

**Non-reader checks (beta; alpha has none).**

| # | Check |
|---|---|
| N1 | Entry shape for `kind:"subcard"`; `net` and governance version current |
| N2 | Both reader approvals are over the same entry digest and both readers are on the list (PR §6.3 items 1-3) |
| N3 | Version chain: no head and `version == 0`, `state == "active"`, `prev` zero; or head `state == "active"` and `version == 1`, `state == "deregistered"`, `doc` unchanged, `dereg` non-null |
| N4 | **Permanence:** if the head's `state` is `deregistered`, every further entry for this `obj` is refused (`SUBCARD_TERMINAL`) |
| N5 | Voting rules (PR §5.5) |

Non-readers do **not** check any signature (they cannot know the primary without reading the document). Readers' approvals attest that R1-R14 passed. This differs from PR §6.3 item 5 and is an intended change: a sub-card entry names no DID, so there is nothing for a non-reader to verify a signature against.

**Deregistration checks (readers).**

| # | Check | Error |
|---|---|---|
| D1 | Head exists and `state == "active"`; `H(document) == head.doc`; `order.doc == head.doc` | `SUBCARD_NOT_REGISTERED`, `SUBCARD_DOC_MISMATCH`, `SUBCARD_TERMINAL` |
| D2 | `role == holder`: signature verifies under the primary's key at `order.key_ref`, and `key_ref` is in the primary DID log (the primary card need not open and need not be live: a revoked primary can still deregister) | `SUBCARD_DEREG_SIGNATURE_INVALID` |
| D3 | `role == app`: same, under the app card's key | same |
| D4 | `role == subcard`: signature verifies under `document.sub.pubkey` | same |
| D5 | `reason` is an 8xx code | `SUBCARD_DEREG_REASON_INVALID` |

Whether all three roles are allowed is owner question Q1. The two existing specs disagree: `subcards.md` §Authorization for Deregistration says holder only; `subcard_creation_policy.md` and `registry_contract.md` §4.4 say any of three. The design below supports all three and recommends keeping them.

## 1.7 Deregistration flow and permanence

1. **Triggers.** User removes an app or device in the wallet (holder role, 801). App uninstalls or migrates (subcard or app role, 811). Device lost (holder role, 811). Key suspected compromised (holder role, 810). Blocking annotation on the app card (wallet auto, holder role). Recovery or epoch bump (§1.8).
2. The requester builds `DeregistrationOrder`, signs, sends `{order, document}` to a random press (`POST /v1/subcard/deregister`). No content key is needed, because deregistration does not open the primary card.
3. Readers run D1-D5. Entry version 1 (`state: deregistered`) is certified. The certificate time is `deregistered_at`.
4. The press posts a `subcard_deregistered` notice to the primary's mailbox. The wallet removes the document from its delivery list; senders also check state (§1.12).
5. The wallet keeps the order and the certificate. The app deletes its key and stored document.

**How it stays permanent (B9).**

- The only content of a sub-card object is its entry. Entries are never deleted (PR §8.4). Content deletion orders (PCF §6) name **blobs of card versions** only; a sub-card has no blob, so there is nothing a deletion order can address. A press given an order that names a `kind:"subcard"` object returns `DELETION_TARGET_INVALID`.
- Every press refuses any entry after `state:"deregistered"` (N4), so a deregistered sub-card cannot be re-registered or toggled. The object id is derived from the sub-card key and primary, so a new registration needs a new key.
- PR §8.4 gains a line for verifiers: "an entry with `state: deregistered` is final; a later entry for the same `obj` is a protocol violation and the verifier must report `PRESS_RULE_VIOLATION`."
- **Rollback by restoring an old press store** is the remaining threat (Phase 0 summary: restoring from holders can roll back a revocation). Alpha rule: terminal entries (sub-card deregistrations and offer revocations) are shipped to the off-site journal **synchronously** with the transaction, the same as deletion orders (Phase 1.3 finding). Beta rule: any press may be re-seeded by a holder presenting the deregistration certificate, which anyone can check against the governance record.
- A verifier given a stapled deregistration certificate (or a heartbeat showing a later version) must refuse the sub-card even if a press says `active`; stale `active` answers fail on the staple's version being higher (`CERT_STALE` for the stale answer).

## 1.8 Interaction with primary card key change, revocation and recovery

| Event | Effect on sub-cards | Mechanism |
|---|---|---|
| **Routine signing-key rotation** of the primary (webvh pre-rotation) | None. Documents stay valid | `holder_signature` names `key_ref`; the key at that version stays in the append-only DID log. Verifiers check the signature under the key at `key_ref`. The `DID` host or move does not matter (SCID unchanged) |
| **Content key change** of the primary | None to the document. Verifiers without the new key see "does not open" and must not rely (PCF §7.1) | The signer's presentation always carries the current sealed key |
| **Primary revoked** | All its sub-cards stop being valid at once, with no per-sub-card work | Verifier step V6 opens the primary and finds it revoked. The registry entries stay `active`; the wallet may deregister them as hygiene. Revocation reasons and dates stay inside the encrypted card |
| **Suspected key compromise** (old key may have registered rogue sub-cards) | All sub-cards registered with an older epoch stop being valid | **`subcard_epoch`** (new field, u32, default 0) in the primary card's proof part. Documents carry `holder.epoch`. Verifiers and readers require `holder.epoch == subcard_epoch`. The holder bumps the epoch in a normal card update after rotating keys, then re-registers wanted sub-cards. One update replaces enumerating a directory (Q3) |
| **Recovery** (issuer-initiated, a new DID, Phase 0 Q7) | Sub-cards of the old DID are **not** carried over | The old card is revoked and may point to the new card (B6). V6 fails for old documents. The new primary starts at epoch 0 with no sub-cards. The wallet first creates its own device sub-cards, then apps are prompted to request again, as `subcards.md` §Deregistration After Key Recovery already says. A device key may be **reused** under the new DID: `sub_obj` includes `holder.scid`, so this is a new object and the T2 attestation (bound to the key hash) remains valid |
| **Old sub-cards after recovery** | Cannot be deregistered by the new primary (different DID) | Apps and sub-card keys can deregister themselves (roles `app`, `subcard`). Since the old primary is revoked they are dead anyway; a leftover `active` entry is harmless and wasteful only |
| **Primary lost, never recovered** | Sub-cards stay valid | Same as today. Verifiers cannot tell that the key was lost |

**Wallet account root key vs. a registered card.** In `open_offer_acceptance_new_wallet.md` step 8 the device sub-card is registered *before* any card exists. Here a holder must be a **registered card** (R5). Resolution proposed: defer device sub-card creation to immediately after the first card is registered (§2.12). Q12 asks the owner to confirm.

## 1.9 How a verifier checks a sub-card statement

Input: statement `S` signed by a sub-card key; presentation `P = { document, entry_cert?, sealed_keys }` where `sealed_keys` holds the primary's content key sealed to the verifier (and, for current-vs-issuance, any ancestor keys per PCF §10.2).

| # | Check | Error |
|---|---|---|
| V1 | `S.type` is in `document.capabilities`; every `limitations` entry whose `applies_to` matches passes | `CAPABILITY_NOT_GRANTED`, `LIMITATION_VIOLATED` |
| V2 | `valid_until` not passed; statement time within the caller's freshness window | `SUBCARD_EXPIRED`, `STATEMENT_STALE` |
| V3 | `S.signature` verifies under `document.sub.pubkey` | `SIGNATURE_INVALID` |
| V4 | `app_signature` verifies under the app key at `app.key_ref`; `holder_signature` verifies under the primary key at `holder.key_ref`; `key_ref` exists in the primary DID log (fetched from any press or sent by the signer, checked against the registry's `did_log`) | `SUBCARD_APP_SIGNATURE_INVALID`, `SUBCARD_HOLDER_SIGNATURE_INVALID`, `KEY_REF_UNKNOWN` |
| V5 | **Membership test.** Compute `sub_obj`; get the latest entry from enough presses (PR §7: four of six in beta) or accept a stapled certificate within the caller's `max_age`; check the certificate; `kind == subcard`; `H(document) == entry.doc`; `state == active`. If deregistered, return `deregistered_at` from the certificate and the caller decides whether the statement predates it | `SUBCARD_NOT_REGISTERED`, `SUBCARD_DOC_MISMATCH`, `SUBCARD_DEREGISTERED`, `CERT_STALE` |
| V6 | Open the primary with the sealed key (PCF §2.3 steps 2-6): hash and DID log match the registry entry for `H(holder.scid)`; inner DID equals `holder.scid`; not revoked. **If it does not open, stop** | `CARD_UNREADABLE`, `CARD_REVOKED`, `SUBCARD_HOLDER_MISMATCH` |
| V7 | `holder.epoch == primary.subcard_epoch` | `SUBCARD_EPOCH_STALE` |
| V8 | Primary chain reaches a recognized root via its ancestor list; policy compliance as for any card | `CHAIN_NOT_TRUSTED` |
| V9 | `capabilities` within the primary's policy `subcard_capabilities` | `SUBCARD_SCOPE_EXCEEDED` |
| V10 | App chain: entries hash and open with `app.chain` keys; reaches `appCertificationRoot`; app card latest version opens and is not revoked; login-service scope rule; attestation level accepted by the primary's policy | `APP_CARD_CHAIN_NOT_TRUSTED`, `LOGIN_SERVICE_SCOPE`, `ATTESTATION_LEVEL_INSUFFICIENT` |

The previous second check ("is the sub-card in the primary's `active_subcards`?") is gone. It is replaced by V5 (the sub-card's own entry) plus V4 (the primary's signature), which together say the same thing without any change to the primary card (B1, review-4 finding 25).

**Result.** The verifier returns `{valid, holder: scid, sub_obj, deregistered_at?, as_of, primary_version, checks[]}`. It never silently falls back to an older primary version.

**Stapling (Phase 0 Q12).** The holder may attach the latest entry certificate to `P`. The verifier accepts it if younger than its own `max_age` (suggested: login 5 minutes, message signatures 24 hours). Staples remove most press queries but can hide a fresh deregistration for up to `max_age`, so sensitive actions pass `max_age = 0`.

**Cost.** A document is about 9 KB raw (two ML-DSA signatures 4.8 KB, public keys 1.3 KB, `kem_pubkey` 1.2 KB, app chain about 0.6 KB). Senders should send the full presentation on first contact and `{doc_hash, route_id}` afterwards. A recipient who lacks the document answers `SUBCARD_DOC_REQUIRED`.

## 1.10 Object format: `SubCardDocument` v2

Canonical form: RFC 8785. Hash input and signature scopes are given per field.

```json
{
  "v": 2,
  "holder": { "scid": "<text>", "key_ref": "<versionId>", "epoch": 0 },
  "app":    { "scid": "<text>", "key_ref": "<versionId>",
              "chain": [ { "scid": "<text>", "version": 4, "blob": "<hex32>", "key": "<base64url 32 bytes>" } ] },
  "sub":    { "pubkey": "<base64url ML-DSA-44, 1312 bytes>", "kem_pubkey": "<base64url ML-KEM-768, 1184 bytes, optional>" },
  "capabilities": ["<message type>", "..."],
  "limitations":  [ { "applies_to": ["..."], "field_requirements": [ { "field": "<path>", "regex": "<pattern>" } ] } ],
  "dns_path_scope": "<regex, optional>",
  "issued_at":   "<ISO 8601, informational>",
  "valid_until": "<ISO 8601, optional>",
  "attestation_level": "T2 | T1 | S1",
  "attestation_proof": "<base64url, T2 only>",
  "nonce": "<base64url 16 bytes>",
  "app_signature":    "<base64url ML-DSA-44, ctx mcp/subcard/v1/app>",
  "holder_signature": "<base64url ML-DSA-44, ctx mcp/subcard/v1/holder>"
}
```

| Field | Type | Req | Notes |
|---|---|---|---|
| `v` | u8 | Y | `2`. A reader refuses other values |
| `holder.scid` | text | Y | Primary card DID identifier. Replaces `holder_primary_card` and `holder_primary_card_pubkey` (no binding check by `keccak256`: the key comes from the DID log, whose first entry the SCID commits to) |
| `holder.key_ref` | text | Y | `versionId` of the DID log entry whose key made `holder_signature` |
| `holder.epoch` | u32 | Y | Must equal the primary's `subcard_epoch` at registration and at every verification |
| `app.scid`, `app.key_ref` | text | Y | App card DID identifier and key version for `app_signature`. Replaces `app_card`, `app_card_pubkey` |
| `app.chain` | array | Y | Ancestor list from the app card to the root (PCF §10.1: `scid`, `version`, `blob`, `key`). Raw keys appear because the app branch is **designated public-read** (§1.13). Covered by both signatures, so a swapped key fails |
| `sub.pubkey` | b64u | Y | Unchanged |
| `sub.kem_pubkey` | b64u | N | Unchanged semantics (`messaging_protocol.md` §24); required to receive messages |
| `capabilities`, `limitations`, `dns_path_scope` | as today | | Unchanged |
| `issued_at` | ISO | Y | Informational. The authoritative registration time is the certificate time. Used only for R4's staleness window |
| `valid_until` | ISO | N | Compared with certified or verification time, never with a block |
| `attestation_*` | | | Unchanged |
| `nonce` | b64u | Y | From the wallet's request in step 1. Stops an app signature being reused against a different request |
| `app_signature` | b64u | Y | Over the document without both signatures |
| `holder_signature` | b64u | Y | Over the document without `holder_signature` (includes `app_signature`) |

`doc_hash` uses the complete document including both signatures.

## 1.11 Notice mailbox (replaces the sibling messages from code 510/511/512)

The `subcards.md` Step 5c alert (a press tells every existing sub-card that a sibling was added) loses its basis: the press cannot enumerate sub-cards without a directory. It is replaced by a **mailbox keyed by the primary card id**:

- On registration and deregistration (and on offer claims for the issuer, §2.7), the reader press appends a notice sealed to the primary's receiving key (from its DID document): `{type, sub_obj, doc_hash, cert_digest, kind-specific summary}`. Sealing uses the same hybrid HPKE as content keys.
- Wallets fetch the mailbox on start-up and on a schedule (`GET /v1/mailbox/{card_id}`, authenticated by a signature with the primary key over a fresh challenge) and acknowledge with `DELETE`. The press deletes acknowledged items and drops items older than 30 days. At most 256 pending items per card.
- A notice about a sub-card the wallet did not create is the **compromise signal**. It is weaker than today's: a compromised press can suppress it, and the press must know the primary DID (the readers already do, from reading the document).
- The same mailbox carries the community key-change copies of PCF §10.2, so it is one mechanism, not two.
- `messaging_protocol.md` §9-§11 messages stay available as **wallet-originated** messages (the registering wallet sends `subcard_sibling_added` to the primary). They are advisory; an attacker with the primary key will not send them. Code 512 and `subcard_sibling_rotated` have no in-place rotation to describe (`key_rotation.md` §1: "No in-place rotation") and are dropped.

## 1.12 Message delivery without a directory

`message_routing.md` §Sender-Side Fan-out reads `active_subcards` (and each sub-card's KEM key) from the recipient's card head. That field is gone. Proposed replacement (option A of Q2):

1. The recipient's wallet service already holds one routing record per sub-card (`/cards/{card_hash}/subcards/{route_id}/uuids`). It also stores the signed `SubCardDocument` and certificate for each.
2. A sender calls `GET /v1/delivery/{card_id}` at the wallet service and gets the list of `{document, entry_cert}`. For each it checks V4 and V5 (signatures and registry state), reads `sub.kem_pubkey`, encrypts one copy per active sub-card, and addresses each by `route_id`.
3. The service can **withhold** a document (a device misses messages) but cannot forge one (the holder signature) or revive a deregistered one (the registry state). Withholding is detected by the notice mailbox.
4. Cost: the sender needs the recipient's DID log (public) and registry state (public). It does **not** need the recipient's content key to deliver.

Alternatives: (B) one receiving key on the primary's DID document shared by all devices (drops per-device encryption, which was a goal of ADR-007); (C) a delivery list in the DID log (churn and 19 KB per change).

## 1.13 Limits and capabilities

| Control | Where enforced | Notes |
|---|---|---|
| `capabilities` whitelist | Verifier V1 | Unchanged |
| `limitations` | Verifier V1 | Unchanged. Still stateless; no count limits |
| Policy `subcard_capabilities` | Wallet, readers R8, verifiers V9 | Unchanged (D25) |
| Policy `subcard_max_validity_days` (new, optional) | Wallet, readers R4 | Rejects documents with no `valid_until` or a longer one. Absent means no limit |
| Policy `max_active_subcards` (new, optional) | Wallet; readers best effort (R12) | **Not a verifier invariant**: no party can enumerate sub-cards. Exact in alpha (one press counts), approximate in beta (each reader counts what it saw) |
| Registration rate per primary | Readers R12 | Replaces gas as spam control. Spam needs a valid `holder_signature` and `request_signature` by an **issued card's key**, so the cost of spam is bounded by card issuance, which the policy already gates. A malicious app cannot register anything without the user's wallet signing |
| App branch public-read | Governance | Cards under `appCertificationRoot` (wallet, app and login-service branches) are readable by anyone shown a sub-card, since the document carries their keys. App cards carry only identity and certification, so this changes nothing practical. It must be written into the certifier policy (Q5) |
| Attestation tiers | Unchanged | T1, T2, S1 rules as in `subcards.md` |

## 1.14 Privacy: what each party sees

| Party | Sees about sub-cards |
|---|---|
| Registry scanner | Unlinkable objects `sub_obj`; when each was registered and deregistered (log time); the count of active vs deregistered. No DID, no primary, no app. Cannot compute `sub_obj` without the document |
| Press that did not read | The entry and the readers' approval. No document, no DID. Learns the same as the scanner |
| Reader press (alpha: the only press) | The document, hence primary DID, app DID, capabilities, attestation; and the primary card (transiently). Sees every verification query by `sub_obj` (alpha full surveillance, as PR §1.3 already states). Mitigated by stapling |
| Verifier | The document and the primary card. Same as today (today it reads `holder_primary_card_pubkey`). Also learns `deregistered_at` |
| App | The primary DID (it must, to sign the document; the user chooses which card) |
| Wallet service and relays | `route_id` and the document if it serves deliveries; not the primary content. A relay cannot join `route_id` to `sub_obj` |
| Other devices of the holder | Everything, via the encrypted sub-card list |
| Someone with only the primary DID | Nothing about sub-cards (no directory) |

Improvement over today: nothing in the primary card lists a holder's devices, so the primary's blob (read by up to every press over time) no longer carries a device list.

## 1.15 Where sub-cards are used in messaging and Matrix, and which assumptions break

| # | Source | Assumption | Status |
|---|---|---|---|
| A1 | `message_routing.md` §Sender-Side Fan-out | Sender reads `active_subcards` from the recipient's head, encrypts to each sub-card KEM key "derived via HKDF from its public key" | Broken. Replaced by §1.12. Also contradicts `kem_pubkey` in §16; use `kem_pubkey` |
| A2 | `message_routing.md` envelope `subcard_hash = keccak256(pubkey)` | Hash of public key | Replace with `route_id` |
| A3 | `messaging_protocol.md` §9-§11 | Press sends sibling messages on 510/511/512 | Broken (§1.11) |
| A4 | `messaging_protocol.md` envelope `signatures`, `senders` | `signatures` carry the sub-card pubkey; recipient resolves the primary through the chain | Each signature entry gains `subcard: { doc_hash, document? }`. The document is outside the message id, like `holder_details`. First message to a recipient carries the document; later ones carry `doc_hash` |
| A5 | `card_signing.md` | Device sub-card signs; `senders` lists the primary | Unchanged, plus A4 |
| A6 | `matrix_join_attestation_and_revocation.md` | Module derives `card_hash = keccak256(signatures[0].public_key)`; revocation seen from public `CardHeadUpdated` events | Broken by the format itself (B3, hash-only registry), not only by sub-cards. If a device sub-card signs the attestation, the module must run V1-V10 and therefore needs a sealed primary content key in the attestation and a periodic re-check by `max_age`. The event watcher has no replacement for sub-cards or cards |
| A7 | `card_login.md`, `messaging_protocol.md` §14 | `auth_response` signed by a device sub-card; the login service verifies | Presentation per §1.9. Server cards (S1) unchanged in shape |
| A8 | `messaging_protocol.md` §24 notary | `notary_output` encrypted to `kem_pubkey` of a **verified** document | Verification now includes V5 (registry state), so the enclave needs registry reads |
| A9 | Matrix posts | After join, posts rely on the module's membership registry, not on sub-cards | No sub-card dependency; unchanged |

---

# Part 2. Open offers

## 2.1 Summary of the design

An open offer is **one signed document** plus **one registry object** whose public fields are only what presses must enforce (capacity, expiry, state). The document, the issuer card, the policy and the ancestor keys live in an **encrypted offer package** that the press hosts under a fetch token. The key to the package, `k`, is the secret in the claim link's URL fragment. A claim is **one atomic request** that creates the new card and updates the offer together (alpha), and the public entries contain **no identifier that links an offer to a card**.

## 2.2 Identifiers

| Name | Definition |
|---|---|
| `offer_id` | `H("mcp/offer/v1/id", RFC8785(OpenOffer including issuer_signature))`, 32 bytes. Same meaning as today |
| `offer_obj` | `H("mcp/offer/v1/reg-key", offer_id)`. The registry object id and the `o` value in the link |
| `k` | 32 random bytes, the offer key. Never stored by a press |
| `fetch_token` | `H("mcp/offer/v1/fetch", k)`. A press stores `H("mcp/offer/v1/fetch-check", fetch_token)` only (B4) |
| `offer_enc_key` | `HKDF-SHA3-256(k, salt = nonce, info = "mcp/offer/v1/enc")` (same AEAD construction and key commitment as card blobs, `spikes/.../aead.ts`) |

## 2.3 The link

```
https://<router>/offer#o=<offer_obj hex>&k=<k base64url>&p=<press origin>&w=<wallet service origin>&h=<wallet_hint card scid>
```

| Part | Where | What it discloses |
|---|---|---|
| Path `/offer` and host | Sent to the router | Nothing but "an offer link was opened" |
| `o` | Fragment | An opaque object id. A press can only match it to an entry |
| `k` | Fragment | **The capability.** Opens the offer package, which holds the offer document, the issuer card and the community policy keys (B2). Whoever holds the link holds this |
| `p`, `w`, `h` | Fragment | As today |

All parameters are in the fragment, so the router host and intermediate proxies never receive them. The inline `mcard://claim?o=<whole offer>` form from `open_offer_creation.md` step 8 is **retired**: the package with its bundle is roughly 3-6 KB, over a QR code's comfortable limit and it would put the bundle in every referrer log. The QR form carries the same short fragment as the hosted link.

**What a link holder can do and see**

| Holder | Can |
|---|---|
| Anyone with the full link | Read the offer terms, the issuer card, the policy and everything above it (B2); claim a card (subject to limits) |
| Anyone with only `o` | Fetch the entry and certificate (public). Cannot fetch or read the package |
| A press | See `o` in lookups. Read the package only for the moment of a claim or publication, from a sealed copy of `k` inside the request, and discard it |
| Someone who saw the link in a log | Same as a link holder. Issuers cut this off by **rotation** (§2.6) |

## 2.4 Public part and private part

| | Public (registry entry, §2.5) | Private (offer package, §2.5) |
|---|---|---|
| Existence | `offer_obj` exists | |
| Capacity | `max`, `claims` | `proposed_fields`, terms |
| Expiry | `expires` | `display_message`, `redirect_url` |
| State | `state`, `epoch`, `version` | Issuer DID, policy DID and version |
| Package binding | `blob` hash | Ancestor bundle (keys) |

The public part reveals **that** an anonymous offer of a given size and lifetime exists, and how far along it is. It does not reveal the issuer, the community, the policy or the card ids of those who claimed (§2.8).

## 2.5 Objects

### Offer document (signed by the issuer)

```json
{
  "v": 2,
  "offer_type": "open",
  "issuer":  { "scid": "<text>", "key_ref": "<versionId>" },
  "policy":  { "scid": "<text>", "version": 12 },
  "max_acceptances": 100,
  "expires_at": "<ISO 8601 or null>",
  "claim_code_hash": "<hex32 or null>",
  "proposed_fields": { "<field>": "<value>" },
  "display_message": "<text, optional>",
  "redirect_url": "<URL, optional>",
  "terms": "<text, optional>",
  "offer_nonce": "<base64url 16 bytes>",
  "issuer_signature": "<ML-DSA-44, ctx mcp/offer/v1/issuer>"
}
```

| Field | Type | Req | Notes |
|---|---|---|---|
| `issuer.scid`, `issuer.key_ref` | text | Y | Replace `issuer_card`, `issuer_pubkey`. The key comes from the DID log |
| `policy.scid`, `policy.version` | text, u32 | Y | The policy snapshot the fields were checked against (replaces `policy_id` CID). Compliance of issued cards is anchored here |
| `max_acceptances` | u32 or null | N | Null means uncounted (§2.7) |
| `expires_at` | ISO or null | N | Compared with certified time of the claim. Never a block number |
| `claim_code_hash` | hex32 or null | N | `H("mcp/offer/v1/code", salt, code)` when the issuer wants a second-channel secret. The salt is the first 16 bytes of `offer_nonce`. Optional (Q9) |
| `proposed_fields`, `display_message`, `redirect_url` | as today | | Unchanged |
| `terms` | text | N | Optional text shown before the bundle is opened. Courtesy only (ACDC chain-link idea) |
| `offer_nonce` | b64u | Y | Makes two offers with equal fields distinct |
| `press_card` | | removed | One network press list (PR §1.1). `approved_presses` is retired |

`issuer_signature` covers the document without itself. Both-null (`max_acceptances` and `expires_at`) still needs the issuer's explicit acknowledgment in the tool and is refused by readers if the policy's `open_offer_limits` forbid it.

### Offer package (encrypted at the press)

```
blob header:  ver | label | nonce | key_commitment(k)
              envelopes: [ { to: "<issuer scid>", sealed_k: "<hybrid HPKE of k to the issuer receiving key>" } ]
body (AEAD under offer_enc_key, label = offer):
{
  "offer":  { "<OpenOffer document>" },
  "bundle": {
    "issuer_chain": [ AncestorRef, ... ],
    "policy_chain": [ AncestorRef, ... ],
    "built_at_epoch": 0
  }
}
AncestorRef = { "scid": "<text>", "version": 4, "blob": "<hex32>", "key": "<base64url 32 bytes>" }
```

- **Ancestor-key bundle contents:** the issuer card, the policy card, and every card up to a root in `root_policies`, deduplicated, each with the version relied on, that version's blob hash and its content key (PCF §10.1). It is the same list the new card will carry.
- **Issuer envelope in the header** (B7): if the issuer loses the link, its wallet can re-fetch the package from the press and unseal `k` with its receiving key. The press holds only the sealed envelope.
- The key commitment covers the body and every envelope, as for card blobs (Phase 1 crypto review H1, M1, M2, M3).

### Registry entry

```json
{
  "kind": "offer", "net": "<network_id>", "obj": "<offer_obj>",
  "version": 3, "state": "open", "epoch": 0,
  "blob": "<hex32 hash of the encrypted package>",
  "max": 100, "claims": 2, "expires": "<ISO 8601 or null>",
  "claim": "<hex32 or null>", "prev": "<hex32>"
}
```

| Field | Rule |
|---|---|
| `version` | `0` at publication. `+1` for each rotation, claim (counted offers only) and revocation |
| `state` | `open` or `revoked`. `revoked` is terminal (N4-style rule: no entry after it) |
| `epoch` | `0` at publication; `+1` on rotation. A claim must name the current epoch |
| `blob` | Hash of the current package. Old packages may be deleted; the latest may not (B5) |
| `max`, `expires` | Copied from the signed document; every press can enforce them. Null for uncounted/unbounded |
| `claims` | Number of certified claims. Always `0` when `max` is null |
| `claim` | The salted commitment of the claim that produced this version (§2.8), else null |

## 2.6 Lifecycle operations

**Publish.** `POST /v1/offer` with `{entry_draft, package_blob, sealed_k per reader, issuer_header_signature}`. Readers run P1-P10 (§2.11). Version 0, `claims: 0`. The issuer's tool builds the link. Publication is explicit: there is no lazy creation at first claim (Q7). This gives early rejection of bad offers, lets the issuer revoke before any claim, and gives rotation something to rotate.

**Rotate (cut off old links).** The issuer signs `OfferUpdateOrder { obj, action: "rotate", new_blob, new_epoch }` (context `mcp/offer/v1/update`) with a new `k2` and a freshly built bundle, and sends the new package. Readers verify the issuer signature, the new bundle against current entries, and that `k2` opens the package. The result: `epoch + 1`, new `blob`, new fetch-token check value. After rotation:

- the old token no longer fetches (`OFFER_LINK_STALE`);
- a claim naming the old epoch is refused (`OFFER_EPOCH_STALE`), even if its sender still has the old `k`;
- old packages are deleted as old versions (never the latest).

Rotation is also the answer to a community **content-key change** (PCF §10.2): the bundle holds stale keys, so the issuer rebuilds it. The counter, offer id and expiry carry over. Without rotation claimers see `KEY_STALE` for the community.

**Revoke.** `OfferUpdateOrder { obj, action: "revoke" }` signed by the issuer **or** by the policy card's holder (so an administrator can stop an offer whose issuer left). Version `+1`, `state: revoked`, terminal. Later claims get `OFFER_REVOKED`. Cards already issued stay valid (their claim preceded). The issuer's card being revoked or failing chain checks also ends the offer: claim checks C6 run against the issuer's **current** card.

**What the registry shows after each:**

| Event | Entry change visible to anyone |
|---|---|
| Publish | New opaque object: `max`, `expires`, `claims: 0` |
| Claim (counted) | Version and `claims` up by one, `claim` = a salted hash. No card id |
| Claim (uncounted) | Nothing on the offer object. A new card appears elsewhere, unrelated |
| Rotate | `epoch` and `blob` change |
| Revoke | `state: revoked` |

## 2.7 Claim flow for an unknown acceptor

### Common steps (new wallet and existing wallet)

| Step | Actor | Action |
|---|---|---|
| 1 | Acceptor wallet | Router forwards the link as `#offer=...` to the wallet app (`login_router.md` §3a). The wallet reads `o`, `k`, `p`, `w` |
| 2 | Wallet | `GET <p>/v1/offer/{o}` with header `X-Fetch-Token: H("mcp/offer/v1/fetch", k)`, through the press's OHTTP gateway where offered. Gets `{entry, cert, blob}` |
| 3 | Wallet | Checks: certificate has `q` valid signatures from the listed presses under a current governance record; `entry.kind == offer`, `entry.net`; `H(blob) == entry.blob`; blob opens under `k`; `offer_obj` recomputed from the document equals `o` (`OFFER_ID_MISMATCH`) |
| 4 | Wallet | Offer checks (A1-A8, §2.11): issuer signature under the key at `issuer.key_ref`; bundle entries match registry entries and open; issuer chain and policy chain reach a root in `root_policies`; issuer card and every ancestor not revoked; policy `allow_open_offers` true; issuer meets `requester_predicate`; `state` open; `epoch` is the one in the entry. **A failure rejects the offer before anything is displayed** |
| 5 | Wallet | Asks any press for `GET /v1/offer/{o}/status` to get the latest entry and a signed press time, for the display of remaining places and expiry (advisory; binding checks happen at claim) |
| 6 | Wallet | Shows issuer identity and chain summary, `proposed_fields`, remaining places `max - claims`, expiry, `redirect_url`, `terms`, `details_requests`. If `claim_code_hash` is set, asks for the code |
| 7 | Acceptor | Reviews and accepts, or ends the flow with no action and no registry change |

### New wallet only

| Step | Action |
|---|---|
| 8N | Wallet setup (passkey, `service_secret`, keyring key, primary account key) as `open_offer_acceptance_new_wallet.md` steps 5-7, unchanged |
| 9N | **The device sub-card (old step 8) is deferred** until the first card exists (step 15 below). Reason: R5 needs a registered primary card (§1.8, Q12) |
| 10N | Offer: `w` names the wallet service the new wallet is set up with, as today |

### Existing wallet only

| Step | Action |
|---|---|
| 8E | Confirm which wallet and, if the holder has several, which keyring receives the card (as today) |

### Card build and claim (both)

| Step | Actor | Action |
|---|---|---|
| 9 | Wallet | Generates the new card's keys: ML-DSA-44 signing key, next signing key for pre-rotation, webvh update keys, hybrid receiving key, random 256-bit content key `K`; builds the DID (portable) and log. **Writes all of them to the keyring and waits for the wallet service to confirm** before anything is signed (existing rule, extended to `K` and the DID log, review-4 finding 28) |
| 10 | Wallet | Builds the card version 0: proof part with DID, version 0, `policy` reference, issuer, the **verbatim offer document** (`open_offer`), a salt `s` (16 random bytes) for the claim commitment, the ancestor list copied from `bundle`, holder signature; content part with `proposed_fields` plus holder-chosen fields. Encrypts under `K` with key commitment. Header envelopes: to the issuer, to the policy holder if the policy requires it, to each `policy.auditors` entry (replaces `PressIssuanceRecord`), each sealed to the party's DID receiving key. Computes `blob`, the entry draft and its digest `d0` |
| 11 | Wallet | Computes `claim_commit = H("mcp/offer/v1/claim", offer_obj, card_obj, d0, s)` where `card_obj = SHA3-256(scid)`. Signs `ClaimRequest` with the **new card's** key (context `mcp/offer/v1/claim`) |
| 12 | Wallet | Sends `ClaimRequest` (§2.12) to a random press: the card submission of PCF §2.1 step 3 (blob, DID log, update header, `K` sealed to the readers), `k` sealed to the readers, `claim_commit` and `s`, the offer `epoch` seen, the optional `claim_code` |
| 13 | Press | **Alpha, atomic.** Validates everything first (C1-C14, §2.11), then in one Durable Object transaction writes: offer entry `version+1`, `claims+1`, `claim = claim_commit` (counted offers); card entry version 0; certificates for both; blobs; DID log; log records; token check value unchanged. A failure at any check writes nothing |
| 14 | Press | Returns `{offer_cert (counted only), card_cert}`. Appends mailbox notices: `card_issued` to the issuer (sealed: DID, version, envelope index), to the policy holder and to each auditor, replacing `PressIssuanceRecord` |
| 15 | Wallet | Verifies both certificates; recomputes `card_obj`, `d0`, `claim_commit`. Marks the card live. **New wallet:** now creates its device sub-card for the new card (§1.4). Existing wallet: creates sub-cards on demand |
| 16 | Wallet | Optional `holder_details` message to the issuer (unchanged). Shows `redirect_url`; router registration for a new wallet (unchanged) |

**Why a claim cannot lose a tie.** The card is built without knowing the offer's version. Only the offer **epoch** is named. A claim that loses a vote at one offer version is retried by the press at the next version unchanged (beta). The acceptor never rebuilds the card.

### Why garbage claims cannot burn slots (n=1)

Step 13 is **validate, then write**, inside one transaction. Slots exist only as `claims` on a committed offer entry, and that entry is written in the same transaction as a fully valid card. An invalid card (bad signature, wrong policy fields, broken chain, bad envelope, bad commitment, expired offer, wrong epoch, full offer) writes nothing and consumes nothing. This removes the "interrupted claim" case of PR §9.1 for alpha (no reservation exists). The remaining way to consume slots is by **valid** claims, which each yield a valid card; that is the intended cost of an open link and is limited in §2.10.

### Beta sketch (design constraint, not specified)

Use a **pair vote**: one voting instance keyed by `(offer_obj, version+1)` carries both the offer entry and the card entry; two certificates result, one per entry. Voters see the pairing; the public log shows two unrelated entries. Reserve-then-create (PR §9.1 as written) would let a claimant consume a slot with a reservation that never completes, and needs expiry of reservations that the append-only version chain cannot represent. Q11.

## 2.8 Fixing the public link between offers, claims and cards (review-2 finding 27)

PR §9.1 says each claim "names the hash of the new card's DID and the digest of its first entry", and the offer records "the policy". That puts three links in public logs: offer to policy (community), offer to card, count to membership size. Fixes:

| Leak | Fix |
|---|---|
| Offer names the policy or issuer | The entry has neither. They are inside the encrypted package. `offer_obj` is a hash of the offer id, so it cannot be tied to an issuer without the document |
| Claim names the card | The claim entry carries `claim = H(label, offer_obj, card_obj, d0, s)`. `s` is a salt held by the claimant and written **inside the new card's encrypted proof part**. Nobody can test a guessed card against it. The card entry carries nothing about the offer |
| How a later verifier ties a card to its claim | The card's proof part contains the offer document and `s`. A verifier who opens the card recomputes `claim_commit` and asks `GET /v1/offer/{obj}/claims?commit=<c>` for the entry and certificate. It then checks the offer limits against the **claim certificate time**, not the card's |
| Count reveals community size | Only for counted offers, and only as `claims` of an opaque object. Uncounted offers (`max: null`) have no per-claim writes. See Q6 |
| Timing: the offer bump and the new card appear in the same transaction | **Residual.** Mitigation: the press appends the log records for the two entries in separate order and with a random delay up to 60 seconds (within PR §3.2's receipt window), so a scanner cannot pair adjacent log lines. On a quiet offer a scanner who knows one claim happened may still guess the pairing. State this to communities. Q10 |
| Non-readers cannot check counts if the offer is private | `max`, `claims`, `expires` are explicit plaintext fields (the fix proposed in review-2). Non-readers enforce `claims <= max` and `certified time < expires`, so two colluding readers cannot exceed capacity |

PCF test 1 ("no DID and no link to a stored card") now holds for offers and sub-cards, apart from the timing residual.

## 2.9 Use counts and expiry

- **Counted** (`max_acceptances` set): the offer object's `claims` counts certified claims. A claim is certified only if `claims < max` and certified time `< expires`. The count is the entry chain, so two claimants for the last place cannot both succeed: one entry can be certified per version.
- **Uncounted** (`max_acceptances` null): the offer object is **not touched** by claims. Readers check state, epoch, expiry and limits when they certify the card. The claim time is the **card version 0 certificate time**. A later verifier checks `card.cert_time < expires_at` and `card.cert_time < revoke cert time` (`CARD_ISSUED_AFTER_OFFER_REVOKED`). This avoids serializing claims on one object, so a large public event is not slowed by the one-at-a-time rule (PR §9.1 "Busy offers"). It also has no per-claim public trace.
- **Expiry** is always against certified time (alpha: the press clock; the press refuses a certificate time earlier than the previous one for the object, review-4 finding 22). No block numbers. A claim that straddles the deadline is decided by the certificate alone; the card's later time is irrelevant.
- **Both null:** allowed only if the policy's `open_offer_limits` permit it and the tool recorded the acknowledgment.

## 2.10 Abuse and spam limits (no gas)

| Threat | Control |
|---|---|
| Leaked link used by strangers | Rotation (§2.6); optional `claim_code_hash` sent in another channel; small `max_acceptances`; short `expires_at`; revoke |
| Bots filling a counted offer with valid cards | Per-offer claim rate: readers refuse more than `claim_rate` claims per minute of certified time per offer (default 10, issuer-settable in the document up to a policy cap) with `OFFER_RATE_LIMITED`; the issuer sees `claims` rising in notices and can revoke or rotate |
| Many offers from one issuer | Policy `open_offer_limits.max_active_offers_per_issuer` (default 20) counted by readers (exact in alpha) |
| Garbage claims | Cannot consume anything (§2.7); readers do the checks on every request, so CPU is the only cost. Per-source limits at the press edge are not available behind OHTTP, so a global per-offer request limit applies (`OFFER_RATE_LIMITED`) |
| One person claiming many cards | Cannot be prevented for an open link. `max_acceptances` bounds it. Targeted offers exist for per-person control |
| Hashcash style proof of work | Not recommended: it taxes real users on phones, and the same rate limit gives the control |
| Single-use tickets (ACDC bulk idea) | Possible later: derive N link keys from one seed and record spent ticket hashes. Out of scope |
| Large unbounded offers | Policy `open_offer_limits.allow_unbounded` (default false) |

**Interplay with existing policy fields.** The specs have only `allow_open_offers` (boolean, `protocol-objects.md` §2) and the offer's own `max_acceptances` and `expires_at`. There is no policy-level `max_uses` field today. Proposed new optional policy field, absent means no limit:

```json
"open_offer_limits": {
  "max_acceptances_cap": 1000,
  "max_validity_days": 90,
  "allow_unbounded": false,
  "max_active_offers_per_issuer": 20,
  "claim_rate_cap_per_minute": 30
}
```

Rules: the offer document may be stricter, never looser. Readers check the **offer-time policy snapshot** for field validity and **the current policy version** for `allow_open_offers` and the caps. A community that switches `allow_open_offers` off stops further claims on every outstanding offer (`OFFER_POLICY_DISABLED`); cards already issued are unaffected (anchored to `policy.version`). Q8.

## 2.11 Exact checks

**Publish (readers), P1-P10**

| # | Check | Error |
|---|---|---|
| P1 | Document `v == 2`, types, `offer_type == open`, size caps | `OFFER_MALFORMED` |
| P2 | `issuer_signature` verifies under the key at `issuer.key_ref` in the issuer's DID log | `OFFER_SIGNATURE_INVALID` |
| P3 | `offer_obj` unused | `OFFER_ALREADY_REGISTERED` |
| P4 | Package opens under `k` (key commitment); `sealed_k` to the issuer in the header opens to `k` (readers check, B7) | `ENVELOPE_INVALID` |
| P5 | Bundle: every entry hashes to a certified registry entry, opens with its key, and the chains reach `root_policies`; issuer card and ancestors not revoked | `CHAIN_NOT_TRUSTED`, `CARD_REVOKED` |
| P6 | Policy at `policy.version` and current: `allow_open_offers`, `requester_predicate` for the issuer, `open_offer_limits` | `OFFER_POLICY_DISABLED`, `PREDICATE_FAILED`, `OFFER_LIMIT_EXCEEDED` |
| P7 | `proposed_fields` satisfy `field_definitions` types and validation | `FIELD_INVALID` |
| P8 | `expires_at` after certified time; `max_acceptances` positive | `OFFER_EXPIRED`, `OFFER_MALFORMED` |
| P9 | Issuer's active offers below the cap | `OFFER_LIMIT_EXCEEDED` |
| P10 | Fail closed on unknown predicate types | `POLICY_UNEVALUABLE` |

**Acceptor (wallet) A1-A8**, before display: P2 and P4-P8 as a verifier; entry certificate and governance chain; `offer_obj == o`; `state == open`; `entry.epoch` matches; `blob` hash. Errors as above plus `OFFER_ID_MISMATCH`, `OFFER_REVOKED`, `OFFER_EXPIRED` (advisory, using the press time), `OFFER_FULL` (advisory), `KEY_STALE` (a bundle key does not open the current entry).

**Claim (readers), C1-C14**

| # | Check | Error |
|---|---|---|
| C1 | Fetch-token check value matches for the offer when the request carries one; `k` opens the **current** package | `OFFER_KEY_STALE`, `OFFER_LINK_STALE` |
| C2 | Offer entry `state == open`; `request.epoch == entry.epoch` | `OFFER_REVOKED`, `OFFER_EPOCH_STALE` |
| C3 | Certified time `< expires`; the offer document's `expires_at` equals the entry's `expires` | `OFFER_EXPIRED` |
| C4 | Counted: `claims < max`. Uncounted: no check | `OFFER_FULL` |
| C5 | Rate and active-offer limits | `OFFER_RATE_LIMITED` |
| C6 | Issuer's **current** card opens and is not revoked; issuer and policy chains reach roots; current policy still `allow_open_offers` | `CARD_REVOKED`, `CHAIN_NOT_TRUSTED`, `OFFER_POLICY_DISABLED` |
| C7 | `claim_code` matches `claim_code_hash` if set | `CLAIM_CODE_INVALID` |
| C8 | Every card-creation check of PCF §2.1 and PR §6.1: DID log valid and portable, blob hash, key commitment, holder signature, `scid` unused, fields equal `proposed_fields` for the issuer-controlled ones, holder-chosen fields within `field_definitions`, ancestor list equals the bundle (or a newer valid chain), envelopes for issuer and every required auditor open to `K` and match the commitment | `CARD_INVALID`, `ENVELOPE_INVALID`, `SCID_IN_USE`, `FIELD_INVALID` |
| C9 | The card's `open_offer` equals the verbatim offer document; `issuer_signature` verifies; `H(document) == offer_id`; `obj` recomputes to the entry's | `OFFER_ID_MISMATCH` |
| C10 | `claim_commit` recomputes from `offer_obj`, `card_obj`, `d0` and `s` (`s` read from the card's proof part) | `CLAIM_COMMIT_INVALID` |
| C11 | `claim_signature` verifies under the new card's key at its first DID version | `CLAIM_SIGNATURE_INVALID` |
| C12 | `K` and `k` discarded after the check | n/a |
| C13 | The policy's `recipient_predicate` (if any) is evaluated on the new card's own chain only; an open offer cannot require a prior card. Publish refuses a policy whose `recipient_predicate` needs one | `PREDICATE_FAILED` |
| C14 | Atomic write (alpha) or pair vote (beta) | `TIE_LOST` only in beta, retried by the press |

**Later verification of a card issued under an offer (V-O1..V-O5)**

| # | Check | Error |
|---|---|---|
| V-O1 | Card opens, chain and policy as any card | as PCF §2.3 |
| V-O2 | `open_offer` document: signature, `offer_id`, `policy.version` matches the card's policy reference | `OFFER_ID_MISMATCH` |
| V-O3 | Counted: fetch the claim entry by `commit`; certificate valid; `claims <= max`; certificate time `< expires_at` | `CLAIM_NOT_FOUND`, `OFFER_FULL`, `OFFER_EXPIRED` |
| V-O4 | Uncounted: the card's own version 0 certificate time `< expires_at` | `OFFER_EXPIRED` |
| V-O5 | Offer not revoked **before** the claim certificate time (or card v0 time for uncounted) | `CARD_ISSUED_AFTER_OFFER_REVOKED` |

## 2.12 Wire objects

`ClaimRequest` (to a press, over OHTTP where available):

```json
{
  "offer":     { "obj": "<hex32>", "epoch": 0 },
  "k_sealed":  [ { "press": "<id>", "sealed": "<base64url>" } ],
  "claim_code": "<text, optional>",
  "card": {
    "blob": "<base64url encrypted card>", "did_log": "<webvh log bytes or delta>",
    "update_header": { "...": "PCF §4.3" },
    "content_key_sealed": [ { "press": "<id>", "sealed": "<base64url>" } ]
  },
  "claim": { "commit": "<hex32>" },
  "claim_signature": "<base64url ML-DSA-44 by the new card key, ctx mcp/offer/v1/claim>"
}
```

`claim_signature` covers the whole request minus itself. The salt `s` is **not** in the request: readers read it from the card's proof part, so it never reaches non-readers.

`OfferUpdateOrder`:

```json
{ "obj": "<hex32>", "action": "rotate | revoke", "epoch": 1, "blob": "<hex32 or null>",
  "role": "issuer | policy_holder", "key_ref": "<versionId>", "ordered_at": "<ISO 8601, informational>",
  "signature": "<ML-DSA-44, ctx mcp/offer/v1/update>" }
```

## 2.13 What changes for targeted offers (note only)

Targeted offers (`card_offering_and_acceptance.md`) need the same `AncestorRef` bundle in place of `ancestry_pubkeys`, and the three-party exchange of review-4 finding 19. The bundle travels in a message sealed to the recipient's receiving key, or in a short link for a recipient without a DID, with the same fragment rule as §2.3. Not designed here.

---

# Part 3. Press interface and impact

## 3.1 Press endpoints and messages

| Method and path | Purpose | Authentication |
|---|---|---|
| `POST /v1/subcard/register` | Register (§1.5) | Request signatures |
| `POST /v1/subcard/deregister` | Deregister (§1.5) | Order signature |
| `GET /v1/obj/{obj}/head` | Latest `{entry, cert}` for `subcard` or `offer` objects | None |
| `GET /v1/obj/{obj}/entries?from=n` | History | None |
| `POST /v1/offer` | Publish offer | Issuer signature |
| `POST /v1/offer/{obj}/update` | Rotate or revoke | Order signature |
| `GET /v1/offer/{obj}` | Entry, certificate, package | `X-Fetch-Token` (B4) |
| `GET /v1/offer/{obj}/status` | Entry, certificate, signed press time | None |
| `GET /v1/offer/{obj}/claims?commit=` | Claim entry and certificate for a commitment | None |
| `POST /v1/offer/{obj}/claim` | Claim (§2.12) | Claim signature |
| `GET /v1/mailbox/{card_id}`, `DELETE /v1/mailbox/{card_id}/{item}` | Collect or acknowledge notices | Challenge signed by the primary key |
| `GET /v1/delivery/{card_id}` | **Wallet service**, not press: active sub-card documents (§1.12) | None |

Press-to-press (beta), additions to PR §5.2:

| Message | Meaning |
|---|---|
| `reader_approval` with `kind: "subcard" or "offer" or "claim"` | Readers attest R1-R14, P1-P10 or C1-C14 passed. Class (`priority`/`normal`) as today |
| `pair_prepare`, `pair_commit` | Prepare and commit for a claim pair `(offer_obj, version+1)` and `card_obj, 0`. Beta only; absent in alpha |

Alpha core (Durable Object): one object instance per `obj`. A claim touches the offer's DO and a new card's DO. At n=1 both live in the **single press DO** so the transaction is one `storage.transaction` (no `await` on outbound calls inside it, Phase 1.3). If a later sharding splits objects across DOs the claim needs the pair vote.

## 3.2 Impact on existing specs

| Spec | Change |
|---|---|
| `subcards.md` | Replace Steps 1-5c with §1.4; drop Step 5b/5c (`active_subcards`, 510/511); rewrite §Authorization for Deregistration and §Deregistration After Key Recovery; remove gas; resolve SM-SPAM, SM-SHARE-ALL; add epoch; update acceptance criteria |
| `process_specs/subcard_creation_policy.md` | Mechanism 3 rewritten around entries and §1.7. Keep three signer roles if Q1 agrees |
| `protocol-objects.md` §1.1 | Remove `active_subcards`; add `subcard_epoch` (u32). §15 `SubCardRegistration` replaced by §1.3. §16 `SubCardDocument` replaced by §1.10 (`holder_primary_card_pubkey`, `app_card_pubkey` removed). §6 `OpenCardOffer` replaced by §2.5; §7 `OpenOfferClaimSubmission` by §2.12. §2 policy adds `open_offer_limits`, `subcard_max_validity_days`, `max_active_subcards`, and retires `approved_presses` |
| `card_validation.md` Stage 2, `card_verifier.md` §7.2 steps 9, 13a, 16 | Replace with V1-V10; remove directory check (step 9); keep scope attenuation |
| `message_routing.md`, `messaging_protocol.md` §9-§11 and envelope | §1.12, §1.11, A1-A4 |
| `key_rotation.md` §1 | Sub-card rotation and loss: statements about "revocation intent code 801/811 on the primary log" become deregistration orders; remove code 512 |
| `update_codes.md` | 510/511/512 retired for sub-cards. 8xx codes retained as deregistration reasons |
| `open_offer_creation.md`, both acceptance specs | Replace with §2.3-§2.7; step 8 link form; remove on-chain counter, `PressAuthorizations` check, IPFS pin, `issuer_pubkey` binding check; new-wallet step 8 deferred |
| `card_offering_and_acceptance.md` | `ancestry_pubkeys` to `AncestorRef` bundle; `PressIssuanceRecord` to header envelopes plus mailbox notice |
| `card_protocol_spec.md` open-offer sections | Same as above; policy field list |
| `press_registry.md` | §9 sub-card row and §9.1 rewritten by §1 and §2; §6.3 note that non-readers skip signature checks for `kind:"subcard"`; §8.4 add terminal-state rule; §5.2 add message kinds; §11 tests 11-13 replaced by tests below; §12 Q6 closed |
| `private_card_format.md` | §9 "not designed yet" replaced; §10.2 mentions offer rotation; §11 Q6 closed; §12 tests extended |
| `press.md` §5.2, §5.4 | Rewritten (no gas, no CID, no chain) |
| `wallet.md`, `wallet_sdk.md`, `app_sdk.md`, `client_sdk.md` | Delivery list endpoint; sub-card list in keyring backup; offer verification and claim; `SubCardMessageTarget`; `offerVerification.ts` |
| `matrix_join_attestation_and_revocation.md`, `matrix_synapse_module.md` | A6 |
| `card_login.md` | Presentation and `max_age` (A7) |
| `registry_contract.md` | Not carried forward (operations map to §1.3 and §2.5) |

## 3.3 Tests to add (continue the numbering of `private_card_format.md` §12)

**Sub-cards**

19. After registration, a scan of all entries, certificates and logs shows no DID, no card id, no app id and no link between a sub-card object and any card.
20. A sub-card statement verifies from only `{statement, document, sealed primary key}` plus public registry data, with no contact with the app or the wallet.
21. A document whose `holder_signature` is made by a key not in the primary's DID log is rejected (`SUBCARD_HOLDER_SIGNATURE_INVALID`).
22. A document registered with a tampered `app.chain` key fails (`APP_CARD_CHAIN_NOT_TRUSTED`) and a swapped key fails the signature check.
23. Presenting a document whose hash differs from the entry's `doc` is rejected (`SUBCARD_DOC_MISMATCH`).
24. Routine rotation of the primary signing key leaves existing sub-card statements valid.
25. A primary that is revoked makes every statement from its sub-cards invalid with no per-sub-card entry change.
26. A primary whose content key changed, shown without the new key, gives "does not open" for the statement; it never falls back to an older primary version.
27. Bumping `subcard_epoch` invalidates all older documents and leaves registry entries unchanged; new documents at the new epoch verify.
28. After recovery (new DID), old documents fail; the same device key registered under the new DID gets a distinct `sub_obj` and verifies.
29. After deregistration, a verifier gets `SUBCARD_DEREGISTERED` with `deregistered_at`; a second entry for the same object is refused by the press (`SUBCARD_TERMINAL`) and flagged `PRESS_RULE_VIOLATION` by a verifier.
30. A content deletion order that names a sub-card object is refused (`DELETION_TARGET_INVALID`); the deregistration entry survives every deletion order.
31. Restoring a stale press store loses a deregistration unless the terminal-entry journal is replayed; with replay, state is restored. A holder-presented deregistration certificate re-seeds a rolled-back press.
32. Deregistration succeeds with each allowed role (holder, app, sub-card key) and fails for any other signer.
33. Two devices registering sub-cards at the same moment both succeed and the primary card's version does not change (no ties, B1).
34. A registration older than `max_registration_delay`, or without the wallet's `request_signature`, is rejected.
35. A registration beyond `subcard_register_rate` or `max_active_subcards` is refused; the same primary on another press is counted per press and the gap is reported in the test output.
36. The notice mailbox carries `subcard_registered` for a sub-card the wallet did not create, and the wallet reports it as unknown.
37. A stapled certificate older than the caller's `max_age` is refused (`CERT_STALE`); with `max_age = 0` the live state is used.
38. A sender builds per-device ciphertext from `GET /v1/delivery/{card_id}` and refuses an entry whose registry state is deregistered or whose document fails V4.
39. Capabilities and limitations: a statement outside `capabilities`, and one violating a `limitations` regex, are rejected; a sub-card outside the policy's `subcard_capabilities` is refused at registration.
40. A login-service-branch sub-card with a different holder is refused (`LOGIN_SERVICE_SCOPE`); a server card (S1) in its allowed shape registers.

**Open offers**

41. A scan of offer entries, claim entries and card entries shows no issuer, no policy, no card id on any offer or claim entry, and no card entry that names an offer.
42. A holder of only `o` (no `k`) fetches nothing; wrong `k` fails the key commitment; a missing or wrong fetch token is refused.
43. A link holder verifies the offer from the package and the bundle alone (issuer chain and policy chain to root), with no other secret.
44. After rotation, the old link fails fetch (`OFFER_LINK_STALE`) and the old epoch fails claim (`OFFER_EPOCH_STALE`); the new link works; `claims` carry over.
45. After a community content-key change and an issuer rotation, a claim succeeds; without rotation the claimer gets `KEY_STALE`.
46. 1,000 garbage claims (bad signature, bad chain, bad envelope, bad commitment, expired, wrong epoch) leave `claims` unchanged and write no card.
47. Two claimants for the last place claim at once: exactly one card is created, the other gets `OFFER_FULL`.
48. An offer with `max_acceptances = N` allows exactly N cards under 25 concurrent claims at the Durable Object; record the time (replaces PR test 13).
49. An uncounted offer under 100 concurrent claims creates 100 cards and writes no offer entries.
50. A claim after `expires_at` (by certified time) is refused; a claim before it whose card certificate falls after it is accepted.
51. After revocation, claims get `OFFER_REVOKED`; earlier cards still verify; a card whose v0 time follows the revocation fails V-O5.
52. A policy that sets `allow_open_offers` false after publication stops new claims; earlier cards still verify.
53. An offer exceeding `open_offer_limits` is refused at publish (`OFFER_LIMIT_EXCEEDED`); per-issuer and per-offer rate limits fire.
54. `claim_code`: a wrong or missing code is refused; a correct one succeeds; the code never appears in any log.
55. The claim entry's `claim` commitment recomputes only with the salt from inside the card; a verifier finds the claim entry by commitment and checks count and time; a wrong salt fails.
56. The issuer recovers `k` from the header envelope after losing the link; the readers verify the issuer envelope opens to `k` at publish.
57. A 20-person simultaneous claim all finish; record the elapsed time and DO CPU.
58. The issuer's card revoked: claims fail (`CARD_REVOKED`); already-issued cards still verify.
59. The press holds no `k` and no `K` after a claim (inspect the store); only the fetch-token check value and entries.
60. Log append jitter: in a run of claims on a quiet offer, record how often an observer pairing adjacent log lines identifies the card (expected high on a quiet offer; document).
61. A beta pair vote (when built): two competing claims at one offer version end with one winner; the loser is retried at the next version with the same card.

---

# Part 4. Open questions for the owner (12)

| # | Question | Options | Recommendation |
|---|---|---|---|
| Q1 | **Who may deregister a sub-card?** `subcards.md` says the holder only; `subcard_creation_policy.md` and `registry_contract.md` say holder, app, or the sub-card key | (a) holder only; (b) holder, app, sub-card key; (c) holder plus sub-card key | (b). It lets an app or a lost device clean up without the primary key, and covers the post-recovery case where the new primary cannot reach old entries. The cost is that a compromised app card key can deregister its own users' sub-cards (denial of service, already within its power) |
| Q2 | **How do senders find a recipient's devices now that there is no directory?** | (A) wallet service serves signed documents, sender checks V4/V5; (B) one shared receiving key in the DID document; (C) delivery list in the DID log | (A). Keeps per-device encryption, adds no card or DID churn; the service can withhold but not forge |
| Q3 | **Mass invalidation of sub-cards: add `subcard_epoch` to the primary card?** | (a) yes; (b) no, deregister each | (a). One update after a compromise or key rotation instead of enumerating sub-cards that no one can list |
| Q4 | **Who raises the alarm for a rogue sub-card?** Today's press-sent sibling messages disappear with the directory | (a) press writes sealed notices to a mailbox (reader presses learn the link anyway); (b) wallet-originated messages only | (a), with (b) kept as advisory |
| Q5 | **Make the app certification branch public-read, so sub-card documents may carry app-chain keys raw?** | (a) yes, written into certifier policy; (b) keep app cards private and seal the chain keys in each presentation | (a). App cards hold identity and attestation only, and (b) adds a sealed envelope to every presentation |
| Q6 | **Plaintext offer counters** (`max`, `claims`, `expires`) in the registry | (a) plaintext for counted offers, no per-claim writes for uncounted ones; (b) hide counts, enforce capacity only at the two readers | (a). It keeps the two-reader collusion bound and shows nothing that names a community. Tell communities that the size and age of an anonymous offer is public |
| Q7 | **Register the offer at publication, or lazily at the first claim (PR §9.1)?** | (a) at publication; (b) lazily | (a). Early rejection of bad offers, revocation before first claim, a rotation target, and no first-claim race |
| Q8 | **Policy-level open-offer caps and a kill switch** (`open_offer_limits`, current `allow_open_offers` stops claims on outstanding offers) | (a) add; (b) offer-level limits only, snapshot policy | (a). Communities need a way to stop leaked offers that does not depend on the issuer. No `max_uses` field exists to reuse |
| Q9 | **Optional `claim_code_hash` (a second-channel secret)** in v1 | (a) include as optional; (b) later | (a). It is one field and one check, and the best answer to "a link leaked into a public channel" short of rotation |
| Q10 | **Timing link between an offer bump and the new card in one log** | (a) accept and tell communities; (b) random log-append delay up to 60 s; (c) both | (c). Jitter is cheap and within PR §3.2's receipt window. It helps busy offers and does little for quiet ones |
| Q11 | **Beta claim voting** | (a) pair vote (atomic over offer and card); (b) claim certificate then card with reservation | (a). Reservations cannot be released in an append-only version chain, and they let garbage claims burn slots. Decide direction now; specify with the voting library |
| Q12 | **Who is the holder of the wallet's first device sub-card in a new-wallet flow?** Today it is registered before any card exists | (a) defer to right after the first card is registered; (b) register a self-issued "wallet card"; (c) allow holders that are unregistered account keys | (a). Matches R5 and keeps sub-cards tied to real cards. Confirm that the account key is not meant to be a card |

---

# Part 5. Things I could not resolve

1. **Account root key vs registered card.** The specs do not say whether the wallet's "primary card key" (account key, `/accounts/{card_hash}`) is a registered card. Sub-cards today can hang from it before any card exists. I assumed not and proposed deferral (Q12). If the account key must anchor sub-cards for several cards, a "primary card" per sub-card would need a different design (one sub-card key per device per card, which is what §1.2 already allows).
2. **Where an app's card key lives.** `subcards.md` Step 1 has the app sign with its app card key, but a mobile app installed on many devices cannot hold one shared secret safely. The spec does not say how this works (likely a backend). The design keeps the signature and does not fix this.
3. **Matrix revocation watching.** The Synapse module reacts to public `CardHeadUpdated` events (A6). With a hash-only registry that signal is gone for cards and sub-cards alike. I recommend periodic re-verification by `max_age`; this is a card-format issue, not a sub-card one, and needs its own decision.
4. **Beta voting details.** The pair vote (Q11) and how readers' attestation of a claim is represented in certificates are sketched, not specified. They need the voting library and a model check (PR §5.6).
5. **Cross-press counts.** `max_active_subcards`, `subcard_register_rate` and `open_offer_limits` per issuer are exact only in alpha. In beta a reader counts only what it saw. A certificate-derived count (PR §6.5) is not possible when entries name no primary. I did not find an enforceable beta design that keeps the privacy property.
6. **Trusted "now" for acceptor display.** The press-signed time in `GET .../status` is advisory and is a single press's clock until beta (PR §10). Only certified time at claim binds.
7. **Delivery-list censorship.** The wallet service can hide a device's document (§1.12). Detection relies on the notice mailbox, which a compromised press can also suppress. I did not design an independent detector.
8. **ACDC graduated disclosure edge cases.** I read the section on disclosure, bulk issuance, edges and delegation. I did not read the IPEX exchange text or the KERI TEL specifics beyond the matrix; anything not noted in §0.3 was not evaluated.
9. **Existing code names.** `offerVerification.ts` (wallet-sdk) and the press routes are cited from the review documents; I did not re-read the code.
10. **Label and endpoint names** (`mcp/subcard/v1/...`, `/v1/...`) are placeholders to be unified in Phase 4 with the certificate schema.
