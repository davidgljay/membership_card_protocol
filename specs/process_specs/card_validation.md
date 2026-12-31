# Card Validation from a Signed Statement — Process Spec

**Version:** 0.6 (draft)  
**Date:** 2026-12-31  
**Status:** Draft  

**Changelog (0.6, Phase 4 follow-up):** Stages 5, 5a and 6 are converted to the private card format: the policy is read by its `{ scid, version }` reference and opened through the ancestor list with `BlobReader` and a fetch proof, registry entries and head attestations come from `RegistryReader`, press write-time authorization is proved by the press certificate (`press_registry.md §5.7`, §7) instead of `PressAuthorizations`, `approved_presses` and IPFS are gone, `ancestry_pubkeys` is gone from Stages 5a and 6, and the non-compliance report carries the certificate. Stage 6 annotations are marked not in alpha, as in `card_verifier.md §7.6`. The IPFS and policy rows of Error Paths are updated. No other stage changes.

**Changelog (0.5, Phase 4 follow-up):** Stages 1 to 3 are replaced by the verifier checks V0 to V10 and V3b of `plans/private-card-format/design-subcards-open-offers.md §1.9` and `card_verifier.md §7.2`, and the chain walk of `private_card_format.md §2.3` and `§10.1`: the public key only verifies, the card id comes from the DID, the content key is sealed, there is no `active_subcards` directory, `ancestry_pubkeys` or on-chain flag. Step numbers 18 onward are unchanged. Stage 4 changes only in its cross-references (step 18).

**Changelog (0.4, R5-M6 of the fifth targeted check):** Stage 4 steps 19 to 21 now match `private_card_format.md §7.1` and `§10.2` exactly on four points: (1) a card issued on or after the time its issuer was frozen, and the frozen card itself, is `revocation_pending` (a card issued before it stays valid); (2) a version of a card signed by an updater whose governing `effective_date` is on or before that version's certificate time is `chain_unconfirmed` until an issuer or a listed revoker re-signs a newer version, and a holder's own later update does not clear it; (3) only the date-setting party (the card above, or the next card up that is not revoked) may backdate a revocation, a member that has issued nothing may date its own at most 24 hours back, and a date later than the certificate time plus 30 seconds is refused; (4) a date is corrected with the **recovery key of the date-setting party or of a higher card that is not revoked**, never with the revoked card's own recovery key. The table of results has two new rows. Nothing else is changed; Stage 2 is replaced in Phase 4.

**Changelog (0.3, R4-H3 of the fourth security review):** Stage 4 steps 19 to 21 are aligned with `private_card_format.md §7.1` and `process_specs/card_updates.md §Revocation Semantics`: a revocation of an **ancestor** card (the issuer, the policy card or a card above them) affects only the cards issued on or after its effective date; cards issued before it stay valid. Only a revocation of the signer's own card is compared with now. Nothing else in this spec is changed; the rest of Stage 2 is replaced in Phase 4 (`plans/private-card-format/design-subcards-open-offers.md §3.2`).

**Changelog (spec-consistency Phase 2):** Fixes #22, #26, #27, #28, and Decision (a) — added Stage 2 capability/expiry/attestation-level checks (matching `card_verifier.md`'s `CAPABILITY_NOT_GRANTED`/`SUBCARD_EXPIRED`/`ATTESTATION_LEVEL_INSUFFICIENT`), `revocation.status` enum alignment, non-compliance report field alignment, and explicit hard-reject language for `CARD_NOT_FOUND`/`DECRYPTION_FAILED`. See `plans/spec-consistency/inconsistencies/phase-2-consolidated-fixes.md`.

> **Terminology note.** This spec now uses "card" as the canonical term per the Naming Convention.

---

## Overview

Card validation is the process by which a recipient or service verifies a `SignedMessageEnvelope` produced by the card signing process. Validation answers four questions per signature: Is the signature cryptographically valid? Was the signing card valid at the time of signing? Is the signing card currently valid? Does the signed statement meet the relying party's policy requirements?

The process is fully independent — any party with access to the presses (the registry and the blobs) can perform it without contacting the signer, press, or any intermediary.

---

## Actors

| Actor | Role |
|---|---|
| **Verifier** | The recipient or service evaluating the signed statement |
| **Signer** | The card holder who produced the envelope (passive — no action required during verification) |

---

## Preconditions

- The verifier holds the `SignedMessageEnvelope` to be verified.
- The verifier has connectivity to the presses (for registry heads, head attestations and blobs, with fetch proofs) and holds the content keys it was given (sealed keys and the ancestor list).
- The verifier has a configured list of trusted roots.

---

## Stages

Verification is executed per `SignatureEntry` in the envelope's `signatures` array. All stages should be run; the structured result is assembled from the outcomes of all stages.

### Stage 1: Signature Validity

1. Extract the `public_key` from the `SignatureEntry`. The key only verifies signatures; it derives no address and opens no card (`private_card_format.md §2.3`).
2. Canonically serialize the `payload` object per the same rules used during signing (RFC 8785 JSON Canonicalization Scheme — see `card_protocol_spec.md` Appendix A).
3. Verify the `signature` field against the canonical serialization using the `public_key`. **No network call is required for this stage.**
4. If verification fails, record `signature_valid: false` and proceed to next stages (the chain may still be informative). For a statement made now, the key must also be the key of the signing card or sub-card **currently** in its DID log (`private_card_format.md §2.3` step 2, §4.0); that comparison is made in Stage 2.

### Stage 2: Sub-Card to Primary Card Link (checks V0 to V10)

The signer is either a primary card or a device or app sub-card. A **primary card** signer skips steps 5 to 13 and is checked by `private_card_format.md §2.3` steps 1 to 7 (DID log, card id from the DID identifier, `blob` hash against the registry entry, unseal the content key, inner version rule, issuance block), and Stage 3 then starts at that card. For a **sub-card** signer, the verifier follows checks V0 to V10 and V3b of `plans/private-card-format/design-subcards-open-offers.md §1.9` and `card_verifier.md §7.2`. The input is the statement `S` and a presentation `P = { document, entry_cert?, head_attestations?, sealed_keys }`, where `sealed_keys` holds the primary card's content key sealed to this verifier. The document and statement travel inside the encrypted part of the message; only `route_id` is in routing headers. Every check below that fails is a hard rejection: record `scope_clean: false` with the error code shown and abort Stage 2. No check falls back to an older primary version.

5. **V0, verifier binding.** The statement travels in a presentation that names this verifier, a verifier nonce and the purpose, and hashes the sealed key (`private_card_format.md §2.2`). A wrong verifier, an unknown or reused nonce, or a stale `issued_at` is refused (`PRESENTATION_INVALID`, `NONCE_UNKNOWN`). A one-way message with no nonce signs its recipients and is never accepted as live proof.
6. **V1, capability and limits.** Confirm the message type being verified (`payload.type`; `payload.message` for a generic signed document with no `type`) is in `document.capabilities` (`CAPABILITY_NOT_GRANTED`), and that every `limitations` entry whose `applies_to` matches passes (`LIMITATION_VIOLATED`). This applies only when validating a `SignedMessageEnvelope`; it does not apply to a bare card-status check.
7. **V2, expiry and freshness.** `valid_until`, if present, has not passed (`SUBCARD_EXPIRED`); the statement time is within the caller's freshness window (`STATEMENT_STALE`). Absent `valid_until` means no expiry.
8. **V3 and V3b, statement signature and holder.** The `signature` of Stage 1 verifies under `document.sub.pubkey` (`SIGNATURE_INVALID`). **Every statement signs the holder identifier or `sub_obj`**, and it equals `document.holder.scid` (or the recomputed `sub_obj`) (`STATEMENT_HOLDER_MISMATCH`).
9. **V4, document signatures.** `sub_signature`, `app_signature` and `holder_signature` verify, each under the key its `key_ref` names, and each `key_ref` exists in the respective DID log; historic keys are accepted because the registry entry proves the then-current check (`SUBCARD_*_SIGNATURE_INVALID`, `KEY_REF_UNKNOWN`).
10. **V5, membership test.** Compute `sub_obj`; obtain the latest head from enough presses (alpha: one press; beta: four of six) as `{entry, cert, head_attestation}` (`press_registry.md §7`). Confirm `kind == subcard`, `H(document) == entry.doc`, and `state == active`. A deregistered sub-card is permanent: return `deregistered_at` (`SUBCARD_NOT_REGISTERED`, `SUBCARD_DOC_MISMATCH`, `SUBCARD_DEREGISTERED`, `CERT_STALE`). There is no `active_subcards` directory and no on-chain flag.
11. **V6, open the primary card.** Open the primary card with the sealed key by `private_card_format.md §2.3` steps 2 to 6, including the inner version rule, and confirm it is not revoked (`CARD_UNREADABLE`, `CARD_REVOKED`). **If it does not open, stop: the card cannot be relied on** (`unreadable`, `private_card_format.md §7.1`). The opened primary must be the holder the document names (`SUBCARD_HOLDER_MISMATCH`).
12. **V7 and V9, epoch and scope.** `document.holder.epoch` equals the primary card's `subcard_epoch` (`SUBCARD_EPOCH_STALE`); a bump invalidates all earlier sub-cards and their past signatures. The sub-card's `capabilities` are within the policy's `subcard_capabilities` (`SUBCARD_SCOPE_EXCEEDED`); absent `subcard_capabilities` means no limit. The policy is read at the version the primary card was issued under, and an unreadable policy is a hard rejection (`POLICY_FETCH_FAILED`).
13. **V10, app card.** `app.scid` is in the governance keyring (the committee-signed app list in the governance record, `press_registry.md §8.1`); the app card opens and is not revoked; the login-service scope rule holds; and the attestation level is accepted by the policy (default: only `T2`; `T1` only if the policy accepts it) (`APP_CARD_CHAIN_NOT_TRUSTED`, `LOGIN_SERVICE_SCOPE`, `ATTESTATION_LEVEL_INSUFFICIENT`). The app card is re-checked on every verification; a press's check at registration is an early gate, not a substitute. If any link in Stage 2 cannot be confirmed, record `scope_clean: false`; if all pass, `scope_clean: true`.

### Stage 3: Chain Walk (Historical Validity)

14. Start from the primary card (the signer's own card when the signer is a primary card), opened in Stage 2 step 11 or `private_card_format.md §2.3`. Its **ancestor list** is inside the signed proof body of its latest version (`private_card_format.md §10.1`) and gives, for each card needed to reach the root, the card id, the version relied on, that version's `blob` hash and its content key. Ancestor keys come only from that ancestor's current key envelope, never from a holder's say-so. The list replaces `ancestry_pubkeys`: no key is derived from a public key. The app-certification chain is separate and is checked in Stage 2 step 13.
15. Walk from the primary card to a trusted root through the ancestor list. For each ancestor, in three steps (`private_card_format.md §10.1`):
    a. Fetch its registry entry and check that its `blob` hash matches the ancestor list.
    b. Check that the listed key opens it and matches its `key_commitment`.
    c. Check that its inner DID identifier, version and `prev` equal the entry's (the inner version rule). Then verify the card's issuance block and signatures (`private_card_format.md §2.3` step 5), applying the one table of `private_card_format.md §7.1` and `§10.2` for revocation and freeze, and policy compliance at the policy version in force at issuance. Fetches carry fetch proofs and are batched into one status request (`private_card_format.md §2.3`).
    A mismatch, a key that does not open the card, or a bad signature rejects the walk. A card whose latest version will not open is `unreadable`; one whose community or issuer key has changed and not yet been collected is `chain_unconfirmed` (`private_card_format.md §10.2`).
16. The walk stops at a card whose card id is a trusted root in the governance record (`press_registry.md §8.1`) or the verifier's configuration. If it reaches one, record `chain_reaches_trusted_root: true`.
17. If any link fails verification (card id mismatch, `blob` mismatch, a key that does not open the card, inner version mismatch, invalid signature), the walk exceeds `maxChainDepth`, or the ancestor list is exhausted at a card that is not a trusted root, record `chain_reaches_trusted_root: false` with reason `CHAIN_NOT_TRUSTED`.

### Stage 4: Revocation Check (Current Validity)

18. Fetch the latest head (with its signed head attestation) of every card in the chain from the presses **in parallel**, in one combined status request (`private_card_format.md §2.3`).
19. For each card in the chain, read the append-only log for any 8xx or 9xx entries. Apply revocation semantics:
    - **1xx–7xx entries:** Not revocations; do not affect validity status.
    - **8xx (quiet revocation):** Things before `effective_date` remain trusted; the revoked card itself is not currently valid (cards it issued before the date follow steps 20 and 21).
    - **9xx (loud revocation):** Things on or after `effective_date` are suspect or invalid; things before are trusted. Verifiers should note the 9xx signal may warrant notifying issuers of other cards held by the same holder.
    - Who may revoke is the policy's `parties.revokers` (`private_card_format.md §4.8`; "all cards under this policy" is a valid value).
    - If multiple 8xx or 9xx entries exist, the one with the earliest `effective_date` governs, except that a correction of the date replaces it when it is signed with the **recovery key of the date-setting party** (the card above the revoked card, or the next card up that is not revoked) **or of a higher card that is not revoked**, never with the revoked card's own recovery key (`private_card_format.md §7.1`). A correction by a higher card governs over one by a lower card.
    - A revocation carries only an `effective_date`. **Only the date-setting party may backdate it**, with its current key; a card that has issued others cannot backdate its own, and a named party other than the date-setting party cannot backdate either. A member that has issued nothing may date its own revocation at most 24 hours before its certificate time. A date later than the certificate time plus 30 seconds is refused. A revocation signed while its signer's own governing date is on or before the signing time takes its certificate time as its date until a date-setting party sets another.
20. Determine `was_valid_at_signing_time`:
    - **Signer's own card:** check whether any revocation entry on it has `effective_date` ≤ the envelope's `payload.timestamp`. If none, true.
    - **Each ancestor card in the chain** (issuer, policy card, and every card above, to the root): a revocation entry on the ancestor counts against the card **below it** (the card the ancestor issued) only if that card was issued on or after the ancestor's governing `effective_date`. "Issued" means the time the card below it was first registered (its first registry entry), never a later update. A revocation dated after that time does not affect it.
    - **A version signed by a revoked issuer after her date:** a version of the card below that was signed by an updater whose governing `effective_date` is on or before that version's certificate time does not count as confirmed (`chain_unconfirmed` in `private_card_format.md §7.1`); `was_valid_at_signing_time` and `is_currently_valid` are not `true` for it until an issuer or a revoker the policy lists re-signs a newer version. A holder's own later update does not clear it.
    - If no revocation counts, `was_valid_at_signing_time: true`.
21. Determine `is_currently_valid`:
    - **Signer's own card:** check whether any revocation entry on it has `effective_date` ≤ now. If so, `is_currently_valid: false`.
    - **Each ancestor card:** apply the same rule as step 20. An ancestor that is revoked **does not by itself make a card issued before its effective date not currently valid**; a card issued on or after the date is not currently valid. A frozen or pending-revocation ancestor (where the registry shows one) does not change the result for cards issued before the freeze began; **a card issued on or after the time the ancestor was frozen, and a frozen signer's own card, are `revocation_pending`** (`private_card_format.md §7.1`), so `is_currently_valid` is not `true` for them.
    - If no revocation counts, `is_currently_valid: true`.
22. If revocation data is stale beyond the configured freshness window, flag `revocation.data_freshness_seconds` accordingly and — per default policy — treat as rejection.

### Stage 5: Policy Compliance Check

23. Resolve the card's governing policy by the **policy reference inside its signed proof body**, `{ scid, version }` (`private_card_format.md §4.8`), never the policy's latest version. The policy at that version governs. Open the policy card through the ancestor list (`private_card_format.md §10.1`): the verifier fetches its DID log and blob from any press (or from the holder) with `BlobReader`, using a **fetch proof** (`private_card_format.md §6.3`; not the fetch token of offers), opens it with the content key from the ancestor list, and applies the inner version rule. The registry entry comes from `RegistryReader` (`press_registry.md §7`). A policy that cannot be fetched or opened is `unreadable` (`private_card_format.md §7.1`).
24. **Always** evaluate the card's field values against the `field_definitions` in that policy version. Then confirm **write-time authorization from the press certificate** (`press_registry.md §5.7`), not from any table of authorized presses:
    - Check the certificate of the card's registry entry for the version relied on: `gov_version` names a valid governance record, each commit is from a press listed in that record, the `q` computed from the record is met, and the certificate time lies inside the record's validity (`press_registry.md §7` step 5, §8.5). `approved_presses` and `PressAuthorizations` are not used.
    - Registration is itself the proof that the press check ran. The presses that certified the entry each evaluated the policy (`parties`, `update_policy`, issuance predicates) before approving (`press_registry.md §6.1` step 7), so a certificate with `q` valid commits proves the entry passed that check when it was written.
    - **Current press removal is contextual, not retroactively invalidating.** If a press that committed has since been removed from the governance record, the certificate still counts under the record it names (`press_registry.md §7`; a certificate counts only up to the time the next record took effect). The verifier MAY surface "certifying press since removed" as informational context, but MUST NOT set `policy_compliant: false` for it. A re-certified entry (`recertified: true`) counts only if its digest is on a committee-signed `recertified-list` (`press_registry.md §5.7`).
    - If any field value violates a `field_definitions` constraint, record `policy_compliant: false`.
    - If the certificate is missing, has fewer than `q` valid commits from listed presses, names an invalid governance record, or has a time outside the record's validity (after expiry, only trust-reducing content is accepted), record `policy_compliant: false` (`governance_expired` or `invalid` as the result, never the last unrevoked version).
    - If both pass, record `policy_compliant: true`.
25. **Non-compliance reporting:** If `policy_compliant: false`, the verifier MUST submit a non-compliance report to the **Press Registry Body** through its `PressClient` (the governance body that adds and removes presses, `press_registry.md §8`). A press must check a policy before approving an entry, so non-compliant content under a valid certificate means the presses that committed failed that duty. The report MUST include:
    - The registry entry and its **press certificate** (the evidence that the presses committed), and the signed head attestation.
    - The policy reference `{ scid, version }` used for evaluation.
    - The specific field(s) or certificate check that failed.
    - The `press` ids of the commits in the certificate, identifying the responsible presses.
    - The verifier's own card id, so the body can authenticate the report source.

    The report carries no content key and no decrypted card; a verifier does not send private content to the body unless the holder consents.
26. If the verifier additionally requires a relying-party predicate (e.g., the DCQL `mcard` query of a card login: `protocol-objects.md §8.1`, evaluated by `card_verifier.md §6.3`), evaluate it against the signer's chain. Predicate failure is a separate `policy_match` result and does not affect `policy_compliant` (a card can be policy-compliant but not match a relying party's specific predicate requirements).

### Stage 5a: Policy Creation Compliance (For Policy-Level Verification)

27. When verifying a policy card itself (rather than an ordinary issued card):
    - Walk the policy creation chain, alternating between the policy card's issuer card and that card's own policy, collecting all `policy_creation` field restrictions. At each step, use the policy reference `{ scid, version }` of the card under evaluation to read the policy version in force at issuance. Open each ancestor through the ancestor list (`BlobReader`, fetch proof, content key from the list, inner version rule, `private_card_format.md §10.1`), and verify issuer signatures with the key of the issuer's DID log at the time the key began (`private_card_format.md §2.3` step 5).
    - Confirm the policy's `field_definitions` satisfy every collected restriction.
    - If any restriction is violated, flag as non-compliant. Cards issued under a non-compliant policy inherit this flag.

### Stage 6: Annotation Lookup (Optional)

> **Not in alpha.** Third-party annotations on a chain are deferred (`card_verifier.md §7.6`). Until they return, this stage is skipped and `annotations` is `[]`. The EAS and IPFS source is dropped; a replacement is not yet designed.

28. If annotations are enabled by the verifier's configuration, read them through the source the annotation design names, as annotation cards of the card's chain, not from EAS.
29. Filter annotations by whether the annotation signer's chain validates to a trusted root. Walk the annotator's chain exactly as Stage 3 does: its ancestor list, fetch proofs, content keys from the list, the inner version rule.
30. Assemble annotation context for inclusion in the result. A failure to fetch or open one annotation is a non-fatal error; that annotation is omitted and no other stage is affected.

### Stage 7: Recipient-Set Check

31. Confirm the verifier's card mutable pointer appears in the `payload.recipients` array.
32. If absent, flag as `addressed_to_verifier: false` (the message is valid but was forwarded to this party rather than addressed directly).

### Stage 8: Replay and Freshness Check

33. Compute the message ID: `SHA3-256(canonical RFC 8785 JSON of payload)`.
34. Confirm the `payload.timestamp` is within the verifier's acceptable freshness window.
35. Confirm this message ID has not been seen before (replay prevention). If the ID has been seen, flag as replay.

### Stage 9: Holder Details Attachment (If Present)

36. If the envelope (or the `AuthenticationResponse` carrying it) has a `holder_details` attachment (`protocol-objects.md §36`), confirm `message_id` equals the message ID from step 33.
37. Confirm `holder_details.public_key` equals a `public_key` in `signatures`, and verify `holder_details.signature` over the canonical RFC 8785 JSON of the attachment (all fields except `signature`).
38. Validate standard fields against their types (`holder_details.md §1`). For `photo`, fetch the blob (via OHTTP or a relay where available), decrypt with `key`, and check `sha256`. A photo failure drops only the photo.
39. On any failure in steps 36–37, discard the attachment and set `holder_details.verified: false`. A failed or absent attachment never affects any other result field. An attachment on the `original_envelope` of a `ForwardPackage` is always discarded.

Holder details are self-asserted. They are reported separately from card fields, and clients MUST label them as provided by the holder.

---

## Structured Result (Per Signature)

```json
{
  "signer_card":              "<mutable pointer>",
  "signature_valid":          true | false,
  "chain_reaches_trusted_root": true | false,
  "scope_clean":              true | false,
  "revocation": {
    "status":                 "not_revoked" | "revoked" | "loud_revocation" | "unknown",
    "code":                   <integer | null>,
    "effective_date":         "<ISO 8601 | null>",
    "data_freshness_seconds": <integer>
  },
  "was_valid_at_signing_time": true | false,
  "is_currently_valid":        true | false,
  "policy_compliant":          true | false | null,
  "policy_match":              true | false | null,
  "non_compliance_reported":   true | false | null,
  "addressed_to_verifier":     true | false,
  "annotations":               [ ... ],
  "holder_details": {
    "present":       true | false,
    "verified":      true | false,
    "self_asserted": true,
    "fields":        { "<field>": "<value>" }
  }
}
```

`policy_compliant` is `null` if the policy snapshot could not be fetched (see Error Paths). `policy_match` is `null` when no relying-party predicate was specified. `non_compliance_reported` is `true` if a report was submitted to the Press Registry Body, `false` if submission failed, and `null` if no non-compliance was detected.

---

## Common Result Interpretations

The rows below about the signer's own card are unchanged; the next two rows are about a revoked ancestor and the last two about a frozen ancestor and an edit by a revoked issuer (0.4).

| Scenario | `was_valid_at_signing_time` | `is_currently_valid` |
|---|---|---|
| Card has no revocation entries | true | true |
| 8xx revocation, `effective_date` after signing timestamp | true | false |
| 8xx revocation, `effective_date` before signing timestamp | false | false |
| 9xx revocation, `effective_date` after signing timestamp | true | false |
| 9xx revocation, `effective_date` before signing timestamp | false | false |
| 1xx–7xx entry only (no revocation) | true | true |
| Ancestor (issuer) revoked, `effective_date` after the signer's card was issued | true | true |
| Ancestor (issuer) revoked, `effective_date` on or before the time the signer's card was issued | false | false |
| Ancestor (issuer) frozen, the signer's card issued on or after the freeze began (`revocation_pending`) | true | false |
| Signer's card version signed by a revoked issuer on or after her `effective_date` (`chain_unconfirmed`) | true | false |

---

## Postconditions

- A structured result is produced per signature in the envelope.
- The verifier has not contacted the signer or any intermediary other than the Press Registry Body (in the event of non-compliance).
- If any card was found `policy_compliant: false`, a non-compliance report has been submitted to the Press Registry Body.
- The verifier retains the result for application-layer decision-making. Validation returns facts; the application acts on them.

---

## Error Paths

| Condition | Resolution |
|---|---|
| A press or blob fetch for a chain link times out | Retry; if persistent, the result is `unavailable` (no signed answer), never `valid`; record in result |
| The presses cannot be reached for revocation data | Flag `data_freshness_seconds` as exceeding the freshness window; per default policy, treat as rejection |
| Sub-card document hash does not match the registry entry `doc`, the entry is not `active`, or the head attestation is stale (V5) | Hard rejection (`SUBCARD_DOC_MISMATCH`, `SUBCARD_NOT_REGISTERED`, `CERT_STALE`), `scope_clean: false`. A deregistered sub-card returns `SUBCARD_DEREGISTERED` with `deregistered_at`. |
| Any of `sub_signature`, `app_signature`, `holder_signature` fails, or a `key_ref` is not in its DID log (V4) | Hard rejection (`SUBCARD_*_SIGNATURE_INVALID`, `KEY_REF_UNKNOWN`), `scope_clean: false`. |
| Statement does not sign the holder identifier or `sub_obj` (V3b) | Hard rejection (`STATEMENT_HOLDER_MISMATCH`), `scope_clean: false`. |
| The primary card does not open with the sealed key, or its inner version, `prev` or DID identifier disagrees with the entry (V6) | Hard rejection (`CARD_UNREADABLE`, result `unreadable`); never fall back to an older version. The opened card not being the document's holder is `SUBCARD_HOLDER_MISMATCH`. |
| `holder.epoch` differs from the primary card's `subcard_epoch` (V7) | Hard rejection (`SUBCARD_EPOCH_STALE`), `scope_clean: false`. |
| App card is not in the governance keyring, does not open, is revoked, or breaks the login-service scope rule (V10) | Hard rejection (`APP_CARD_CHAIN_NOT_TRUSTED`, `LOGIN_SERVICE_SCOPE`), `scope_clean: false`. Applies even if the press accepted the sub-card at registration. |
| Presentation names another verifier, or its nonce is unknown or reused (V0) | Refused (`PRESENTATION_INVALID`, `NONCE_UNKNOWN`). |
| An ancestor's `blob` hash differs from the ancestor list, its listed key does not open it or match `key_commitment`, or its inner version rule fails | Abort the walk and record `chain_reaches_trusted_root: false` (`CHAIN_NOT_TRUSTED`); an unreadable latest version is `unreadable`, an uncollected new community key is `chain_unconfirmed`. |
| The ancestor list is exhausted and the terminal card is **not** a trusted root | Record `chain_reaches_trusted_root: false` (`CHAIN_NOT_TRUSTED`). |
| The policy version named by the card cannot be fetched or opened (`BlobReader` fails, or the key does not open it) | Policy compliance check cannot complete; set `policy_compliant: null` and treat as policy match failure (`unreadable` if the policy card will not open). Non-compliance reporting is skipped (cannot determine authority). |
| Press certificate missing, fewer than `q` valid commits from listed presses, or outside its governance record's validity | `policy_compliant: false` (`invalid` or `governance_expired`); report to the Press Registry Body (step 25). |
| Non-compliance report submission to the Press Registry Body fails | Set `non_compliance_reported: false` in result; verifier SHOULD retry. The card's `policy_compliant: false` status stands regardless. |
| Message ID seen before (replay) | Flag as replay; reject for authentication flows |

---

## npm API Reference

The concrete npm package API (function names and signatures) is out of scope for this process spec and will be defined in a dedicated npm-package specification. This document specifies the *verification procedure* (the stages above); the package surface that implements it is deferred.

---

## Related Specs

- `card_signing.md` — how the envelope being validated was produced
- `card_protocol_spec.md §7` — full feature spec for validating a signed statement
- `card_protocol_spec.md §8` — authentication flow (uses this validation process)
- `protocol-objects.md §5` — `SignedMessageEnvelope` object reference
- `protocol-objects.md §8` — `AuthenticationRequest` object reference
- `protocol-objects.md §9` — `AuthenticationResponse` object reference
