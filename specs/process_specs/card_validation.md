# Card Validation from a Signed Statement — Process Spec

**Version:** 0.4 (draft)  
**Date:** 2026-12-31  
**Status:** Draft  

**Changelog (0.4, R5-M6 of the fifth targeted check):** Stage 4 steps 19 to 21 now match `private_card_format.md §7.1` and `§10.2` exactly on four points: (1) a card issued on or after the time its issuer was frozen, and the frozen card itself, is `revocation_pending` (a card issued before it stays valid); (2) a version of a card signed by an updater whose governing `effective_date` is on or before that version's certificate time is `chain_unconfirmed` until an issuer or a listed revoker re-signs a newer version, and a holder's own later update does not clear it; (3) only the date-setting party (the card above, or the next card up that is not revoked) may backdate a revocation, a member that has issued nothing may date its own at most 24 hours back, and a date later than the certificate time plus 30 seconds is refused; (4) a date is corrected with the **recovery key of the date-setting party or of a higher card that is not revoked**, never with the revoked card's own recovery key. The table of results has two new rows. Nothing else is changed; Stage 2 is replaced in Phase 4.

**Changelog (0.3, R4-H3 of the fourth security review):** Stage 4 steps 19 to 21 are aligned with `private_card_format.md §7.1` and `process_specs/card_updates.md §Revocation Semantics`: a revocation of an **ancestor** card (the issuer, the policy card or a card above them) affects only the cards issued on or after its effective date; cards issued before it stay valid. Only a revocation of the signer's own card is compared with now. Nothing else in this spec is changed; the rest of Stage 2 is replaced in Phase 4 (`plans/private-card-format/design-subcards-open-offers.md §3.2`).

**Changelog (spec-consistency Phase 2):** Fixes #22, #26, #27, #28, and Decision (a) — added Stage 2 capability/expiry/attestation-level checks (matching `card_verifier.md`'s `CAPABILITY_NOT_GRANTED`/`SUBCARD_EXPIRED`/`ATTESTATION_LEVEL_INSUFFICIENT`), `revocation.status` enum alignment, non-compliance report field alignment, and explicit hard-reject language for `CARD_NOT_FOUND`/`DECRYPTION_FAILED`. See `plans/spec-consistency/inconsistencies/phase-2-consolidated-fixes.md`.

> **Terminology note.** This spec now uses "card" as the canonical term per the Naming Convention.

---

## Overview

Card validation is the process by which a recipient or service verifies a `SignedMessageEnvelope` produced by the card signing process. Validation answers four questions per signature: Is the signature cryptographically valid? Was the signing card valid at the time of signing? Is the signing card currently valid? Does the signed statement meet the relying party's policy requirements?

The process is fully independent — any party with access to IPFS and the Arbitrum One registry can perform it without contacting the signer, press, or any intermediary.

---

## Actors

| Actor | Role |
|---|---|
| **Verifier** | The recipient or service evaluating the signed statement |
| **Signer** | The card holder who produced the envelope (passive — no action required during verification) |

---

## Preconditions

- The verifier holds the `SignedMessageEnvelope` to be verified.
- The verifier has connectivity to IPFS (for chain and policy document fetches) and the Arbitrum One RPC (for current registry state and revocation data).
- The verifier has a configured list of trusted roots.

---

## Stages

Verification is executed per `SignatureEntry` in the envelope's `signatures` array. All stages should be run; the structured result is assembled from the outcomes of all stages.

### Stage 1: Signature Validity

1. Extract the `public_key` from the `SignatureEntry`.
2. Canonically serialize the `payload` object per the same rules used during signing (RFC 8785 JSON Canonicalization Scheme — see `card_protocol_spec.md` Appendix A).
3. Verify the `signature` field against the canonical serialization using the `public_key`. **No network call is required for this stage.**
4. If verification fails, record `signature_valid: false` and proceed to next stages (the chain may still be informative).

### Stage 2: Sub-Card to Primary Card Link

5. Derive the signer's registry address as `keccak256(public_key)` from the `SignatureEntry`, and resolve it on the Arbitrum One registry. **If no `CardEntry` exists for the derived address, this is a hard rejection — record `scope_clean: false` and abort Stage 2** (matching `card_verifier.md §7.2` step 2, error code `CARD_NOT_FOUND`).
6. Derive the leaf card's content key as `HKDF-SHA3-256(public_key, info="card-content-v1")` (where `public_key` is from the `SignatureEntry`) and decrypt the leaf card document fetched from IPFS. The signer's public key is sufficient to decrypt the leaf card. **If AES-GCM authentication fails, this is a hard rejection — record `scope_clean: false` and abort Stage 2** (matching `card_verifier.md §7.2` step 4, error code `DECRYPTION_FAILED`).
   a. **Capability check** (`protocol-objects.md §16` step 1): confirm the message type being verified (`payload.type`; `payload.message` for a generic signed document with no `type`) appears in the decrypted `SubCardDocument`'s `capabilities` array. **If it does not, this is a hard rejection — record `scope_clean: false` and abort Stage 2.** This check applies only when validating a `SignedMessageEnvelope`; it does not apply to a bare card-status check with no message to check against.
   b. **Expiry check** (`protocol-objects.md §16` step 2): if `valid_until` is present on the `SubCardDocument`, confirm it has not passed as of now. **If it has, this is a hard rejection — record `scope_clean: false` and abort Stage 2.** Absent `valid_until` means no expiry.
7. Read `holder_primary_card_pubkey` and `app_card_pubkey` from the decrypted `SubCardDocument`. These are untrusted hints; apply the binding checks before use:
   a. Confirm `keccak256(holder_primary_card_pubkey)` equals the `holder_primary_card` pointer address stored in the sub-card document. **If the addresses do not match, this is a hard rejection — record `scope_clean: false` and abort Stage 2.**
   b. Confirm `keccak256(app_card_pubkey)` equals the `app_card` pointer address stored in the sub-card document. **If the addresses do not match, this is a hard rejection — record `scope_clean: false` and abort Stage 2.**
8. Derive the primary card's content key as `HKDF-SHA3-256(holder_primary_card_pubkey, info="card-content-v1")` and decrypt the primary card document from IPFS. **If AES-GCM authentication fails, this is a hard rejection — record `scope_clean: false` and abort Stage 2.**
9. Confirm the sub-card appears in the primary card's `active_subcards` field (`protocol-objects.md §1.1`): derive `keccak256(entry_pubkey)` for each entry in `active_subcards` and confirm one of them equals the sub-card's own registry address (from step 5). **If the sub-card's address is not present, this is a hard rejection — record `scope_clean: false` and abort Stage 2**, independent of the on-chain `SubCardEntry.active` flag checked in step 11 (a sub-card could in principle be on-chain-active but absent from the directory if the two ever desync; absence from `active_subcards` is treated as a hard rejection regardless of the on-chain flag's value). If `active_subcards` is absent from the primary card entirely, treat it as an empty directory — no sub-card can pass this check.

   **Verifiers MUST also confirm, whenever they encounter a code-510/511/512 `LogEntry` on the primary card's own log (e.g., when auditing how `active_subcards` reached its current state), that the entry's `intent_signature` was produced by the primary card's own holder key.** A 510/511/512 entry signed by any other party (including the card's own issuer) MUST be rejected — this authorization is hardcoded per `protocol-objects.md §1.1` and is not subject to the governing policy's `update_policy`. This is a MUST, not a SHOULD: no relying-party configuration can relax it.
10. Verify the primary card holder's ML-DSA-44 signature on the sub-card registration using `holder_primary_card_pubkey`.
11. Confirm the sub-card is currently active in the on-chain registry: look up `SubCardRegistrations[sub_card_address].active`. If `active == false`, record `scope_clean: false`.
11a. **Attestation-level check** (`protocol-objects.md §16` step 11): confirm `attestation_level` is `"T2"`, unless it is `"T1"` and `"T1"` is accepted by the verifier's configuration for the governing policy (default: only `"T2"` is accepted). **If neither condition holds, this is a hard rejection — record `scope_clean: false`.**
12. Verify `app_signature` is valid (using `app_card_pubkey` already in hand from step 7b). The runtime verifier then **independently re-walks the `app_card`'s own certification chain on every verification** — this is not a one-time check performed only at registration: derive the app card's content key as `HKDF-SHA3-256(app_card_pubkey, info="card-content-v1")`, fetch and decrypt the app card document from IPFS, and walk its `ancestry_pubkeys` hop by hop (the same per-hop address-binding, decryption, and signature checks used in the Stage 3 primary-card chain walk) until the chain reaches the governance authority's app-certification policy root configured as `VerifierConfig.appCertificationRoot`. **Hard-reject with `APP_CARD_CHAIN_NOT_TRUSTED`** — record `scope_clean: false` and abort Stage 2 — if the chain exhausts without reaching the configured root, or exceeds `maxChainDepth`. The press also performs an equivalent check before submitting `RegisterSubCard` (see `press.md §5.4`), but that registration-time check is an **early gate, not a substitute** for this runtime re-walk: on-chain registration of the sub-card (`sub_card_doc_cid` on the `SubCardEntry`) is not treated as sufficient proof on its own, so a sub-card whose `app_card` traces to an uncertified or wrong root is rejected here even if a press incorrectly (through bug or compromise) already registered it.
13. If any link in Stage 2 cannot be confirmed, record `scope_clean: false`.

### Stage 3: Chain Walk (Historical Validity)

14. Read `ancestry_pubkeys` from the now-decrypted primary card (obtained in Stage 2 step 8). This array is set at primary card issuance, covered by all three of the primary card's signatures, and ordered from immediate parent up toward root. The walk from the primary card to the trusted root proceeds entirely via the primary card's own `ancestry_pubkeys` — the sub-card's `holder_primary_card_pubkey` field (§16) served to unlock the primary card at the sub-card boundary; subsequent ancestor hops use those cards' own `ancestry_pubkeys` fields. Note: the `app_card_pubkey` field in `SubCardDocument` is NOT used in the Stage 3 walk — the app-certification chain is a separate chain, walked independently in Stage 2 step 12 up to `VerifierConfig.appCertificationRoot`, using the app card's own `ancestry_pubkeys` rather than the primary card's.
15. Walk the issuer chain from the primary card to a trusted root using both `ancestry_pubkeys` (for pubkey/content-key derivation) and the **cached chain array** of version CIDs (for parallel IPFS fetches). **Termination condition:** before processing each iteration, check whether the next on-chain address to resolve is present in the `PolicyAuthorizerKeys` table. If it is, the chain has reached a registered trusted root — stop the loop and proceed to step 16. Equivalently, when the current card's `ancestry_pubkeys` is `[]` (the root base case): check whether the current card's own on-chain address is registered in `PolicyAuthorizerKeys`. If yes, the walk terminates successfully at this card. If `ancestry_pubkeys` is `[]` and the card is **not** in `PolicyAuthorizerKeys`, the chain is exhausted without reaching a trusted root — proceed to step 17. For each non-empty ancestor entry:
    a. Take the next entry from `ancestry_pubkeys` (the ancestor's ML-DSA-44 public key hint).
    b. Derive the expected on-chain address as `keccak256(entry_pubkey)` and confirm it equals the on-chain address being resolved (the mutable pointer from the prior link). **If the address does not match, the array entry is forged or incorrect — reject and abort the chain walk.**
    c. Derive the ancestor's content key as `HKDF-SHA3-256(entry_pubkey, info="card-content-v1")` and decrypt the ancestor card document from IPFS. **If AES-GCM authentication fails, reject and abort.**
    d. Verify the card's issuer (or offer), holder (or claim) and press signatures per `protocol-objects.md` §1.0a and §1.0b. The issuer's key is the card's own `ancestry_pubkeys[0]`. This applies to the primary card and every ancestor. *(Reworded 2026-12-11, D24.)*
    e. *(Moved 2026-12-11, D25.)* Scope attenuation is a sub-card check: the sub-card's `capabilities` must be within its primary card's policy `subcard_capabilities`. It runs with the other sub-card checks (`card_verifier.md` §7.2 step 13a), not in this chain walk.
    f. Confirm the chain array entry matches the per-link issuer reference (chain array is a hint; per-link on-chain addresses are authoritative).
16. If the chain reaches a trusted root (a card whose on-chain address is in `PolicyAuthorizerKeys`), record `chain_reaches_trusted_root: true`.
17. If any link fails verification (address mismatch, decryption failure, invalid signature, or scope violation), or if `ancestry_pubkeys` is exhausted (including the `[]` case) and the terminal card's address is **not** in `PolicyAuthorizerKeys`, record `chain_reaches_trusted_root: false`.

### Stage 4: Revocation Check (Current Validity)

18. Resolve all mutable pointers in the chain on Arbitrum One **in parallel**.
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

23. Resolve the card's governing policy using the `policy_id` CID **embedded in the CardDocument** (not the policy's current mutable pointer head). The policy snapshot at issuance governs.
24. **Always** evaluate the card's field values against the `field_definitions` in the policy snapshot. Confirm the issuing/signing press's authorization by consulting the **on-chain `PressAuthorizations` table** (via `GetPressAuthorization` / `IsPressActive` on the registry contract) for the card's `policy_id` address. On-chain `PressAuthorizations` is **authoritative** for press authorization — this is the normative check (see `ARCHITECTURE.md` ADR-011). The IPFS `approved_presses` array from the policy snapshot may be consulted as an advisory cross-check (a point-in-time hint): where the two sources diverge, **on-chain `PressAuthorizations` governs**. This check runs for every verified card regardless of flow type — presses are trusted to issue compliant cards, but that trust is audited here.

    **Authorization-at-write-time is proven by on-chain registration.** The registry contract's write gate (`registry_contract.md §6.1`) rejects any `RegisterCard`, `UpdateCardHead`, or `ClaimOpenOffer` call whose press is not `active` in `PressAuthorizations` at write time. The card's existence in `CardEntries` (and each log-head update recorded there) is therefore proof that the writing press was authorized when it wrote. The verifier does not need to — and cannot, from stored `PressAuthEntry` state — reconstruct a historical authorization window.

    **Current revocation is contextual, not retroactively invalidating.** The verifier MAY read the current `PressAuthorizations` entry (`GetPressAuthorization`) to determine whether the press has since been revoked (`active = false`, `revoked_at` set). Consistent with revocation semantics (see `card_updates.md §Revocation Semantics`), a press that is currently revoked does **not** retroactively invalidate cards it correctly registered while it was active — those cards remain valid. The verifier MAY surface "issuing press subsequently revoked" as informational context, but MUST NOT treat it as cause to set `policy_compliant: false` for a card that was properly on-chain registered.

    - If any field value violates a `field_definitions` constraint, record `policy_compliant: false`.
    - If the on-chain `PressAuthorizations` table has **no entry** for this `(policy_id, press_address)` pair, record `policy_compliant: false`. (No entry means the press was never authorized; the card could not have been validly registered.)
    - If both pass, record `policy_compliant: true`. A currently-revoked press (`active = false` with an entry present) does not itself cause `policy_compliant: false` — on-chain registration is the proof of write-time authorization.
25. **Non-compliance reporting:** If `policy_compliant: false`, the verifier MUST submit a non-compliance report to the **Press Registry Body** (the governance body that authorizes and revokes presses — see `ARCHITECTURE.md` ADR-011). A press is required to verify content before posting it, so non-compliant content on-chain means the responsible press failed that duty and should be held accountable (up to `RevokePress`). The report MUST include:
    - The full `SignedMessageEnvelope` (as evidence of the issued card).
    - The `policy_id` CID used for evaluation.
    - The specific field(s) or press authorization check that failed.
    - The `press_signature` / press card identifying the responsible press.
    - The verifier's own card mutable pointer (so the body can authenticate the report source).
26. If the verifier additionally requires a relying-party predicate (e.g., the DCQL `mcard` query of a card login — `protocol-objects.md §8.1`, evaluated by `card_verifier.md §6.3`), evaluate it against the signer's chain. Predicate failure is a separate `policy_match` result and does not affect `policy_compliant` (a card can be policy-compliant but not match a relying party's specific predicate requirements).

### Stage 5a: Policy Creation Compliance (For Policy-Level Verification)

27. When verifying a policy card itself (rather than an ordinary issued card):
    - Walk the policy creation chain — alternating between the policy card's holder card and that card's own policy — collecting all `policy_creation` field restrictions. At each step, use the `policy_id` CID from the card under evaluation to fetch the policy snapshot in effect at issuance. Use `ancestry_pubkeys` from each policy card to decrypt ancestor cards and verify issuer signatures, applying the same binding check (`keccak256(entry_pubkey)` must equal the on-chain address being resolved).
    - Confirm the policy's `field_definitions` satisfy every collected restriction.
    - If any restriction is violated, flag as non-compliant. Cards issued under a non-compliant policy inherit this flag.

### Stage 6: Annotation Lookup (Optional)

28. Query EAS (Ethereum Attestation Service) on Arbitrum One for third-party annotations on cards in the chain.
29. Filter annotations by whether the annotation signer's chain validates to a trusted root. To walk an annotator's chain, read `ancestry_pubkeys` from the annotator's decrypted card and apply the same binding check and content-key derivation as in Stage 3.
30. Assemble annotation context for inclusion in the result.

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
| IPFS fetch for a chain link times out | Retry; if persistent, flag chain as unverifiable and record in result |
| Arbitrum RPC unavailable (revocation data) | Flag `data_freshness_seconds` as exceeding the freshness window; per default policy, treat as rejection |
| `holder_primary_card_pubkey` binding check fails (`keccak256(holder_primary_card_pubkey)` ≠ `holder_primary_card` address) | Hard rejection — record `scope_clean: false` and abort Stage 2. The hint is forged or incorrect. |
| AES-GCM authentication failure when decrypting primary card using `holder_primary_card_pubkey` | Hard rejection — record `scope_clean: false` and abort Stage 2. The key does not match the primary card ciphertext. |
| `app_card_pubkey` binding check fails (`keccak256(app_card_pubkey)` ≠ `app_card` address) | Hard rejection — record `scope_clean: false` and abort Stage 2. The hint is forged or incorrect. (Note: after this binding check passes, the runtime verifier also uses `app_card_pubkey` at step 12 to decrypt the app card and re-walk its certification chain — see the `APP_CARD_CHAIN_NOT_TRUSTED` row below.) |
| `app_signature` verification fails (using `app_card_pubkey`) | Hard rejection — record `scope_clean: false` and abort Stage 2. |
| `app_card` certification chain does not reach `VerifierConfig.appCertificationRoot` (chain exhausted or exceeds `maxChainDepth`) | Hard rejection — record `scope_clean: false` and abort Stage 2 with error code `APP_CARD_CHAIN_NOT_TRUSTED`. Applies regardless of whether the press already accepted this `app_card` at `RegisterSubCard` time. |
| Sub-card found inactive in on-chain registry (`active == false`) | Record `scope_clean: false`. The sub-card has been deregistered. |
| Sub-card's address absent from primary card's `active_subcards` | Hard rejection — record `scope_clean: false` and abort Stage 2, independent of the on-chain `active` flag. |
| A 510/511/512 log entry on the primary card's log is not signed by the primary card's own holder key | Hard rejection of that log entry — MUST reject regardless of the governing policy's `update_policy`. |
| `ancestry_pubkeys` entry address mismatch (`keccak256(entry_pubkey)` ≠ on-chain address) | Hard rejection — abort chain walk and record `chain_reaches_trusted_root: false`. The array entry is forged or incorrect. |
| `ancestry_pubkeys` entry yields AES-GCM decryption failure on ancestor ciphertext | Hard rejection — abort chain walk and record `chain_reaches_trusted_root: false`. The key does not match the ancestor card. |
| `ancestry_pubkeys` is `[]` and the card's own address is **not** in `PolicyAuthorizerKeys` | Record `chain_reaches_trusted_root: false`. The chain is exhausted without reaching a trusted root; the `[]` value is valid but the terminal card is not a registered trusted root. |
| Cached chain array version CIDs differ from current link state | Per-link on-chain addresses are authoritative; use those and flag the discrepancy |
| Policy snapshot at `policy_id` CID unavailable on IPFS | Policy compliance check cannot complete; set `policy_compliant: null` and treat as policy match failure. Non-compliance reporting is skipped (cannot determine authority). |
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
