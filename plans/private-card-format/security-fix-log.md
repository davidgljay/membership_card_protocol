# Security fix log (Phase 3 fixes applied to the new spec set)

**Date:** 2026-12-31. **Files changed:** `specs/private_card_format.md` (0.3 to 0.4), `specs/press_registry.md` (0.3 to 0.4), `plans/private-card-format/design-subcards-open-offers.md` (revision 2 to 3). Nothing else was edited; the old-format specs are Phase 4. Nothing is committed.

**Abbreviations.** PCF = `private_card_format.md`, PR = `press_registry.md`, DSO = the design document. "Impl" means an implementation requirement written into PCF §13 or PR §13. Test numbers are in PCF §12 (85 to 129). Existing design tests 19 to 84 are unchanged.

**Owner decisions applied in the form the owner chose:** Q1 same-DID recovery with an advance recovery key (required for issuer, policy, root cards); Q3 separate limited keys for the app list and login-site list; Q4 issuer-signed link only, no 72-hour wait; Q5 community key change accepted and disclosed; Q7 no redaction on a revoked card (accepted risk 14); Q8 ML-DSA only for alpha DIDs with Ed25519 fallback; Q9 independent checkpoint and record holder; Q10 90-day records, trust-reducing actions after expiry. **Pending, written as recommendations and marked:** Q2 (2-of-3 committee), Q6 (7-day renewable freeze).

## High findings

| ID | Result | Where | Test |
|---|---|---|---|
| H1 | Applied (Q1) | PCF §3.5, §1.1, §3.2 (separate keys); DSO §1.8 | 98 |
| H2 | Applied, except item 1 **pending owner: Q2** (2-of-3); items 2 to 5 applied (limited keys per Q3, second place, 90 days, delay rule) | PR §8.1, §8.5, §1.1; PCF §11 | 119 |
| H3 | Applied in the owner's form (issuer-signed, no 72 h) | PCF §3.5, §7.3; DSO §1.8 | 106 |
| H4 | Applied; freeze **length pending owner: Q6** | PCF §7.2, §5; PR §5.4 | 101, 102 |
| H5 | Applied | PCF §2.2; DSO §1.9 V0 | 105 |
| H6 | Applied (recovery key outside keyring, notice to previous key, wallet alert, claim corrected, keyring-first). **Deferred:** the optional 72-hour delay on rotations without the recovery key (the review said "consider"; the owner called 72 hours unnecessary for links, and it slows honest emergencies) | PCF §3.2, §3.5, §13.2, §13.3; DSO §1.11 | 99, 100 |
| H7 | Applied (key change needs previous ML-DSA key or recovery key; "recovery process" removed; ML-DSA only in alpha per Q8; press checks full log and SCID) | PCF §3.2, §3.4; PR §6.3, §8.4 | 97 |
| H8 | Applied | PR §3.2, §5.7, §10, §8.1 (`auditors`); PCF §1.1 | 117 |
| H9 | Applied | DSO §1.11, §1.12 | 127 |
| H10 | Applied (journal, ordered replay, checkpoint compare, separate account) | PR §10.1, §13; DSO §1.7 | 118 |

## Medium findings

| ID | Result | Where | Test |
|---|---|---|---|
| M1 | Applied (stated plainly; avoid in alpha; two-step; Q5) | PCF §10.2, §6.5 | 111 |
| M2 | Applied (revoked stays revoked, final flag, issuer watching, text corrected) | PR §8.4, §6.4; PCF §7.1, §7.2 | 103 |
| M3 | Applied in the owner's form: **no redaction power**; consequence is accepted risk 14 | PCF §6.1, §14 | 104 |
| M4 | Applied (claim receipt) | DSO §2.7 step 14; PR §9.1 | 126 |
| M5 | Applied (`did_log` is a labelled hash) | PCF §4.0, §4.1 | 93 |
| M6 | Applied | DSO §1.2, §1.8 | 128 |
| M7 | Applied | DSO §2.6, §3.1; PR §9.1 | 126 |
| M8 | Applied (Q10) | PR §8.5; PCF §7.1 | 120 |
| M9 | Applied (eight results; impl rules) | PCF §7.1, §13.9 | 107 |
| M10 | Applied (impl) | PR §10.1, §13; DSO §2.5 | 123 |
| M11 | Applied (spec limits, impl rest) | PR §10.2, §10, §13 | 121 |
| M12 | Applied (one hash-input table, labelled form, test vectors, canonical rules) | PCF §4.0, §4.4 | 85, 95 |
| M13 | Applied | PCF §6.1, §7.1 | 114 |
| M14 | Applied (server attestation, app-list expiry) | DSO §1.13; PCF §13.12 | 122 |
| M15 | Applied (derived key pair, per-press check, new presses) | PCF §6.3 | 94 |
| M16 | Applied (envelope hash in blob header, deletable; tags from sealed secret; rotate receiving keys in impl) | PCF §4.0, §4.3, §13.10; DSO §2.5 | 90, 92 |

## Low findings

| ID | Result | Where | Test |
|---|---|---|---|
| L1 | Applied | DSO §1.8; PCF §13.13 | 129 |
| L2 | Applied (compare SCID, host allow-list, no names in path) | PCF §2.3, §3.3; PR §6.3, §8.1 | 108 |
| L3 | Applied | PCF §3.2, §13.14 | 109 |
| L4 | Applied (deterministic only in certified headers; randomised otherwise; random K rule) | PCF §4.3, §13.1 | 96 |
| L5 | Applied (press sealing key in the record, monthly rotation) | PR §8.1, §13.7 | 124 |
| L6 | Applied (impl: exact pin, `did:webvh:1.1`, second verifier) | PCF §3.4, §13.8; PR §13.11 | 125 |
| L7 | Applied (impl: test-only class) | PCF §13.11; PR §13.5 | 125 |
| L8 | Applied (show both dates) | PCF §7.2 | 103 |

## Earlier findings that were not yet in the spec text

| ID | Result | Where | Test |
|---|---|---|---|
| Crypto H1 (replayed old proof) | Applied (version and `prev` signed, AAD, inner version rule) | PCF §2.3, §4.0, §4.2; PR §6.1 | 86 |
| Crypto H2 (missing content) | Applied | PCF §6.1, §2.3 | 87 |
| Crypto M1 (signature over encrypted hash) | Applied (sign `content_commit`) | PCF §4.2 | 88 |
| Crypto M2 (ancestor list) | Applied | PCF §10.1 | 89 |
| Crypto M3 (envelopes in entries) | Superseded by the Phase 1 decision: envelopes in the blob header; applied | PCF §4.3 | 90 |
| Crypto M4 (fetch token) | Applied (see M15) | PCF §6.3 | 94 |
| Crypto M5 (weak tests) | Applied (impl) | PCF §13.6 | n/a |
| Crypto M6 (X-Wing) | Applied (impl) | PCF §4.3, §13.4 | n/a |
| Crypto L1, L2 | Applied | PCF §4.0 | 91 |
| Crypto L3 (strict parsing) | Applied | PCF §4.0 | 95 |
| Crypto L4 (key validation) | Applied (impl). **Upstream report to noble is an action for the team** | PCF §13.4 | n/a |
| Crypto L5 (typed contexts, card key input) | Applied | PCF §4.0, §13.5 | 85 |
| Crypto L6 (padding) | Applied (impl) | PCF §4.2, §13.7 | n/a |
| Crypto L7 (pin versions) | Applied (impl) | PCF §13.8 | 125 |
| Review-2 item 2 (blob covers what) | Applied (three hashes) | PCF §4.0, §4.2 | 85 |
| Review-2 item 4 (update header) | Applied | PCF §4.4 | 85 |
| Review-2 item 6 (certificate schema) | Applied | PR §5.7 | 116 |
| Review-2 item 7 (governance fields, `alg`, sealing key) | Applied | PR §8.1 | 119 |
| Review-2 item 17 (time) | Applied (clock in commit, (f+1)-th smallest) | PR §10 | 116 |
| Review-2 item 22 (revocation build and signing) | Applied (issuer's device builds; freeze) | PCF §7.2; PR §6.1 | 101 |
| Review-2 item 34 (deletion order format) | Applied | PCF §6.1 | 112 |
| Review-2 item 35 (deletion default, unit of deletion, update code) | Applied | PCF §6.1, §6.2 | 113 |

## Known defects fixed in the same pass (rule 3)

| Defect | Where |
|---|---|
| Registry key hash of the DID vs identifier; byte form | PCF §4.0; PR §2 |
| Blob hash and proof part definition | PCF §4.0, §4.2 |
| Certificate schema with time, signatures and `alg` | PR §5.7 |
| Governance record schema fields | PR §8.1 |
| n=1 alpha rules, explicit second-reader rule, `n = 2` availability, two-pass whenever `n >= 2`, reads formula | PR §1.3, §4, §6.2 |
| Key envelopes in the blob header | PCF §4.3 |
| Revocation freeze; press keeps no key | PCF §7.2; PR §5.4, §6.1 |
| Latest version never deletable | PCF §1.1, §6.1; PR §8.4 |
| Revoked never reactivate; issuer-signed pointer only | PCF §7.1, §7.3 |
| Cards non-transferable, no PII, no role-card concept | PCF §1.2; DSO already |
| Snapshot object dropped | PR §6.2 |
| Version header numbers (PCF 0.4, PR 0.4, wrong "0.2" reference) with changelog | Both headers, PCF §9 |
| "Risks accepted for alpha" (13 plus the new M3 risk) | PCF §14 |

## Counts

- **Findings in the review:** 10 high, 16 medium, 8 low = 34. Earlier findings: 14 crypto (H1, H2, M1 to M6, L1 to L7 counted as listed) plus 8 review-2 items = 22 rows.
- **Applied:** 34 of 34 review findings have text. Of these, **2 are partly pending owner** (H2 item 1: Q2; H4 length: Q6) and **1 has a deferred part** (H6 72-hour delay).
- **Earlier findings:** all 22 rows applied.
- **Deferred with reason:** H6 72-hour rotation delay; header-only fetch exact rule (opaque tags make it low risk; Phase 4); X-Wing not yet final (use when final); beta shared offer count and claim voting (design Phase 4, unchanged); log tooling choice (PR §12).
- **Pending owner:** Q2 (committee 2-of-3 keys), Q6 (freeze length). Text is marked `[pending owner: Q2]` and `[pending owner: Q6]` in PCF §7.2, §11 and PR §1.1, §8.1, §12.

## Things not resolved

- Q2 and Q6 are open. The independent holder (Q9) has no name yet (PCF §11 item 5, PR §12 item 10).
- The exact recipient-tag and header-only-fetch rule is stated in outline only (PCF §4.3).
- Test vectors: three are given (PCF §4.0); the AEAD and envelope vectors need the spike code (PCF §13.6).
- Some old-format wording in other specs, and the design's Phase 4 table (§3.2), still apply to specs that were not edited.
- A second full security review (Phase 3.5) is still to be run on this text, as the owner asked.

---

# Second security fix log (Phase 3.5 fixes, from `security-review-2.md`)

**Date:** 2026-12-31. **Files changed:** `specs/private_card_format.md` (0.4 to 0.5), `specs/press_registry.md` (0.4 to 0.5), `plans/private-card-format/design-subcards-open-offers.md` (revision 3 to 4), and this file. Nothing else was edited. Nothing is committed.

**Abbreviations** as above. New tests are 130 to 169 in PCF §12; some wording of tests 88, 91, 98, 99, 101, 102, 106, 107, 117 to 120 and 126 was amended with the old numbers kept. All byte and schema changes are listed in PCF §4.7 (W1 to W19) and must be frozen before test vectors are generated. Residual risks 15 to 22 are in PCF §14.

**Owner answers applied exactly as given** (`plans/milestones/private-card-3-decisions.md`, "Second security review answers"): 1 issuer-signed links with no co-signature for a single link and the issuer's recovery key above a daily limit; 2 policy and root cards revocable by the card above, not by their own daily key (recovery key may), members keep self-revocation, recovery requirement by function and not a type field; 3 freeze 7 days, one renewal, recovery key can still change keys; 4 people the policy names by card id may freeze; 5 a signed `revocation_pending` flag to anyone with a valid fetch proof; 6 the independent holder's time stamp is required before a trust-adding record takes effect, with a longer unwitnessed delay as fallback; 7 recovery-key rotations allowed after governance expiry; 8 names pending.

## High findings

| ID | Result | Where fixed | Test |
|---|---|---|---|
| H1 | Applied. Recovery hash at position 0 of every log entry's next-key hashes; `recovery_commitment` in the signed proof part; only the recovery key can change or remove it, and must commit a new one; presses and verifiers check the whole log | PCF §3.2, §3.5, §4.2; PR §6.1, §6.3, §8.4 | 99 (rewritten), 131 |
| H2 | Applied. Issuance block in every version; verifiers check it; test 88 corrected | PCF §2.1, §2.3, §4.2; PR §6.1, §6.4, §8.4 | 88, 132 |
| H3 | Applied (owner answer 1; no co-signature). Link in both cards; old card revoked with issuer-signed `successor`, new card `replaces`; issuer key current; notice to the old holder and other channels; per-issuer daily limit (20) with the recovery key above it; compromised rotation suspends links since a stated time | PCF §3.5, §7.3, §4.0; PR §10.2; DSO §1.8, §1.11 | 106, 136 to 139 |
| H4 | Applied. Offline recovery receiving key in the card; every issued card carries an envelope to the issuer's recovery receiving key; the recovery entry publishes a new receiving key; "destroy old receiving keys" defined; test 98 corrected. Header limit raised from 8 to 12 | PCF §3.5, §4.3 | 98, 130, 163 |
| H5 | Applied. Current-key rule and revoked-signer rule for every signed request, checked inside the transaction | PCF §4.0, §4.4; PR §6.1, §6.3, §8.4; DSO §0.2 | 133 |
| H6 | Applied (owner answer 2). Self-revocation of policy, root and issuing cards needs the recovery key or the card above; decided by function through a private press flag, not a type field; members keep self-revocation. **Deferred to Phase 4:** how beta readers other than the alpha press learn the flag (PCF §11 item 3, PR §12 item 12) | PCF §7.1, §3.5; PR §6.1, §8.4 | 135 |
| H7 | Applied (owner answer 6). Delay counted from the holder's time stamp, holder named in the previous record; applies to every trust-adding change; press removal immediate; 21-day unwitnessed fallback; result `governance_unwitnessed` | PR §8.1 to §8.3, §7; PCF §7.1 | 119 (amended), 140 to 143 |
| H8 | Applied (owner answers 3 to 5). 7 days, one renewal; 30-day cooldown; recovery-key key change with same content key and raised epoch; issuer cancel; compromised rotation ends older freezes; 10-minute orders with ids remembered 30 minutes; open-freeze limit with reserved capacity for complete revocations; `key_recipients` may freeze; signed `revocation_pending` flag; PCF and PR texts reconciled | PCF §7.2, §4.3, §7.1; PR §5.4, §7, §10.2 | 101, 102, 134, 150 to 154 |

## Medium findings

| ID | Result | Where fixed | Test |
|---|---|---|---|
| M1 | Applied (owner answer 7). Trust-reducing actions and recovery-key rotations accepted after expiry with valid certificates; never fall back past a head whose certificate fails; privacy cost stated | PR §5.7, §8.5, §10; PCF §7.1 | 120, 144 |
| M2 | Applied. Policy `key_recipients`, up to six card ids; named parties allowed to revoke may freeze | PCF §4.3, §7.2 | 153 |
| M3 | Applied. Fields frozen after revocation; date corrected only by the issuer with both dates kept; only the issuer sets `successor`; verifiers remember "seen revoked" | PCF §7.1; PR §8.4 | 103, 145 |
| M4 | Applied. Twelve results, lower-case, priority order, `invalid` with reason codes | PCF §7.1, §13 | 107, 146 |
| M5 | Applied. Minimum list version, current list through the holder, full schemas with `prev`, app counts only by its card chain, login sites public 24 hours first | PR §8.1; DSO §1.13 | 147 |
| M6 | Applied. Checkpoint, leaf, witness, `retired_presses`, attestation size and root, consistency check | PR §3.2, §5.7, §7, §8.1, §10 | 117, 148 |
| M7 | Applied. Primary-signed mailbox recipient list stored at the press; privacy table corrected | DSO §1.11, §1.14, §3.1; PCF §8 | 155 |
| M8 | Applied. Checkpoint with every trust-reducing action; committee-signed gap procedure; tombstones replay as success | PR §10, §10.1 | 118, 149 |
| M9 | Applied. Wallet takes `verifier` only from an authenticated source; `multi:` form for one-way messages | PCF §2.2, §13 | 105, 156 |
| M10 | Applied. Key current at publication stays acceptable; `action: "confirm"`; recovery rotation counts as compromised | DSO §2.5, §2.6, §2.11, §2.12; PR §9.1 | 126, 157 |
| M11 | Applied. Table of default limits; revocation orders limited per signer after the signature check; header fetch limited by card and address | PR §10.2, §13 | 121, 152, 158 |
| M12 | Applied. Hash table completed (envelope, fetch proof and seed, lists, checkpoint, leaf, receipts, offer package, orders, links, issuance block); `net` replaces `network_id`; link gets `kind`. **Vectors for the new rows come after §4.7 freezes** | PCF §4.0, §4.7; PR §8.1 | 159 |
| M13 | Applied. Private allowed-recipient list covered by the update header; requester proves its card id | PCF §4.3, §4.4; DSO §1.11, §3.1 | 160, 56 (amended) |
| M14 | Applied. Public deletion entry `{kind, net, obj, order_hash, prev}`; order served against a fetch proof; wrong sentence removed | PCF §6.1 | 161 |
| M15 | Applied. `as_of` is the Durable Object read time; cache cleared with every commit; 60-second maximum age; separate attestation key | PR §7, §8.1, §10.2 | 162 |
| M16 | Applied. Recovery after theft changes content and receiving keys; issuer's list of cards certified under a key and period; recovery key may change the epoch (E2) | PCF §3.5; DSO §1.8 | 163 |

## Low findings

| ID | Result | Where fixed | Test |
|---|---|---|---|
| L1 | Applied. Commitment includes `aad_hash`; vector 3 withdrawn and replaced; aad vector added. **The spike code `aead.ts` must be fixed (it uses a different, simpler commitment); noted in PCF §4.0 and §13 item 17** | PCF §4.0, §13 | 91 (amended) |
| L2 | Applied. Fetch proof has `v`, `kind`, `net` and a named context; the fetch key hash is in the update header; `ClaimRequest` carries the key | PCF §4.4, §6.3; DSO §2.12 | 164 |
| L3 | Applied. Envelope deletion order; a holder's order needs the issuer's agreement | PCF §4.3 | 165 |
| L4 | Applied (beta). Reader approval signs `(entry digest, now)` | PR §5.2, §6.1 | 166 |
| L5 | Applied. `OFFER_FROZEN` carries a reason | DSO §2.11; PR §9.1 | 157 |
| L6 | Applied. Freshness stamp format and context | DSO §1.12 | 167 |
| L7 | Applied. DSO cites PCF §4.4; "fetch proof" and "fetch token" separated and defined; Q2 no longer marked pending | DSO §0.2, §2.12; PCF, PR | n/a |
| L8 | Applied in text: no hardware-key promise; recovery and committee keys are ML-DSA-44. **Action for the team: check that a device that signs ML-DSA-44 inside itself exists** (PCF §11 item 4) | PCF §3.5, §11; PR §8.1 | 168 |
| L9 | Applied. Risk 14 states that a revoked self-issued card has no permitted updater | PCF §14 | 169 |

## Findings of section 1 (first-review fixes only partly done)

| Item | Result |
|---|---|
| First H6 (wallet theft claim was false) | Fixed by H1 and H4 above; PCF §3.5 text rewritten |
| First H8, H9, H10 (checkpoint, hot key, restore) | M6, M7, M8 |
| First M2, M3, M7, M8, M9, M11, M12, M15, M16 | M3, M10, M1, M4, M11, M12, L2, M13 |
| Crypto M1 contradicting crypto H1 | H2 (test 88 corrected) |
| Crypto L2 (commit to AAD, claim was false) | L1 |
| Q2 still marked pending | Closed; Q8 names remain pending |

## Residual risks (review-2 section 9)

Added as risks 15 to 22 in PCF §14, and risk 14 extended for L9.

## Counts (second review)

- **Findings:** 8 high, 16 medium, 9 low = 33. **All 33 have text.**
- **Deferred in part, with reason:** H6, the beta way of carrying the "issuing" flag to readers (needs the beta reader design; Phase 4). L8, the confirmation that a device signs ML-DSA-44 internally (an action for the team, not a text change). L1, the spike code fix and regenerated vectors (code work, after §4.7 is frozen). M12, vectors for the new table rows (same).
- **Pending owner:** Q8 only. The names of the second committee member and the independent holder stay marked `[pending owner: Q8]` in PCF §11 and PR §8.1, §12.
- **[TOUCHES DECISION] items** (H3 optional part, H7, M1) followed the owner's answers exactly (answers 1, 6, 7).

## Things not resolved

- Q8 names (second committee member, independent holder).
- Beta carrying of the issuing flag; hardware-key confirmation; spike code fix and the full vector set.
- The design document's Phase 4 table (§3.2) still lists specs that were not edited, including `wallet_backup_and_recovery.md`, which must adopt the account-key rule and now also the recovery receiving key.
- A short check of H1 to H8 and the byte changes (review-2 §8, item 5) is still to be run on this text; the owner asked for another full review after the implementation.
