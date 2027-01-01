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
| M9 | Applied (eight results in 0.4; twelve in 0.5 and 0.6; impl rules) | PCF §7.1, §13.9 | 107 |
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

- Q2 and Q6 are open. The independent holder (Q9) has no name yet (PCF §11 item 1, PR §12 item 10).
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
- **Pending owner:** Q8 only. The names of the second committee member and the independent holder stay marked `[pending owner: Q8]` (now `P3.5-8`) in PCF §11 and PR §8.1, §12.
- **[TOUCHES DECISION] items** (H3 optional part, H7, M1) followed the owner's answers exactly (answers 1, 6, 7).

## Things not resolved

- Q8 names (second committee member, independent holder).
- Beta carrying of the issuing flag; hardware-key confirmation; spike code fix and the full vector set.
- The design document's Phase 4 table (§3.2) still lists specs that were not edited, including `wallet_backup_and_recovery.md`, which must adopt the account-key rule and now also the recovery receiving key.
- A short check of H1 to H8 and the byte changes (review-2 §8, item 5) is still to be run on this text; the owner asked for another full review after the implementation.

---

# Third security fix log (Phase 3.7 fixes, from `security-review-3.md` and `consistency-scan.md`)

**Date:** 2026-12-31. **Files changed:** `specs/private_card_format.md` (0.5 to 0.6), `specs/press_registry.md` (0.5 to 0.6), `plans/private-card-format/design-subcards-open-offers.md` (revision 4 to 5), and this file. Nothing else was edited. Nothing is committed.

**Abbreviations** as above. `R3-` ids are findings of review 3. All byte and schema changes are W20 to W34 in PCF §4.7. New tests are 170 to 207 in PCF §12; earlier tests amended in place with their numbers kept are 13, 98, 101, 103, 104, 117, 130, 145, 147, 150, 152, 154, 158, 162 and design tests 37, 38, 48. Residual risks 23 to 28 are in PCF §14. Pending owner: only the names (`[pending owner: P3.5-8]`).

**Owner answers applied exactly as given** (`plans/milestones/private-card-3-decisions.md`, "Third security review answers"): 1 standby press key replaces a lost or stolen one without the 7-day wait once the independent holder has seen the record; 2 issuer revoked, cards stay valid if certified before the revocation effective date (8xx quiet, 9xx loud, "compromised since" backdates, earliest effective date governs), each policy names another party who can revoke; 3 revoked cards follow the same update rules as any card, integrity fields stay frozen; 4 two committee keys by one person allowed in alpha, communities told; 5 no recovery key for changing an existing successor link; 6 the independent holder keeps a full copy of the public log; header-only fetch stays; stapled certificates cut from alpha.

## High findings

| ID | Result | Where fixed | Test |
|---|---|---|---|
| R3-H1 | Applied. Readers recompute the allowed-recipient list and refuse an update omitting the issuer, the issuer's recovery receiving key, a `key_recipients` entry or an auditor (`ALLOW_LIST_INCOMPLETE`); the press serves the frozen head's header to the signer of a valid freeze whatever the list says | PCF §4.3, §7.2 item 4; PR §6.1, §8.4; DSO §1.11 | 170 |
| R3-H2 | Applied. Fixed checkpoint cadence (60 seconds when the log grew, hourly); no checkpoint by action kind; alarms and backup messages follow the same rule | PR §3.2, §10, §13.17; PCF §1.1 (test 13, 117) | 171, 13, 117 |
| R3-H3 | Applied. Only `updateKeys` and `nextKeyHashes` may change; deactivation, witness, method, portable refused; one `updateKeys` matching a commitment; missing `nextKeyHashes` unchanged; `versionTime` window; epoch +1 at most; uncertified later entries ignored; 8 reserved entries and a daily recovery allowance for the recovery key only; 10-minute recovery hold | PCF §3.2, §4.6; PR §6.3, §8.4, §10.2; DSO §1.8 | 172 to 175 |
| R3-H4 | Applied. Recovery receiving key hash carried in the DID log like position 0; readers require the issuer-recovery and own-recovery envelopes; issued-card index sealed to the recovery receiving key, notices sealed to it, no compaction until `issued-ack`; test 130 starts with no list | PCF §3.2, §3.5, §4.3, §5; PR §6.1; DSO §1.11, §3.1 | 176, 177, 130 |
| R3-H5 | Applied. Last 50 versions and 16 KiB / 32 KiB of blob size reserved; revocation and clean update never refused for caps or the daily limit; warning at 800 versions or 80% of size | PCF §4.6; PR §8.4, §10.2; DSO §1.11 | 178 |
| R3-H6 | Applied (owner answer 1). Standby press keys listed in advance, emergency swap record effective once the holder has seen it, removed press's final checkpoint is the holder's last counter-signed one, planned change by the same path. **The three cases must be rehearsed before the first real card** | PR §8.1, §8.2, §10; PCF §14 risk 28 | 179 to 181 |

## Medium findings

| ID | Result | Where fixed | Test |
|---|---|---|---|
| R3-M1 | Applied. `signer: "recovery"` and `recovery_public_key` in the header and link; exception in §4.0; hash form; no new commitment for non-log requests | PCF §3.2, §4.0, §4.4, §7.3 | 182 |
| R3-M2 | Applied. `rotation_kind` and `compromised_since` in the proof part, recovery key only; sites re-check at each login and every 24 hours | PCF §4.2, §3.5; PR §6.1; DSO §2.6 | 183 |
| R3-M3 | Applied in the owner's form (answer 5): one step at a time, only for an account still bound to the old card, notice to both cards, **no recovery key for changing a link**; accepted risk 24 | PCF §3.5, §7.3, §14 | 184 |
| R3-M4 | Applied. Fixed "none" value at position 0, replaceable once, disclosed | PCF §3.2, §14 risk 26 | 185 |
| R3-M5 | **Deferred, disclosed.** Risk 20 now says a hostile press can raise a member's standing; issuer-signed fields are required before beta (PCF §11 item 5) | PCF §14, §11 | 186 (placeholder) |
| R3-M6 | Applied. Cooldown per card for everyone except the issuer's own signer cooldown; frozen press accepts the revoked version from the freeze's signer; one recovery-key entry per freeze | PCF §7.2 items 6, 7; PR §5.4 | 187, 150 |
| R3-M7 | Applied. Holder named in version 1; shipped records count as seen for new installs; receipts travel beside the record; date-only renewal accepted after expiry. **The holder's name itself is pending owner (P3.5-8)** | PR §8.1, §8.2, §8.5 | 188 |
| R3-M8 | Applied (owner answer 2). Cards certified before the issuer's revocation effective date stay valid; 9xx or "compromised since" backdates; earliest governs; policies name another party who can revoke; PCF §7.1 "destroys every member's chain" withdrawn, DSO §2.6 and test 58 and `card_updates.md` agree | PCF §7.1, §1.1; DSO §2.6 | 189, 58 |
| R3-M9 | Applied (owner answer 3). Removal-only restriction removed everywhere; same update rules; frozen integrity fields now include the revoked flag, issuance block, `replaces`, `recovery_receiving_key` and ancestor list; risk 25 | PCF §6.1, §7.1, §14; PR §8.4 | 190, 103, 104, 145 |
| R3-M10 | Applied as an accepted risk (owner answer 4). One person may hold two committee keys in alpha; communities told; PR §8.5 reworded | PR §1.1, §8.1, §8.5; PCF §14 risk 23, §11 | 191 |
| R3-M11 | Applied. A verifier with the key sends a fetch proof with every head lookup for the card and each card above it; the press answers pending or not; no signed answer gives `unavailable`. Staples are cut, so their gap is moot in alpha | PCF §2.3, §7.2 item 10; PR §7 | 192, 154 |
| R3-M12 | Applied. Storage budget with a trust-reducing reserve; blobs and certificates outside the Durable Object; notices encrypted once and wrapped per device; queue-full rule | PR §10.2; DSO §1.11 | 193 |
| R3-M13 | Applied (owner answer 6). Independent holder keeps a full copy of the public log; gap record schema lists exact card ids; affected issuers told | PR §3, §3.2, §8.1, §10, §10.1; PCF §1.1 | 194 |
| R3-M14 | Applied in part. Byte layouts for each row and a worked example computed now; the full vector set stays code work after §4.7 is frozen (W20 to W34 added) | PCF §4.0, §4.7; DSO §2.2 | 195, 159 |
| R3-M15 | Applied. Outside time source, 5 minutes; `signed_at` at most 2 minutes ahead; ids remembered to expiry plus 10 minutes; `CLOCK_SKEW` returns the press time | PCF §7.2 item 1; PR §10 | 196 |

## Low findings

| ID | Result | Where fixed | Test |
|---|---|---|---|
| R3-L1 | Applied. 0.5 objects never valid in a 0.6 network; `min_format`, `did_methods`; only a record switches the Ed25519 fallback | PR §8.1; PCF §3.4 | 197 |
| R3-L2 | Applied. Generic `REFUSED` until the permission check | PCF §7.2 item 12; PR §6.1 | 198 |
| R3-L3 | Applied. At most three auditors, six `key_recipients`; refused at publication | PCF §4.3; PR §10.2 | 199 |
| R3-L4 | Applied. Revoked holder may delete its own older content; revoked primary's last key may deregister sub-cards | PCF §4.0, §6.2; DSO §1.6 | 200 |
| R3-L5 | Applied. Journal list completed | PR §10.1 | 201 |
| R3-L6 | Applied. Head attestation, "revision 5" and `mcp/gov/` prefixes unified | DSO §1.9, PR §9.1, PCF §4.0 | n/a |
| R3-L7 | **Deferred (code).** Rules written for our own verifier; the `own.mjs` fix is Phase 5 work | PCF §13 items 21; test 206 | 206 |
| R3-L8 | Applied in text (key list with owner, storage, backup, rotation, loss). **Rehearsal is an action for the team before the first real card** | PR §8.6, §13.20 | 207 |
| R3-L9 | Applied. `(epoch, seq)` compared together | DSO §1.11, §1.12 | 202 |
| R3-L10 | Applied. Only allowed recipients count against a card's header allowance | PR §10.2 | 203 |
| R3-L11 | Applied. New card's holder sends the old card's current key | PCF §7.3 | 204 |
| Metadata note | Applied. PCF §8 table | PCF §8 | n/a |

## Owner questions (review 3, section 9)

| Q | Answer | Result |
|---|---|---|
| 1 | Yes | Applied (R3-H6) |
| 2 | Yes, if the issuer card was valid when it issued | Applied (R3-M8) |
| 3 | Same update rules | Applied (R3-M9) |
| 4 | Accepted risk | Applied (R3-M10) |
| 5 | No recovery key | Applied (R3-M3) |
| 6 | Yes | Applied (R3-M13) |
| Header-only fetch stays, staples cut | Not answered; applied as suggested | Applied (R3-M11, scan) |

## Consistency scan (`consistency-scan.md`)

| Items | Result | Where |
|---|---|---|
| **Breaking (8):** 2.1, 3.1, 3.2, 3.3, 3.4, 3.5, 4.1, 5.1 | All fixed. Test 48 points to PR test 11; head attestation has one definition (PR §7); offer AAD defined and in the key; one prefix `mcp/gov/` and list contexts in §4.0; `revocation_pending` keys; update header as JSON; `FREEZE_COOLDOWN` in §7.2 item 7; PCF §7.2 Beta sentence | DSO §3.3, §1.9, §2.2, §1.13; PCF §4.0, §4.4, §7.2 |
| **Confusing (21):** 1.1, 1.2, 1.3, 1.4, 1.6, 1.7, 1.12, 2.2, 2.3, 2.4, 3.6, 3.7, 3.8, 3.9, 3.10, 4.2, 4.3, 4.4, 5.2, 5.3, envelope budget | All fixed. Review-id legend and "DSO Qn" labels; `sealed_keys` and `card` spellings; `v` and `kind` added; receipt and witness contexts; beta approval signs `now`; one chain code; codes versus results; `STATEMENT_HOLDER_MISMATCH`; committee-capture wording; `P3.5-8`; auditors capped at three | DSO §0.1b, §0.2, §0.5 to §0.7, §1.5, §1.9, §2.12; PCF §4.0, §4.3, §12; PR §5.7, §8.5 |
| **Cosmetic (11):** 1.5, 1.8, 1.9, 1.10, 1.11, 3.11, 3.12, 3.13 | Fixed. 4.5 and 5.4 needed no change; the other cosmetic items had no separate action | DSO, this file, PCF §4.0 |

## Counts (third review)

- **Findings:** 6 high, 15 medium, 11 low = 32, plus the metadata note. **Applied: 29 of 32.** Applied in part: M14 (vectors are code work). **Deferred:** M5 (disclosed for alpha, required before beta), L7 (code), and the rehearsals of H6 and L8 (actions before the first real card). Scan: 8 of 8 breaking and 21 of 21 confusing fixed.
- **Pending owner:** only the names of the second committee member and the independent holder, `[pending owner: P3.5-8]` (PCF §11 item 1, PR §8.1, §8.6, §12 item 10).
- **Not resolved:** the beta carrying of the issuing flag; hardware-key confirmation; spike and `own.mjs` code fixes; the full vector set after §4.7 freezes; issuer-signed fields before beta; the other specs of design §3.2 (Phase 4).
- **Next:** the short check of these edits that review 3 section 8 item 5 asks for (one test per attack, tests 170 to 181 and 187 to 192), then the full review the owner asked for after implementation.

---

# Fourth security fix log (Phase 3.9 fixes, from `security-review-4.md`)

**Date:** 2026-12-31. **Files changed:** `specs/private_card_format.md` (0.6 to 0.7), `specs/press_registry.md` (0.6 to 0.7), `plans/private-card-format/design-subcards-open-offers.md` (revision 5 to 6), `specs/process_specs/card_validation.md` (0.2 to 0.3, Stage 4 only, for R4-H3), and this file. Nothing else was edited. Nothing is committed.

**Abbreviations** as above. `R4-` ids are findings of review 4. All byte and schema changes are W35 to W48 in PCF §4.7; the schemas are in the new PCF §4.8. New tests are 208 to 238 in PCF §12; earlier tests amended in place with their numbers kept are 102, 124, 130, 143, 145, 147, 154, 177, 178, 179, 189 and design test 58. New implementation items are PCF §13 items 27 to 33 and PR §13 items 21 to 25. Residual risks 29 to 33 are in PCF §14 (risks 18, 22 and 28 extended). Pending owner: only the names (`[pending owner: P3.5-8]`), and the independent holder as before.

**Owner answers applied exactly as given** (`plans/milestones/private-card-3-decisions.md`, "Fourth security review answers"): 1 only the card above may backdate the revocation of a card that has issued others, and it may correct a mistake with its recovery key (a card's own recovery key cannot backdate its own revocation); 2 policies list several issuers and revokers (or the rule "all cards under this policy can revoke"), never single cards, policies are updatable to add people, and after an issuer is revoked another named party may revoke her members, move them to new cards and stop her receiving new versions; 3 all three committee keys may activate the standby without the 21-day wait if the independent holder is unreachable; 4 the committee may choose an earlier checkpoint as the last trusted one for a stolen key and the standby re-certifies the honest entries after it; 5 a frozen issuer's existing members still show valid, and only cards issued after the freeze began show `revocation_pending`.

## High findings

| ID | Result | Where fixed | Test |
|---|---|---|---|
| R4-H1 | Applied. The committed recovery key can fetch its own card's header (`header-challenge` with `signer: "recovery"`), whatever the allowed list says; the check is defined (hash form against position 0 of the latest certified entry, press, 60-second window, nonce; the commitment is not used up); recovery steps rewritten from step 0; test 130 starts with only the DID and the two paper keys | PCF §3.5, §4.0, §4.3; DSO §1.11, §3.1 | 208, 209, 130 |
| R4-H2 | Applied (owner answer 1). A card that has issued others cannot backdate its own revocation with any of its own keys; only the card above may backdate (a root: a committee-signed record); the card above corrects a mistake with its recovery key (the one exception to "earliest governs"); a member that issued nothing may date at most 24 hours back; `BACKDATE_NOT_ALLOWED`; the wallet shows how many cards a date would invalidate | PCF §7.1, §4.0, §4.8; PR §6.1, §8.4 | 210 to 212, 145 |
| R4-H3 | Applied (owner answer 5). One table for PCF §7.1 and §10.2 and for `card_validation.md` Stage 4: each ancestor's governing date and any freeze are compared with the **version 0 certificate time of the card below**; `ISSUED_AFTER_ISSUER_REVOKED`; a frozen issuer's existing members show `valid` (note), only later cards and the frozen card itself show `revocation_pending`, using the new `frozen_since` in the signed answer; a version signed by an issuer on or after her date is `chain_unconfirmed`; a revocation carries only an effective date (`compromised_since` stays on rotations); policy cards and roots follow the same rule | PCF §7.1, §7.2 item 10, §10.2, §4.0; PR §7; `card_validation.md` steps 19 to 21 | 213 to 216, 154, 189 |
| R4-H4 | Applied. The monthly sealing keys leave the governance record. The press publishes them itself, signed by its certificate key (`press-sealing-keys`); each key lives at most 31 days, the next is published at least 7 days before expiry, and the last published key stays usable for trust-reducing requests until replaced and is never destroyed first; the standby publishes a fresh set before it serves; a missed record renewal no longer stops revocation | PR §8.1, §8.2, §8.5, §8.6, §13.7, §13.21; PCF §4.7 W38, §14 risk 32 | 217, 218, 124 |

## Medium findings

| ID | Result | Where fixed | Test |
|---|---|---|---|
| R4-M1 | Applied. A complete revocation by anyone allowed to revoke is accepted during a freeze and ends it; stated once in PCF §7.2 item 7 and referred to from PR §5.4 | PCF §7.2; PR §5.4 | 219 |
| R4-M2 | Applied (owner answer 2). Every policy lists at least two cards that may revoke (each with an envelope), or the rule "all cards under this policy may revoke" plus two listed cards; never a single card; `POLICY_REVOKERS_MISSING`; policies updatable to add people and every later version of an existing card must carry the new party's envelope; after an issuer is revoked another named party may revoke her members, sign the link (`policy_party`), be the issuer of the new card, and publish a version without her envelope | PCF §4.3, §3.5, §7.1, §7.3, §14 risks 29, 33; PR §6.1 | 220, 221 |
| R4-M3 | Applied (owner answer 4). For a stolen key the committee names an earlier counter-signed checkpoint; the standby re-certifies the honest entries after it from the journal (also after the default checkpoint for a lost key), keeping original times, with a published list; alarm after 1 hour without a counter-signature, no trust-adding writes after 24 hours | PR §8.1 (`swap`), §8.2, §5.7, §3.2; PCF §14 risk 28 | 222, 179, 180 |
| R4-M4 | Applied (owner answer 3). Future-dated receipts are ignored; the 21-day fallback runs from first sight whatever the receipts say; all three committee keys may activate the standby without the holder (`route: "committee-3"`) | PR §8.2; PCF §14 risk 28 | 223, 224, 143 |
| R4-M5 | Applied. `issued-ack` needs the recovery key; readers check both recovery values for any card used to issue, and for policy and root cards; the two "none" values are replaced together once | PCF §3.2, §3.5, §4.0; PR §6.1 | 225, 177 |
| R4-M6 | Applied. The first revocation is accepted beyond every cap; after it 50 more versions and 5 a day; recovery limits listed once in PCF §3.2; 16 more ordinary log entries after a recovery; "never refused" text dropped | PCF §4.6, §3.2; PR §8.4, §10.2 | 226, 178 |
| R4-M7 | Applied in text. One combined status lookup counted once, own allowance for known login sites, status lookups need no nonce, nonces outside the main object. **The numbers (60 seconds, 600 an hour) are to be tuned by the load tests** | PCF §2.3; PR §7, §10.2, §13.24 | 227 |
| R4-M8 | Applied. The wallet suggests the freeze start as the date when a frozen card is revoked; only the card above may use it (owner answer 1); residual in risk 30 | PCF §7.1; risk 30 | 228 |
| R4-M9 | Applied (the largest piece). New PCF §4.8: DID document (one signing key, one receiving key, update key distinct, no other members), proof part, content part, issuance block in two forms (`direct`, `offer`), `key_possession`; formulas for `allow_list_hash` and `statement_hash`; successor link fields; `swap` and `press-sealing-keys` in PR §8.1. **Open-offer cards read as `invalid` today because §2.3 step 5 demanded an issuer signature over terms she never signs; the `offer` form fixes it.** The byte vectors for these objects are code work after §4.7 freezes (deferred, see counts) | PCF §4.8, §2.3, §4.0, §4.2, §3.2; PR §8.1; DSO §2.7 step 10, §2.11 | 229, 159, 195 |
| R4-M10 | Applied. A `list-witness` receipt for each login-site list version; the 24 hours count from `seen_at`; the previous list is kept if the holder is unreachable | PR §8.1; PCF §4.7 W42 | 230, 147 |
| R4-M11 | Applied. The combination table is PCF §7.2 item 13; hold never delays a revocation; holder deletions refused during a freeze; anyone allowed to revoke finishes a freeze; current ancestor keys travel with an update to a revoked card; link certified after a backdated date does not count; risk 18 extended | PCF §3.2, §6.2, §7.1, §7.2, §7.3, §3.5, §14 | 231 |
| R4-M12 | Applied. A freeze, renewal, cancel or expiry clears the head cache; the 60-second limit applies to the pending answer | PCF §7.2 item 10; PR §7 | 232 |
| R4-M13 | Applied. The issuer's key is dated from the issuer's registry entries; a public `entries` endpoint for cards | PCF §2.3 step 5; DSO §3.1 | 233 |
| R4-M14 | Applied in text. 200 new cards per issuing card per day, alarm at 80%, 1 GiB storage per community. **The numbers are proposals to be tuned by load tests** | PCF §4.6; PR §10.2 | 234 |

## Low findings

| ID | Result | Where fixed | Test |
|---|---|---|---|
| R4-L1 | Applied. Public version numbers added to risk 22 | PCF §14 | n/a |
| R4-L2 | Applied. Exact text of the "none" value and the `recoveryReceivingKeyHash` "none" value, and two vectors | PCF §3.2, §4.0 | 235 |
| R4-L3 | Applied. `u64be` for versions in hash inputs; a list of card ids is one sorted part per id | PCF §4.0 | 235 |
| R4-L4 | Applied. One date format; base64url with leftover bits refused | PCF §4.0 | 235 |
| R4-L5 | Applied. `key_recipients` entries are `{card, scid}` | PCF §4.3 | 236 |
| R4-L6 | Applied. The first DID log entry may not hold a witness, `deactivated` or non-portable | PCF §3.2 | 235 |
| R4-L7 | Applied (settled by R4-M2: the "at least two revokers" check is computed from the policy text) | PCF §4.3 | 236 |
| R4-L8 | Applied. One rule for order ids (expiry plus 10 minutes, at least 30 minutes) | PCF §13 item 19 | 237 |
| R4-L9 | Applied. A recovery hold is allowed after governance expiry | PR §8.5 | 237 |
| R4-L10 | Applied. The two long paragraphs of PCF §3.5 and §7.1 are split into lists; the overlap of tests 102 and 150 is removed (cooldown only in 150) | PCF §3.5, §7.1, §12 | 102, 150 |

## Review items outside the numbered findings

| Item | Result |
|---|---|
| "Hourly" wording in PR §1 item 4, §1.3 and §13 item 8 (review 4 §1, R3-H2 note) | Fixed |
| Owner question 1 to 5 (§10) | All applied as the owner answered (table above); question 2 as refined by the owner |
| Review 4 §7: a state model of one card before press code | **Deferred**, because a model and a property test catch these combinations better than reading: written as test 238 and as the first task of Phase 5 |
| Review 4 §8 condition 4: one person checks the changed text only | An action for the next session, not a text change |

## Counts (fourth review)

- **Findings:** 4 high, 14 medium, 10 low = 28. **Applied in text: 28 of 28.** Applied in part, the rest deferred to implementation tests because tests catch it better: **M7 and M14** (the numeric limits are proposals; load tests set them), **M9** (the schemas are written; the byte vectors need code after §4.7 freezes).
- **Deferred:** the one-card state model (test 238, Phase 5); vectors for the new objects (code); the byte-for-byte second-implementation comparison for L2 to L4 and M13 (code). Carried over unchanged: the beta carrying of the issuing flag; hardware-key confirmation; issuer-signed fields before beta; the other specs of design §3.2 (Phase 4) except Stage 4 of `card_validation.md`.
- **Pending owner:** only the names of the second committee member and the independent holder, `[pending owner: P3.5-8]`. The review item that the independent holder is now a working service with a named backup is noted in PR §8.1 as before and is part of the same open question.
- **Not resolved:** the `card_validation.md` Stage 2 text (still old format, Phase 4); the old-format spec `card_updates.md` was not edited (it already matches the owner's rule); how readers other than the alpha press learn that a card issues (beta).
- **Next:** the check of the changed text only (review 4 §8 item 4), then the Phase 5 start: state model, test 208 and 217 first.

---

# Fifth security fix log (Phase 3.11 fixes, from `security-review-5.md` and `consistency-scan-2.md`)

**Date:** 2026-12-31. **Files changed:** `specs/private_card_format.md` (0.7 to 0.8), `specs/press_registry.md` (0.7 to 0.8), `plans/private-card-format/design-subcards-open-offers.md` (revision 6 to 7), `specs/process_specs/card_validation.md` (0.3 to 0.4, Stage 4 only, for R5-M6), and this file. Nothing else was edited. Nothing is committed.

**Abbreviations** as above. `R5-` ids are findings of review 5. All byte and schema changes are W49 to W58 in PCF §4.7. New tests are 239 to 257 in PCF §12; earlier tests amended in place with their numbers kept are 145, 153, 154, 208, 211, 212, 220, 221, 222, 224, 229 and 236. New implementation items are PCF §13 items 34 to 40 and PR §13 items 26 to 28. Residual risks 34 to 36 are in PCF §14 (risks 28, 31 and 33 extended or corrected). Pending owner: only the names (`P3.5-8`, owner answer 8 of the fourth round: candidates are being discussed).

**Owner answers applied exactly as given** (`plans/milestones/private-card-3-decisions.md`, "Fifth targeted check answers"): 1 if the card above is revoked the next card up may correct the dates it set, and a policy may define a range of cards that can update it; 2 no limit imposed by the protocol on "all cards under this policy can revoke", issuers, revokers and updaters are defined arbitrarily by the policy author, with a warning for authors, permission to revoke does not grant issuing or successor-link signing, and notary actions are a future extension; 3 shutting out a revoked issuer is optional and never required to revoke an issuer; 4 after a stolen press key recent cards may show "cannot be confirmed" until wallets reconnect.

**Interpretation to confirm.** The check `POLICY_REVOKERS_MISSING` stays (an earlier answer: several people can revoke), but the rule "all cards under this policy may revoke" now satisfies it **alone**, and listed cards count only if they are not revoked. If the owner meant to drop the check altogether, delete the sentence in PCF §4.3 and test 220.

## High findings

| ID | Result | Where fixed | Test |
|---|---|---|---|
| R5-H1 | Applied (owner answer 1). Date-setting party: the card above, or the next card up that is not revoked (the committee at the top); a higher card that is not revoked may correct a date with its recovery key; a revocation signed on or after its signer's own governing date reads as its certificate time; policies may name a range of updaters (`parties.updaters`); backdating uses the daily key and correction the recovery key, stated with the reason; risk 31 extended to the daily key | PCF §7.1, §4.0, §4.3, §4.8; PR §6.1, §8.4; risk 31 | 239 to 241, 211, 212 |
| R5-H2 | Applied (owner answer 2). No protocol limit on "all cards under this policy may revoke" or on issuers, revokers and updaters; plain warning for policy authors; permission to revoke does not give issuing, link signing, being the issuer of the new card, freezing or envelope removal (separate powers: `parties.issuers`, `parties.link_signers`, listing in `key_recipients` and `parties.revokers`); test 153 corrected; notary actions named as a future extension; risk 35 | PCF §4.3, §4.8, §7.1, §7.2 item 2, §7.3; PR §6.1 | 242, 243, 153, 220, 236 |

## Medium findings

| ID | Result | Where fixed | Test |
|---|---|---|---|
| R5-M1 | Applied (owner answer 3). Revoking an issuer needs no key change; the shut-out is an optional step with a new content key (exclusion change); a revoked card is never a required recipient, whichever list names it; the "at least two" count ignores revoked cards; risk 33 and test 221 corrected | PCF §4.3, §7.1, §14 risk 33; PR §6.1 | 244, 221, 220 |
| R5-M2 | Applied (owner answer 4). The swap takes effect at once at the chosen checkpoint; later entries are `chain_unconfirmed` with the new reason `RECERTIFICATION_PENDING`; each wallet sends its content key again sealed to the standby, which runs the full checks; the committee signs a separate `recertified-list` in batches; exception to the time rule stated for re-certified certificates; journal revocations, freezes and deletions stay in force; risk 36 | PR §8.2, §5.7, §8.1; PCF §7.1, §14 risks 28, 36 | 245, 246, 222 |
| R5-M3 | Applied. The three-key route needs only the journal and publishes to the holder later; an emergency swap is accepted after expiry and may set new dates; a `committee-3` record may change nothing else | PR §8.2, §8.5 | 247, 224 |
| R5-M4 | Applied. `requester` in the header challenge; pending answer JSON with `frozen_since`; own context `mcp/card/v1/proof-issuer`; offer form of the terms; stated `kind` exception for proof part, content part and terms; `ancestor_keys` field; `recertified` and `original_leaf`; one policy schema (`parties`); `status_per_hour`; `purpose` on the fetch proof | PCF §4.0, §4.3, §4.8, §7.2, §7.1; PR §5.7, §8.1 | 248, 208, 229, 154 |
| R5-M5 | Applied. A date correction and the first successor link have their own allowance outside the 50 versions and 5 a day | PCF §4.6, §7.1, §7.3; PR §8.4, §10.2 | 249 |
| R5-M6 | Applied. `card_validation.md` 0.4 matches PCF §7.1 on the four differences; the claim of sameness is removed; `card_protocol_spec.md`, `card_verifier.md` and `card_updates.md` added to the Phase 4 list | `card_validation.md` Stage 4; PCF §7.1; DSO §3.2 | 250 |
| R5-M7 | Applied as an accepted alpha risk plus a rule: a holder's own update does not clear the condition; only an issuer or a listed revoker re-signing does; the wallet of whoever sets the date lists the cards edited after it; risk 34 | PCF §7.1, §14 | 251 |
| R5-M8 | Applied. `retired_roots: [{scid, effective_date}]`; a chain that ends at a retired root is checked by the same table | PR §8.1; PCF §7.1 | 252 |

## Low findings

| ID | Result | Where fixed | Test |
|---|---|---|---|
| R5-L1 | Applied. The 24 hours of a member are a stated second exception; W36 amended | PCF §7.1, §4.7 | 253 |
| R5-L2 | Applied. A date later than the certificate time plus 30 seconds is refused (`REVOCATION_DATE_IN_FUTURE`) | PCF §7.1, §7.2 item 12; PR §6.1 | 253 |
| R5-L3 | Applied. Sealing-key list has `seq`; `SEALING_KEY_STALE`; the certificate key of an expired record still checks the list | PR §8.1 | 254 |
| R5-L4 | Applied. The recovery header fetch has its own 10 an hour per card | PCF §4.3; PR §10.2 | 254 |
| R5-L5 | Applied. `min_format` example is the current format; an earlier format is never valid under a later `min_format` | PR §8.1 | 255 |
| R5-L6 | Applied. The wallet also counts cards, and policy cards, that would become `chain_unconfirmed` | PCF §7.1 | 255 |
| R5-L7 | Applied. A policy party above the daily limit signs with its own recovery key (`policy_party_recovery`) | PCF §7.3, §4.0 | 243 |
| R5-L8 | Applied. Stated in DSO P5 and the checks A1 to A8: an open offer is refused if any ancestor is revoked; existing members stay valid | DSO §2.11 | 256 |
| R5-L9 | Applied. A friendly revocation dated now ends the freeze; the date-setting party then uses its recovery key to set the earlier date | PCF §7.1, §7.2 item 7 | 255 |

## Owner questions (review 5, section 5)

| Q | Answer | Result |
|---|---|---|
| 1 | Yes, and a policy may name a range of updaters | Applied (R5-H1) |
| 2 | No limit by the protocol; warn authors; notary actions later | Applied (R5-H2) |
| 3 | Optional | Applied (R5-M1) |
| 4 | Yes | Applied (R5-M2) |

## Consistency scan 2 (`consistency-scan-2.md`)

| Items | Result | Where |
|---|---|---|
| **Confusing (3):** 3.1, 3.2, 3.3 | All fixed. `frozen_since` in the pending answer of §7.2 item 10 and in W29; `press` and `card` in the fetch proof; the revocation order's `signer_card`; the proof part's `updater_ref` | PCF §4.0, §4.7, §4.8, §6.3, §7.2 |
| **Cosmetic (14):** 1.1, 1.2, 1.3, 2.1, 3.4, 3.5, 3.6, 4.1, 6.1 fixed; 1.4, 2.2, 4.2, 4.3, 5.1, 5.2 needed no action beyond 1.3 | File tags in PR §13 item 25 and PCF W6; "(now `P3.5-8`)" in the third table; "(PCF 0.5)" in DSO §3.3; `<date>` placeholders; offer form of the terms in the layout list; `min_format` example; one table of press refusal codes (PCF §7.2 item 12); R4-M9 row cites step 10 and §2.11 | PCF, PR, DSO, this file |

## Counts (fifth review)

- **Findings:** 2 high, 8 medium, 9 low = 19. **Applied: 19 of 19.** Scan: 3 of 3 confusing and 9 of 9 actionable cosmetic items fixed.
- **Deferred to implementation tests:** byte vectors for the new fields, the state model of test 257, the load tuning of the numeric limits (unchanged from review 4), the rehearsal of the swap with `RECERTIFICATION_PENDING`.
- **Pending owner:** only the names of the second committee member and the independent holder (`P3.5-8`).
- **Not resolved:** `card_validation.md` Stage 2 (old format, Phase 4); `card_protocol_spec.md`, `card_verifier.md` and `card_updates.md` still state the old chain-date rule (Phase 4); the beta carrying of the issuing flag; hardware-key confirmation; issuer-signed fields before beta.
- **Next:** the specs are ready to be frozen for Phase 4 and 5 once one person has checked each edit against the review's list (review 5 section 6).

## Phase 5.1 findings

| Finding | Fix | Where | Test |
|---|---|---|---|
| Phase 5.1 finding Q-proof-length: the proof part of a revoked version is about 40 bytes longer, so a press can tell a revocation from an update (test 13) | **Applied (owner delegate decision).** Optional-by-value `padding` member in the proof part, same encoding and rule as the content part; the canonical proof part is padded to a multiple of 1024 bytes (minimum 1024); presses accept a proof ciphertext only if (length - 16) is a multiple of 1024. Format and press registry go to 0.9 | PCF §4.2, §4.8, §13 item 7, W59, risk 37; `press_registry.md` 0.9 | 13 (revoked and ordinary blob sizes are equal) |

## Phase 5 findings (round 0.10)

Source: `plans/milestones/private-card-5-summary.md` section A, items 1 to 7 (blocking for Phase 6), with `press-core/SPEC-QUESTIONS.md` and `press-service/SPEC-QUESTIONS.md`. Specs go from 0.9 to 0.10. Wire changes W60 to W66. Decisions are the owner delegate's; nothing marked [OWNER] in the summary (storage-key custody, clock clamp, freeze renewal, private sub-card record) was changed.

| Finding | Fix | Where | Code and tests |
|---|---|---|---|
| A1 Q-policy-source, Q-policy-members: no policy content schema; production provider failed closed (`POLICY_UNKNOWN`) | **Applied.** One policy document, versioned (`v: 1`), strict, `parties` inside, all members the code reads (`auditors`, `deletion_permissions`, `subcard_capabilities`, `subcard_max_validity_days`, `max_active_subcards`, `accept_t1`, `dns_admin`, `allow_open_offers`, `open_offer_limits`; older predicate members carried, not evaluated), kept in `fields["mcp.policy"]` of the policy card. Ancestor-key reader rule: exactly one ancestor entry for the reference, card id = H(scid), entry blob = certified blob, open proof and content with the listed key, parse strictly, otherwise unknown. `subcard_capabilities` absent or empty allows none (code reading; replaces "absent means no limit" of `protocol-objects.md`, flagged) | PCF §4.8, §10.1, W60, §13 item 41; PR 0.10 | `press-core/src/policy.ts` (`policyDocumentSchema`, `parsePolicyDocument`, `findPolicyAncestor`), `press-service/src/policy.ts` (reader), `Press.policyOf` reads ancestors when no policy is injected; offers read the policy from the bundle (publish), the claimed card (claim) and `policy_chain` (policy-holder revoke); tests `policy.test.ts`, `policy-suite.ts`, `offer-suite.ts` (round 0.10) |
| A2 Q-none-prefix: spec `zQm...`, library `Qm...` | **Applied.** Wire form (DID log, proof part, comparisons) is `QmaLb9...`; `z` + that text is display only | PCF §3.2 row of §4.0, vector table, test 235, W65 | already the code's form; fixtures and test 85 unchanged |
| A3 Q-sealed-key, Q-prev-key: envelope form of `sealed_keys` and `prev_sealed_key` | **Applied.** `{tag, sealed, [seq]}`, X-Wing random form to the sealing key, nonce of the proof blob header of the version it opens; `sealed_key`, `prev_sealed_key`, `version_keys`, `sealed_keys`, `ancestor_keys` described | PCF §4.4, §7.2, W63 | unchanged |
| A4 Q-offer-core | **Applied.** Offer core v2 schema, offer id, registry key, details hash copied from the design document | PCF §4.8, W61 | fixture `objects.json` `offer-core`, second implementation |
| A5 Q-offer-fields, Q-offer-contexts, Q-contexts | **Applied.** All contexts and labels the code uses and 0.9 did not list are in the §4.0 tables (offer publish, delete, claim, update; deletion receipt, agreement; revocation order-hash; log node, empty, checkpoint-hash, misconduct; env-rand; issued nonce; backup; sub-card) | PCF §4.0, W62 | new hash vectors in `hash-vectors.json`, reproduced by `second_impl.py` |
| A6 Q-deletion-entry | **Applied.** Entry `{kind, net, obj, order_hash, prev}`, `prev` zero, certificate version 0; `reason` `[a-z0-9_]{1,64}` (no list fixed); `expires_at` at most 365 days (the code's cap) | PCF §6.1, W64 | unchanged |
| A7 Q-attest-proof, Q-dns-admin | **Applied.** Alpha ships T1 only (`accept_t1`), T2 refused, `dns_admin` is a policy flag | PCF §4.8, W66 | unchanged |

Not changed (owner decisions kept as they are): Q-storage-key-takeover, Q-clock-clamp, Q-freeze-renewal and Q-cooldown, Q-subcard-private.

## Code review findings (round 0.11)

Source: `plans/private-card-format/security-review-code.md`. Branch `claude/fixes-6-5`, one commit per finding, each with its failing test first. Specs go from 0.10 to 0.11, wire changes W67 to W78. Nothing marked [OWNER] in `private-card-5-summary.md` (storage-key custody, clock clamp, freeze renewal and cooldown, private sub-card record) was changed. Fixtures and `second_impl.py` needed no change: no byte format, hash input or fixture object changed (the result names are not in the fixtures).

**Owner-delegate decisions, provisional (David's recommendations, not yet confirmed):** (1) reading a card's DID from the public log needs proof, so a scan cannot map entries to DIDs and PCF §8 stands (W67, M1); (2) a card past `valid_until` is not `valid`; it gets the distinct result `expired` (W68, M2).

| Finding | Status | Change | Spec | Tests |
|---|---|---|---|---|
| C1 forged DID entries after the certified one | Fixed | `checkDidLog` keeps the entries up to the certified one | W70 | `card-verifier/test/ports.test.ts` |
| C2 recovery key taken from an uncertified log | Fixed | a recovery key counts only if it matches the certified log | W70 | `recovery-forgery.test.ts` |
| C3 revoked cards and date correction | Fixed | `UPDATER_REVOKED`, `ISSUER_REVOKED`, date lower bound, correction by the date-setting chain only | W69 | `press-service/test/review-suite.ts` |
| C6 backtracking patterns | Fixed | linear-time rule at press and verifier, 4096 value cap | W71 | `policy-regex.test.ts`, review-suite |
| C9 restore loses a freeze | Fixed | journal-head note, checkpoint required, behind-holder closes | W74 | review-suite, `takeover-suite.ts` |
| C4 notices readable by anyone | Fixed | route removed | W72 | `http-suite.ts` |
| C5 addresses and nonces in the journal | Fixed | volatile keys outside the journal, daily keyed address hash | W73 | review-suite |
| C7, C8 production config | Fixed | fail closed `PRESS_NOT_CONFIGURED`, no repeated-byte seeds, timer and backup required, `wrangler.jsonc` without keys | W75 | `unit/production.test.ts`, `do.test.ts` |
| M1 DID readable by card id | Fixed, provisional decision 1 | POST with the DID or a proof. **Follow-up:** wallet-service `federation/binding.ts` card migration calls `signingKey(card_hash)` without a DID and now fails closed | W67 | all suites (scid arguments) |
| M2 expired card read as valid | Fixed, provisional decision 2 | result `expired`; only the main card's `valid_until` is checked | W68 | `card.test.ts`, `revocation.test.ts` |
| M3 issuing card cannot be revoked by its recovery key | Fixed | `self_recovery` signer, no backdating | W69 | review-suite |
| M4 governance witness and active time | Fixed | later witness added; active record by time | W77 | review-suite, integration e2e |
| M5, M6 claim rows and token | Fixed | rows deleted after the window, token used when a signed claim is refused later | W78 | `offer-suite.ts` |
| M7 app list trusted without a verifier | Fixed | fail closed without `appListVerifier` | none | `subcard.test.ts` |
| M8 gateway allowance | Fixed | `gateway_multiplier` | W78 | review-suite |
| M9 seed-derived sealing key 1 | Fixed | random key 1, no `sealing` in `publicKeys` | W76 | `sealing-suite.ts`, restore tests |
| M10 registry entries unchecked | Fixed | certificate, version and object checked; head must name the card | none | `review.test.ts` |
| M11 checkpoint root of a longer log | Fixed | root of the first `tree_size` leaves | W74 | review-suite |
| L1 offer update `{}` gave 500 | Fixed | clean refusal | none | `http-suite.ts` |
| L2 freeze-ended-by-another-party rule never applied | Fixed | condition applies to the date-setting party | W69 | `limits-suite.ts` |
| L3 header limit per address not enforced | Fixed (with M8) | `RATE_LIMITED` | W78 | review-suite |
| L4 `KeyIndex` had no caller | Fixed | store-backed `KEY_SHARED` check at DID entries | W78 | review-suite |
| L5 empty verifier id, purpose not compared | Fixed | id required, purpose compared when asked | W78 | `presentation.test.ts` |
| L6 sub-card holder not tied to the wallet id | Not fixed | older than this branch and outside the press; the card id format of the path is not fixed by any spec and the tests use free-text ids; needs a decision | none | none |
| L7 `PRESS_URL` not checked | Fixed | `.onion` or a host in `PRESS_GATEWAY_HOSTS` | none | `wallet-service/test/press-url.test.ts` |

**Surviving mutations (7):** `HEAD_BLOB_MISMATCH` and the resolver certificate check (`review.test.ts`), the checkpoint root after a restore (M11 test), the token bucket for claims (`offer-suite.ts`, more than 200 claims gives `OFFER_RATE_LIMIT`), who may revoke and the freeze-ended rule (`limits-suite.ts`), `DID_KEYS_FIXED` (asserted exactly in `recovery-suite.ts`). Each new test failed against the old code.

## Second code review (round 0.12)

Source: `security-review-code-2.md`. Branch `claude/fixes-6-5`, one commit per finding, test first. Specs go from 0.11 to 0.12, wire changes W79 to W84.

**Owner-delegate decisions, provisional (defaults from the coordinator, not yet confirmed by the owner):**

- **Q1 (peer wallet services do not learn DIDs at migration): not achievable, logged, fail-closed kept.** A DID log is read only against the DID (W67, M1), and a fetch proof needs the card's key, which a peer never has. So a peer can verify a migration only if the announcement carries the `scid`. The announcement therefore still carries it (signed, checked against `card_hash`, required for `card_migration`); one without it is refused. The owner must choose between this and dropping peer verification of migrations.
- **Q2 (a holder may not extend her own `valid_until`): implemented** as `VALID_UNTIL_EXTENDED` (W82). Removing the date counts as extending.
- **Q3 (cards stay valid after the issuer's `valid_until` passes, if certified before it): kept** (the verifier checks only the card shown), and the press refuses new cards under an expired issuer (`ISSUER_EXPIRED`, W82).

| Finding | Status | Change | Spec | Tests |
|---|---|---|---|---|
| N1 named revoker or updater gave `DID_LOG_MISSING` | Fixed | `learnPartyScids` reads `{card, scid}` of the policy party lists before the updater's log is fetched. **Not done:** the rule `revokers: "all_under_policy"` names nobody, so its updater needs the DID in `updater_ref` (format change, left for a decision) | W83 | `card-verifier/test/named-party.test.ts` |
| C6 slow patterns (`^.*.*.*!$`) | Fixed | `press-core/src/safe-regex.ts`, an NFA matcher with a step budget; verifier field checks and sub-card limitations use it; `isLinearTimeRegex` also needs the pattern to compile in it; field checks only on a positively trusted chain | W79 | `press-core/test/safe-regex.test.ts`, `policy-regex.test.ts` |
| C9 restore without the holder head | Fixed | `HOLDER_HEAD_REQUIRED`; `Shipper` hands the holder the head with every shipment and alarms on failure; `HolderLink` checks the holder's signed acknowledgement | W80 | `review-suite.ts` (lost freeze while the off-site store is down) |
| C3 revoked issuer's deletions | Fixed | `REQUESTER_REVOKED` for deletion, envelope deletion, agreement signed by a revoked issuer, offer confirm and rotate | W81 | `review-suite.ts`, `offer-suite.ts` |
| C8 production wiring | Fixed | `src/production.ts` `wireProduction` builds the outside clock, HTTP backup and holder link from `OUTSIDE_TIME_URLS`, `BACKUP_*`, `HOLDER_*`; both adapters; an outside clock with no answer counts as not configured | W84 | `unit/production.test.ts`, `do.test.ts` |
| N2 `GET /bindings` dropped `scid` | Fixed | column `scid`, `envelopeToRow`, `rowToEnvelope` | W84 | `wallet-service/test/binding.test.ts` |

**Open:** the deployment of the holder (an endpoint answering with the signed acknowledgement) and of the HTTP backup store is not in this repository; the DO test for the wiring only checks that the press stays closed when the clock has not answered.

## Third code review (round 0.13)

Source: `security-review-code-3.md`. Branch `claude/fixes-6-5`, one commit per group, test first. Specs go from 0.12 to 0.13, rule changes W85 to W88. Condition 3 below was a coordinator-chosen stopgap while the owner was away.

> **[OWNER] PROVISIONAL, LOUD: `all_under_policy` is switched off in the alpha.** The owner decided that any range of cards may be revokers, including all cards under the policy (PCF §4.3, test 242). Until the updater's DID can be read by a verifier, the press refuses the rule (`POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA`) at publication and in evaluation, and the verifier marks such a card invalid. **This temporarily narrows the owner's decision.** It should be **restored together with the `updater_ref` format change** (the updater's DID in `updater_ref`). The schema support (`revokers: "all_under_policy"`, `permissionsOf`'s old branch in git history) is kept, not deleted: `usesAllUnderPolicy` and the one constant are the switch. Communities name issuers and revokers explicitly in the meantime.

| Condition | Status | Change | Spec | Tests |
|---|---|---|---|---|
| 1 R1 compiling a pattern hangs the press | Fixed | cost worked out before building (an empty group counts), nesting 12, 200 atoms, 20,000 build steps; `((((){9999}){9999}){9999}){9999}` is refused in under 100 ms | W86 | `safe-regex.test.ts`, `review-suite.ts` (R1) |
| 2 C6 total matching work for a card | Fixed | classes as sorted ranges, one budget of 2,000,000 steps per card, `FIELD_BUDGET_EXCEEDED`; the 40 field case takes about 30 ms (was 30.9 s) | W86 | `policy-regex.test.ts` |
| 3 N1 `all_under_policy` | **Provisional [OWNER]**, refused | see the box above | W85 | `policy.test.ts`, `review-suite.ts`, `policy-regex.test.ts` |
| 4 R2 time limits, silent clock | Fixed | `withTimeout` on every outside call (5 s), shipper runs both halves at once, a source keeps its answer 5 minutes, alarm cadence cannot be stopped, `CLOCK_UNVERIFIED` for ordinary writes, trust-reducing writes clamp | W87 | `unit/production.test.ts`, `review-suite.ts` (R2) |
| 5 C9 refused restore, C8 startup | Fixed | every refusal and error writes `meta/closed`; head 0 refused; `startup_check` until one shipment and one acknowledgement worked; holder key length checked | W88 | `review-suite.ts` (C9), `unit/production.test.ts`, `do.test.ts` |
| R4 `[]a]`, `[^]a]` | Fixed (with condition 1) | refused as an empty class | W86 | `safe-regex.test.ts` |

**Not done (outside the five conditions):** R3 (a holder's self-revocation without `valid_until`), the signed acknowledgement in place of a typed head for restores, and the holder service, HTTP backup store and production restore command, which are not in this repository.

## Fourth code review (round 0.14)

Source: `security-review-code-4.md`. Branch `claude/fixes-6-5`, one commit per finding, test first. Specs go from 0.13 to 0.14, rule changes W89 to W94.

> **[OWNER] PROVISIONAL, UNCONFIRMED (conservative option taken, review section 5):** (1) with the outside clock silent a revocation uses the press's own clock for its date check, with the alarm kept (W89); (2) after a restart with the backup down, freezes and revocations work only if the press passed the startup check before on this store, and ordinary writes are held (W92). Question 3 of section 5 was answered conservatively: nothing is trusted before one passed check. The owner has not confirmed any of this. The `all_under_policy` stopgap stays as in round 3.

| Finding | Status | Change | Spec | Tests |
|---|---|---|---|---|
| S1 silent clock blocks revocations, allows backdating | Fixed, provisional | `Ctx.dateRef` set by the silent branch of `timeFor`; `checkRevocationDate` uses it. The `CLOCK_SKEW` branch is unchanged (press clock known wrong; undecided) | W89 | `review-suite.ts` (S1) |
| S2 body stall | Fixed | `withTimeout` keeps its timer until the body is read; `OutsideClock.refresh` has an overall 6 s limit | W90 | `unit/production.test.ts` (S2) |
| S3 sub-card patterns without a shared budget | Fixed | one `MatchBudget` of 2,000,000 steps per statement; `LIMITATION_BUDGET_EXCEEDED`; values over 4096 characters refused | W91 | `card-verifier/test/subcard.test.ts` (S3) |
| S4 restart with the backup down | Fixed, provisional | `meta/startup_ok` stored on the first passed check; `exec` serves reads and trust-reducing writes when only `startup_check` is open and the flag exists, refuses ordinary writes with `PRESS_NOT_CONFIGURED` | W92 | `review-suite.ts` (S4) |
| S5 crash during a restore | Fixed | `meta/closed` written in the loading transaction, deleted last | W93 | `unit/restore-crash.test.ts` |
| R3 holder revocation without `valid_until` | Fixed | check skipped for a revoked version | W94 | `review-suite.ts` (R3) |

**Not done:** the holder's head is still a typed number (signed acknowledgement required later); the holder service, HTTP backup store and production restore command are not in this repository. The `CLOCK_SKEW` branch needs its own decision.

## Press state redesign (round 0.15)

Source: `security-review-code-5.md`, section 5 (the simpler design) with the owner's answers of 2026-12-31 (section 6, and option B for time sources). Branch `claude/fixes-6-5`, test first. Specs go from 0.14 to 0.15, rule changes W95 to W100. This **replaces** the clock, backup and restore special cases of rounds 3 and 4 instead of patching them; B1 and R3 (earlier commits of this branch) and S2, S3, S5 are kept.

**Owner answers applied (David, 2026-12-31):** (1) nobody backdates while the clock is in doubt, not even the issuer (replaces provisional W89); (2) ordinary writes pause while the press is `DEGRADED`, i.e. when the backup or an outside source has been bad for more than a few minutes (replaces provisional W92); (3) an empty store opens only by a signed operator command; (B) time sources: the press clock plus the `Date` headers of three unrelated HTTPS providers, median, 5 minutes, a hard deadline per call; a Worker has no UDP, so no NTP or Roughtime in the alpha, and the beta may add a signed-time relay. **No provisional rule remains from rounds 3 and 4 in the clock, restart and restore code.** The `all_under_policy` stopgap is unchanged and still narrows the owner's decision that any range of cards may revoke.

| Finding | Status | Change | Spec | Tests |
|---|---|---|---|---|
| S1 one false source blocks revocations, allows backdating | Fixed, by the rule | one time rule against the press clock; outside sources only decide `OPEN` or `DEGRADED`; not `OPEN` means a revocation dated now within 30 s, nobody backdates, the press time comes back on a refusal | W96 | `state-suite.ts` (time rule, properties) |
| S4 "trust-reducing" guessed from keys | Fixed, by the table | `OP_CLASS` in `src/state.ts`; `exec` takes the operation name; an update is classified by what it carries (`update`, `update.revocation`, `update.recovery`, `update.date_correction`). Deregistration and recovery hold now pass while `DEGRADED`; an edit with a routine key change is refused as ordinary | W95 | `state-suite.ts` (generated from the table), `unit/state.test.ts` (every `exec` names a table entry and every entry is used) |
| B2 empty store wipes the backup index and opens | Fixed | an empty store is `CLOSED`; `Backup` and `Shipper` write nothing and send nothing for it; `init` and `restore` are the only exits, both signed by the operator key (`OPERATOR_PUBLIC_KEY`); a restore refuses a non-empty store except its own unfinished attempt; the holder's head is a signed file | W97 | `state-suite.ts`, `unit/restore-crash.test.ts` |
| B1 overlapping shipments | Kept, extended | one shipment at a time and gap check kept; the backup is now append-only (new names, numbered manifests, create-only put) | W98 | `review-suite.ts` (B1), `state-suite.ts` |
| S5 crash during a restore | Fixed again | marker first, state last, so a crash at any of the write steps leaves `CLOSED`; the same command repeats; another command is refused | W97 | `unit/restore-crash.test.ts` (every write step) |
| R3 side effect | Kept (earlier commit) | verifier takes the earlier `valid_until` | W100 | `card-verifier/test/card.test.ts` |
| Time sources | Done | `OutsideClock` reads the `Date` header of a HEAD request; three unrelated providers required; a hard overall deadline | W99 | `unit/production.test.ts` |

**Removed:** `startupOk`, `meta/startup_ok`, `markStartupOk`, `held`, `configGaps`, `requireControls`, `outsideRequired` as a write rule (kept only as the health test's "sources are required"), `Ctx.dateRef`, the silent and skewed branches of `timeFor`, `PRESS_NOT_CONFIGURED`, `CLOCK_UNVERIFIED`, `CLOCK_SKEW` for an ordinary write, the overwritable `manifest` file and the typed holder head.

**Tests deleted or replaced because the new rule replaces what they pinned:** `review-suite.ts` R2 (`CLOCK_UNVERIFIED`), S1 (silent clock, `clock_unverified_clamped`) and S4 (`setStartupHold`): replaced by the table-generated tests and the property tests in `state-suite.ts`. `suite.ts` test 196 (`CLOCK_SKEW` for an ordinary write, `clock_skew_clamped`) and `subcard-suite.ts` 200 (the alarm name): rewritten for `PRESS_DEGRADED` and `press_degraded`. `unit/production.test.ts` C8 (`PRESS_NOT_CONFIGURED`, `configGaps`, `confirmStartup`): rewritten as "the program does not start" and the stored state. `do.test.ts` C8 (DO): same. `unit/restore-crash.test.ts` (S5): redone for every write step. `review-suite.ts` M11 now needs a validly signed checkpoint of another history to reach `ROOT_DIFFERS_FROM_CHECKPOINT`, and the changed one is refused as `CHECKPOINT_SIGNATURE`. The test hooks `setStartupHold` is gone; `testInit`, `setShipOk` and the signed operator command and holder head (`test/operator.ts`) are new. The restore tests take the restored press's own sealing keys (the sealing keys are random and not journaled).

**Not done, still needed before launch (unchanged from the review):** the holder service, the HTTP backup store (it must honour `If-None-Match: *` and `DELETE` of a segment), and the production restore command that reads the three files are not in this repository; the DO exposes `restore(files)` over RPC for the ceremony. The wallet-side retry with the press time on a date refusal is not in the wallet SDK yet. The issuer's recovery key can still correct a revocation date to one year ahead (round 5, "noticed"), and the comments naming W91 and W92 for what the spec calls W92 and W93 are not fixed. The `SPEC-QUESTIONS` of the packages are not updated.

## Round 6 findings (round 0.16)

Source: `security-review-code-6.md`, findings G1 to G9 and the two test gaps of section 4. Branch `claude/fixes-6-5`, test first (G5 to G7 also tested against the mutated rule). Specs go from 0.15 to 0.16, rule changes W101 to W106. G10 (low) is not in this round.

**Provisional, unconfirmed owner defaults (the two owner questions of section 6; also in `press-service/SPEC-QUESTIONS.md`).** (1) `DEGRADED` does not backdate: a certificate is dated by the press clock in every state; only an `OPEN` press moves the stored time (Q-degraded-dating). (2) A lost freeze never reopens the press silently: the operator's signed `gap` command plus the committee of the press's own chain plus a `lost_private` part naming the lost rows, and notices to the issuers (Q-gap-lost-freeze). The owner has not answered either.

| Finding | Status | Change | Spec | Tests |
|---|---|---|---|---|
| G1 gap record from any committee reopens a closed press, hides a lost freeze | Fixed (provisional) | `applyGap(record, lostLeaves, command)`: committee from the press's own chain, operator `gap` command, empty range refused, `lost_private` required after `JOURNAL_BEHIND_HOLDER` (rows must be exactly the restored head + 1 to the holder's head), `freeze_lost` and `journal_rows_lost` notices, root check of the complete log | W106 | `round6-suite.ts` (G1), `backup-suite.ts` 149, `offer-suite.ts` 70 |
| G2 slow manifest writes stop the backup for good | Fixed | every off-site call has a limit; the manifest number is above every manifest the store lists (a stray name far above is ignored) | W105 | `round6-suite.ts` (G2 twice) |
| G3 manifest grows until the store refuses it | Fixed | partial last segment filled; old segments merged (at most 64 segments, 10,000 rows each); no manifest when nothing is new (a probe `list` instead) | W105 | `round6-suite.ts` (G3 three tests, 600 and 4,000 shipments, compacted restore) |
| G4 deregistration dated hours back while `DEGRADED` | Fixed (provisional) | `timeFor` is the press clock when not `OPEN` (never below the stored time) | W101 | `subcard-suite.ts` (G4 twice), `state-suite.ts` |
| G5 clock refusals without the press time | Fixed | `Ctx.failTime`: `UPDATE_EXPIRED`, `ORDER_EXPIRED`, `SUBCARD_STALE_REQUEST` carry `press_time` | W103 | `state-suite.ts` (G5, press clock moved) |
| G6 wrong press clock pushes certificates forward | Fixed | `certify` stores the last certified time only when `OPEN` (so `recertify` and `DEGRADED` writes do not move it); a production Node press acts as `DEGRADED` until its first health test has run (the Durable Object already waits in `blockConcurrencyWhile`) | W101, W102 | `subcard-suite.ts` (G6), `takeover-suite.ts` 222, `unit/production.test.ts` |
| G7 revoking with a new content key erases the expiry | Fixed (press and verifier) | `VALID_UNTIL_REQUIRED` with the date, only when the content key changes; the verifier answers `was_valid_at = false` when the earlier version cannot be read and the revoked one names no date | W104 | `round6-suite.ts` (G7), `card-verifier/test/card.test.ts` |
| G8 backup can still lose its value | Fixed in the press; the store part is open | `init` refused over a copy that holds a manifest (`BACKUP_NOT_EMPTY`, a guard that cannot answer refuses); the restore uses the newest valid manifest and skips a stray one; segment deletion by the store's token is a store requirement (Q-backup-store-deletion) | W105 | `round6-suite.ts` (G8), `unit/production.test.ts` |
| G9 restore trusts the manifest's head | Fixed | rows must start at 1, run without a gap, and end at the manifest's head (`MANIFEST_HEAD_MISMATCH`); a manifest that fails is skipped for an older valid one | W105 | `round6-suite.ts` (G9) |
| Vacuous test: no-backdating rule | Fixed | test with a card 6 hours old; fails with the rule removed (checked) | W96 | `state-suite.ts` ("vacuous test") |
| Vacuous test: holder's acknowledgement | Fixed | `Shipper` test; fails with the rule changed to "backup alone" (checked) | W99 | `unit/production.test.ts` |

**Tests changed because the rule changed:** `state-suite.ts` "certificate time stays at the last certified time" (two tests, now press time and the stored time unmoved), the generated CLOSED test (`apply_gap` now answers `OPERATOR_COMMAND_INVALID` first), "the off-site copy is only added to" (a partial segment of the first shipment is replaced under a new name and removed), `backup-suite.ts` forged-manifest case (the shipper no longer writes a manifest when nothing is new), `backup-suite.ts` 149 and `offer-suite.ts` 70 (new `applyGap` signature, genesis set on the restored press, `lost_private` for the restore that is behind the holder).

**Not done:** G10 (class table gaps, `CLOSED` reads, press clock set back with silent sources, orphan segments of failed shipments, public test operator and holder keys in a production press, alarm clean-up). An orphan segment is still left by each failed shipment (G10), now also by a failed manifest write. The holder service, the HTTP backup store (with deletion of a needed segment delayed) and the production restore command are not in the repository. The wallet-side retry with the press time is still missing. Reading the holder's head at `init` is not possible until the holder service exists. The `all_under_policy` stopgap is unchanged.

## Owner request: no private sub-card record (round 0.17)

Source: the owner's answer to Q-subcard-private (2026-12-31: "Why would this be necessary? Ideally I'd like to avoid it."). Branch `claude/fixes-6-5`, tests first (10 failing before the change). Specs 0.16 to 0.17, rule changes W107 to W109.

| Item | Status | Change | Spec | Tests |
|---|---|---|---|---|
| The press kept `sc/<obj>/priv` (sub-card key, holder card, app card, purpose) | Removed | `DeregistrationOrder.document` (signed); D0: `H(document) == order.doc == entry.doc` and `obj` follows from the document; parties are read from the document; the count and notices use the holder card from the document | W107 | `subcard-suite.ts` R7-1 to R7-8, R7-11; `press-core/test/subcard.test.ts` |
| The head row named the holder card (`updater`) | Removed (`updater: 'register'`) | | W108 | R7-1, R7-2 |
| App role for a device sub-card was refused only because registration could not happen | Enforced at deregistration from `document.purpose` | | W109 | R7-9 |
| Epoch rules | Unchanged, re-tested together with deregistering an old-epoch document | | | R7-10 |

**Call sites:** the order is built only in tests (`press-service`, `press-core`, `card-verifier/test/subcard.test.ts`, `integration_tests/private-card`); the wallet SDK, app SDK and verifier have no builder yet (the wallet SDK's `subCardDeregistration.ts` is the older wallet-service flow, not a press order). A future builder must put the document into the order before signing.

**Security cost, stated.** (1) A deregistering party must keep the document; a holder who recovered to a new DID has none of the old ones (already unable to deregister them, design 1.8). (2) An order is about 10 KB larger; the entry's `dereg` hash now commits to the document too. (3) The press still sees holder and app card ids in the order, as it did in the registration, but stores them nowhere. (4) Not removed: the holder's notices name the object, and `scc/<card>` is a bare count per primary (needed for `max_active_subcards`). (5) The document's three signatures are not re-verified at deregistration; the hash binding to the registered document is sufficient because only a verified document was ever registered.

## Round 7 findings (round 0.18)

Source: `security-review-code-7.md`, findings J1 to J8 and the coordinator's question about recovery after a lost device. Branch `claude/fixes-6-5`, test first (J1, J3, J5, J8 and E1 shown failing before the change). Specs 0.17 to 0.18, rule changes W110 to W116.

**Provisional, unconfirmed owner defaults (also in `press-service/SPEC-QUESTIONS.md`).** J4 (`none_lost`), J5 (notices name nothing; the journal link is stated, not removed) and the `NO_EXPIRY` sentinel of J6 are conservative defaults. The owner has not answered the three questions of section 6 of the review.

| Finding | Status | Change | Spec | Tests |
|---|---|---|---|---|
| J1 backup stops after about 12,800 rows | Fixed | segments cut by bytes (about 4 MB) as well as rows; merge limited by rows and bytes (a segment of unknown size is never merged); rows read 50 at a time; a failed merge falls back to shipping only the new rows; segments carry `bytes` | W116 | `test/unit/backup-size.test.ts` (20,500 rows of 3 KB past the old limit; 65 KB rows; failed merge; slow removals) |
| J2 revocation under a fast press clock leaves the card valid | Fixed | the verifier answers `revoked` at once whatever the date (note `REVOCATION_DATE_FUTURE`); the date-setting party's daily key moves a future date back to now | W110 | `round7-suite.ts` J2, `card-verifier/test/card.test.ts` J2 |
| J3 replayed registration returns "active" after deregistration | Fixed | the repeat branch checks the head: `SUBCARD_TERMINAL` once deregistered | W114 | `subcard-suite.ts` J3 |
| J4 `freezes: []` reopens silently | Fixed (provisional) | `none_lost: true` signed by the committee is required; alarm `freeze_lost_unknown`; every issuer's notice says `none_lost` | W112 | `round6-suite.ts` (G1 group, J4) |
| J5 notices link holder to sub-card and purpose | Fixed for notices (provisional); journal link stated | `subcard_registered` and `subcard_deregistered` carry no `obj` and no `purpose` | W113 | `subcard-suite.ts` J5 |
| J6 a holder disowns earlier statements | Fixed (sentinel provisional) | `VALID_UNTIL_IN_PAST` unless repeating the stored date; a revocation with a new key carries the earlier date or `NO_EXPIRY` | W111 | `round7-suite.ts` J6, `card.test.ts` G7 and J6 |
| J7 expiry erased in two steps | Fixed | a revocation never moves the stored date later (any key); a revoked card's stored date is the earlier of the two | W111 | `round7-suite.ts` J7 |
| J8 registration refusal without press time; slow deletions; journal numbers after a gap; gap command not naming the record | First two fixed; last two open | `SUBCARD_STALE_REQUEST` at registration carries `press_time`; removals run together within one limit | W114, W116 | `subcard-suite.ts` J8, `backup-size.test.ts` |
| E1 (coordinator): recovery without old documents | Works by rule; one gap fixed | the epoch bump (recovery +1 by rule, or routine by the holder) cuts off older sub-cards at the verifier and at registration; stale sub-cards kept using up `max_active_subcards`: a raised epoch now resets the count and older-epoch deregistrations no longer lower it | W115 | `subcard-suite.ts` E1, E2; `card-verifier/test/subcard.test.ts` 28 (existing) |

**Tests changed because the rule changed:** `card.test.ts` G7 (the press now refuses a revocation with a new key and no date, so the verifier is never given one; the test uses the earlier date, and a new test covers `NO_EXPIRY`), `card.test.ts` 7 (revocation with a new key carries `NO_EXPIRY`), `round6-suite.ts` G7 (same), `offer-suite.ts` 70 (`none_lost`).

**Answer to the coordinator's question.** Yes. A holder who recovers with her recovery key can cut off the lost device's sub-cards without any old document: the recovery entry must raise `subcard_epoch` by exactly one (`RECOVERY_EPOCH_REQUIRED`), only the holder or her own recovery key changes it (`EPOCH_HOLDER_ONLY`), it never goes down or jumps, and the verifier refuses every document of an older epoch with its past signatures (V7), the press refuses to register one (R5). Gap found and fixed: the count of active sub-cards (`max_active_subcards`) could not fall without the old documents. **Not covered, [OWNER]:** a holder with no recovery key who starts over with a new DID cannot cut off the old card; only the issuer revoking it does. A thief with the daily key and the content key can raise the epoch and lock the holder's sub-cards out until she recovers.

**Not done:** the other low findings of J8 (journal numbers after a gap; the gap command naming the record), delivery of notices (no HTTP route), telling parties who may freeze but do not issue, marking every card unconfirmed after `none_lost`, a list of segment lists for a manifest past about 600 segments, the holder service, the HTTP backup store and the production restore command (not in this repository).

## Round 8 findings (round 0.20)

Source: `security-review-code-8.md`, K4 and K7 only. Branch `claude/fixes-6-5`, test first (each new test shown failing before the change). Specs 0.19 to 0.20, rule changes W118 to W120. K6 is not changed (waiting on the owner); K1 to K3, K5 and K8 onward are not in this round.

| Finding | Status | Change | Spec | Tests |
|---|---|---|---|---|
| K4 an edit after a revocation can leave out the expiry | Fixed (owner: yes) | the verifier loop over earlier versions takes `valid_until` from revoked versions too (earliest date) and stops at the first unrevoked one | W118 | `card-verifier/test/card.test.ts` K4 (date kept; `NO_EXPIRY` kept, statement before revocation stays good) |
| K7.1 replay of an old gap record with a new operator command | Fixed (provisional) | `restore_command` (hash of the restore command) is in the signed record, stored in `meta/closed`, and returned by the restore; `GAP_RESTORE_MISMATCH` | W119 | `round6-suite.ts` K7 (old record refused after a second restore, new one opens; missing or made-up value refused) |
| K7.2 any card satisfies the rule | Fixed (provisional) | `lost_private.freezes` cards must be held by the press or named in `cards` (`GAP_UNKNOWN_CARD`); `freeze_lost_unknown` raised for every lost range | W120 | `round6-suite.ts` K7 (unknown card refused; alarm with a named freeze) |

**Tests changed because the rule changed:** gap records built in `backup-suite.ts`, `offer-suite.ts`, `round6-suite.ts` and `press-core/test/governance.test.ts` now carry `restore_command`. Nothing was weakened or skipped.

**Note.** `cards` (the public lost range) cannot be checked against the press, which never saw those cards; only the private freezes are.

### K6 (final): accepted, not fixed
David (2027-01-01): the link between a primary card and its sub-card may be seen by a press, so rounding notice times to the day (W121) was reverted. The journal row and the `scc/<holder>` count stay. Notices stay card-level only. The push-timing question (relay side) is separate and open.

## Round 9 findings (round 0.21)

Source: `security-review-code-8.md`, K2 and K3 only. Branch `claude/k2-k3-fixes`, test first (each new test shown failing before the change). PCF 0.20 to 0.21, press registry 0.19 to 0.20, rule changes W122 and W123. Both are provisional (owner has not confirmed).

| Finding | Status | Change | Spec | Tests |
|---|---|---|---|---|
| K2 future revocation or deregistration date accepted on the own receipt | Fixed (provisional) | V5 and V6 in `subcard.ts` accept `receivedAt` only when the date is not after the verifier's time; `was_valid_at` in `card.ts` is false while the revocation date is in the future | W122 | `card-verifier/test/subcard.test.ts` K2 (primary and sub-card, 20 days ahead, receipt 5 days later); `card.test.ts` K2 (4 days after the real revocation; the date moved to now places statements again) |
| K3 a recent card cannot be revoked with the press clock behind | Fixed (provisional) | while not `OPEN`, the date window and the press time in the refusal use the later of the press time and the last certified time; the DID-log check of an update uses it too; answer field, notice and alarm `revocation_clock_in_doubt` | W123 | `press-service/test/round9-suite.ts` (10 minutes behind with a 5-minute card; 20 days behind with a 5-day card; holder cannot go earlier; right clock still refuses before version 0; clock ahead unchanged) on node and workerd |

**Decisions.** (1) `was_valid_at` is false, not "unknown": the result type is a boolean and false is the careful answer. (2) The existing J2 test asserted `was_valid_at` true for a statement before the real revocation while the date was in the future; that expectation is now false (rule change, W122); the same test still checks `revoked` and `REVOCATION_DATE_FUTURE`, and a new test shows the true answer returns after the date is moved to now. (3) Not only the date window: the 20-day case also failed with `DID_LOG_INVALID` (the older log looked like it came from the future), so the update's DID-log check uses the later time. (4) The later time is the date for the holder too, so a holder's revocation under a clock in doubt is dated no earlier than the last certified time, never 20 days back.

**Limit.** The revocation is dated at the last certified time, which can be earlier than the real moment (up to the time since the last `OPEN` write); statements in that span become invalid. The issuer can correct it with her recovery key, and the notice tells her.
