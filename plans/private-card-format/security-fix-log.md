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
