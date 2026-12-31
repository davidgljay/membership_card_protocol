# Consistency scan 3: PCF 0.8, PR 0.8, DSO rev 7, card_validation 0.4

Mechanical scan at commit 1b3e8b5, method as in `consistency-scan-2.md`. PCF = `specs/private_card_format.md`, PR = `specs/press_registry.md`, DSO = `plans/private-card-format/design-subcards-open-offers.md`, CV = `specs/process_specs/card_validation.md`. Severity: B breaks a test or implementer, C confusing, K cosmetic. Nothing was edited except this file.

Counts: B 0, C 4, K 3.

## Passed

- Tagged `§` references between the four files all resolve (checked by script). Untagged references inside PCF, PR and DSO resolve.
- Tests 1 to 257 are contiguous with no duplicates: PCF §12 has 1 to 18 and 85 to 257, DSO §3.3 has 19 to 84. All range statements (PCF §12 intro, DSO §0.7 to §0.9, PR §11) agree.
- W1 to W58 are contiguous in PCF §4.7. No W number above 58 is cited anywhere.
- Risks 1 to 36 are contiguous. §13 items 1 to 40 are contiguous (PR §13 has 1 to 28). Spot-checked risk citations (13, 14, 15, 16, 18, 19, 20, 23, 24, 25, 28, 34, 36) point at the right rows.
- `parties` `{issuers, revokers, updaters, link_signers, new_cards_per_day}` is the same in §4.8, W52, W53, §4.3, §7.2 item 2, §7.3, tests 153, 220, 221, 241 to 243, 229 and §13 item 35. `all_under_policy` is spelled one way. `signer_card`, `updater_ref` and `policy_party_recovery` are consistent.
- `POLICY_REVOKERS_MISSING` is spelled the same in all 9 uses (PCF 8, PR 1) and is defined in the §7.1 results table. `chain_unconfirmed` with `RECERTIFICATION_PENDING` and the "cannot be confirmed" wording are consistent in PCF, PR, DSO and CV.
- Version headers (PCF 0.8, PR 0.8, DSO rev 7, CV 0.4) and their cross-pointers agree. The 0.8 changelog lists W49 to W58, tests 239 to 257, items 34 to 40 and risks 34 to 36, matching the body.
- The grep for stale text finds no leftover for "only ordinary members", mandatory re-key on issuer revocation, or a daily limit on an all-under-policy revoke. The first-revocation, 50 versions and 5 a day rules do not apply a limit to revoking.

## Findings

| # | Sev | Location | Problem | Fix |
|---|---|---|---|---|
| 1 | C | PCF:23 (0.7 changelog), PCF:1370 (risk 33 quote) | Line 23 says a named party may "stop her receiving new versions" with no "optional" qualifier. The fifth answer 3 makes this optional and rotation-free; the 0.8 changelog line 11 and risk 33 say so. | Add "(optional since 0.8)" to line 23. |
| 2 | C | PCF:480 vs PCF:617, W52 | The 200-a-day issuing limit says "a policy may raise it, `limits` in `press_registry.md §8.1`". §4.8 and W52 make it `parties.new_cards_per_day`. Two places to set it. | Say "`parties.new_cards_per_day`, §4.8" in line 480 and PR line 713. |
| 3 | C | PR:375 (§6.1 step 7) | The policy fields the readers evaluate list `update_policy`, `revocation_permissions`, `deletion_permissions`, `key_recipients`. They omit `parties` (issuers, revokers, updaters, link_signers), though PR line 373 and §13 item 25 require the readers to apply it. | Add `parties` to the list. |
| 4 | C | CV:7, 92-97 | CV 0.4 says "a listed revoker" and "date-setting party" but never names `parties.revokers` or `parties.link_signers`, and the all-under-policy rule is not mentioned. | Write "a revoker listed in `parties.revokers`" once. |
| 5 | K | PCF:792 | "safe for ordinary members" is a plain-word use, not the retired "only ordinary members" rule. Left as is. | None. |
| 6 | K | PCF:1018, DSO:992 | "new in 0.5" (PCF) against "Revision 4" (DSO) for the same tests 130 to 169. The two numbering systems differ. Same as scan 2 item 2.1. | None. |
| 7 | K | DSO | DSO never mentions `parties.issuers` or `parties.revokers` by name; it mentions only `parties.link_signers` (lines 183, 382). The offer text is consistent with PCF but not cross-referenced. | Optional pointer to PCF §4.8. |

No breaking items found.
