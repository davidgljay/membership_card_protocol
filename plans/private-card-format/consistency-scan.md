# Consistency scan: PCF 0.5, PR 0.5, DSO rev 4, fix log

Mechanical scan, no design judgment. PCF = `specs/private_card_format.md`, PR = `specs/press_registry.md`, DSO = `plans/private-card-format/design-subcards-open-offers.md`, LOG = `security-fix-log.md`. Severity: **B** breaks a test or an implementer, **C** confusing, **K** cosmetic. Line numbers are as of 2026-12-31.

## 1. Cross-references

All `PCF §x`, `PR §x`, `DSO §x` section numbers resolve. PCF §13 items 1 to 20 and PR §13 items 1 to 16 cited by LOG exist and say what LOG claims. W1 to W19 exist (PCF §4.7 only; cited only by LOG line 125). The 169 test numbers cited from PR §11, DSO §3.3 and LOG all exist. Defects:

| # | Sev | File, location | Problem | Fix |
|---|---|---|---|---|
| 1.1 | C | PCF §3.5 (line 224) | "Without a recovery key, the DID is lost (accepted risk 4)". Risk 4 is press misbehaviour. DID loss is risk 10 (and 18). | Change to "risks 10 and 18". |
| 1.2 | C | PR §9.1 (line 578) | Cites DSO "Part 2 (revision 3)". DSO is revision 4. | Change to "revision 4". |
| 1.3 | C | DSO §0.6 row "Q2 (accepted)" (line 112) | Points to §0.1b, where Q2 is `subcard_epoch`, not the committee. DSO uses Q2 for three things: epoch (§0.1b), committee (§0.6), role card (Part 4). | Rename the §0.6 row "Phase 3 Q2" and the §0.1b rows "DSO Q-n". |
| 1.4 | C | DSO §0.4, §0.5, §0.6, §3.3 and inline tags (for example V0 "(H5)" in §1.9, "(M14)" in §1.13) | H/M/L ids mean different things in §0.4 (phase-2 review), §0.5 (phase 3) and §0.6 (review-2). Example: §0.4 H5 is `claim_code_hash`, but §1.9 V0 "(H5)" is verifier binding. | Prefix every id with its review (P2-, P3-, P3.5-) or add a legend in §0.2. |
| 1.5 | K | DSO §0.6 and §0.5 order (lines 96, 115) | §0.6 comes before §0.5. | Swap them. |
| 1.6 | C | DSO §3.2 table, rows `press_registry.md` and `private_card_format.md` (lines 927, 928) | Lists as to-do edits that are done ("§12 Q6 closed", "§9 'not designed yet' replaced"). PR §12 item 6 (offer count and claim voting) is still open. | Mark the rows done and drop "§12 Q6 closed". |
| 1.7 | C | DSO §3.1 (line 909) | "Additions to PR §5.2: `reader_approval` with `kind: subcard / offer / claim`". PR §5.2 has no such field. It has a `class` field. | Add the `kind` field to PR §5.2 or delete the sentence. |
| 1.8 | K | DSO §0.2 (line 46) | "PCF §4.1's card entry becomes `kind:"card"`; Phase 4 must edit it". PCF §4.1 already has it. | Delete the sentence. |
| 1.9 | K | DSO line 563 | Editorial note "the phrase 'role card' appeared once in PCF §10.3 and has been removed". | Delete the note. |
| 1.10 | K | LOG first table "Things not resolved" | Cites "PCF §11 item 5" for the independent holder. It is now item 1. | Change to "item 1". |
| 1.11 | K | LOG first table M9 | "Applied (eight results)". There are twelve now. | Add "(twelve in 0.5)". |
| 1.12 | C | PCF §4.1 (line 308) | `kind` values listed as `card`, `subcard`, `offer`. `deletion` and `envelope-deletion` entries (§6.1, §4.3) also exist. | Add them. |

## 2. Test numbering

Result: PCF 1 to 18, DSO 19 to 84, PCF 85 to 169. No duplicates and no gaps. DSO §3.3 intro and the PCF §12 intro agree on ranges and on the H/M to test mappings. PR §11 items 1 to 20 cite only tests that exist.

| # | Sev | Location | Problem | Fix |
|---|---|---|---|---|
| 2.1 | B | DSO test 48 (line 974) | "replaces PR test 13". PR §11 item 11 is the `max_acceptances` test. Item 13 is the 20-claimant test (DSO 57). | Change to "PR test 11". |
| 2.2 | C | PCF test 150 | "After one renewal (14 days) ... cannot freeze for 30 days". §7.2 item 7 applies the cooldown after any freeze that ends without a revoked version. | Reword test 150 to "after a freeze ends (with or without renewal)". |
| 2.3 | C | PCF tests 152 and 158 | Say "per issuer" for revocation-order limits. PR §10.2 and §7.2 item 9 say "per signer". | Use "per signer". |
| 2.4 | C | PCF test 147 | "an older list within 30 days than the minimum is refused" is garbled. | Reword: "a list below `min_version`, or older than `max_age_days` (30), is refused". |

## 3. Names, labels, hash inputs, contexts

| # | Sev | Object | Where | Problem | Fix |
|---|---|---|---|---|---|
| 3.1 | B | Head attestation | DSO §1.9 (line 376) vs PR §7 | DSO `as_of` is "press certified time" and has no `tree_size` or `root`. PR §7 and test 162: `as_of` is the Durable Object read time, plus `tree_size` and `root`. | Replace the DSO JSON and the `as_of` text with a pointer to PR §7. |
| 3.2 | B | Offer package key | DSO §2.2 (line 537) vs PCF §4.0 | `offer_enc_key` info is `"mcp/offer/v1/enc"` with no `‖ aad_hash`. PCF says "offer key derivation as the card's", with the AAD hash inside it. The offer AAD is never defined. | Define the offer AAD (net, `offer_obj`, version, label) and use `info = "mcp/blob/v1/enc" ‖ aad_hash`, or state the exception in PCF §4.0. |
| 3.3 | B | Governance list contexts | DSO line 485 (`mcp/governance/v1/app-keyring`), PR line 493 (`mcp/governance/v1/login-sites`) vs `mcp/gov/v1/...` for the record, witness and list hashes (`app-list`, `login-list`) | Two prefixes (`gov`, `governance`). Two names for the same list. The list signature contexts are not in PCF §4.0. | Use `mcp/gov/v1/app-list` and `mcp/gov/v1/login-list` as contexts. Add them to PCF §4.0. |
| 3.4 | B | `revocation_pending` flag | PCF §4.0 line 268 vs §7.2 item 10 (line 579) | §4.0 has `card id`, `press id`. §7.2 has `card`, `press`. | Pick one JSON key set (`card`, `press`) and use it in both. |
| 3.5 | B | Update header | PCF §4.4 (line 358) | Fields are prose: `updater card id`, `updater key versionId`, `update_kind`. No JSON key names and no `v`. Other objects use `key_ref`, `card`. | Write the header as JSON: `{v, net, kind, entry_digest, updater, key_ref, update_kind, expires_at, fetch_pub_hash, allow_list_hash}`. |
| 3.6 | C | Card reference key | `card` in deletion order, envelope deletion, revocation order and cancel; `card id` in the successor link (`old card id`, `new card id`), the pending flag and the fetch proof; `card_id` in endpoints | Same thing, several spellings. | Fix a field name list in PCF §4.0. |
| 3.7 | C | Sealed key lists | DSO `sealed_key` (line 227), `sealed` (lines 715, 862), `k_sealed` (lines 655, 862), `sealed_k` (lines 620, 797); PCF `key_sealed`, `content_key_sealed`, `sealed` | Same object has four to six names. | Use `sealed` inside `[{press, sealed}]` and `sealed_k` only for the issuer envelope. |
| 3.8 | C | Cancel object | PCF §7.2 item 8 | `freeze-cancel` has no `v`. All other signed objects do. Offer orders and `ClaimRequest` also have no `v` or `kind`. | Add `v: 1` (and `kind`) to each. |
| 3.9 | C | Governance witness and log-receipt contexts | PR §8.1 (`mcp/gov/v1/witness`), PR §5.7 `log[].sig` | PCF §4.0 lists only the log witness context. The certificate log receipt has no context string anywhere. | Add both to PCF §4.0, and define the receipt context. |
| 3.10 | C | Approvals | PR §5.7 vs §5.2 and test 166 | Beta approval signs `(entry digest, now)`. §5.7 says approvals sign `(context, net, gov_version, entry digest)`. | Add `now` to §5.7 for beta. |
| 3.11 | K | Head attestation context | `mcp/registry/v1/head` appears in PR §7 and DSO, not in PCF §4.0. | Add to PCF §4.0. |
| 3.12 | K | `network_id` | DSO lines 171, 183, 224, 238, 397, 583, 635, 843, 860 | W7 says `net` replaces `network_id`. DSO uses `<network_id>` as a placeholder, and §1.3 says `net` "must equal the governance record's `network_id`". | Replace with `<network id>`. |
| 3.13 | K | App list | DSO line 480 | The app list JSON has no `v`. The login list in PR has one. | Add `v: 1`. |

Checked and consistent: card id, entry digest, `did_log`, key commitment, `envelopes_hash`, recipient tag, allow entry, fetch proof, deletion object id and `order_hash`, successor context, issuance block contexts, checkpoint, leaf, receipt, `reg-key` ids, presentation (`mcp/pres/v1`), revocation order and cancel contexts.

## 4. Error and result codes

| # | Sev | Problem | Fix |
|---|---|---|---|
| 4.1 | B | `FREEZE_COOLDOWN` is used only in PCF test 150. PCF §7.2 item 7 never defines a code. | Add the code to §7.2 item 7. |
| 4.2 | C | `CHAIN_BROKEN` (PCF §7.1) and `CHAIN_NOT_TRUSTED` (DSO R6, V8, P5, C6) both name "chain does not reach a root". | Keep one. |
| 4.3 | C | PCF §7.1 says upper-case names are reason codes inside `invalid` and results are lower case. DSO §0.2 returns `{ok:false, code}`, and V-checks "use the result codes of PCF §7.1". Both styles are in use for one condition (`CARD_REVOKED` / `revoked`, `CARD_UNREADABLE` / `unreadable`). | State in DSO §0.2 that the codes are the `reason` inside `invalid`, and map each to a result. |
| 4.4 | C | `SUBCARD_HOLDER_MISMATCH` is used for three different conditions (R5, V3b, V6). | Split the codes or document. |
| 4.5 | K | `OFFER_*` and `SUBCARD_*` codes are all defined once. `DELETION_LATEST_VERSION`, `RECOVERY_KEY_MISSING`, `REVOKED_FINAL`, `PRESS_RULE_VIOLATION`, `CARD_FROZEN` are spelled the same everywhere. | None. |

Twelve results (PCF §7.1): `invalid`, `revoked`, `governance_expired`, `governance_unwitnessed`, `unavailable`, `not_latest`, `unreadable`, `content_missing`, `chain_unconfirmed`, `revocation_pending`, `issuance_policy_unavailable`, `valid`. PCF §7.1, test 107, §13 items 9 and 20, PR §7 and the changelog all say twelve and agree.

## 5. Versions, headers, owner decisions

| # | Sev | Location | Problem | Fix |
|---|---|---|---|---|
| 5.1 | B | PCF §7.2 "Beta" (line 586) | "refuses anything but a deletion order" on a revoked card. Contradicts the owner decision that a revoked card stays updatable by parties the policy allows (PCF §7.1, PR §8.4, tests 103, 104). | Change to "refuses any update that clears `revoked`". |
| 5.2 | C | PR §8.5 "Committee capture" (line 542) | "A stolen single committee key names the thief as the whole committee". The committee is 2-of-3 (Q2). Stale. | Reword to "two stolen committee keys". |
| 5.3 | C | "Q8" in PCF §1.1 (line 77), §3.4 (line 193), LOG vs `[pending owner: Q8]` (PCF lines 16, 704, PR lines 24, 65, 483, 698, 706) | "Q8" means ML-DSA only (Phase 3 Q8) and, separately, the names answer (Phase 3.5 answer 8). | Write the pending item as `[pending owner: P3.5-8]`. |
| 5.4 | K | Header versions | PCF 0.5, PR 0.5, DSO revision 4, LOG second table all agree. PR changelog 0.4 still says "revision 3", which is historical and correct. | None. |

Greps with no leftovers: `72-hour` (only as the deferred H6 item in LOG), `active_subcards` (only as removed), `claim code` (only as removed), `jitter` (only "no jitter"), `gas`, `IPFS` (only "not IPFS" or removed), "holder cannot update". `role card` appears only as "no role card". Other `pending owner` markers are all Q8, apart from historical lines in the LOG first table.

## 6. Fix log rows

I opened every cited location. All rows in both tables contain the fix. Test numbers, PCF §13.n items and PR §13.n items match. Counts: 10+16+8 = 34, 8+16+9 = 33, 14 crypto rows plus 8 review-2 rows = 22, risks 15 to 22. All consistent. The only stale items are 1.10 and 1.11 above.

## 7. Numeric parameters

| Parameter | Places | Result |
|---|---|---|
| Freeze 7 days, one renewal, 14 days, 30-day cooldown | PCF §1.1, §7.2, §14 risk 17, tests 102, 150; PR §1.1, §5.4 | Agree. See 2.2 for the test 150 wording. |
| Order expiry 10 minutes, ids remembered 30 minutes | PCF §7.2, W9, §13.19, test 151 | Agree. |
| Governance expiry 90 days; alerts 30, 14, 3; unwitnessed delay 21 days; delay 7 days; login site 24 hours; list `max_age_days` 30 | PR §8.1, §8.2, §8.5, §13.6; PCF tests 120, 147 | Agree. |
| Header envelopes 12 | PCF §4.0, §4.3, W4; PR §10.2; DSO §2.5 | Agree. |
| Successor links 20 per day; open freezes 20; sub-card registrations 30 per day; active sub-cards 64; offers per issuer 20; mailbox 4,096; attestation age 60 s | PCF §3.5, §7.2, LOG; PR §10.2; DSO R12, §1.11, §1.13, §2.10 | Agree. |
| Revocation orders 100 per hour; header fetch 60 and 600 per hour; proof blob 128 KiB, content blob 256 KiB; DID log 64 with 8 reserved | PR §10.2 only | Not repeated elsewhere. Tests 121 and 158 do not name values. |
| `key_recipients` up to six | PCF §4.3, W10, test 153 | Agree. Envelope budget (C): issuer, issuer recovery, own recovery and six recipients take 9 of 12, leaving 3 for auditors. A policy with more auditors is not refused anywhere. Add a rule. |

## Count by severity

- **Breaks a test or implementer (B):** 8. Items 2.1, 3.1, 3.2, 3.3, 3.4, 3.5, 4.1, 5.1.
- **Confusing (C):** 21.
- **Cosmetic (K):** 11.
