# Consistency scan 2: PCF 0.7, PR 0.7, DSO rev 6, card_validation 0.3, fix log (four tables)

Mechanical scan at commit 2006b45, no design judgment. PCF = `specs/private_card_format.md`, PR = `specs/press_registry.md`, DSO = `design-subcards-open-offers.md`, CV = `specs/process_specs/card_validation.md`, LOG = `security-fix-log.md`. Severity: **B** breaks a test or an implementer, **C** confusing, **K** cosmetic. Method as in `consistency-scan.md`; section, test, W-number, risk and item references were checked by script, then by reading the cited text. Nothing was edited except this file.

## 1. Cross-references

All `§` references with a file tag resolve (PCF, PR, DSO, CV). Untagged `§` references in PCF and PR resolve inside their own file. W1 to W48 all exist in PCF §4.7 and every citation of a W-number (PCF, PR, LOG) says what the row says. PCF §13 items 1 to 33, PR §13 items 1 to 25 and PCF risks 1 to 33 exist; every LOG citation of them points at the right item (checked: PCF §13.19, §13.27 to 33; PR §13.7, 21 to 25; risks 14, 15 to 22, 23 to 33). PR §11 test citations (47 to 49, 57, 69, 101, 115 to 118, 148, 149, 150 to 154, 170 to 181, 187, 192, 194, 196, 198, 208 to 238) all exist and match. Fixed since scan 1: 1.1 to 1.12 are resolved except 1.10 and 1.11 (see below).

| # | Sev | Location | Problem | Fix |
|---|---|---|---|---|
| 1.1 | K | PR §13 item 25 (line 813) | "refuse backdated revocations that break §7.1" has no file tag; PR has no §7.1. It means PCF §7.1. | Write `private_card_format.md §7.1`. |
| 1.2 | K | PCF §4.7 W6 (line 478) | "the table of §10.2" sits next to `press_registry.md §8.1`; PCF has its own §10.2 (community key change). Meant PR §10.2. | Write `press_registry.md §10.2`. |
| 1.3 | K | LOG third table (line 196) | Says the names "stay marked `[pending owner: Q8]`". The marker is now `P3.5-8`. Historical, but a grep for Q8 finds it. | Add "(now `P3.5-8`)". |
| 1.4 | K | PCF §1.1 line 77, §3.4 line 233 | "Phase 3 Q8" (ML-DSA only) next to the names answer "P3.5-8". Both exist and are labelled. | None needed. |

## 2. Test numbering (1 to 238)

Result: PCF has 1 to 18 and 85 to 238; DSO §3.3 has 19 to 84. No duplicates, no gaps, none above 238. Every "test N" or range cited anywhere exists. The range statements in PCF §12 intro, DSO §3.3 intro, DSO §0.7 and §0.8 tables, LOG and PR §11 agree (1 to 18, 19 to 84, 85 to 129, 130 to 169, 170 to 207, 208 to 238). The list of tests amended in place (102, 124, 130, 143, 145, 147, 154, 177, 178, 179, 189) is the same in PCF §12 intro and LOG; DSO test 58 is the extra one in LOG and was amended. Spot checks of descriptions in two places (tests 8/101, 13/171, 48/PR 11, 130/208/209, 150/102, 154/214, 177, 178/226, 186/§11 item 5, 205/DSO 37) agree.

| # | Sev | Location | Problem | Fix |
|---|---|---|---|---|
| 2.1 | K | DSO §3.3 intro (line 978) | "Revision 4 tests are 130 to 169" while PCF §12 says 130 to 169 are "new in 0.5". Different counting systems (design revision against PCF version); both consistent with their own header. | Add "(PCF 0.5)" etc. once, or leave. |
| 2.2 | K | PCF §12 intro (line 959) | "85 to 129 are new in version 0.4" but `[0.4]` changelog is not in this file's header any more. | None needed. |

## 3. Names, labels, hash inputs, contexts

Checked the full list of `mcp/...` strings (about 110) against PCF §4.0. Same label and same inputs in every place for: card id, `aad_hash`, `key_commitment`, offer AAD and key (PCF §4.0 and DSO §2.2 now agree), envelope context, recipient tag, allow entry and list hash, `statement_hash`, `did_log`, entry digest, deletion object id and `order_hash`, governance record and list hashes (`mcp/gov/` everywhere; the one `mcp/governance` is the "never" sentence), checkpoint, witness, leaf and receipt, `mcp/registry/v1/head` and `/pending`, `mcp/header/v1/challenge`, `mcp/card/v1/possession`, `mcp/card/v1/successor`, `mcp/offer/v1/*` contexts, `press-sealing-keys`. New §4.8 schemas agree with §4.0 on `key_possession`, issuance block contexts, `ancestors`, `updater`, `sealed_keys`. DSO wire objects (`offer-claim`, `offer-update`) carry `v`, `kind`, `net`.

| # | Sev | Object | Where | Problem | Fix |
|---|---|---|---|---|---|
| 3.1 | C | `revocation-pending` answer | PCF §7.2 item 10 JSON (line 807) and §4.7 row at line 501 | Both list `{v, kind, net, card, pending, freeze_until, press, as_of}` with no `frozen_since`. PCF §4.0 (line 321), PR §7 and tests 154, 214 require `frozen_since`. An implementer who follows item 10 builds the 0.6 object. | Add `frozen_since` to item 10 and to the W-row (or say "+W35 to W48"). |
| 3.2 | C | Fetch proof | PCF §4.0 (line 314) and §6.3 (line 682) | Fields `press id`, `card id`; the §4.0 naming rule says `card` and `press`. DSO §2.2 `fetch_token` input is `press_id`. | Use `press`, `card` in the JSON; keep `press_id` only in governance record lists. |
| 3.3 | C | `signer` | revocation order (PCF §7.2 item 1: a card id) against update header, header challenge, successor link (`"current"`, `"recovery"`, `"issuer"` ...) | One key name, two meanings. `updater` is a string in the update header (§4.4) but an object `{card, key_ref, signer, recovery_public_key}` in the proof part (§4.8). | Rename the order's field `signer_card`, and the proof part's field `updater_ref` (or note it in §4.8). |
| 3.4 | K | Update header | PCF §4.4 `expires_at: "<ISO 8601>"` | §4.0 says one date form `YYYY-MM-DDTHH:MM:SSZ`; the same placeholder is used in the other schemas. | Replace placeholder by `<date>` everywhere. |
| 3.5 | K | Version 0 terms | PCF §4.0 byte layouts (line 369) | Lists `{net, scid, policy, issuer, subcard_epoch, content_commit}`; the `offer` form in §4.8 adds `offer_id`. | Add "(`offer` form adds `offer_id`, §4.8)". |
| 3.6 | K | `min_format` | PR §8.1 line 502 and §8.4 line 523 | Example "0.6" and "0.5 objects are never valid in a 0.6 network" while the format is 0.7 and changed the bytes (W35 to W48). | Say "0.7" or "the current format" in the example. Test 197 says the same. |

## 4. Error and result codes

Twelve results (PCF §7.1) spelled the same in PCF, PR §7, DSO, CV, tests 107 and 146, §13 items 9 and 20. Scan 1 items are resolved: `FREEZE_COOLDOWN` is defined in §7.2 item 7; `CHAIN_BROKEN` is gone; one reason code `CHAIN_NOT_TRUSTED`; DSO §0.2 maps codes to `reason`; `STATEMENT_HOLDER_MISMATCH` was split from `SUBCARD_HOLDER_MISMATCH`.

| # | Sev | Code | Problem | Fix |
|---|---|---|---|---|
| 4.1 | K | `CARD_FROZEN`, `CLOCK_SKEW`, `SCID_IN_USE`, `RECOVERY_KEY_MISSING`, `DELETION_LATEST_VERSION` | Each is defined once in running text, with no table of press refusal codes. All are spelled the same everywhere. | Optional: a one-table list of press codes. |
| 4.2 | K | `SUBCARD_HOLDER_MISMATCH` | Still used for R5 and V6 (opened primary is not the holder) and V3b; DSO line 412 explains the meaning. | None. |
| 4.3 | K | CV | `CARD_NOT_FOUND`, `DECRYPTION_FAILED` and `active_subcards` appear in CV Stage 2 (old format). CV changelog and LOG ("Not resolved") say Stage 2 is replaced in Phase 4. | None; already recorded. |

## 5. Versions, changelogs, owner decisions

Headers agree: PCF 0.7, PR 0.7 ("uses the private card format 0.7"), DSO revision 6 (status line and §0.8), CV 0.3, LOG four tables dated 2026-12-31 with the right "from to" versions. Each document points to the others at the current version (PCF line 57, 58, 874, 876; PR 53, 54, 641; DSO status). Changelog entries for 0.7 list W35 to W48, tests 208 to 238, §13 items 27 to 33, risks 29 to 33; these match the body.

Greps against `private-card-3-decisions.md` found no leftover contradicting text: "72-hour" (none), "single committee key" (none), "every member's chain" (none), "destroys" (only press sealing keys, correct), "claim code" and "jitter" (only as removed or "no jitter"), "role card" (only "no role card"), "redaction" (only "no redaction power"), "staple" (only as cut from alpha, deferred), `active_subcards` (only as removed, plus CV Stage 2 as above), "holder cannot update" (PCF §7.1 says the holder cannot update a revoked card, as the owner's Q7 follow-up says; test 200 gives a revoked holder deletion rights only), "daily key" (policy, root and issuing cards need the recovery key or the card above; consistent with answer 2).

| # | Sev | Location | Problem | Fix |
|---|---|---|---|---|
| 5.1 | K | DSO status line (line 3) | Long run-on of revision history. | None. |
| 5.2 | K | LOG first table | `Q8` text noted in 1.3 above. | See 1.3. |

## 6. Fix log rows

I opened the cited location for every fourth-table row (R4-H1 to R4-M14, R4-L1 to L10) and sampled the first three tables. All contain the fix. Counts agree: 4 high, 14 medium, 10 low = 28; tests 208 to 238 (31); PCF §13 items 27 to 33 (7); PR §13 items 21 to 25 (5); risks 29 to 33 (5); W35 to W48 (14). Test 102 does not mention the cooldown (R4-L10), test 150 does. DSO §0.8 rows point to real sections (§1.11, §3.1, §2.6, §1.8, §2.11, §2.7).

| # | Sev | Row | Problem | Fix |
|---|---|---|---|---|
| 6.1 | K | R4-M9 | Cites "DSO §2.7". The offer form of the issuance block is in DSO §2.7 step 10 and §2.11 (DSO §0.8 says so). | Add "step 10, §2.11". |

## 7. Numeric parameters

| Parameter | Places | Result |
|---|---|---|
| Freeze 7 days, one renewal (14), cooldown 30 days per card | PCF §1.1, §7.2 item 7, tests 102, 150; PR §1.1, §5.4; LOG | Agree. |
| Order expiry 10 minutes; ids remembered to expiry plus 10 minutes and at least 30 minutes; `signed_at` at most 2 minutes ahead | PCF §7.2 item 1, §13.19, tests 151, 196, 237; PR §10.1; DSO (10-minute expiry on claims) | Agree. |
| Governance record 90 days; alerts 30, 14, 3; unwitnessed delay 21; delay 7; list witness 24 hours; unwitnessed fallback; sealing keys 31 days, next published 7 days before; test clock 120 days | PCF §10.2 (line 1033), test 217; PR §8.1, §8.2, §8.5, §8.6, §13.7 | Agree. |
| Envelopes 12 (issuer, issuer recovery, own recovery = 3; recipients 6; auditors 3) | PCF §4.0, §4.3, §13, W4, test 199; PR §10.2 (also "allowed recipients 12"); DSO §2.5 | Agree. |
| Version cap 1,000, reserve 50, ordinary 950, warning 800, 16 KiB / 32 KiB reserves, 5 a day after first revocation | PCF §4.6, W24, tests 178, 226; PR §10.2, §8.4 | Agree. |
| DID log 64, 8 reserved, 56 ordinary, 5 recovery entries a day, 16 more after recovery, hold 10 minutes, one per hour | PCF §3.2, §4.6, test 174; PR §10.2 | Agree. |
| Successor links 20 a day, open freezes 20, sub-card registrations 30 a day, active sub-cards 64, offers per issuer 20, mailbox 4,096, new cards 200 a day, storage 1 GiB, attestation age 60 seconds, clock tolerance 5 minutes | PCF §3.5, §4.6, §7.2 item 9; PR §10.2; DSO R12, §1.11, §1.13 | Agree. |
| Checkpoints every 60 seconds when the log grew, hourly otherwise | PCF W21, test 117; PR §3.2, §10, §13.8 | Agree. |
| Backdating tolerance 30 seconds; self-revocation of a member up to 24 hours back | PCF §7.1, test 210; LOG | Agree. |

No numeric conflicts found. (Scan 1's open point about the 12-envelope budget is closed: 3 plus 6 plus 3 equals 12, and a policy naming more is refused at publication, PCF §4.3 and test 199.)

## Count by severity

- **Breaks a test or implementer (B):** 0.
- **Confusing (C):** 3 (3.1, 3.2, 3.3).
- **Cosmetic (K):** 14 (1.1 to 1.3, 2.1, 2.2, 3.4 to 3.6, 4.1 to 4.3, 5.1, 5.2, 6.1; 1.4 needs nothing).
