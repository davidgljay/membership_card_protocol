# Security re-check of the third round of fixes: private card format, alpha, single press

**Date:** 2026-12-31. **Reviewed:** `claude/fixes-6-5` at `4ae10fd`, changes since `ad66bbe`, against conditions 1 to 5 and R3 of `security-review-code-3.md`. This covers those fixes only, not the whole code. Attack tests ran in a scratch copy. No code was changed.

**Evidence labels.** **Shown:** an attack test ran. **Read:** by reading only.

---

## 1. Verdict

**Changes required. Safe for an alpha with a few communities: no.** The pattern-compile hang is closed and the matcher is correct. Three gaps remain. The first contradicts the rule that a silent clock never blocks a revocation.

**Shortest list of conditions**

1. A silent clock must not block revocations, or let a moderator backdate them (S1).
2. The time limit must cover the whole response, not only its headers (S2).
3. Sub-card patterns must draw on one matching budget too (S3).

Two smaller fixes should go in with them: S4 (restart while the backup is down) and S5 (a crash during a restore).

As before, the holder service, the backup store and a production restore command must exist before launch. None is in the repository.

**[TOUCHES DECISION]** Three points for the owner are in section 5.

---

## 2. Status

| Condition | Status | Evidence |
|---|---|---|
| 1. Bound on compiling (R1) | **Closed**, press and verifier | Shown: 20 hostile patterns took at most 1 ms each. The slowest of 300,000 random ones took 1.3 ms. An update with 256 patterns near the limit took 40 ms at the press |
| 2. Matching work per card (C6) | **Partly** | Shown: closed for policy fields. 256 fields of 4,096 characters stop with `FIELD_BUDGET_EXCEEDED` in about 50 ms. Sub-card patterns have no shared budget (S3) |
| 3. `"all_under_policy"` refused (N1) | **Closed** as a stopgap | Shown: refused in an update that adds it. Repository tests cover first publication, evaluation and the verifier. Explicit revokers still publish, and a listed moderator can still revoke |
| 4a. Time limits (R2) | **Partly** | Backup and holder: closed (repository tests). Clock: not closed when the body stalls (S2) |
| 4b. Silent clock (R2) | **Partly** | Shown: freezes work, and ordinary writes get `CLOCK_UNVERIFIED`. Revocations are usually refused (S1) |
| 5a. Refused restore stays closed (C9) | **Closed** for refusals and errors | Shown: also after a second refused attempt on the same store. One crash window remains (S5) |
| 5b. Startup check (C8) | **Closed**, with a side effect | Shown: it closes a restarted press when the backup is down, for freezes too (S4) |
| R3. Self-revocation without `valid_until` | **Not closed** (the fix log says so) | Shown: `VALID_UNTIL_EXTENDED`. It works with the date repeated, or by the issuer |
| R4. Empty classes | **Closed** | Shown |

---

## 3. Findings

### S1. High. A silent clock blocks most revocations and allows backdating. Shown

- **Where:** `press-service/src/press.ts`, `timeFor`, whose result goes to `checkRevocationDate`.
- **What is wrong:** with the clock silent, the press uses the time of its last certified write. A revocation dated "now" is then more than 30 seconds in the future, and is refused.

| Time since the last certified write | Revocation dated now: issuer, moderator, holder | Freeze |
|---|---|---|
| 1 second | accepted | accepted |
| 1 minute, 3 minutes, 6 hours | `REVOCATION_DATE_IN_FUTURE` for all three | accepted |

- **Impact:** a small community often has no write for hours. An attacker who can silence the clock can stop normal revocations while using a stolen key. A freeze still works and is the workaround.
- **Backdating:** a moderator may not backdate. With the clock silent, a moderator's revocation dated 6 hours back was accepted. With the clock working, the same request got `BACKDATE_NOT_ALLOWED`. Honest statements made in that gap would then count as made after the revocation.
- **Why the tests missed it:** the repository test waits only 1 second before revoking.
- **Spec:** W87; PR §10.
- **Fix:** while the clock is silent, check the revocation date against the press's own clock, with the usual tolerance both ways. Keep the clamped certificate time and the alarm. Test after 6 quiet hours. Check that a verifier accepts a revocation date later than its certificate time. The older `CLOCK_SKEW` branch clamps the same way (read) and needs its own decision, because there the press clock is known to be wrong.

### S2. High. A time source that stalls after its headers still stops the press. Shown

- **Where:** `press-service/src/production.ts`, `withTimeout` clears its timer when the headers arrive. `OutsideClock.refresh` then waits for the body without a limit.
- **Shown on the real `PressDO`:**
  - **Running press:** the cadence call had not returned after 14 seconds and no next alarm was set. The control returned in 15 ms with the alarm set. By reading, that means no further checkpoints or scheduled backups until the platform ends the call.
  - **Starting press:** the Durable Object was reset after 30 seconds, because the first refresh blocks startup. By reading, every restart repeats this, so freezes are blocked too.
- **Who can do it:** one time source, or anyone able to stall its connection.
- **Spec:** W87 ("every call has a limit of 5 seconds"); PR §10.1.
- **Fix:** keep the timer until the body is read, and put an overall limit on `refresh`, as the shipper has. Test with a body that never ends.

### S3. Medium. One sub-card statement can occupy a verifier for over a minute. Shown

- **Where:** `card-verifier/src/subcard.ts`, `safeMatch`, called once per limitation without a shared budget.
- **Scenario:** a member registers a sub-card with many patterns like `^x|[a-z]{900}$`, then signs a statement of 2,000 characters. The press accepted the registration, and the full check returned `valid`:

| Patterns | Time |
|---|---|
| 32 | 2.5 s |
| 256 | 18.5 s |
| 1,024 (schema maximum) | about 75 s, estimated |

- **Spec:** PCF §4.8, W86.
- **Fix:** use one `MatchBudget` for the whole statement, and fail with a separate code when it runs out.

### S4. Medium. A restart while the backup or holder is down closes the press to freezes. Shown

- **Where:** `adapters/do.ts` and `adapters/node.ts`. `startupOk` is kept in memory only.
- **What is wrong:** a press that had already served was restarted on the same store with the backup down. Every route, the freeze route included, answered `PRESS_NOT_CONFIGURED`. Without a restart, the same outage changes nothing. Durable Objects restart on every deployment, and also at other times.
- **Spec:** PR §10.1 (the store never blocks a trust-reducing action) against W88.
- **Fix:** store the first success. On later starts, refuse only ordinary writes until the check passes again.

### S5. Low. A crash during a restore can leave the store open. Shown

- **Where:** `press-service/src/backup.ts`, `restoreBody`. The transaction removes `meta/closed` and loads the rows. The comparison with the holder's head comes afterwards.
- **Shown:** a simulated crash between the two left the store open, with the card present and its freeze missing.
- **Fix:** compare the manifest head before the transaction. Write `meta/closed` inside it, and remove it only after every check passes.

### Still open from round 3

- **R3**, low: skip the `valid_until` check when the new version is revoked.
- **The holder's head is a typed number.** Typing `1` opened the restored press without the freeze (shown). Until the signed acknowledgement is required, the runbook must say to copy the head from the holder's own record.

---

## 4. What I found sound

- **Matcher correctness:** 599,276 random comparisons with ordinary regexes and no differences. 15 character classes were compared on all 65,536 code units, also with no differences.
- **Normal policies fit the budget:** 40 fields of 280 characters with `^.{1,280}$`, and 40 fields of 4,096 characters with `^.*$`, all passed.
- **Bypass by many cards or updates:** the budget starts again for each card, so the cost grows only in step with the number of cards, at about 50 ms each. I found no way for one card to exceed its budget through policy fields. Repeated updates cost the press at most about 40 ms each in my test.
- **Restores:** wrong key, missing manifest, missing checkpoint, missing head and a head behind the holder all leave the store closed.
- **Suites, all passing:** press-core 271, card-verifier 90, press-service 334 (Node and Durable Object). Type checks pass in all three.
- **Not covered:** removing each fix to see whether a test fails, the wallet-service, wallet-sdk and app-sdk suites, the integration tests, and anything deployed.

---

## 5. Owner questions

1. **[TOUCHES DECISION] Is it acceptable to refuse `"all_under_policy"` for the alpha?** It narrows your decision that any range of cards may revoke. I recommend yes, for the alpha only. Restore it when `updater_ref` carries the updater's DID.
2. **[TOUCHES DECISION] While the outside clock is silent, may a revocation use the press's own clock for its date?** I recommend yes, with an alarm. Otherwise revocations stop when the clock does.
3. **[TOUCHES DECISION] After a restart with the backup down, should freezes and revocations still work?** I recommend yes, once the press has passed the startup check before. The risk is that a freeze made then exists in one place until the backup returns.
