# Security re-check of the second round of fixes: private card format, alpha, single press

**Date:** 2026-12-31. **Reviewed:** `claude/fixes-6-5` at `57b3997`, changes since `1d11bbd`, against conditions 1 to 5, N1 and N2 of `security-review-code-2.md`. This covers those fixes only, not the whole code. Attack tests ran in a scratch copy. No code was changed.

**Evidence labels.** **Shown:** an attack test ran. **Mutation:** I removed the fix and a repository test failed. **Read:** by reading only.

---

## 1. Verdict

**Changes required. Safe for an alpha with a few communities: no.** The exact attacks from the last review are closed, except the `"all_under_policy"` rule. The new pattern matcher introduced a worse problem: any ordinary member can hang the press with one update (R1).

**Shortest list of conditions**

1. Bound the work of compiling a pattern (R1).
2. Bound the total matching work for one card (C6).
3. Refuse `"all_under_policy"` at the press until the verifier can read such a revocation (N1).
4. Put a time limit on every call to the clock, backup and holder, and let a freeze or revocation through when the clock is briefly silent (R2).
5. Make a refused restore leave the store closed (C9), and confirm one successful backup and one holder acknowledgement before serving (C8).

The holder and backup services, and a production restore command, must also exist before launch. None is in the repository.

**[TOUCHES DECISION]** Three points for the owner are in section 5.

---

## 2. Status

| Item | Status | Evidence |
|---|---|---|
| N1 listed revoker or updater | **Closed**, with one gap | Shown: a moderator's revocation gives `revoked` with date and code. A listed updater's edit gives `valid`, also after a later holder edit. Mutation caught |
| N1 `"all_under_policy"` | **Not closed** | Shown: the press accepts the revocation, and the verifier says `invalid`, `DID_LOG_MISSING` |
| C6 slow patterns | **Partly**, with a new high finding (R1) | Shown: `^.*.*.*!$` on 4,096 characters takes 4 ms (it was 9.9 s). Large classes are still slow |
| C9 restore without the holder's head | **Partly** | Shown: refused without a head, and a freeze made while the off-site store was down gives `JOURNAL_BEHIND_HOLDER`. The refused store is not marked closed |
| C3 revoked issuer's orders | **Closed** | Shown: content, envelope, agreement, an order signed before the revocation, and a revoked named party are all refused. The holder's own order works. Mutation caught, three places |
| C8 production wiring | **Partly** | Shown: each missing or malformed setting closes the press. A backup and holder that never work do not |
| N2 `GET /bindings` | **Closed** | Repository test and mutation. The database round trip was simulated, not run on Postgres |

---

## 3. Findings

### R1. High, new. One update from any member hangs the press. Shown

- **Where:** `press-core/src/safe-regex.ts`, `compileRegex`, the `rep` case. Reached from `isLinearTimeRegex`, which the press runs on the policy field of any card's content.
- **What is wrong:** the state limit counts states only. Repeating an empty group adds no states, so nested counts multiply without a limit.
- **Scenario:** an ordinary member updates her own card with a policy field whose pattern repeats an empty group.

| Pattern | Time |
|---|---|
| `(((){999}){999}){99}` | 0.5 s (full update at the press) |
| `(((){999}){999}){999}` | 4.8 s (full update at the press) |
| `((((){9999}){9999}){9999}){9999}` | killed after 90 s (compile only) |

- **Impact:** the update runs inside the store transaction, so every other request, including freezes, waits. The old check answered the third pattern in 0.2 ms, so this is a regression. By reading, sub-card limits use the same function.
- **Spec:** PCF §4.8, W79 (linear time by construction).
- **Fix:** count build steps, not only states, and stop at a fixed limit. Run the cheap nested-repetition check before compiling.

### C6. High. Large character classes multiply the cost. Shown

- **Where:** `safeRegexTest` and `parseClass`; `checkFieldDefinitions`.
- **What is wrong:** the step limit counts a class of 240 characters as one step, and it applies to each pattern, not to the card.
- **Scenario:** a policy author adds fields with the pattern `[240 characters]{999}b`, which the press accepts. A member fills them with 4,096 characters each. One check took 0.7 s with 1 field, 5.5 s with 8, and **30.9 s with 40**.
- **Spec:** PCF §4.8, W79.
- **Fix:** turn each class into sorted ranges or a lookup table, use one step budget for the whole card, and lower the limit.

### N1. High. `"all_under_policy"` revocations are unreadable. Shown

- **Where:** `card-verifier/src/card.ts`, `learnPartyScids`. The fix log states this was not done.
- **Scenario:** a member revokes another card under this rule. The press accepts it. Every verifier that does not already hold the revoker's key reports `invalid` and loses the date and code. The effect fails closed, but past statements can no longer be judged.
- **Second case:** a moderator revokes a member after the policy card's key was rotated. A verifier without the new key also gets `DID_LOG_MISSING`. The same revocation by the issuer gives `revoked`.
- **Spec:** PCF §4.3, §7.1.
- **Fix:** add the updater's DID to `updater_ref`, which solves both cases. Until then, refuse policies with this rule.

### R2. Medium, new. A silent outside service can block freezes or their replies. Shown

- **Where:** `press-service/src/production.ts`; `press-service/adapters/do.ts`, `alarm` and `onTrustReducing`.
- **What is wrong:**
  - No call has a time limit. With a holder that never answers, the backup was never called and no alarm was raised. With the hook awaited as `PressDO` does, a freeze committed but its caller got no reply within 5 seconds.
  - One time source that hangs also blocks the refresh. By reading, this stops the cadence, because the alarm waits for it.
  - One failed refresh discards the earlier answers, although they are meant to last five minutes. On the real `PressDO` this closed the press at once, for freezes and revocations too.
- **Spec:** PR §10.1 (the store never blocks a trust-reducing action), W80 (an alarm if either half fails).
- **Fix:** a limit of a few seconds per call. Ship and notify independently. Keep the last good time until it is five minutes old. Let trust-reducing actions through without the clock.

### C9. Medium. A refused restore leaves an open, empty press. Shown

- **Where:** `press-service/src/backup.ts`, the early returns for `HOLDER_HEAD_REQUIRED` and `CHECKPOINT_REQUIRED`.
- **What is wrong:** they report `closed: true` but never write `meta/closed`. The press then answered a status call with OK. The later refusals do close it.
- **Also:** the head is a plain number that the operator types. Typing `0` opened the press without the freeze.
- **Spec:** PR §10.1, W80 ("stays closed").
- **Fix:** write `meta/closed` first in every refusal, and require the holder's signed acknowledgement instead of a number.

### C8. Medium. Configured is not the same as working. Shown

- **Where:** `wireProduction`; `PressDO.requireControls`.
- **What is wrong:** with a backup and holder that always answered 404, and a holder key of 3 bytes, the real `PressDO` served normally and only raised alarms. W84 says the backup must be reachable.
- **Fix:** check the key length, and require one successful shipment and one acknowledgement before the first request is served.

### R3. Low, new. A holder's self-revocation is refused if it leaves out `valid_until`. Shown

- **Where:** `press-service/src/press.ts`, the `VALID_UNTIL_EXTENDED` check.
- **What is wrong:** the rule also applies to a revocation. The same revocation with the date repeated was accepted.
- **Fix:** skip the check when the new version is revoked.

### R4. Low, new. Two patterns behave differently from ordinary regexes. Shown

- `[]a]` and `[^]a]` read the first `]` as a literal. JavaScript reads `[]` as an empty class. The matcher therefore accepted values that JavaScript refuses. Refuse both forms.
- Simple length rules above about 1,000 characters, such as `.{0,2000}`, are now refused as too large. Policy authors need to be told.

---

## 4. What I found sound

- **Matcher correctness:** 735,444 random comparisons with ordinary regexes. All 5,111 differing patterns contained an empty class (R4). There were no others.
- **`expired` rules:** `valid` before the date and `expired` after it. A statement from before the date still counts, and `revoked` still wins. A new card or an offer claim under an expired issuer is refused with `ISSUER_EXPIRED`.
- **Production start:** with every setting present and a clock that answers, the real `PressDO` serves.
- **Suites, all passing:** press-core 265, card-verifier 87, press-service 320 (Node and Durable Object), wallet-service binding and press URL 15. Type checks pass in the first three.
- **Mutations:** 7 of 8 caught. **Not caught:** running field checks when an ancestor could not be read. That part of C6 needs a test.
- **Not covered:** the full wallet-service suite, the wallet-sdk and app-sdk suites, reopening a press after `JOURNAL_BEHIND_HOLDER`, and anything deployed.

---

## 5. Owner questions

1. **[TOUCHES DECISION] May the format gain the updater's DID in `updater_ref`?** I recommend yes. Without it, `"all_under_policy"` has to be refused for the alpha.
2. **[TOUCHES DECISION] May other wallet services learn a card's DID when it migrates?** The fix log keeps this, because peers cannot check a migration without it. I recommend accepting it for the alpha if all peers are known.
3. **[TOUCHES DECISION] Should freezes and revocations work while the outside clock is silent?** I recommend yes. Today they are refused.
