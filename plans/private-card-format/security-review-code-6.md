# Security check of the press state redesign: private card format, alpha, single press

**Date:** 2026-12-31. **Reviewed:** `claude/fixes-6-5` at `4600d40`: the press state redesign (`10dc9f2`, spec 0.15, W95 to W100), the B1 and R3 fixes before it, and the code next to them. This is a targeted check, not a sweep of the whole code. Attack tests ran in a scratch copy. No code was changed.

**Evidence labels.** **Shown:** an attack test ran. **Mutation:** I removed the rule and a repository test failed. **Read:** by reading only.

---

## 1. Verdict

**Changes required. Safe for an alpha with a few communities: no.**

The core of the redesign holds. No restart reopened a `CLOSED` press, an empty store wrote nothing off-site, and one false or silent time source could not block or backdate a revocation. What is left is at the edges: the gap record, the shipper's retry, and dates that the new rule does not cover.

**Shortest list of conditions**

1. A gap record counts only if the committee in the press's own governance chain signed it, and it cannot hide a lost freeze (G1).
2. A slow backup store cannot stop shipments for good, by the manifest number (G2) or by the manifest's size (G3).
3. In `DEGRADED`, no event is dated hours back (G4), and every refusal caused by the press clock returns the press time (G5).
4. A wrong press clock cannot leave a certificate time far in the future (G6).
5. A holder cannot erase her expiry by revoking with a new content key (G7).

As before, the holder service, the backup store and a production restore command must exist before launch. None is in the repository.

**[TOUCHES DECISION]** Two points need an owner answer (section 6): how events are dated while the press is `DEGRADED`, and what a gap record may do when private rows such as a freeze are lost.

---

## 2. What was asked, and the result

| Question | Result | Evidence |
|---|---|---|
| Restart in every state | **Holds.** Empty, `CLOSED`, `DEGRADED` and `OPEN` are the same after a restart. A `CLOSED` press stayed `CLOSED` after a good shipment note, honest sources and a tick | Shown on the Node press |
| Empty store never writes off-site | **Holds** | Mutation (2 tests fail) |
| Only a signed `init` or `restore` opens an empty store | **Holds.** The committee, holder and certificate keys, a changed date and a swapped command kind are all refused | Shown |
| Replay of an old signed command | **Holds** after 5 minutes, and on a store that is not empty. Within 5 minutes, the same `init` works again on a wiped store; I accept that | Shown |
| `restore` refuses a store in use | **Holds** | Repository tests, run again |
| Gap record ends a `CLOSED` left by a restore | **Fails** (G1) | Shown |
| One false or one silent source | **Holds** (table below) | Shown, mutation |
| Backdating a revocation in `DEGRADED` | **Holds** for the revocation date, for issuer, moderator and holder on a 6 hour old card. **Fails** for events dated by the certificate (G4) | Shown |
| Pause of ordinary writes cannot be bypassed | **Mostly holds.** New cards, edits and claims wait. Two small gaps (G10) | Shown |
| Backup cannot be shrunk | **Partly.** No name is replaced, but the newest manifest can be a shorter one, and segments can be deleted (G8). A restore then refuses | Shown |
| Flapping health test | **Safe but noisy.** 50 changes gave 50 alarms; there is no delay before the state changes back | Shown |

**Time sources**, with the production minimum of two answers and a tolerance of 5 minutes:

| Answers | Health test |
|---|---|
| none, or one | `DEGRADED` |
| two honest | agrees |
| one false of two | `DEGRADED` |
| one false of three | agrees |
| one false and one silent of three | `DEGRADED` |
| two false of three, same direction | `DEGRADED` |
| two false of three, opposite directions | agrees; the middle one is honest |
| one false of four | agrees |
| two false of four, same direction | `DEGRADED` |

Sources that agree on a false time can only cause `DEGRADED`, unless the press clock is wrong in the same way. A stalled source ends at the time limit.

### Earlier fixes, spot checks

| Fix | Result |
|---|---|
| C9 restore needs the holder's head and a signed checkpoint | Holds, except through G1 and G9 |
| C7 public test keys, C8 missing settings | Hold. The operator and holder keys are not covered by C7 (G10) |
| S2 time limits, S3 shared pattern budget, S5 crash during a restore | Hold; repository tests, run again |
| B1 one shipment at a time | Holds. Mutation (1 test fails) |
| R3 expiry after a holder's revocation | **Still open** with a new content key (G7) |
| C1 to C6 | No regression in the suites; no new attack tests |

---

## 3. Findings

### G1. High. A gap record from any committee, or none, reopens a closed press and hides a lost freeze. Shown

- **Where:** `press-service/src/press.ts`, `applyGap`.
- **What is wrong, part 1:** the caller passes in the governance record that names the committee. The press never compares it with its own chain.

| Gap record signed by | Answer | State afterwards |
|---|---|---|
| the real committee | accepted | `OPEN` after the health test |
| three keys I made up, in a record I made up | accepted | `OPEN` after the health test |
| nobody, with a threshold of 0 | accepted | `OPEN` after the health test |

- **What is wrong, part 2:** a restore that ends before the holder's head (`JOURNAL_BEHIND_HOLDER`) can have a complete public log, because a freeze is not in the log. The record then covers an empty range and names no card.
- **Scenario:** an issuer freezes a card, and the store is lost before the freeze is shipped. The restore correctly closes. A gap record with no cards opens it.
- **Result:** the press signs "no revocation pending" for the frozen card. No notice says that a freeze may be missing.
- **Limit:** `applyGap` has no HTTP route, so this needs operator access. But the operator is the party the committee's signature should restrain. Part 1 is older than this round.
- **On the judgment call:** letting a gap record end `CLOSED` is right for a log that is shorter than the checkpoint. It is not right as built for lost private rows.
- **Spec:** PR §10.1 ("lists the lost range (journal positions ...)"; the code uses log positions).
- **Fix:** take the committee from the press's own chain or built-in record. Refuse an empty range. For `JOURNAL_BEHIND_HOLDER`, require the record to name the lost journal rows up to the holder's signed head, and tell every issuer to send her orders again.

### G2. High. Eight unanswered manifest writes stop the backup for good. Shown

- **Where:** `press-service/src/backup.ts`, `shipOnce`, the loop of 8 attempts.
- **Scenario:** the store saves each manifest but answers after the 5 second limit. Each attempt leaves a manifest that the press did not record. The next attempt starts again from the last recorded number.
- **Result:** after 8 failed shipments all 8 numbers are taken. The store was then healthy for 20 more shipments, and every one failed. A new shipper object failed too, as it would after a restart.
- **Impact:** the press becomes `DEGRADED` and stays there. No new cards, and freezes are no longer backed up. Eight slow minutes are enough at one shipment a minute. The redesign introduced this.
- **Fix:** store the next number before the write, or read the highest number from the store. Do this together with G8, because the limit of 8 is also what stops a wrongly initialised press from writing.

### G3. Medium. The manifest grows until the store refuses it. Shown in part

- **Where:** `backup.ts`; `press.ts`, `backupRecord`, key `meta/backup`.
- **What is wrong:** every shipment with new rows adds a segment of about 157 bytes to one stored value. Segments are never merged. The Durable Object accepted 13,000 entries and refused 20,000 (`SQLITE_TOOBIG`).
- **Impact:** by calculation, the limit is near 13,000 shipments: about 9 days at one a minute, or 6 weeks at 300 a day. After that no shipment can be recorded, so the press stays `DEGRADED`. Before the redesign this raised an alarm only.
- **Also:** a full manifest is written every minute, even when nothing changed.
- **Fix:** merge full ranges into larger segments, keep the list outside one value, and skip the manifest when nothing is new. Test with 20,000 segments.

### G4. Medium. [TOUCHES DECISION] In `DEGRADED`, a deregistration is dated hours back. Shown at the press

- **Where:** `press.ts`, `timeFor`; `card-verifier/src/subcard.ts`, step V5.
- **Scenario:** the backup fails after a quiet period. The clock is fine. A holder deregisters a sub-card at 15:00.
- **Result:** the certificate says 12:00, the last certified time. The verifier uses that time as the deregistration date (read).
- **Impact:** a statement that a shop received at 14:00 was good and is now refused. The holder, the app or whoever has the sub-card key can disown up to the whole quiet period. The dating of old keys after a recovery uses the same time (read).
- **Why it matters more now:** `DEGRADED` also covers a failed backup, when nothing is wrong with the clock.
- **Spec:** PR §10 ("nobody backdates"; "the certificate time stays at the last certified time").
- **Fix:** when the sources agree and only the shipment is missing, use the press clock. When the clock is in doubt, see section 6.

### G5. Medium. A press clock more than 5 minutes ahead blocks revocations, with no hint for a retry. Shown

- **Where:** the expiry checks of an update and of an order.

| Press clock, with honest sources and wallet | Revocation dated now | Freeze |
|---|---|---|
| 6 minutes ahead | `UPDATE_EXPIRED`, no press time | accepted |
| 1 hour ahead | `UPDATE_EXPIRED`, no press time | `ORDER_EXPIRED`, no press time |
| 1 hour behind | refused with the press time; the retry works | refused with the press time |

- **What is wrong:** the spec says a wrong press clock costs one retry. That is true only when the clock is behind.
- **Test gap:** the repository test "a press clock that is really wrong" moves the source, not the press clock, so the wallet and the press still agree.
- **Fix:** return the press time with both expiry codes. Test with the press clock moved.

### G6. Medium. A wrong press clock can push every later certificate into the future. Shown

- **Where:** `press.ts`, `recertify` (passes the press clock to `certify`, which stores it as the last certified time); `adapters/node.ts`, the constructor.
- **Two ways in:**
  1. `recertify` in `DEGRADED`, with the press clock 20 days ahead.
  2. A production Node press restarts with a stored `OPEN` and a clock 20 days ahead. It took a new card before its first health test ended. The Durable Object holds requests until that test is done (read).
- **Result:** after the first way, with the clock corrected and the press `OPEN` again, a new card was still dated 20 days ahead. Revoking that card today gave `BACKDATE_NOT_ALLOWED`, because the date lies before the card's own first certificate.
- **Spec:** PR §10 ("a wrong press clock cannot push later certificates forward"), §10.0.
- **Fix:** `recertify` must not move the stored time. The Node press must finish one health test before it accepts ordinary writes. Accept a revocation dated now even if the card's first certificate is later.

### G7. Medium. R3 is still open: a revocation with a new content key erases the expiry. Shown

- **Where:** `card-verifier/src/card.ts`, the loop that reads the version before the revocation.
- **What is wrong:** the verifier opens the earlier version with the current content key. If the holder changed that key, the version does not open and the loop stops without a word.

| Expired card, statement signed after the expiry | `was_valid_at` |
|---|---|
| Holder revokes with the same key | false (correct) |
| Issuer then edits the revoked card | false (correct) |
| Holder revokes with a **new** key | **true** (wrong) |

- **Fix:** the press knows the earlier date. Refuse a holder's revocation with a later or missing `valid_until`, returning the date to use, or have the press copy it into signed data. If the verifier cannot open the earlier version, it must not answer `true`.

### G8. Medium. The backup can still lose its value. Shown

- **`init` over a lost store.** With 4 manifests off-site, a signed `init` by mistake made the press ship a fifth one with 1 row instead of 6. The restore then refused (`JOURNAL_BEHIND_HOLDER`). With 12 manifests the shipment failed, but only because of the limit in G2.
- **Segments can be deleted.** `remove` accepts any segment, including one that the newest manifest needs. The press's own token has this right, so a hostile shipper can destroy the backup.
- **One stray file blocks a restore.** A file named `manifest-9999999999` gave `MANIFEST_SIGNATURE`. The restore does not try the one before it.
- **Limit:** each case fails closed. Nothing false is opened.
- **Spec:** PR §10.1 (W97, W98).
- **Fix:** `init` refuses when the off-site store holds any manifest or the holder has a head. The restore uses the newest valid manifest that reaches the holder's head. The store, not the press, delays deletion of segments.

### G9. Low to medium. The restore trusts the manifest's `head`, not the rows. Shown

- A signed manifest said `head: 5` while its segments held 4 rows. The restore reported success and the press opened. The missing row was a freeze.
- It needs a faulty shipper or the certificate key.
- **Fix:** after loading, compare the last row with both the manifest's head and the holder's head. Check that the first row is number 1.

### G10. Low

- **Class table.** In `DEGRADED`, an issuer could edit an already revoked card and add a successor link to it, and a recovery could carry edits of card fields. Only the first revocation needs to pass. All shown.
- **`CLOSED` still answers some reads.** After a refused restore, the public log, entries and checkpoints were served. PR §10.0 says no reads. Shown.
- **Press clock set back while all sources are silent.** Old answers never expire, because their age is negative. The sources still "agreed" 30 days back. A failed or missing shipment still degrades the press. Shown for the clock class.
- **Deleted content stays off-site.** A failed shipment leaves a segment that nothing lists. After a deletion order, two such segments with the old row remained, still encrypted. The comment that the next shipment tries again is wrong. Shown.
- **Public test operator key.** A production press starts with the test operator and holder keys. `adapters/node.ts` also imports the test key file. Shown.
- **Alarms.** Each change of state writes an alarm that is never removed. Shown.

---

## 4. Suites and mutations

**Suites, all passing:** press-service 394 (Node and Durable Object), card-verifier 92, press-core 271. The press-service type check passes.

| Rule removed | Repository tests |
|---|---|
| one shipment at a time | 1 fails |
| a `CLOSED` press ships nothing | 2 fail |
| both middle answers count, for an even number of sources | 1 fails |
| the production press requires sources and a shipment | 1 fails |
| nobody backdates in `DEGRADED` (the 30 second window) | **none fails** |
| a shipment counts only with the holder's acknowledgement | **none fails** |

**Two rules have no working test (low).** Both rules work: I tested them directly. But the tests for the backdating rule use cards that are minutes old, so the date is refused for lying before the card's first certificate. With a 6 hour old card and the rule removed, the issuer's date 2 hours back was accepted. This is your decision of 2026-12-31, so it needs a test with an older card. The holder's acknowledgement needs one too.

**Not run:** wallet-service, wallet-sdk and app-sdk suites, integration tests, and anything deployed. My attack tests ran on the Node adapter, except the size test in G3, which ran on a local Durable Object.

---

## 5. Are the rounds converging?

| Round | What it found | Where |
|---|---|---|
| 1 | 9 high | Signatures, keys, permissions, privacy, operations |
| 2 | 1 regression, 3 high findings partly fixed, `GET /bindings` | Verifier, patterns, restore |
| 3 | 1 new high, matching cost, clock and restore gaps | Patterns, clock, restore |
| 4 | 2 high, 2 medium, 1 low | Clock, restart, restore, sub-card patterns |
| 5 | 3 high, 2 medium, 1 low to medium | Clock, backup, restore, restart, expiry dates |
| 6 | 2 high, 6 medium, 1 low to medium, 7 low | Gap record, shipper, certificate time, expiry dates |

- **The count has not gone down, but the kind has changed.** The three high findings of round 5 are closed as described. No outsider can use either high finding of this round: G1 needs operator access and G2 needs a slow store.
- **The state and the table work.** I found no combination of state, restart and source that opened the press wrongly.
- **Older code accounts for part of it.** The gap record's committee check, the growing manifest and the certificate time in `recertify` were there before. They matter more now that a failed shipment pauses writes.
- **No further redesign is needed.** Each fix is local. The next check can be limited to G1 to G9.

---

## 6. Owner questions

1. **[TOUCHES DECISION] How should events be dated while the press is `DEGRADED`?** You decided that nobody backdates. The certificate time still does it for a deregistration or a recovery (G4). I recommend the press clock when only the backup is down. When the clock itself is in doubt, I recommend keeping the last certified time but marking the certificate, so that a verifier does not reject statements received before the press was `OPEN` again.
2. **[TOUCHES DECISION] May the committee reopen a press when private rows, such as a freeze, are lost?** I recommend yes, but only with a record that says so, and with a notice to every issuer to repeat her freezes. The price is one more message to issuers after such a loss.

The `"all_under_policy"` stopgap is unchanged and still narrows your decision that any range of cards may revoke.
