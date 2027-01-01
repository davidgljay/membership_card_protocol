# Security re-check of the fourth round of fixes, and of the design: private card format, alpha, single press

**Date:** 2026-12-31. **Reviewed:** `claude/fixes-6-5` at `2bc611c`, changes since `a88ff7f`, against S1 to S5 and R3 of `security-review-code-4.md`. This covers those fixes and the clock, backup and restore code next to them, not the whole code. Attack tests ran in a scratch copy. No code was changed.

**Evidence labels.** **Shown:** an attack test ran. **Mutation:** I removed the fix and a repository test failed. **Read:** by reading only.

---

## 1. Verdict

**Changes required. Safe for an alpha with a few communities: no.** Every attack listed in round 4 is closed. S1 is still open through one false time source. The backup has two high problems that no earlier round found, and the R3 fix opened a smaller one.

**Shortest list of conditions**

1. Shipments never overlap, and the press never records a backup with a gap (B1).
2. A press with an empty store starts closed and never writes to the off-site copy (B2).
3. One false time source cannot block revocations or allow backdating (S1).
4. A holder's revocation cannot erase her card's expiry date (R3).

As before, the holder service, the backup store and a production restore command must exist before launch. None is in the repository.

**[TOUCHES DECISION]** I recommend meeting conditions 1 to 3 with the simpler design in section 5, not with more patches. It needs three owner answers (section 6).

---

## 2. Status

| Finding | Status | Evidence |
|---|---|---|
| S1 silent clock | **Partly** | Shown: closed when the clock is silent. Not closed when one source gives a false time (section 3). Mutation caught |
| S2 overall time limits | **Closed** | Shown: with a stalled body or a stalled connection, the refresh and the shipment each end after 5.0 s. Mutation caught, both limits. Tested on the production wiring, not on a deployed Durable Object |
| S3 shared sub-card budget | **Closed** | Shown: 1,024 heavy patterns stop after 84 ms with `LIMITATION_BUDGET_EXCEEDED`. 40 ordinary patterns on 2,000 characters still pass. Mutation caught |
| S4 restart with the backup down | **Partly** | Shown on the production Node press: freezes work and ordinary writes are held. Other protective actions are refused, and one kind of ordinary write passes (section 3) |
| S5 crash during a restore | **Closed** for the crash described | Shown: a crash at each of 90 storage steps never left loaded rows in an open store, and a second restore always succeeded. Mutation caught. An interrupted download leaves an empty, unmarked store (B2) |
| R3 revocation without `valid_until` | **Closed**, with a side effect | Shown: the revocation is accepted. It also removes the expiry date (section 3). Mutation caught |

**Can a moderator or a stolen key use the press-clock check (S1)?** Not while the clock is silent. After 1 second, 3 minutes, 6 hours and 5 days of silence, revocations dated now worked for issuer, moderator and holder. A moderator's date 31 seconds back or ahead was refused each time.

---

## 3. Findings

### B1. High. Two overlapping shipments break the backup for good, and nothing reports it. Shown

- **Where:** `press-service/src/backup.ts`, `Backup.ship`; `press.ts`, `backupRecord`. The code predates this round.
- **What is wrong:** nothing stops two shipments from running at once. Each takes the manifest as it was at its start. If the older one finishes last, its manifest replaces the newer one, but the shipped position keeps the higher number. The rows between them are never listed again.
- **Scenario:** the regular shipment is slow. An issuer freezes a card, which starts a second shipment at once. The first then finishes.
- **Result:** the freeze and three later writes all reported success, with no alarm. The manifest listed rows 1 to 4, then 6 onward. A restore failed with `SEGMENT_GAP:5:6`. The missing row was the freeze.
- **Impact:** if the store is then lost, the press cannot be restored from the backup. The adapters start a shipment every minute and after every freeze or revocation, so an overlap needs only one slow call. The 10-second limit makes it likelier: it stops waiting for a shipment but does not stop the shipment.
- **Spec:** PR §10.1.
- **Fix:** run one shipment at a time. Refuse to record a manifest whose segments do not run without a gap up to the shipped position. Test with a slow first manifest write.

### B2. High. A press that starts on an empty store wipes the backup index and opens. Shown

- **Where:** `adapters/do.ts` and `adapters/node.ts`, the startup check; `Backup.ship`; `restoreFromOffsite`.
- **Scenario:** the store is lost and the press restarts before anyone restores it.
- **Result:** the startup check shipped an empty journal. The signed manifest went from 5 rows to 0. The check passed, no setting was reported missing, and the press accepted an ordinary write.
- **Impact:** a later restore finds 0 rows and stays closed (`JOURNAL_BEHIND_HOLDER`). Recovery then means rebuilding the index by hand from the segment files. Meanwhile the empty press issues certificates in a second history under the same key.
- **Related, medium, shown:** restoring over a store that is already in use keeps its old rows. The restore reported success and opened with 5 cards where the backup held 3.
- **Limit of this test:** the holder was the repository's stub, which accepts a lower journal head. A strict holder would stop the press from opening, but not the manifest from being overwritten.
- **Spec:** PR §10.1.
- **Fix:** an empty store means closed. Only a signed first-time setup or a restore opens it. A restore refuses a store that is not empty, except to repeat its own unfinished attempt.

### S1. High, still open in part. One false time source blocks revocations and allows backdating. Shown

- **Where:** `press.ts`, `timeFor`, the `CLOCK_SKEW` branch. The fix log lists this branch as unchanged and undecided.
- **What is wrong:** the press treats its own clock as wrong if any one source differs by more than 5 minutes. It then checks revocation dates against the last certified write, as before.
- **Scenario:** two sources, one answering 10 minutes off, 6 quiet hours.

| Request | Answer |
|---|---|
| Revocation dated now by issuer, moderator or holder | `REVOCATION_DATE_IN_FUTURE` |
| Moderator's revocation dated 6 hours back | accepted |
| Freeze | accepted |

- **Impact:** the same as S1 in round 4. Controlling one of the two sources is enough.
- **Spec:** PR §10 ("one bad clock reading must not block revocations").
- **Fix:** use one date rule whenever the clock is in doubt (section 5).

### R3. Medium, new side effect. A holder can erase her card's expiry by revoking it. Shown

- **Where:** `press.ts`, the `VALID_UNTIL_EXTENDED` check; `card-verifier/src/card.ts`, `was_valid_at`, which reads the date from the latest version only.
- **Scenario:** a card expired 9 hours ago. A statement was signed 4 hours after the expiry.

| | Card result | Was the card valid when the statement was signed? |
|---|---|---|
| Before | `expired` | no |
| After the holder revokes, dated now, without repeating the date | `revoked` | **yes** |

- With a revocation dated 29 seconds ahead, the expired card read as `valid` until that time.
- **Impact:** a holder, or someone with her key, can make statements signed after the expiry look good. W82 says a holder may not extend or remove the date.
- **Fix:** keep accepting the revocation. Let the verifier use the earlier of the dates in the revoked version and the version before it. Test both cases.

### S4. Low to medium. "Trust-reducing" is guessed from the storage keys written. Shown

While the press is held after a restart:

| Action | Answer | Should be |
|---|---|---|
| Deregister a sub-card (a lost device, for example) | refused | accepted; PR §10 names deregistration |
| Recovery hold (stops a thief for 10 minutes) | refused | accepted |
| Edit of card fields together with a routine key change | accepted | refused, as an ordinary write |

- By reading, ending an offer and adopting a governance record are refused as well.
- **Test gap:** removing the line that stores the first successful check (`markStartupOk` in the Node adapter) failed no repository test, because the tests set the flag by hand. My test on the production Node press shows it works. The Durable Object line was only read.
- **Fix:** give each operation a fixed class in the code, instead of deriving it from its writes.

### Noticed outside this round

- **Low.** An issuer's recovery key could correct a revocation date to one year ahead, and the press accepted it (shown). By reading, the verifier then treats the card as not revoked until that date. W51 says a future date is refused.
- **Trivial.** Comments in `press.ts` and `backup.ts` name W91 and W92 where the spec has W92 and W93.

### Suites, all passing

press-core 271, card-verifier 91, press-service 343 (185 Node, 158 Durable Object). Type checks pass for press-service and card-verifier. **Not run:** the wallet-service, wallet-sdk and app-sdk suites, the integration tests, and anything deployed.

---

## 4. Are the rounds converging?

| Round | What it found | Where |
|---|---|---|
| 1 | 9 high | Signatures, keys, permissions, privacy, operations |
| 2 | 1 regression, 3 high findings partly fixed, `GET /bindings` | Verifier, patterns, restore |
| 3 | 1 new high (pattern compile), matching cost, clock and restore gaps | Patterns, clock, restore |
| 4 | 2 high, 2 medium, 1 low | Clock, restart, restore, sub-card patterns |
| 5 | 3 high, 2 medium, 1 low to medium | Clock, backup, restore, restart; one in expiry dates |

- **The format, signatures and permissions are converging.** Forged keys, forged recovery and a revoked issuer's powers have stayed closed. The pattern work is now closed too.
- **The clock, backup, restart and restore code is not.** Its findings are not shrinking in number or severity. Each fix handled the case shown and left the next one: a silent clock but not a false one, a crash after loading but not before, a restart with the backup down but not with the store gone.
- B1 and B2 are older than this round. Rounds 2 to 4 re-checked listed fixes and did not test these parts together.

**Why it keeps happening.** Whether the press may act is spread over at least seven places: `configGaps`, `startupOk` in memory, `meta/startup_ok`, the `held` test, `outsideRequired`, `meta/closed` and `meta/backup.failing`. Time has three rules: normal, silent and skewed. No one place lists the combinations, so no test covers them.

---

## 5. Simpler design (recommended)

### One stored state

| State | Ordinary writes | Protective actions | Reads |
|---|---|---|---|
| `CLOSED` | no | no | no |
| `DEGRADED` | no | yes | yes |
| `OPEN` | yes | yes | yes |

- **An empty store is `CLOSED`.** Only two signed operator commands leave `CLOSED`: `init`, once per press, and `restore`.
- **One health test moves the press between `OPEN` and `DEGRADED`:** the outside sources agree with the press clock, and a shipment with the holder's acknowledgement succeeded within the last few minutes.
- **A restart changes nothing,** because the state is stored. There is no startup check.
- **Missing settings stop the program at start.** They are not a state.
- **Each operation has a fixed class** in one table: ordinary, protective or read. Protective covers freeze, revocation, deregistration, recovery, recovery hold, deletion, ending an offer and governance records.

### One rule for time

- Dates are always checked against the press's own clock.
- The outside clock only decides between `OPEN` and `DEGRADED`.
- In `DEGRADED`, a revocation must be dated now, within 30 seconds, whoever signs it. Nobody backdates. The existing date correction handles that once the press is `OPEN` again.
- A refusal for the date returns the press's time, so a wallet can retry with it. A press clock that really is wrong then delays a revocation by one retry and does not block it.
- The certificate time in `DEGRADED` stays at the last certified time, as now, so a wrong clock cannot push later certificates forward.

### One way to back up

- One shipper, one shipment at a time.
- Segments are only added, never overwritten, and there is no manifest to replace. A segment changed by a deletion order gets a new generation number.
- The holder's signed journal head says where the journal ends. The holder refuses a lower head.

### Restore only by operator ceremony

1. The operator runs one command, with the press stopped, on an empty store.
2. The command takes the holder's signed head and the latest checkpoint as files. Nobody types a number.
3. It checks everything, then writes the rows and the state `DEGRADED` in one step.
4. The normal health test opens the press.

The committee-signed gap record stays as the way out when rows are lost.

### What this removes

- `startupOk`, `meta/startup_ok`, `markStartupOk`, `held` and `outsideRequired`
- `Ctx.dateRef` and the separate silent and skewed branches of `timeFor`
- the rule that guesses "trust-reducing" from storage keys, as a permission check
- the overwritable manifest and its merge logic
- the typed holder head, and the in-place retry of a restore
- the special rules W87, W89, W92 and W93, replaced by the table and the time rule above

It resolves B1, B2, S1 and S4 together. R3 needs its own small fix.

### How to test it

Write the table first: every state, every operation, and every fault (clock silent, clock false, backup down, holder down, restart, empty store, crash, overlap). Generate the tests from it. The next review can then check the table instead of looking for the next missing case.

**If the redesign has to wait,** conditions 1 to 4 can be patched one by one. I would expect another round of findings in this code.

---

## 6. Owner questions

1. **[TOUCHES DECISION] While the clock is in doubt, may nobody backdate a revocation, not even the issuer?** I recommend yes. The issuer can correct the date afterwards with her recovery key. This would replace provisional rule W89.
2. **[TOUCHES DECISION] Should ordinary writes pause when the backup has been down for more than a few minutes?** Today they continue unless the press restarts. I recommend yes: it makes a restart and a running press behave the same, and limits how much a lost store can cost. The price is that new cards stop during a long outage. This would replace provisional rule W92.
3. **[TOUCHES DECISION] May a press with an empty store open only by a signed operator command?** I recommend yes. The price is that a lost store always needs a person before freezes work again.

The `"all_under_policy"` stopgap is unchanged and still narrows your decision that any range of cards may revoke.
