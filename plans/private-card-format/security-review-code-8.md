# Security check of the round 7 fixes: private card format, alpha, single press

**Date:** 2026-12-31. **Reviewed:** `claude/fixes-6-5` at `1df26f0`. Only the fixes for J1 to J8 and the epoch change (W110 to W116, spec 0.18), plus a spot check of earlier fixes. Attack tests ran in a scratch copy. No code was changed.

**Evidence labels.** **Shown:** an attack test ran. **Mutation:** I removed the rule and a repository test failed. **Read:** by reading only.

---

## 1. Verdict

**Safe for an alpha with a few communities: yes, on the three conditions below.** No high finding is left. J1, J3 and J7 are closed. J2 is closed for cards but not for sub-card statements, and not for a press clock that is behind.

**Shortest list of conditions**

1. **Rehearse a restore on the real platform** with a journal of at least 2,000 card rows. The restore holds the whole journal in memory (K1).
2. **Fix K2 and K3** (small changes). Or accept them in writing, with a runbook step: when the press clock is wrong, freeze first, repair the clock, then revoke and check the date.
3. **The missing parts exist and are tested:** the holder service, the backup store and a production restore command. This condition is unchanged from earlier rounds.

**[TOUCHES DECISION]** K4, K6 and K7 (section 6).

---

## 2. What was asked, and the result

| Question | Result | Evidence |
|---|---|---|
| **J1** 22,000 rows of 65 KB, and 22,015 mixed rows of 1, 23 and 65 KB | **Fixed.** Every shipment worked and no segment was missing. Largest object 5.3 MB, slowest shipment 0.4 s, manifest 62 KB (355 segments) | Shown |
| J1: a changed old row after that | **Shipped again** | Shown |
| J1: can the backup still stop? | **Only with a large backlog and a store that fails now and then** (K5) | Shown |
| **J2** press clock 20 days ahead, card revoked | **Card: `revoked` at once.** Sub-card statement: can still be `valid` (K2) | Shown |
| J2: who can move a future date back | Only the date-setting party, only to now, only while the press is `OPEN`. The holder and a moderator are refused; a second move is refused | Shown, mutation |
| J2: press clock behind | **Not covered.** A recent card cannot be revoked until the clock is repaired (K3) | Shown |
| **J3** old registration sent again after deregistration | **Refused** (`SUBCARD_TERMINAL`), also 3 days later. After an epoch change it is refused too | Shown, mutation |
| **J4** `freezes: []` without `none_lost`; `none_lost` added after signing; other keys; one signer twice | **All refused** | Shown; repository tests |
| J4: same record again | **Refused** (`NOT_CLOSED`). Accepted again after a second loss with the same range (K7) | Shown |
| **J5** what the journal row reveals | Holder card and sub-card id, side by side. No purpose, sub-card key or app card | Shown |
| J5: without the journal row | The link can still be found by time (K6) | Shown |
| **J6** holder with an expiry states "no expiry" | **Refused** by an edit and by a revocation, with the same or a new key | Shown |
| J6: past `valid_until` | **Refused** with a correct press clock | Shown |
| **J7** expiry erased in two steps | **Fixed.** A statement signed after the expiry stays bad after two and after four versions | Shown |
| **Epoch reset** used to pass the sub-card limit | **Not possible.** Each epoch has its own full limit, but older sub-cards fail at the verifier. Deregistering an old one does not lower the new count. The daily registration limit continues across resets | Shown, mutation |
| **Recovery** after a thief raised the epoch | **Works.** The thief can raise it by one at a time, 20 times a day; the recovery then succeeded | Shown |

### Can a thief with the daily key block the recovery?

- **Not for good.** Each update by the thief makes a prepared recovery out of date. In my test this happened 20 times, then the thief's daily limit stopped him and the recovery worked.
- **A recovery hold ends the race at once.** After the hold, the thief's update was refused and the recovery worked. **The wallet should send the hold first.** The limit starts again each UTC day, so without a hold the race can last past midnight.
- **Changing the card's keys and raising the epoch together** did not block the recovery either.
- **One way remains, by design:** the thief can revoke the card. After that the keys are fixed and no recovery is possible. The old sub-cards stop too, so he gains nothing, but the holder needs a new card.

---

## 3. Findings

### K1. Medium. The restore loads the whole journal into memory. Shown for the size, read for the platform limit

- **Where:** `press-service/src/backup.ts`, `loadManifest` and `restoreBody`.
- **What is wrong:** the shipper now works in small pieces, but the restore still collects every row before it writes. 2,000 rows of 65 KB kept 129 MB in memory; 22,000 rows needed about 1.8 GB.
- **Scenario:** the store of a press on a Durable Object is lost. The platform allows 128 MB, so the restore of about 2,000 card versions fails each time and the press stays closed.
- **Limit:** the backup is intact. The same code on the Node adapter has enough memory, but moving the press there is not described or tested.
- **Spec:** PR §10.1 (W97, W116).
- **Fix:** check and apply one segment at a time, and write the state last as now. Or make the Node restore the documented way, and rehearse it.

### K2. Medium. A sub-card statement can still be accepted after a revocation with a future date. Shown

- **Where:** `card-verifier/src/subcard.ts`, step V6 (revoked primary) and step V5 (deregistered sub-card).
- **What is wrong:** W110 says a revocation is in force at once. V6 still compares the date with `receivedAt`, the relying party's own record of when the statement arrived.
- **Scenario:** a card is revoked while the press clock is 20 days ahead. Five days later a thief signs with a sub-card of that card. A relying party that gives its receipt time gets `valid`, with the note `ACCEPTED_ON_OWN_RECEIPT`.
- **The same happens for a deregistration** made under the fast clock. That date cannot be corrected, because a deregistration is final.
- **For cards:** `verifyCard` says `revoked`, but `was_valid_at` is true for a statement signed 4 days after the real revocation. When the issuer moves the date to "now", those 4 days stay good. Only her recovery key can set the true date.
- **Limit:** it needs a press clock far ahead. Without `receivedAt` the answer is correct.
- **Spec:** PCF 0.18 (W110); design §1.9 (V5, V6).
- **Fix:** when the date of a revocation or a deregistration lies in the future, do not accept on the own receipt, and answer `was_valid_at` with false or "unknown".

### K3. Medium. With the press clock behind, a recent card cannot be revoked. Shown

- **Where:** `press.ts`, the date window while `DEGRADED` together with the rule "not before version 0".
- **Scenario:** the press clock is 10 minutes behind and the card was issued 5 minutes ago.

| Date in the revocation | Answer |
|---|---|
| the true time | `REVOCATION_DATE_IN_FUTURE` |
| the press time, as the refusal asks | `BACKDATE_NOT_ALLOWED` (before the card existed) |

- **Result:** no date is accepted until the clock is repaired. The same held with 20 days behind and a card 5 days old.
- **Limit:** a freeze still works, and the revocation works after the repair.
- **Older cards:** the revocation is dated in the past by the clock error. A holder can revoke her own card this way and make 20 days of her own statements invalid; the normal limit is 24 hours. The issuer's daily key cannot correct it.
- **Spec:** PR §7 and §10.0 (W96, W103, W110).
- **Fix:** while `DEGRADED`, use the later of the press time and the last certified time as "now" for the date of a revocation. Certificates already do this. Tell the issuer when a revocation was dated by a clock in doubt.

### K4. Low to medium. [TOUCHES DECISION] An edit after the revocation can make earlier statements invalid. Shown

- **Where:** `press.ts` (W111) and the loop over earlier versions in `card-verifier/src/card.ts`.
- **Scenario:** a card is revoked with a new content key and the correct date, or `NO_EXPIRY`. The issuer later edits the revoked card with the same key and leaves the date out. The press accepts it.
- **Result:** the verifier skips the date in the earlier revoked version and answers `was_valid_at` = false for statements that were good before.
- **Limit:** only the issuer or a named updater can do this, not the holder. The error is on the safe side.
- **Fix:** the verifier takes the date from an earlier revoked version when the newest has none. Or the press asks for the date in every version after a revocation.

### K5. Low to medium. A large backlog starts again from zero after each failed upload. Shown

- **Where:** `backup.ts`, `attempt`. The position is recorded only when every segment and the manifest are written.
- **Scenario:** 1,920 rows of 65 KB wait and the store refuses one upload in 25. Six shipments in a row failed and the position did not move. Each attempt left unused files in the store.
- **Limit:** without a shipment for 5 minutes the press refuses new cards, so a backlog of this size is unlikely in the alpha.
- **Fix:** write a manifest after every few segments.

### K6. Low. [TOUCHES DECISION] The holder link can also be found by time. Shown

- **What is wrong:** the notice `subcard_registered` of a holder has the same second as the public certificate of the sub-card. In a quiet press this gives the link without the journal row.
- **The spec says** that the link goes away with a separate write or a keyed count. That is not enough.
- **Limit:** the reader needs the press store. The off-site copy is encrypted.
- **Fix:** round the time of these notices to the day, and state this in the spec.

### K7. Low. [TOUCHES DECISION] Two gaps in the gap record. Shown

- **Replay:** if the reopened press is lost again before its first shipment, the old record with a new operator command opens it again. A freeze made in between is then not mentioned. **Fix:** put the hash of the restore command in the record.
- **Any card satisfies the rule:** a record that names an unrelated card, or a card that does not exist, needs no `none_lost` and raises no `freeze_lost_unknown` alarm. The issuers' notices are still written. **Fix:** refuse unknown cards, and raise the alarm for every lost range.
- **Limit:** both need the operator's key and two committee signatures.

---

## 4. Suites, mutations and earlier fixes

**Suites, all passing:** press-core 271, card-verifier 95, press-service 484 (264 Node, 220 Durable Object). The type checks of press-service and card-verifier pass.

| Rule removed | Repository tests (Node) |
|---|---|
| a replayed registration checks the current state (J3) | 1 fails |
| a raised epoch resets the count | 1 fails |
| an old-epoch deregistration does not lower the count | 1 fails |
| a future date moves only to now (J2) | 1 fails |
| the operator's signed command for a gap (G1) | 2 fail |
| a revoked card signs nothing (C3) | 1 fails |

**Earlier fixes:** I found no regression. For G1 to G9 and C1 to C9 this rests on the repository tests, the two mutations above and the gap record tests in section 2. I did not attack each of them again.

**Not run:** wallet-service, wallet-sdk and app-sdk suites, integration tests, and anything deployed. My attack tests ran on the Node adapter. The J1 test used made-up rows of real size and a store on disk.

---

## 5. Are the rounds converging?

| Round | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 |
|---|---|---|---|---|---|---|---|---|
| High findings | 9 | 3 | 1 | 2 | 3 | 2 | 1 | **0** |

- **Yes.** This is the first round without a high finding.
- **What is left is about faults, not attackers:** a wrong press clock, a lost store, a store that fails now and then.
- **Next check:** no full round is needed. Test K2 and K3 with the clock wrong in both directions, and rehearse the restore.

---

## 6. Owner questions

1. **[TOUCHES DECISION] Must every version after a revocation repeat the expiry date?** (K4) I recommend that the verifier reads it from the earlier revoked version. That needs no work from issuers.
2. **[TOUCHES DECISION] Is the link between a holder and her sub-cards inside the press store acceptable for the alpha?** (K6) I recommend yes, if the spec says that it can also be found by time.
3. **[TOUCHES DECISION] May the committee sign `none_lost`?** (K7, J4) The default works as described. I recommend keeping it for the alpha, with the alarm raised for every lost range.
