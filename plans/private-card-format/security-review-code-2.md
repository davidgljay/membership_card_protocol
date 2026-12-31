# Security re-check of the code review fixes: private card format, alpha, single press

**Date:** 2026-12-31. **Reviewed:** `claude/fixes-6-5` at `dedc8cd` against `claude/integration-6-3`, the findings in `security-review-code.md`, and the "Code review findings" table in `security-fix-log.md`. This covers the fixes only, not the whole code again. Attack tests ran in a scratch copy. No code was changed.

**Evidence labels.** **Shown:** an attack test ran against the fixed code. **Mutation:** I removed the fix and a repository test failed. **Read:** by reading only.

---

## 1. Verdict

**Changes required. Not safe for the alpha yet, even with a few communities, but close.** Six of the nine high findings are closed. C3, C6 and C9 are partly closed. The M1 fix also introduced one serious regression (N1).

**Shortest list of conditions**

1. A card updated or revoked by a named party outside its chain must verify correctly again (N1).
2. The pattern check must stop slow patterns, not only nested ones (C6).
3. A restore must refuse to open without the holder's journal head, and something must send that head to the holder (C9).
4. A revoked issuer's deletion orders must be refused (C3).
5. A deployment must supply a working outside clock, a working backup and the holder link. None of these is wired in the repository (C8, C9).

Each needs a failing test first. N2 must also be fixed before wallet services rely on `GET /bindings` for sync.

**[TOUCHES DECISION]** Provisional decisions 1 (DID needs proof) and 2 (`expired`) are implemented. Both have consequences for the owner in section 6.

---

## 2. High findings, re-checked

| # | Status | Evidence |
|---|---|---|
| C1 forged DID entries | **Closed** | Shown: with an attacker entry appended, the resolver returned the certified key. An altered copy of the certified entry placed first gave null. Mutation caught |
| C2 invented recovery key | **Closed** | Shown: a version forged by a stolen press with an invented recovery key gave `invalid`. The controls with the committed key, and a genuine recovery, gave `valid`. Mutation caught |
| C3 revoked issuer's powers | **Partly** | Shown: her edit, backdating, 1999 date, new card, freeze and own correction were all refused, and the root's correction was accepted. **Her two kinds of deletion order were still accepted** |
| C4 public notices | **Closed** | Shown: GET and POST both give 404. A status call without a proof does not mention the freeze |
| C5 addresses kept | **Closed** | Shown: 20 status calls plus blob, header and DID calls added no journal rows, and the address was nowhere in the store or journal |
| C6 slow patterns | **Partly** | Shown: `^(a+)+$` is refused. **`^.*.*.*!$` is accepted and took 9.9 seconds** |
| C7 public keys in config | **Closed** | The repository test covers each seed. `wrangler.jsonc` holds no key (read) |
| C8 production controls | **Closed as a refusal to serve** | Shown: writes answer `PRESS_NOT_CONFIGURED`. See the note below |
| C9 lost freeze | **Partly** | Shown: closed when the holder's head is supplied. **Without it, the restore opened and answered `pending: false`** |

### C3. What remains

- **Where:** `press-service/src/press.ts`, `deletionOrder` and `envelopeDeletionOrder`.
- **Scenario:** the root revokes issuer S. An hour later S's key deletes the content of a member's old version, and the envelopes of that version. Both returned OK. Deleted content cannot be recovered.
- **Spec:** PCF §4.0, current-key rule: a deletion order needs "the signer's card is not revoked". The only exception is the holder's own order (§6.2).
- **Fix:** refuse when the requester is not the holder and its card is revoked. Treat an issuer's agreement signed by a revoked issuer the same way. By reading, `updateOffer` has no such check for the `revoke` and `confirm` actions either.

### C6. What remains

- **Where:** `press-core/src/subcard.ts`, `isLinearTimeRegex`. The policy check, and the sub-card limits that already used it, share the weakness.
- **What is wrong:** it refuses nested repetition but allows several repetitions in a row, whose cost grows as a power of the length.

| Pattern | Value length | Time |
|---|---|---|
| three `.*`, then `!` | 1,024 | 0.16 s |
| three `.*`, then `!` | 4,096 (the cap) | 9.9 s |
| four `.*`, then `!` | 512 | 3.6 s |
| six `.*`, then `!` | 96 | 2.4 s |

- **Scenario:** the press accepted a policy with the six-part pattern, and one check of a member with a 96-character name blocked the verifier for 2.4 seconds. Longer values take far longer.
- **Also:** the "skip when the chain is untrusted" rule is bypassed when one ancestor cannot be read. With an untrusted root and one refused ancestor the pattern still ran (2.3 seconds).
- **Spec:** PCF §4.8, W71 ("must run in linear time").
- **Fix:** use a real linear-time engine, or allow at most one unbounded repetition per pattern and a much shorter value. Run field checks only when the chain is positively trusted.

### C9. What remains

- **Where:** `press-service/src/backup.ts`, `restoreFromOffsite`; `journalHeadNote`.
- **What is wrong:** `witnessedHead` is optional, and leaving it out opens the press normally. Nothing outside tests calls `journalHeadNote`, although the spec says the press gives the note to the holder after every trust-reducing write.
- **Scenario:** a card is frozen while the off-site store is down, then the press is lost. The operator restores without the head, and the freeze is gone without a warning.
- **Spec:** PR §10.1, W74.
- **Fix:** close with `HOLDER_HEAD_REQUIRED` when it is missing. Send the note in the same step as the backup shipment, and raise an alarm if either fails.

### C8. Note

The check asks whether the controls exist, not whether they work. An outside clock that returns an empty list passed (shown), so the clock rule would never fire. The deployable `PressDO` never sets a clock or a backup, so today it refuses to serve. That is safe, but the deployment class still has to be written.

---

## 3. Medium findings, re-checked

| # | Status | Evidence |
|---|---|---|
| M1 DID by card id | **Partly** | Shown: GET and an empty POST give 404, and the DID itself gives the log. The offers list still links an issuer card to its offers (read). Caused N1 and N2 |
| M2 `valid_until` | **Closed as decided** | Shown: `expired` after the date. See question 2 |
| M3 recovery key revokes an issuing card | **Closed** | Mutation |
| M4 governance witness and active time | **Closed** | Mutation (active time). Read: if the active record cannot be computed, the code falls back to the newest adopted one, which should fail closed |
| M5 claim rows | **Closed** | Mutation |
| M6 tokens for refused claims | **Closed** | Mutation |
| M7 app list signature | **Closed** | Mutation |
| M8 gateway allowance | **Closed** | Mutation. It works only if `GATEWAY_ADDRS` is set, and nothing warns when it is not |
| M9 random sealing key | **Closed** | Repository test, read |
| M10 entries and heads checked | **Closed** | Mutation, both parts |
| M11 longer restored log | **Closed** | Mutation |

---

## 4. Regressions introduced by the fixes

### N1. High. A named party's update or revocation makes a card `invalid`. Shown

- **Where:** `card-verifier/src/card.ts`, `logOf` and `loadVersion`.
- **What is wrong:** the verifier now needs the updater's DID to fetch its log. It learns DIDs only from the issuer reference and the ancestor list. A moderator who is a listed revoker or updater is in neither, so the log request carries no proof and returns nothing.
- **Scenario 1:** a moderator revokes a member. The verifier says `invalid`, `DID_LOG_MISSING`. On the previous branch the same steps gave `revoked`. The revocation date and code are lost.
- **Scenario 2:** a listed updater makes an ordinary edit. The member's good card becomes `invalid` for everyone.
- **Spec:** PCF §7.1; the owner's rule that several people can revoke and update.
- **Fix:** take the DID from the policy's party lists, which already hold `{card, scid}`, before checking signatures. The rule `"all_under_policy"` names no one, so it needs the updater's DID in `updater_ref`, which is a format change.
- **Failing test:** both scenarios, expecting `revoked` and `valid`.

### N2. Medium. The `binding.ts` change breaks migration records served for sync. Shown

- **What is sound:** the new `scid` is signed, checked against `card_hash` and required. Missing and mismatched values are refused.
- **What is wrong:** `routing_table` has no `scid` column, and `GET /bindings` rebuilds the signed message without it. The same migration that verified directly failed from that route with `invalid wallet_service signature`.
- **Impact:** a wallet service that syncs from a peer would refuse every migrated card. No sync client exists in the repository yet.
- **Fix:** store the `scid`, or the original signed message, and return it.

### The `expired` result: no regression found

The verifier, app SDK and press-core lists agree. Its place in the order is as specified, `revoked` still wins, and a statement from before the date still reports `was_valid_at: true`.

---

## 5. Coverage

- **Suites on the fixed branch, all passing:** press-core 249, card-verifier 84, press-service 304 (Node and Durable Object), private-card integration 19, wallet-service binding and press URL tests 14.
- **wallet-service full suite:** 334 tests fail here because its environment variables are not set. The previous branch fails 335 the same way, so this says nothing about regressions.
- **Mutations:** 11 fixes removed one at a time (C1, C2, M3 to M8, M10 twice, M11). All 11 were caught.
- **Not covered:** the wallet-sdk and app-sdk suites were not run. Attack tests used the Node adapter only. L1 to L7 were not re-tested; L6 remains open in the fix log. Verification after a standby takeover was not attacked, and nothing deployed was tested.

---

## 6. Owner questions

1. **[TOUCHES DECISION] May other wallet services learn a card's DID when it migrates?** The new announcement sends the DID to every peer, beside the card id, which weakens provisional decision 1. I recommend accepting this for the alpha if all peers are known, and stating it in PCF §8.
2. **[TOUCHES DECISION] May holders extend their own `valid_until`?** Today they can: an expired card became `valid` again after its holder set a later date, and also after she removed the date (shown). I recommend that only the issuer, or an updater the policy names, may extend or remove it.
3. **[TOUCHES DECISION] Should a card stay `valid` when its issuer's card has expired?** It does today, as the 0.11 text says. I recommend keeping that for cards issued before the date, and refusing new cards from an expired issuer, which the press does not check now (read).
