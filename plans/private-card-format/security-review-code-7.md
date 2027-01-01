# Security check of the round 6 fixes and the sub-card record removal: private card format, alpha, single press

**Date:** 2026-12-31. **Reviewed:** `claude/fixes-6-5` at `bd41ed4`. Only two things: (a) the fixes for G1 to G9 (W101 to W106), and (b) the removal of the private sub-card record (W107 to W109, spec 0.17). Attack tests ran in a scratch copy. No code was changed.

**Evidence labels.** **Shown:** an attack test ran. **Mutation:** I removed the rule and a repository test failed. **Read:** by reading only.

---

## 1. Verdict

**Changes required. Safe for an alpha with a few communities: no.** One high finding is left (J1). It is a local fix.

**Shortest list of conditions**

1. Limit merged backup segments by bytes, not only by rows, and test with rows of real size (J1).
2. A revocation made while the press clock is wrong must not leave the card valid until a future date (J2).
3. A replayed registration must not return a fresh "active" answer for a deregistered sub-card (J3).
4. An owner answer on two points: lost freezes (J4), and what the press still stores about sub-cards (J5).

As before, the holder service, the backup store and a production restore command are not in the repository and must exist before launch.

**Part (b) is sound.** Nobody can forge a deregistration by having seen the document. The private row is gone. One claim about it is too strong (J5).

**[TOUCHES DECISION]** J4, J5 and J6 (section 6).

---

## 2. What was asked, and the result

### (a) Round 6 fixes

| Question | Result | Evidence |
|---|---|---|
| Gap record: wrong committee, no signatures, one signature twice, another press, changed after signing | **All refused** | Shown, mutation |
| Gap command: missing, other kind, other key, 6 minutes old | **All refused** | Shown; repository tests |
| Replay of a used record and command | **Refused** (`NOT_CLOSED`) | Shown |
| Hiding a lost freeze with `freezes: []` | **Possible** for the two parties together (J4) | Shown |
| Manifest numbers used up by slow writes (G2) | **Fixed** | Repository tests |
| Shipment has a time limit | **Mostly.** Slow deletions add up (J8) | Shown |
| Manifest size (G3) | **Fixed for the manifest**, but the merge creates objects that are too large (J1) | Shown |
| Deregistration dated hours back (G4) | **Fixed** | Repository tests |
| Later certificates pushed forward (G6) | **Fixed.** A revocation can still be dated far ahead (J2) | Shown, mutation |
| Expiry refusals carry the press time (G5) | **One missed:** sub-card registration (J8) | Shown |
| Revoking with a new content key keeps the expiry (G7) | **Fixed for the direct case.** Side effects in J6 and J7 | Shown |
| Restore checks the rows (G9), `init` over a copy (G8) | **Fixed** | Repository tests |

### (b) Sub-cards without a private record

| Question | Result | Evidence |
|---|---|---|
| Forging an order after only seeing the document | **Not possible.** The order needs the holder's current key, the app card's current key or the sub-card key. A stranger's key failed in all 12 combinations of role and key reference | Shown |
| Changing a signed order (role, time, document) | **Refused** | Shown |
| Wrong document, wrong hash, wrong party, stale order | **Refused** | Repository tests, mutation |
| Replaying a used order | **Same certificate**, nothing changes | Repository tests |
| New order for a deregistered sub-card | **Refused** (`SUBCARD_TERMINAL`); the count does not fall twice | Shown |
| App role for a device sub-card | **Refused** | Mutation |
| Epoch rules | **Hold.** An old-epoch document cannot be registered but can be deregistered | Shown |
| After a recovery of the same card | The old key is refused. The new key can deregister old documents | Shown |
| Large documents | **No new problem.** An unsigned 8 MB order cost about 0.2 s and stored nothing. A document of 4 MB could be registered and deregistered | Shown |
| What the press stores | No sub-card key, app card or key reference. The holder link and the purpose remain (J5) | Shown |

---

## 3. Findings

### J1. High. After about 12,800 journal rows the backup stops for good. Shown

- **Where:** `press-service/src/backup.ts`, `COMPACT_AT = 64`, `MAX_SPAN = 10_000`.
- **What is wrong:** when the manifest passes 64 segments of 200 rows, the shipper merges up to 10,000 rows into one object, held in memory. The limit counts rows, not bytes. A journal row for a card version was 65 to 68 KB in my test; a sub-card row was 23 KB.

| Row size | Merge at row 12,801 |
|---|---|
| 8 KB | one object of 107 MB |
| 40 KB | one object of 534 MB, 13 s, 3 GB of memory |
| 65 KB | fails: `Invalid string length`, before anything is sent |

- **Result:** each shipment plans the same merge and fails again. The press goes `DEGRADED` and stays there: no new cards, and freezes are no longer backed up.
- **It comes sooner in production (read):** a Durable Object has 128 MB of memory, each HTTP call has 5 seconds, and the whole shipment has 10 seconds.
- **When:** in normal use, with no attacker. At 200 rows a day, after about 64 days.
- **Why the tests pass:** the G3 tests use rows with no content.
- **Spec:** PR §10.1 (W105).
- **Fix:** limit a segment by bytes (for example 8 MB) as well as rows, and keep a list of segment lists if the manifest grows. A failed merge must not block the shipment of new rows. Test with 65 KB rows past 12,800.

### J2. Medium. A revocation made while the press clock is ahead leaves the card valid. Shown

- **Where:** `press.ts`, the revocation date check while `DEGRADED`; PR §10 (W96, W103).
- **Scenario:** the press clock is 20 days ahead, the sources disagree with it, and the press is `DEGRADED`. An issuer revokes a card with the true date and gets `BACKDATE_NOT_ALLOWED` with the press time. Her wallet retries with that time, as the spec says. The press accepts.
- **Result:** after the clock is corrected, the verifier says `valid`, with the note `REVOCATION_DATE_FUTURE`, for 20 days. The issuer's daily key cannot correct the date (`FROZEN_FIELD_CHANGED`) and cannot freeze the card (`ALREADY_REVOKED`). By reading, only her recovery key can correct it.
- **The spec is wrong here:** it says a wrong clock "delays a revocation by one retry".
- **Limit:** it needs a press clock that is wrong by a long time.
- **Fix:** when the sources disagree with the press clock, let a revocation take effect at once in the verifier whatever its date, or accept the outside median as the date. Also let the issuer's daily key move a future date back to the present.

### J3. Medium. A replayed registration returns a fresh "active" answer for a deregistered sub-card. Shown

- **Where:** `press-service/src/subcards.ts`, `registerSubcard`, the repeat-request branch.
- **What is wrong:** the branch runs before the time checks. It signs a new head attestation for version 0 without looking at the current version.
- **Scenario:** a sub-card is deregistered because its device was stolen. Three days later the thief sends the old registration request again. The press returns version 0, state `active`, with today's date.
- **Result:** a verifier that was given this answer as the head said `valid`.
- **Limit:** the verifier normally asks the press itself, so the attacker must also control what the verifier receives. The request stops working once the holder's key or card version changes. This is older than this round.
- **Fix:** return the stored certificate with an attestation of the **current** head, or answer `SUBCARD_TERMINAL`.

### J4. Medium. [TOUCHES DECISION] A lost freeze can still end without a warning on the card. Shown

- **Where:** `press.ts`, `applyGap`, with `freezes: []`.
- **Scenario:** a moderator freezes a card and the freeze is lost. The operator and the committee do not know which card it was, so the record names none.
- **Result:** the press opens and signs "no revocation pending" for the frozen card, with no `chain_unconfirmed` mark.
- **Who is told:** issuers get a `journal_rows_lost` notice. The moderator who signed the freeze gets nothing. No HTTP route serves these notices (`routes.ts`), so an issuer sees hers only if the operator passes it on.
- **Limit:** it needs the operator's key and two committee keys, and an alarm records the number of lost rows. No single party can do it.
- **Fix:** when the list is empty, mark every card as unconfirmed until its issuer answers, or keep ordinary writes closed for a fixed time. Tell every party that may freeze, not only issuers. Deliver the notice.

### J5. Medium. [TOUCHES DECISION] The press still stores which holder has which sub-card. Shown

- **What I searched:** every stored row after a registration, a deregistration, a backup and a restore.

| Row | Links the sub-card to | In the backup |
|---|---|---|
| `n/<holder card>/...`, `subcard_registered` | holder card, purpose | yes |
| `n/<holder card>/...`, `subcard_deregistered...` | holder card, role, reason | yes |
| `j/...`, the journal row of each event | holder card, purpose | yes |

- **What is gone:** the sub-card key, the app card and the key references. The off-site copy is encrypted.
- **What is wrong:** anyone who reads the store can list a holder's sub-cards with purpose and time. The fix log mentions the notices, but not the purpose or the journal. The spec says the count is the only row left per primary, and the repository test looks only at rows that begin with `sc/`.
- **Even without the notice,** the journal row would hold `sc/<obj>` and `scc/<holder card>` side by side.
- **Fix:** remove `obj` and `purpose` from the notices, or encrypt them to the holder. For the journal, either accept and state the link, or store the count under a keyed hash. Test all rows.

### J6. Medium. [TOUCHES DECISION] A holder can make her own earlier statements invalid. Shown

Two ways, both against "nobody backdates":

| What the holder does | Statement signed earlier, while the card was good |
|---|---|
| Revokes a card that **never had an expiry**, with a new content key | `was_valid_at` = false. With the same key: true |
| Sets `valid_until` to a date in the past, by an edit or with a revocation | `was_valid_at` = false |

- **The first is new in this round** (`card-verifier/src/card.ts`, `expiryUnknown`). The press accepts the revocation, because there is no date to repeat, and the verifier cannot tell "no expiry" from "unknown". An issuer who revokes with a new key causes the same.
- **The second is older.** The press checks that a holder does not extend the date, but not that the new date lies in the future.
- **Fix:** refuse a `valid_until` earlier than the press time, except to repeat the stored date. Let a revoked version state "no expiry" in signed data, so the verifier can answer.

### J7. Low to medium. The expiry can still be erased in two steps. Shown

- The holder of an expired card revokes with the **same** key and a **later** `valid_until`. The press accepts it and stores the later date. The verifier is still right at this point.
- The issuer then edits the revoked card with a new content key and the same later date. The verifier now answers `was_valid_at` = true for a statement signed after the real expiry.
- **Limit:** the second step needs the issuer, who may do it without noticing.
- **Fix:** never let the stored date move later on a revocation. Apply `VALID_UNTIL_REQUIRED` to a later date with the same key too.

### J8. Low

- **Registration without the press time.** With the press clock 6 minutes ahead, `SUBCARD_STALE_REQUEST` at registration carries no `press_time`. W103 says it does. Shown.
- **Slow deletions.** Old segments are deleted one after the other, each with its own time limit. After a merge of 50 segments this can take minutes, and the shipment then counts as failed although it was recorded. Shown on a small scale.
- **Journal numbers after a gap.** The reopened press continues at row 4 while the holder has signed row 5. If the holder answers with its highest number, the press gets no acknowledgement until it passes that number. A second loss before then closes the restore again. Shown for the numbers; the holder service does not exist yet.
- **The gap command does not name the record.** For 5 minutes it fits any valid gap record. The committee's signature is still needed. Read.

---

## 4. Suites and mutations

**Suites, all passing:** press-core 271, card-verifier 93, press-service 460 (Node and Durable Object). The press-service type check passes.

| Rule removed | Repository tests (Node) |
|---|---|
| the document's hash must match | 1 fails |
| no app role for a device sub-card | 1 fails |
| the committee's signature on a gap record | 2 fail |
| a restarted press waits for its first health test | 1 fails |
| the number of restored rows equals the head | none fails; the check on the last row covers the same case |

**Not run:** wallet-service, wallet-sdk and app-sdk suites, integration tests, and anything deployed. My attack tests ran on the Node adapter. J1 was not run on a Durable Object.

---

## 5. Are the rounds converging?

| Round | High findings | Where |
|---|---|---|
| 1 | 9 | Signatures, keys, permissions, privacy, operations |
| 2 | 3 | Verifier, patterns, restore |
| 3 | 1 | Patterns, clock, restore |
| 4 | 2 | Clock, restart, restore |
| 5 | 3 | Clock, backup, restore |
| 6 | 2 | Gap record, shipper |
| 7 | 1 | Merge step of the shipper |

- **Slowly, yes.** Both high findings of round 6 are closed as described. The new one comes from the fix for G3, so fixes in the shipper still create problems there.
- **No outsider can use J1.** It happens by itself as the press grows.
- **The sub-card change added no way in.** It is the cleanest change of the recent rounds.
- **Next check:** J1 to J7 only. For the shipper, one long test with rows of real size is worth more than another review.

---

## 6. Owner questions

1. **[TOUCHES DECISION] May the press reopen when nobody knows which freeze was lost?** (J4) I recommend yes, but every card is marked unconfirmed until its issuer answers. The price is work for every issuer after such a loss.
2. **[TOUCHES DECISION] May the press keep the link between a holder and her sub-cards in notices and the journal?** (J5) You asked to avoid a private record. I recommend removing the sub-card id and purpose from the notices now, and stating the journal link openly for the alpha.
3. **[TOUCHES DECISION] May a holder set an expiry date in the past?** (J6) I recommend no. It lets her disown earlier statements.
