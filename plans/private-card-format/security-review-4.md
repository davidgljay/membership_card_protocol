# Fourth security review: private card format (Phase 3.9)

**Date:** 2026-12-31. **Text reviewed:** commit `8fcce24` (the head of `press-registry-spec`).
**Scope:** `private_card_format.md` 0.6 (PCF), `press_registry.md` 0.6 (PR), the sub-card and open-offer design revision 5 (DSO), the fix log, review 3, the owner decisions, and the revocation rules in `card_updates.md`, `card_validation.md` and `card_protocol_spec.md`.
**Method:** reading and cross-checking. I recomputed the published hash vectors and the worked example in a separate implementation. All of them reproduce. No press or verifier code exists, so every finding is reasoned from the text and none was demonstrated. Beta voting was not re-analysed.

IDs in this review start with `R4-`. "Holder" on its own means the card holder. The person who keeps the log copies is always "the independent holder".

## Verdict: not yet, but close

**No.** I found no critical issue and nothing that needs a redesign. There are four high findings:

| ID | Rating | Finding |
|---|---|---|
| R4-H1 | High | Recovery cannot start. The owner needs the lost key to fetch the header that recovery depends on |
| R4-H2 | High | **[TOUCHES DECISION]** One person can invalidate a whole community for good by backdating one revocation |
| R4-H3 | High | The specs give opposite answers for members of a revoked issuer |
| R4-H4 | High | The press's sealing keys expire. After that, nothing can be revoked, and the standby press cannot take over |
| R4-M1 to M14 | Medium | §4. **[TOUCHES DECISION]:** M2, M3, M4 |
| R4-L1 to L10 | Low | §5 |

§8 gives the conditions for freezing. After those edits, a check of the changed text is enough. **I do not recommend a fifth full review before code** (§7).

---

## 1. Regression check: the six highs of review 3

| Finding | Result | What remains |
|---|---|---|
| R3-H1 header list | **Closed** | One conflict about who may finish a freeze: R4-M1 |
| R3-H2 checkpoints | **Closed** | Public version numbers leak a little: R4-L1 |
| R3-H3 recovery blocked | **Closed for the five listed routes** | Recovery is blocked by a different rule: R4-H1. No DID document schema: R4-M9 |
| R3-H4 recovery receiving key | **Partly** | R4-H1, R4-M5 |
| R3-H5 version cap | **Mostly closed** | "Reserved" and "never refused" are two different rules: R4-M6 |
| R3-H6 press key loss | **Partly** | R4-H4, R4-M3, R4-M4 |

### R3-H1. Closed
**Clause (PCF §4.3):** "An update whose list omits any of them is refused (`ALLOW_LIST_INCOMPLETE`)." **And:** "Whatever the list says, the press serves the frozen head's header to the signer of a valid freeze."

| Attempt | Result |
|---|---|
| Leave the issuer out of the list | Refused by the readers |
| Use a wrong `allow_nonce` | The recomputed values do not match, so it is refused |
| Seal the issuer's envelope to an old key | Refused. The key must come from the issuer's certified DID log |
| Use up the header allowance | Only allowed recipients count (PR §10.2) |

### R3-H2. Closed
**Clause (PR §3.2):** "The cadence never depends on what was added, so a checkpoint does not show a revocation."

I found no route left through checkpoint timing. PR §1 item 4, §1.3 and §13 item 8 still say "hourly". Fix that wording.

### R3-H3. Closed for the five routes
**Clause (PCF §3.2):** "After the first entry, a log entry may change only `updateKeys` and `nextKeyHashes`."

| Route | Result |
|---|---|
| Deactivate, add a witness, change method or `portable` | Refused |
| Jump the epoch | Refused. It rises by at most 1 per version |
| Fill the DID log | 8 entries are kept for the recovery key |
| Win every race | The 10-minute hold stops this |
| Add a second signing key to the DID **document** | **Not covered.** The rule limits parameters, not the document (R4-M9) |

The hold works only if the owner can build the recovery entry. See R4-H1.

### R3-H4. Partly closed
**Clause (PCF §3.2):** "The proof part's `recovery_receiving_key` must hash to it." **And (§4.3):** "Readers refuse any version whose header lacks a correct envelope for each of these recipients."

Replacing the key and leaving out the envelope are both closed. Three gaps remain:
- the owner cannot fetch her own card's header (R4-H1)
- a thief can have the issued-card index deleted (R4-M5)
- a card can act as an issuer with no recovery receiving key at all (R4-M5)

### R3-H5. Mostly closed
**Clause (PCF §4.6):** "A revocation, and a clean update after it, are never refused for the version cap, the size cap or the daily limit."

If that sentence is implemented literally, the attack is closed. If an implementer builds only the "last 50 versions" reserve, a holder can use it up (R4-M6).

### R3-H6. Partly closed
**Clause (PR §8.2):** "It takes effect **as soon as the independent holder has time-stamped it**, with no 7-day wait and no confirmation from the removed press."

The deadlock is gone. The standby's sealing keys will normally have expired by the time it is needed (R4-H4). The final checkpoint rule keeps a thief's entries and drops honest ones (R4-M3). If the independent holder is down too, the wait is 21 days (R4-M4).

### The changed mediums

| Finding | Clause | Result |
|---|---|---|
| M7 governance fallback | PR §8.2: "The holder therefore cannot block a change forever" | **Partly.** A receipt dated far in the future does block it (R4-M4). First record, new installs and late renewal are closed |
| M8 issuer revoked | PCF §7.1: "stays valid if it was certified before the issuer's revocation effective date" | **Partly.** See §2 |
| M9 updates on revoked cards | PCF §7.1: "Those updates follow the same update rules as for any card" | **Closed as decided.** These updates have no limit (R4-M6) |
| M10 two committee keys | PCF §14 risk 23 | **Closed as an accepted risk** |
| M1 recovery signer | PCF §4.0: `signer: "recovery"` | **Closed** for the listed uses. Header fetch is missing (R4-H1) |
| M2 rotation kind | PCF §4.2 | **Closed** for rotations. Conflicts with revocation (R4-H3) |
| M3 changed links | PCF §3.5 | **Closed as decided** |
| M6 freeze cooldown | PCF §7.2 item 7 | **Closed**, but the two specs now disagree (R4-M1) |
| M11 pending flag | PCF §2.3 | **Closed.** It makes the request limits too small (R4-M7) |

---

## 2. Is "members stay valid" coherent?

The principle is sound and matches `card_updates.md`: things before the effective date are trusted, and the earliest date governs. The details do not yet fit together.

| Question | Answer |
|---|---|
| Can someone backdate a date to invalidate cards? | **Yes, with no limit** (R4-H2) |
| Can someone with the issuer's key forge validity? | **Not after the revocation is certified,** because a revoked issuer signs nothing. **Yes before it,** if the revocation is not backdated far enough. A warned issuer has up to 7 days to do this (R4-M8) |
| Can a later date bring bad cards back? | **Unclear.** "Only the issuer may correct the date" and "the earliest date governs" conflict (R4-H2) |
| Can a person the policy allows to revoke abuse the date? | **Yes, if the policy lets them revoke the issuer's card** (R4-H2) |
| Does it fit the freeze? | **No.** Freezing an issuer hurts members more than revoking it does (R4-H3) |
| Does it fit successor links? | **No.** Members of a revoked issuer can never move (R4-M2) |
| Does it fit the issuance block? | **Yes,** once it is clear that version 0's certificate time is the one compared (R4-H3) |
| Does it match the existing specs? | **With `card_updates.md`, yes. With `card_validation.md` Stage 4, no** (R4-H3) |

---

## 3. High findings

### R4-H1. Recovery cannot start
**Where:** PCF §3.5 (recovery steps 1 to 4), §4.0 (recovery signer), §4.3 (header fetch), §6.3; DSO §1.11, §3.1; test 130.

A key change is a new version of the card. To build it, the owner must open the current version. She needs the issuance block, the ancestor list and the content.

If she lost her keyring, she no longer has the content key. The envelope for her recovery receiving key exists for exactly this case, but it is in the header. The rules for getting the header are:

- the requester signs a challenge with "that card's **current** key" (PCF §4.3). She has lost it, or a thief has replaced it.
- the required recipients are the issuer, the issuer's recovery receiving key holder, the `key_recipients` and the auditors. **The card itself is not on the list.**
- downloading the card needs a fetch proof, which is made from the content key she does not have.
- PCF §4.0 lists what the recovery key may sign. Fetching a header is not there.

**Scenario.** An issuer loses her phone and every backup. She has her paper recovery keys, as the spec told her to. She cannot open her own card, so she cannot build the recovery entry. Step 1 of the recovery in PCF §3.5 never happens. The same is true after a theft in which the thief changed the content key.

**Fix (PCF §4.0, §4.3; DSO §1.11, §3.1):** the press serves a card's own header to a challenge signed by the committed recovery key (`signer: "recovery"` with `recovery_public_key`), whatever the allowed list says. With the content key from that envelope, the normal fetch proof then works. Change test 130 so that the owner starts with **only** the DID and the two paper keys.

### R4-H2. One backdated revocation can invalidate a whole community for good
**[TOUCHES DECISION: Phase 3.7 answer 2, "earliest effective date governs"]**
**Where:** PCF §7.1; `card_updates.md` §Revocation Semantics.

The effective date has no lower limit. For an issuer's card it can be set by:
- the recovery key, which **the issuer herself holds**
- the card above
- anyone else the policy allows to revoke that card

**Scenario.** A staff member leaves on bad terms. She uses her own recovery key to revoke her card, dated the day she started. Every card she issued was certified after that date, so every one becomes invalid. No signature from anyone else is needed.

**Can it be undone?** The text says two things. PCF §7.1 lets "the card's issuer" correct the date, with both dates kept. But "the earliest `effective_date` governs", and the original date is the earlier one, so the correction has no effect. If the correction did win, a thief holding the upper issuer's key could move the date later and bring bad cards back.

This also gives any holder a way to disown old signatures: backdate your own revocation.

**Fix.** I recommend keeping the owner's rule and limiting who may use it:
1. A revocation signed by the card itself (daily or recovery key) may not be dated earlier than its own certificate time, less a short margin such as 24 hours.
2. An earlier date on a card that has issued others needs **the card above it**. For a root it needs the committee.
3. The same party may correct the date to a later one, signed by its **recovery key**. The corrected date then governs. State this as the one exception to "earliest governs".
4. Before signing, the wallet shows how many cards the date would invalidate.

### R4-H3. The specs give opposite answers for members of a revoked issuer
**Where:** PCF §7.1, §10.2, §2.3 steps 6 and 7, §4.2; PR §6.1 item 5, §7 steps 4 and 6; `card_validation.md` steps 19 to 21.

| Text | What a verifier would answer for an old member |
|---|---|
| PCF §7.1 | `valid`, if certified before the effective date |
| PCF §10.2: "Is the community or issuer card still good **today**?" answered from the latest version | Not valid |
| `card_validation.md` steps 19 to 21: any revocation in the chain dated before now | `is_currently_valid: false` |
| PCF §2.3 and PR §7: the pending flag is requested "for each card above" | `revocation_pending` while the issuer is frozen |

Four more points are left open:

- **Freezing is worse than revoking.** During a freeze of up to 14 days, every member is reported as "don't rely on this card". Once the issuer is revoked, they are all `valid` again.
- **Which certificate time?** "Certified before" does not say version 0. An implementer who uses the latest version makes a member invalid the next time they update.
- **Later issuer changes.** A thief with the issuer's key can edit existing members after the compromise date. Only version 0's time is checked, so those edits still count.
- **"Compromised since" cannot be written on a revocation.** PR §6.1 item 5 says `compromised_since` needs the revoked card's own recovery key. The card above does not have it. So the loud revocation described in PCF §7.1 would be refused.

**Scenario.** Two teams build verifiers from this text. After an ordinary staff change, one accepts every member and the other rejects every member.

**Fix (PCF §7.1 and §10.2, one table):**
- For each ancestor, compare its governing effective date with the **version 0 certificate time** of the card below it. Earlier card: carry on. Later card: `invalid`, with a new reason such as `ISSUED_AFTER_ISSUER_REVOKED`.
- A revoked or frozen ancestor does not by itself change the result for cards issued earlier. A pending ancestor is reported as a note. It becomes `revocation_pending` only for cards certified after the freeze began.
- A version signed by an issuer and certified on or after that issuer's effective date does not count as confirmed. The verifier returns `chain_unconfirmed` until a permitted party re-signs it.
- A revocation carries only an effective date. Drop "compromised since" from §7.1 and keep it for rotations.
- State whether the policy card and the root follow the same rule.
- Add `card_validation.md` Stage 4 to the Phase 4 change list.

### R4-H4. Press sealing keys expire, and then nothing can be revoked
**Where:** PR §8.1 (`enc`, "Press sealing keys"), §8.2 (standby, renewal), §8.5; owner answers Q10 (90 days) and Phase 3.5 answer 7.

A revocation is an update, so the content key must be sealed to the press. The press's sealing keys come only from the governance record. Each lasts at most 31 days, and a record lists the next two months' keys. At best that covers about 93 days from the record's date.

**Scenario 1: missed renewal.** A record lasts 90 days. The spec promises that revocations and recovery still work after it expires. Within days of expiry, no listed sealing key is valid. No revocation, freeze order or recovery entry can reach the press.

**The late renewal does not fix this.** A renewal may change only the dates, so it cannot add keys. A record that adds keys outside the published schedule waits 7 days, or 21 if the independent holder is down.

**Scenario 2: standby press.** Its keys are listed "as in presses", so they have the same 31-day limit. A standby listed six months ago has no valid sealing key on the day it is needed. The swap succeeds, and the new press cannot read anything.

**Fix (PR §8.1, §8.2, §8.5):**
- Take the monthly sealing keys out of the governance record. The press publishes them itself, signed by its **certificate key**, which the record already names. This adds no trust, because the press reads the cards anyway. The standby then publishes a fresh one when it takes over.
- If a press has not published a new key, the last one stays usable for trust-reducing requests until it is replaced. The press must not destroy it before then.
- Test: 120 days after the last record, a revocation and a recovery entry still succeed.

---

## 4. Medium findings

**R4-M1. A named person can shield a member from the issuer's revocation.** PR §5.4 says a frozen press accepts "nothing but the revoked version signed by the freeze's signer". PCF §7.2 item 7 says "not only the issuer's". Under the PR text, a named person who is friendly to the member freezes the card, and the issuer cannot revoke it for 14 days.
*Fix:* a complete revocation by **anyone allowed to revoke** is always accepted during a freeze and ends it. State it once and refer to it from PR.

**R4-M2. [TOUCHES DECISION, Q4 and Phase 3.7 answer 2] A staff change leaves members stuck.** When an issuer is revoked, her members stay valid, but three things stop working:
- **Revoking them.** The policy must name "another party", but `key_recipients` is only "optional". A party without an envelope cannot open the card, so it cannot build the revoked version. Naming someone later does not help cards that already exist.
- **Moving them to a new card.** A link must be signed by the issuer's current key, and the new card must have the **same issuer**. Both are impossible once she is revoked.
- **Shutting her out.** Every new version must still carry an envelope for the issuer. Someone who has left keeps reading every member's later versions.

*Fix:* require at least one entry in `key_recipients` that may revoke, other than the issuer, on any policy used to issue. When the issuer is revoked, that party may also sign links, may be the issuer of the new card, and may publish a version without the old issuer's envelope.

**R4-M3. [TOUCHES DECISION, Phase 3.7 answer 1: a refinement] The swap keeps a thief's entries and drops honest ones.** The removed press's final checkpoint is always "the holder's last counter-signed checkpoint".
- **Lost key.** Everything certified after that checkpoint stops counting. Normally that is a minute. If the independent holder was offline for a week, it is a week. Verifiers never fall back, so those cards become `invalid`, and no rule lets the new press re-certify them.
- **Stolen key.** The independent holder signs any checkpoint that extends the last one. The thief's entries are therefore inside the final checkpoint and count.

*Fix:* for `"stolen"`, the committee may name an earlier counter-signed checkpoint. The standby re-certifies the later entries from the journal, after checking each one's signatures, and the list is published. The press alarms after 1 hour without a counter-signature and refuses trust-adding writes after 24 hours.

**R4-M4. [TOUCHES DECISION, Phase 3.5 answer 6 and Phase 3.7 answer 1] The independent holder can block changes, and its absence can stop the network.**
- **Future dates.** The effective time is `seen_at` plus the delay. A hostile independent holder signs a receipt dated 2099. The 21-day fallback applies only when no receipt can be found, so the change never takes effect.
- **Down during an emergency.** If the press key is lost while the independent holder is offline, the swap waits 21 days. Removing the old press takes effect at once, so there may be no press at all. No one can revoke anything in that time.

*Fix:* the fallback applies whenever 21 days have passed since the client first saw the record, whatever the receipt says. Ignore receipts dated in the future. For the emergency swap, allow a second route: the standby was already witnessed when it was listed, so all three committee keys may activate it without the independent holder.

**R4-M5. The issued-card index and the recovery receiving key can still be defeated.**
- A thief with the issuer's daily key signs `issued-ack` for everything. The press may then delete the index that recovery depends on.
- Readers check only that an issuer's `recovery_commitment` is present (`RECOVERY_KEY_MISSING`). A card with a recovery key but no recovery **receiving** key passes, and its members can never be reopened.
- A member who adds a recovery key later signs with the card key. The receiving-key hash may change only in an entry signed by the recovery key. Whether both can be set at once is unclear.

*Fix:* `issued-ack` needs the recovery key, or never deletes anything. Check both values for any card used to issue, and as policy or root. Allow both "none" values to be replaced together, once.

**R4-M6. The reserve rules conflict, and revoked cards have no limits.**
- The last 50 versions are for "the issuer, named revokers and the recovery key", for any update. A holder with a recovery key, or one named revoker, can use them up.
- Recovery entries are "never refused for a limit" and also limited to 5 a day, 8 log entries and one per freeze.
- After a revocation, "clean" updates are never refused. "Clean" is not defined, and a press cannot judge it. One permitted person can add versions without end.
- After a thief fills the 56 ordinary DID log entries, the owner recovers but can never make a routine key change again.

*Fix:* the **first** revocation of a card is always accepted, beyond every cap. After it, allow 50 more versions and 5 a day. List the recovery limits once and drop "never refused" there. Give a card 16 more ordinary log entries after a recovery.

**R4-M7. The new lookup rules make normal checking fail.** Every check now needs a live lookup and a fetch proof for the card and each card above it. The limit is 600 an hour per network address. With three cards above each member, that is about 150 logins an hour. After that, a site gets `unavailable` for everyone. A large event behind one address has the same problem. Each proof's nonce must also be remembered. Doing that in the one Durable Object turns every check into several writes, and any member can produce unlimited valid proofs.
*Fix:* one combined lookup for a card and its chain, counted as one request. Give known login sites their own allowance. For status lookups, use the time window alone, because replaying one only returns the same answer. Keep nonces outside the main object.

**R4-M8. An issuer who is being revoked is warned and can still issue.** The freeze sends the holder a `card_frozen` notice. A frozen issuer's card is not revoked, so it still signs. She has up to 7 days to issue cards. If the revocation is not backdated, they are all valid. The same gap covers revocations, links and deletions she orders during the freeze.
*Fix:* when a frozen card is then revoked, the default effective date is the time the freeze began. The wallet suggests it. This works with R4-H2, because the card above is the one signing.

**R4-M9. Several signed objects have no schema.** §4.7 is meant to settle every byte before vectors are made. These are missing:
- **The DID document.** Which fields it may hold, the name of each key, and whether the update key and the card key are the same. Without this, a second signing key could be added to the document.
- **The proof part and content part.** Fields are listed in prose, with no JSON names or types.
- **The issuance block.** §2.3 checks a `key_ref` that the version 0 terms do not contain.
- **Open-offer cards.** The issuer is not present at a claim and signs only the offer core. §2.3 step 5 requires her signature on the terms. **Read literally, every open-offer card is `invalid`.**
- **Proof that a new key is held** (PCF §3.2). No object or location.
- **`allow_list_hash`, `statement_hash` and the successor link's signature fields.** No formula, or no final list of fields.
- **`swap`** in the governance record. Described in §8.2 but missing from the schema.

*Fix:* write one schema for each. Give the issuance block two forms, `direct` and `offer`, with the checks for each.

**R4-M10. The 24-hour notice for login sites cannot be checked.** A new site counts after it "has been public at the independent holder for 24 hours". The list has only `added_at`, which its signer writes. A thief with the login-site key backdates it, and a phishing site works at once.
*Fix:* the independent holder signs a receipt for each list version, in the same form as for records. Say what a verifier does when it cannot reach the independent holder: keep the previous list until it expires.

**R4-M11. State combinations that the text does not cover.**

| Combination | Problem | Rule to add |
|---|---|---|
| Recovery hold + revocation | The hold refuses "every ordinary update". The revoked version is sent as one. A holder can delay it 10 minutes in every hour | A revocation is always accepted during a hold |
| Freeze + deletion order | Not stated. A frozen holder could delete older evidence | Refuse the holder's own deletions during a freeze |
| Freeze + the signer is revoked or changes key | Not stated who may finish | Anyone allowed to revoke (R4-M1) |
| Freeze + recovery | Covered. The content key stays the same, so the thief can still read | Tell the owner to change it once the freeze ends |
| Daily-key revocation by a thief + recovery | DID keys are fixed after revocation, so the member's recovery key can do nothing | State it in risk 18 |
| Successor link + backdated issuer revocation | A link signed after the effective date still counts | Compare the link's certificate time with the date too |
| Community key change + revoked card | The ancestor list is fixed, so a reader cannot open the current policy | Send current ancestor keys with the request |
| Epoch + freeze | Covered (+1 with the recovery entry) | None |

**R4-M12. The pending answer can be stale.** Heads are served from a cache that is cleared "with any commit". A freeze is not a commit. The cache could say "not pending" after a freeze, and nothing limits the age of that answer.
*Fix:* a freeze, renewal, cancel or expiry clears the cache too. The 60-second limit applies to the pending answer.

**R4-M13. How a verifier dates an issuer's key is not stated.** PCF §2.3 step 5 needs the issuer's key to have been valid when version 0 was certified. Review 3 asked for this to be defined, and it was not. The DID log's own times are written by its owner and must not be used.
*Fix:* fetch the issuer's registry entries, find the first whose `did_log` matches each log version, and use those certificate times. Add an entries endpoint for cards. Only sub-cards and offers have one.

**R4-M14. No limit on issuing.** PR §10.2 limits updates, offers and links, but not new cards per issuer. A stolen issuer key can fill a community's storage budget and make the clean-up after recovery very long.
*Fix:* a daily limit per issuer (for example 200, raised by policy), an alarm, and a number for the storage budget per community.

---

## 5. Low findings

- **R4-L1.** Version numbers are public. A card at version 951 or above was changed by its issuer, a revoker or a recovery key. Add this to risk 22.
- **R4-L2.** The "none" value is a SHA3-256 hash placed "in the same form" as a SHA-256 multihash. Give the exact final text as a vector.
- **R4-L3.** `H("mcp/blob/v1/env", ...)` and `H("mcp/press/v1/rank", ...)` include version numbers with no stated encoding. Say `u64be`. Say whether "sorted recipient card ids" is one part or many.
- **R4-L4.** Fix one date format (`YYYY-MM-DDTHH:MM:SSZ`) and refuse others. Refuse base64url with leftover bits. Otherwise two implementations can accept different bytes.
- **R4-L5.** `key_recipients` are listed by card id, but a sender needs the DID log to find the receiving key, and logs are served by DID. List the DID identifier as well.
- **R4-L6.** The first DID log entry may still contain a witness or a deactivation. The rule covers later entries only.
- **R4-L7.** "A policy that names no other party is refused" cannot be computed when the policy uses a rule. R4-M2's fix solves this.
- **R4-L8.** PCF §13 item 19 says order ids are kept for 30 minutes. §7.2 says until expiry plus 10 minutes, and at least 30.
- **R4-L9.** A recovery hold is not on the list of actions allowed after governance expiry. Recovery entries are.
- **R4-L10.** Cosmetic: tests 102 and 150 overlap, and two paragraphs in PCF §3.5 and §7.1 hold several rules each. Split them before Phase 5.

---

## 6. Complexity and liveness

### Mechanisms that depend on something unproven

| Mechanism | Depends on | Status |
|---|---|---|
| Revocation by freeze | Allowed list, envelopes, header fetch | Sound in the text. Not built |
| Recovery | Header fetch, recovery receiving key, issued-card index, a draft DID method | **Broken today (R4-H1)** |
| Members of a revoked issuer | Effective date, certificate time, press clock, checkpoints | **Unclear (R4-H2, H3)** |
| Standby press | Independent holder, final checkpoint, journal, journal key, sealing keys | **Broken today (R4-H4, M3)** |
| Pending flag | Fetch proof, separate attestation key, cache clearing | Sound. Needs tests |
| Self-revocation rule for issuing cards | A private "issuing" flag at one press | No beta design |
| Governance delay | One unnamed independent holder | The person is not chosen |
| Login-site notice | An independent-holder receipt that does not exist | **Broken today (R4-M10)** |
| Gap procedure | Full log copy at the independent holder | Untested |
| Everything on DIDs | An unfinished draft and one library | Accepted (risk 11) |

**The independent holder now supports five of these** (issuer dates, standby press, governance delay, login-site notice, gap procedure). It was added as an auditor and has become a working part of the network. Treat it as a service with monitoring and a named backup, not as a person with a folder.

### What stops when someone is down or hostile

| Who | Down | Hostile |
|---|---|---|
| **Press (alpha)** | Everything, including revocations and all checks (accepted, risk 3) | Can refuse, omit, or raise a member's standing (risks 4, 20) |
| **Independent holder** | Daily work continues. Governance changes wait 21 days, a press swap waits 21 days, and later certificates are at risk (M3, M4) | Can block governance changes by dating receipts in the future (M4). Cannot add trust alone |
| **Committee** | Nothing for up to 90 days. Then new cards stop, and **revocation stops soon after (H4)** | Two keys control the network. Accepted (risk 23) |
| **Issuer** | Members keep working. Only a named party can revoke | Can invalidate every member (H2) |
| **Off-site store** | Commits continue with an alarm | Can withhold a restore. Contents are encrypted |

### Load on the one Durable Object

Blobs and certificates are now outside it, which was the largest risk. What remains is nonce storage (M7), unlimited updates to revoked cards (M6) and unlimited issuing (M14). All three are limits, not design problems.

---

## 7. Diminishing returns

Each review found problems of a different kind:

| Review | Main source of its high findings |
|---|---|
| 1 and 2 | Design |
| 3 | Mostly rules added by the review 2 fixes |
| 4 (this one) | Rules that are each correct but do not work together, and two that expire |

**Two of the four highs here (H1 and H4) would have been found by the first end-to-end test.** The other two, H2 and H3, are questions about the rule itself, which tests cannot settle. More reading will keep finding combinations like these, at a higher cost than running them.

**Better found by tests than by another review:**
- H1: recover with only the paper keys
- H4: move the clock 120 days past the last record, then revoke
- M3: lose the press key with the independent holder a week behind
- M1, M11: a random sequence of freeze, renewal, cancel, hold, recovery, revocation, deletion and key change. Check that a permitted revocation always lands, and that a revoked card is never `valid`
- M6, M7, M12, M14: load, limit and cache tests
- M13, L2, L3, L4: two independent implementations compared byte for byte

**Not found by tests; must be settled in the text:** H2, H3, M2, M4 (the 3-key route), M9 and M10.

I also recommend a small state model of one card (freeze, hold, recovery, epoch, revoked) before the press code. It is about 10 states, and it replaces a lot of prose.

**Stop adding mechanisms for alpha.** Most fixes above change or remove a rule. The few additions are small: a receipt for lists, a combined lookup, an issuing limit and the three-key swap.

---

## 8. Can the spec set be frozen for Phase 4 and 5?

**No.** It can be frozen when:

1. **R4-H1 to H4 are fixed in the text,** with the owner's answer to question 1.
2. **R4-M9 is done:** a schema for each signed object, including the open-offer form of the issuance block. This is the largest piece of work.
3. **R4-M1, M2, M4, M5, M6, M10, M11 and M13 are settled.** Each is a few sentences.
4. **One person checks the changed text only.**

The other findings can be fixed during Phase 5, with the tests in §7.

| Can start now | Must wait |
|---|---|
| Storage core, transactions, journal, test harness, the DID checks in `own.mjs`, hash and AEAD functions (the vectors reproduce) | Card library and full vectors (M9), verifier results for the chain (H3), recovery (H1), governance and press swap (H4, M3, M4) |
| Phase 4 text on addressing, ids, message routing and sub-cards | Phase 4 text on revocation, validation and staff changes |

**Before the first real card,** not before the freeze: names for the committee and the independent holder, and rehearsals of the three swap cases and the key list.

---

## 9. Checked and found sound

- **All hash vectors and the worked example** in PCF §4.0 reproduce.
- **Allowed list and envelopes:** the readers recompute both.
- **DID log parameter rules** and the carry-forward of both recovery values.
- **`rotation_kind`:** a thief's daily key cannot mark a rotation as compromised.
- **Freeze orders:** expiry, future dates, replay and moving to another card are all covered.
- **Checkpoint timing** no longer depends on the action.
- **Offers:** routine rotation, `confirm`, revoked issuer.
- **Issuance rule:** a card issued after an issuer's effective date cannot become valid through a later update, once version 0's time is the one used.
- **Signature contexts:** I found no pair that could be confused.

---

## 10. Questions for the owner

| # | Question | Recommendation |
|---|---|---|
| 1 | **[TOUCHES DECISION, Phase 3.7 answer 2]** Should there be a limit on who may backdate the revocation of a card that has issued others? Today one departing issuer can invalidate every member for good (R4-H2) | Yes. Only the card above may backdate, and it may correct a mistake with its recovery key |
| 2 | **[TOUCHES DECISION, Q4]** After an issuer is revoked, may another person named in the policy revoke her members, move them to new cards, and stop sending her new versions? (R4-M2) | Yes. Every issuing policy must name at least one such person from the start |
| 3 | **[TOUCHES DECISION, Phase 3.7 answer 1]** If the press key is lost while the independent holder is unreachable, may all three committee keys activate the standby press without waiting 21 days? (R4-M4) | Yes. The standby was already seen when it was listed |
| 4 | When a press key is stolen, may the committee choose an earlier checkpoint as the last one trusted, and have the standby re-certify the honest entries after it? (R4-M3) | Yes |
| 5 | While an issuer's card is frozen, should its existing members still show as valid? (R4-H3) | Yes. Only cards issued after the freeze began should show "revocation pending" |
