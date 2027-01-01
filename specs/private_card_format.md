# Private Card Format — Exploratory Proposal

**Version:** 0.21 (draft)
**Date:** 2026-12-31
**Status:** Exploratory. For review. Nothing here is built.

**Changes in 0.21 (eighth code review, findings K2 and K3; rule changes W122 and W123; details in `plans/private-card-format/security-fix-log.md`, "Round 9 findings". Both rules are provisional: the owner has not confirmed them.)**

- **A future revocation or deregistration date never lets an old statement through (W122, K2).** When the date of a revocation (V6) or of a sub-card deregistration (V5) lies after the verifier's own time, the relying party's own receipt (`receivedAt`, note `ACCEPTED_ON_OWN_RECEIPT`) is not accepted: the statement is `revoked` (`CARD_REVOKED`) or `SUBCARD_DEREGISTERED`. `was_valid_at` of a card answers **false** (the most careful answer; "unknown" would need a third value) for every statement time while the revocation date is in the future, because the true date cannot be known and a thief's statement signed after the real revocation looks the same as a good one before it. When the date-setting party's daily key moves the date to now (W110), the date places statements again. A deregistration date cannot be corrected, so a deregistration dated in the future refuses every receipt for good.
- **While the press is not `OPEN`, "now" for the date of a revocation is the later of the press time and the last certified time (W123, K3).** A recent card can be revoked when the press clock is behind; the refusal returns that later time as `press_time`, and a date within 30 seconds of it is accepted. Nobody backdates before it, and an `OPEN` press with the right clock still refuses a date before version 0. The DID-log check of an update uses the same later time. The revocation answer carries `revocation_clock_in_doubt`, the card and its issuer get the notice `revocation_clock_in_doubt`, and the alarm `revocation_dated_clock_in_doubt` is raised. The issuer corrects the date afterwards with her recovery key.

**Changes in 0.20 (eighth code review, `plans/private-card-format/security-review-code-8.md`, findings K4 and K7; rule changes W118 to W120; details in `plans/private-card-format/security-fix-log.md`, "Round 8 findings". K4 has the owner's yes; K7 is provisional.)**

- **An edit after a revocation cannot erase the expiry (W118, K4).** When the newest version of a revoked card has no `valid_until`, the verifier takes the earliest date from the revoked versions before it, and from the latest unrevoked version before those (the walk back stops there). A statement signed before that date stays good.
- **A gap record names the restore it is for (W119, K7; provisional).** The record carries `restore_command`, the hash of the operator's restore command that closed the press; a record for another restore is refused (`GAP_RESTORE_MISMATCH`). An old record cannot be replayed with a new operator `gap` command after the reopened press is lost again.
- **A gap record names only cards the press knows, and a lost range always alarms (W120, K7; provisional).** A card in `lost_private.freezes` must be one the press holds or the record's lost range names (`GAP_UNKNOWN_CARD`). The alarm `freeze_lost_unknown` is raised for every lost private range, not only with `none_lost`.

**Changes in 0.19 (transport decision, owner preference, coordinator-approved, changeable; W117; analysis in `plans/private-card-format/tor-outbound-analysis.md`)**

- **One transport rule for every wallet connection to infrastructure (W117, `press_registry.md §1.4`).** One `Transport` interface (Direct, Ohttp, Tor) sits under the press client and the SDK call sites. **Alpha:** OHTTP through the relay is the only transport on every platform; press reads and Matrix fetches must be added to it; Direct only in tests. **Beta:** native Tor on iOS, Android and desktop (relay as an onion service); the browser stays on OHTTP. **Stated plainly for the alpha:** until beta, OHTTP does not hide IP addresses from one operator who runs both the relay and the gateway.

**Changes in 0.18 (seventh code review, `plans/private-card-format/security-review-code-7.md`, findings J1 to J8; rule changes W110 to W116; details in `plans/private-card-format/security-fix-log.md`, "Round 7 findings"). Rules marked provisional rest on defaults the owner has not confirmed (`press-service/SPEC-QUESTIONS.md`).**

- **A revocation is in force at once, whatever its date (W110, J2).** The verifier answers `revoked` as soon as the newest version is revoked; a revocation dated in the future (a press clock that was ahead when it was made) adds the note `REVOCATION_DATE_FUTURE`, and the date still places earlier statements. The card's date-setting party may move such a future date back to now with her **daily** key (within 30 seconds of the press clock, the original date kept); any other correction still needs the recovery key. The sentence "a wrong clock delays a revocation by one retry" no longer describes the whole effect.
- **Expiry dates cannot be used to disown earlier statements (W111, J6, J7).** A `valid_until` earlier than the press time is refused (`VALID_UNTIL_IN_PAST`, with the press time) unless it repeats the date the press already holds. A revocation never moves the stored date later, with the same key or a new one (`VALID_UNTIL_REQUIRED`, with the date). A revocation that changes the content key must carry the earlier date, or **`9999-12-31T23:59:59Z` (`NO_EXPIRY`) when the card never had one**, so the verifier can tell "none" from "unknown". The stored date of a revoked card is the earlier of the two. *(Provisional: the owner may prefer an explicit field in the proof part; the sentinel needs no schema change.)*
- **A gap record with no named freeze says so (W112, J4; provisional).** `lost_private.freezes: []` is refused (`GAP_NONE_LOST_REQUIRED`) unless the committee-signed record also carries `none_lost: true`; `none_lost` beside a named freeze is refused. The press then alarms (`freeze_lost_unknown`) and every issuer's `journal_rows_lost` notice says `none_lost`. The press is not marked unconfirmed card by card; that, and telling parties who may freeze but do not issue, are open (Q-gap-lost-freeze).
- **Delayed wake-up for sub-card registration (David, 2027-01-01).** The registering device reads the result on its own request. The card's other devices get the notice from the mailbox and may also get a wake-up, sent after a random delay (minutes to hours, never at the time of registration) and carrying no card id and no content; a device also polls the mailbox at its next wakeup. The press sends no push itself: it passes the registration notice to the wallet service with `delay_class: "notice"`, and the wallet service holds it for a random 5 minutes to 6 hours before handing it to the relay, whose push is already content-free (`wallet.md` §7.6). The relay needs no change. The press therefore cannot match a registration to a push by time. The wallet-service side is built in another PR (103); the press-side call that hands it the notice is not built yet.
- **Sub-card notices name no object and no purpose (W113, J5; provisional).** `subcard_registered` and `subcard_deregistered` carry no object id and no purpose. **Stated openly for the alpha:** the journal row of each event still holds `sc/<obj>/...` and `n/<holder card>/...` side by side, and the backup holds the journal; anyone who reads the store or an unencrypted journal can link a holder to a sub-card id (not to its purpose or key). Removing that link needs a separate write for the holder's notice, or a keyed hash of the count.
- **A replayed registration of a deregistered sub-card is refused (W114, J3).** The repeat of a registration request returns the stored certificate only while the sub-card is active; afterwards `SUBCARD_TERMINAL`. A registration refused for its time (`SUBCARD_STALE_REQUEST`) carries the press time (J8).
- **A raised `subcard_epoch` resets the active sub-card count (W115, E1).** A recovery (or routine bump) cuts off every older sub-card at the verifier (V7) and at registration (R5); the holder needs none of the old documents. The count of active sub-cards starts again at the bump, and a deregistration of an older-epoch document no longer lowers the new epoch's count (the press keeps the current epoch in the card's state). Without this the old device's sub-cards used up `max_active_subcards` for good.
- **A backup segment is limited by bytes (W116, J1).** A segment holds at most about 4 MB of rows (not only 200, and a merge at most 10,000 rows **and** that many bytes), rows are read a page at a time, and a merge that fails does not stop the shipment of new rows. Old segments are removed together within one limit.

**Changes in 0.17 (owner request, 2026-12-31: "ideally I'd like to avoid" a private sub-card record; rule changes W107 to W109; details in `plans/private-card-format/security-fix-log.md`, "Owner request: no private sub-card record")**

- **The press keeps no private record per sub-card (W107; resolves Q-subcard-private).** The `sc/<obj>/priv` row (sub-card key, holder card, app card, purpose) no longer exists. A `DeregistrationOrder` carries the signed `document` (the signature covers it). The press checks `H(document) == order.doc == head.doc` and that `obj` follows from the document (`SUBCARD_DOC_MISMATCH` otherwise), then reads the parties from the document: the holder card and key from `document.holder`, the app card from `document.app`, the sub-card key from `document.sub.pubkey`. Whoever wants to deregister must still hold the document (the holder's wallet, the app and the sub-card keep it already).
- **The head row names no holder (W108).** `sc/<obj>/head` no longer records the holder card as updater. The only per-primary sub-card row left is the bare count `scc/<card>` that `max_active_subcards` needs; it names no sub-card.
- **A device sub-card has no app party at deregistration (W109).** The rule of D3 (design 1.6) is now enforced from the document: the app role is refused when `document.purpose == device`; the holder and the sub-card key may deregister it.

**Changes in 0.16 (sixth code review, targeted check of the press state redesign; rule changes W101 to W106; details in `plans/private-card-format/security-fix-log.md`, table "Round 6 findings"). The rules marked provisional rest on conservative defaults the owner has not confirmed (`press-service/SPEC-QUESTIONS.md`).**

- **A certificate is dated by the press clock in every state (W101, G4, G6; provisional).** While the press is not `OPEN` a deregistration or a recovery gets the press time, never the last certified time hours back (the verifier reads a deregistration as dated by its certificate). Only an `OPEN` press moves the stored last certified time forward, and a certificate is never dated below it, so a wrong press clock cannot push later certificates into the future.
- **A restarted press trusts no stored `OPEN` (W102, G6).** Until its first health test has run, the press acts as `DEGRADED`.
- **Every refusal caused by the press clock returns the press time (W103, G5).** `UPDATE_EXPIRED`, `ORDER_EXPIRED` and `SUBCARD_STALE_REQUEST` carry `press_time`, as the date refusals did, so one retry works when the press clock is ahead too.
- **A revocation with a new content key must carry the earlier `valid_until` (W104, G7).** The press refuses it with `VALID_UNTIL_REQUIRED` and the date to use when the card had one and the revoked version names none or a later one. The verifier answers `was_valid_at = false` when it cannot read the earlier version and the revoked version names no date.
- **The backup stays usable and bounded (W105, G2, G3, G8, G9).** Every off-site call has a limit and the next manifest number is above every manifest the store lists; the manifest is bounded (partial segments are filled, old ones merged to at most 10,000 rows, at most about 64 segments) and none is written when nothing is new; a restore uses the newest manifest that is valid and whose rows run from 1 to its head; `init` is refused while the off-site copy holds a manifest (`BACKUP_NOT_EMPTY`).
- **A gap record never reopens a closed press silently (W106, G1; provisional).** It needs the operator's signed `gap` command and the committee of the press's own governance chain, refuses an empty range, and when the restore ended before the holder's signed head the record carries `lost_private` (the lost journal rows and the cards whose freeze may be lost). The press tells each affected issuer (`freeze_lost`, security queue) and every issuer (`journal_rows_lost`) to send her orders again.

**Changes in 0.15 (fifth code review, "Press state redesign"; rule changes W95 to W100; details in `plans/private-card-format/security-fix-log.md`, table "Press state redesign")**

- **One stored press state and one table of operation classes (W95, S4, PR §10.0).** `CLOSED`, `DEGRADED`, `OPEN`; an empty store is `CLOSED`; reads and protective operations work while `DEGRADED`; ordinary writes pause. The class of each operation is fixed in a table, not guessed from the keys it writes. Missing settings stop the program at start. New refusal codes `PRESS_CLOSED` and `PRESS_DEGRADED` (with the press time) replace `PRESS_NOT_CONFIGURED`, `CLOCK_UNVERIFIED` and the `CLOCK_SKEW` of an ordinary write; `CLOCK_SKEW` stays for a `signed_at` ahead of the press clock.
- **One time rule (W96, S1).** Dates are checked against the press's own clock. While the press is not `OPEN`, a revocation must be dated now within 30 seconds whoever signs it, nobody backdates, and a change of a revocation's date waits for `OPEN`. A date refusal returns the press time. The certificate time stays at the last certified time while the press is not `OPEN`. **Owner answers applied (David, 2026-12-31): nobody backdates while the clock is in doubt, not even the issuer (the issuer corrects the date afterwards with her recovery key); ordinary writes pause while the press is `DEGRADED`.**
- **Empty store and restore ceremony (W97, B2, S5).** An empty store never writes to the off-site copy. Only the operator's signed `init` (once) and `restore` leave `CLOSED`. A restore reads the holder's signed head and the checkpoint from files (no typed number), refuses a store that is not empty except to repeat its own unfinished attempt, and writes the state last.
- **Append-only backup (W98, B1).** Segments and manifests are never replaced; one shipment at a time; a manifest with a gap is never recorded.
- **Time sources (W99, owner decision B).** The `Date` header of three unrelated HTTPS providers, median, 5 minutes; no NTP or Roughtime in the alpha (a Worker has no UDP); a signed-time relay may follow in the beta.
- **A holder's revocation keeps the card's earlier expiry in the verifier (W100, R3).** `was_valid_at` takes the earlier of the `valid_until` of a revoked version and of the version before it, so a holder cannot make statements signed after the expiry look good by revoking.

**Changes in 0.14 (fourth code review; rule changes W89 to W94; details in `plans/private-card-format/security-fix-log.md`, table "Fourth code review")**

- **[OWNER] PROVISIONAL, unconfirmed: revocation dates with a silent clock (W89, S1).** While the outside clock is silent, a revocation or freeze commits at the last certified time (unchanged), but its date is checked against the press's own clock with the usual 30 second tolerance both ways. A revocation dated now is accepted after any quiet period; a moderator cannot backdate beyond the normal rule (`BACKDATE_NOT_ALLOWED`), and a date in the future is refused. A verifier already accepts a revocation date later than the certificate time (note `REVOCATION_DATE_FUTURE` until it passes). The older `CLOCK_SKEW` branch (press clock known to be wrong) is unchanged and still clamps both time and date check; undecided.
- **Time limit covers the body (W90, S2).** The 5 second limit on an outside call runs until the response body has been read; the clock refresh has an overall limit of 6 seconds. A stalled source adds nothing and cannot stop the cadence or a starting press.
- **One matching budget for sub-card patterns (W91, S3).** All limitation patterns checked for one sub-card statement draw on the card budget of 2,000,000 steps; past it the statement fails with `LIMITATION_BUDGET_EXCEEDED`. A limited field longer than 4096 characters fails `LIMITATION_VIOLATED`.
- **[OWNER] PROVISIONAL, unconfirmed: restart with the backup down (W92, S4).** A press that has passed the startup check once on its store keeps serving reads and trust-reducing writes after a restart while the backup or holder is down; ordinary writes get `PRESS_NOT_CONFIGURED` until the check passes. A press that never passed stays closed. Risk: a freeze made in that time exists in one place until the backup returns; the alarm and the holder note are unchanged.
- **Restore closes first (W93, S5).** A restore writes `meta/closed` in the transaction that loads the rows and removes it only after every check has passed.
- **A holder may revoke without repeating `valid_until` (W94, R3).** The `VALID_UNTIL_EXTENDED` check does not apply when the new version is revoked.

**Changes in 0.13 (third code review; rule changes W85 to W88; details in `plans/private-card-format/security-fix-log.md`, table "Third code review")**

- **[OWNER] PROVISIONAL, alpha only: `parties.revokers: "all_under_policy"` is refused (W85, N1).** A press refuses to publish a policy that uses the rule and refuses any request under a policy that does (`POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA`); the verifier marks a card under such a policy `invalid` (`POLICY_VIOLATION`, first code the same). Communities name their issuers and revokers explicitly. **This temporarily narrows the owner's decision (§4.3, test 242) that any range of cards may be revokers, all-under-policy included.** The schema still accepts the value and nothing is deleted; the rule is restored together with the format change that puts the updater's DID in `updater_ref`, so that a verifier can read such a revocation.
- **Bounded compiling and one matching budget per card (W86, R1, C6, §4.8).** A pattern is refused if it nests groups deeper than 12, has more than 200 atoms, expands to more than 2048 states (an empty group counts, so `(((){999}){999}){99}` is refused at once) or needs more than 20,000 build steps. Classes are matched as sorted ranges. `[]` and `[^]` are refused (JavaScript reads them as empty classes). The verifier draws all matching for one card from one budget of 2,000,000 steps; past it the card fails with `FIELD_BUDGET_EXCEEDED`.
- **Outside services and the clock (W87, R2, PR §10).** Every call to the outside clock, the backup and the holder has a limit of 5 seconds; the shipper runs the holder and the backup at once. An outside source that fails keeps its earlier answer for 5 minutes. When the outside clock is wired and has no fresh answer, ordinary writes are refused (`CLOCK_UNVERIFIED`) and trust-reducing writes commit at the last certified time with the alarm `clock_unverified_clamped`; the press no longer closes.
- **Restore and start (W88, C9, C8).** A refused restore, for any reason, leaves the store closed (`meta/closed`); a head of 0 is no acknowledgement. The press serves only after one backup shipment and one holder acknowledgement have worked since it started (control `startup_check`); a holder key of the wrong length is not wired.

**Changes in 0.12 (second code review; wire and rule changes W79 to W84; details in `plans/private-card-format/security-fix-log.md`, table "Second code review")**

- **Linear-time patterns by construction (W79, C6, §4.8).** A field or sub-card pattern is run by a linear-time matcher (NFA simulation, cost at most pattern states times value length, with a step budget) in the press and the verifier. The supported subset: literals, `.`, classes, `\d \w \s`, groups, `|`, `* + ? {n,m}`, `^`, `$`. Back-references, look-around, named groups, `\b` and `\p` are refused. A verifier runs field patterns only on a chain that is positively trusted (not when an ancestor could not be read).
- **A restore needs the holder's head (W80, C9).** A restore without the journal head the holder was given stays closed (`HOLDER_HEAD_REQUIRED`). The press hands the holder the head in the same step as every backup shipment and after every trust-reducing write, and raises an alarm if either the shipment or the hand-over fails. The holder acknowledges with a signature (context `mcp/backup/v1/journal-head-ack`).
- **A revoked issuer's orders (W81, C3).** A deletion order, an envelope-deletion order, an issuer agreement, and an offer confirm or rotate from a revoked card are refused (`REQUESTER_REVOKED`). The holder's own order stands.
- **`valid_until` (W82, Q2 and Q3, owner-delegate decisions, provisional).** A holder may shorten or keep her own `valid_until` but not extend or remove it (`VALID_UNTIL_EXTENDED`); the issuer or an updater the policy names may. A new card is not certified under an issuer past its own `valid_until` (`ISSUER_EXPIRED`); cards certified before stay valid.
- **Named parties (W83, N1).** The verifier reads the DID of a listed revoker or updater from the party lists of the policy the card names, so a revocation or edit by a named party outside the chain verifies as `revoked` or `valid`.
- **Production wiring (W84, C8).** The press starts serving only when the outside clock has answered, the backup is reachable and the holder link is configured (`holder_link` is a fourth control). `GET /bindings` of a wallet service returns the signed `scid` of a migration (N2).

**Changes in 0.11 (code review; wire and rule changes W67 to W78; details in `plans/private-card-format/security-fix-log.md`, table "Code review findings")**

- **A DID log is read with the DID or with a proof (W67, M1; owner-delegate decision 1, provisional).** `POST /v1/card/{card}/did` takes `{card, scid?, proof?}`. The press answers only if the DID hashes to the card id, or a valid fetch proof (purpose `"status"`) for the card is shown. A scan of the public log therefore cannot map entries to DIDs (§8 stands). A verifier takes the DID from the ancestor list or the issuer reference.
- **A new result `expired` (W68, M2; owner-delegate decision 2, provisional).** A card past its `valid_until` is not `valid`; §7.1 now has thirteen results, `expired` between `governance_unwitnessed` and `unavailable`. Only the card shown is checked, not its ancestors.
- **A revoked card signs nothing (W69, C3).** A press refuses an update by a revoked updater (`UPDATER_REVOKED`), a new card under a revoked issuer (`ISSUER_REVOKED`), and a revocation date or correction before version 0 (`BACKDATE_NOT_ALLOWED`). A date correction is made with the recovery key of the date-setting party or a higher card that is not revoked, and only that. An issuing card may be revoked by its own recovery key without backdating (M3). The freeze-ended-by-another-party rule applies to the date-setting party (L2).
- **Recovery keys are read from the log the entry certifies (W70, C1, C2).** A verifier keeps only the served DID entries up to the certified one, and counts a recovery key only if it matches the commitment in that certified log.
- **Policy patterns must run in linear time (W71, C6, §4.8).** A field pattern that could backtrack is refused at the press (`POLICY_PATTERN_UNSAFE`) and by the verifier (`FIELD_REGEX_UNSAFE`); a value over 4096 characters fails the field check.
- **No public notices route (W72, C4).** `GET /v1/card/{card}/notices` is removed. Notices are read only by the sealed mailbox.
- **Network addresses and nonces are volatile (W73, C5).** Address counters and nonces are not journaled or backed up; the address is kept only as a daily keyed hash.
- **Journal-head note and restore (W74, C9, `press_registry.md §10.1`).** After a trust-reducing write the press gives the holder a signed journal-head note; a restore is closed with `CHECKPOINT_REQUIRED` without a checkpoint, `JOURNAL_BEHIND_HOLDER` when the restored head is below the holder's note, and `ROOT_DIFFERS_FROM_CHECKPOINT` when the first `tree_size` leaves do not match, also for a longer log (M11).
- **Production fails closed (W75, C7, C8).** A press without governance, timer, backup or an outside clock answers `PRESS_NOT_CONFIGURED` (a tick excepted); a repeated-byte test seed in the configuration is refused at start.
- **Sealing key 1 is random and not published as a seed (W76, M9).** Key 1 is generated on first use; `publicKeys` has no `sealing` member.
- **Governance records (W77, M4).** A record counts from its active time, and a later valid witness is added to a record already held.
- **Limits (W78, M5, M6, M8, L3, L4).** Claim rows are deleted ten minutes after the retry window; a signed claim uses its token even if refused later; the gateway has a separate multiplier (default 100) for the per-address header limit; no two cards share a card, update, receiving or recovery key (`KEY_SHARED`). A verifier with no id accepts no presentation, and the purpose asked for is compared (L5).

**Changes in 0.10 (Phase 5 review, section A items 1 to 7; owner delegate decisions; details in `plans/private-card-format/security-fix-log.md`, table "Phase 5 findings")**

- **One policy content schema (W60, Q-policy-source, Q-policy-members).** §4.8 gives the policy document: versioned (`v: 1`), unknown members refused, with `parties` inside, and the members the presses already read (`auditors`, `deletion_permissions`, `subcard_*`, `max_active_subcards`, `accept_t1`, `dns_admin`, `allow_open_offers`, `open_offer_limits`). The policy lives in the policy card's content part as `fields["mcp.policy"]`. §10.1 gives the ancestor-key reader rule: how a verifier or press obtains a policy from the ancestor list.
- **The offer core schema (W61, Q-offer-core)** is copied from the design document into §4.8.
- **The signature contexts and hash labels the code invented (W62, Q-contexts, Q-offer-contexts)** are added to the §4.0 tables.
- **`sealed_key`, `sealed_keys`, `ancestor_keys` and `prev_sealed_key` (W63, Q-sealed-key, Q-prev-key)** have one envelope form, in §4.4 (request fields) and §7.2.
- **The deletion entry and the order limits (W64, Q-deletion-entry)** are fixed in §6.1.
- **The wire form of the "none" recovery commitment (W65, Q-none-prefix)** is the library form `Qm...`; the `z` form is display only (§3.2, §4.0).
- **Alpha ships T1 attestation only (W66, Q-attest-proof, Q-dns-admin).** `accept_t1` and `dns_admin` are policy flags; T2 is not defined and is refused.

**Changes in 0.9 (Phase 5.1 finding Q-proof-length; details in `plans/private-card-format/security-fix-log.md`, last table)**

- **The proof part is padded like the content part (owner delegate decision).** A revoked version carried about 40 more bytes than an ordinary one (`revoked_at`, `revocation_code`, `true`), so a press comparing blob sizes could tell a revocation from an update (test 13). The proof part gains a `padding` member (base64url of zero bytes, not signed, same rule as the content part); the canonical proof part is padded to a multiple of 1024 bytes (minimum 1024), and presses accept a proof ciphertext only if its length minus 16 is a multiple of 1024 (§4.2, §4.8, W59, §13 item 7, risk 37).

**Changes in 0.8 (fifth targeted check and the owner's fifth answers; details in `plans/private-card-format/security-fix-log.md`, fifth table)**

- **A hostile card above cannot make permanent damage (R5-H1, owner answer 1).** If the card above a revoked card is itself revoked, the next card up that is not revoked takes over setting and correcting the dates; a higher card may correct a wrong date with its recovery key; a revocation signed after its signer's own date reads as its certificate time; a policy may name a range of cards that can update it (§7.1, §4.3).
- **Who may revoke is the policy author's choice (R5-H2, owner answer 2).** The protocol puts no limit on "all cards under this policy may revoke" or on who is listed as issuer, revoker or updater. A plain warning for policy authors is added. Permission to revoke does not give the power to issue or to sign successor links; those are separate listed powers. Test 153 is corrected (§4.3, §4.8, §7.3).
- **Shutting out a revoked issuer is optional (R5-M1, owner answer 3).** Revoking an issuer needs no key change; a new content key and re-showing cards are an optional step; a revoked card is never a required recipient (§4.3).
- **Press swap after a stolen key (R5-M2, owner answer 4).** Recent cards may show `chain_unconfirmed` with reason `RECERTIFICATION_PENDING` until their owners' wallets reconnect (§7.1; `press_registry.md §8.2`).
- **Fields and limits (R5-M4, M5, M8; lows R5-L1 to L9).** Missing or conflicting fields added (`requester`, `parties`, `ancestor_keys`, `retired_roots`, `purpose`, `seq` and others); a date correction and the first successor link have their own allowance; the other lows are in the fix log.
- **`process_specs/card_validation.md` 0.4 matches §7.1 exactly (R5-M6).** Three older texts that still say the old rule are added to the Phase 4 change list.
- **Consistency scan 2:** three confusing and the cosmetic items fixed (pending-answer JSON, `press` and `card` spelling, `signer_card` and `updater_ref`).
- **New:** wire changes W49 to W58 (§4.7), tests 239 to 257 (§12), implementation items 34 to 40 (§13), risks 34 to 36 (§14).

**Changes in 0.7 (fourth security review fixes and the owner's fourth answers; details in `plans/private-card-format/security-fix-log.md`, fourth table)**

- **Recovery can start (R4-H1).** The committed recovery key can fetch its own card's header, so an owner with only the DID and the two paper keys can build the recovery entry (§3.5, §4.3, §4.0).
- **Backdating limited (R4-H2, owner answer 1).** Only the card above may backdate the revocation of a card that has issued others, and it may correct a mistake with its recovery key; a card's own recovery key cannot backdate its own revocation (§7.1).
- **Members of a revoked or frozen issuer (R4-H3, owner answer 5).** One table for §7.1 and §10.2 and for `process_specs/card_validation.md` Stage 4: members stay valid if their version 0 was certified before the issuer's effective date; a frozen issuer's existing members stay valid and only cards certified after the freeze began show `revocation_pending`. A revocation carries only an effective date (§7.1, §10.2, §7.2 item 10).
- **Several people who can revoke (R4-M2, owner answer 2).** A policy lists several issuers and revokers or the rule "all cards under this policy may revoke", never a single card; policies are updatable to add people; after an issuer is revoked another named party may revoke her members, move them to new cards and, as an optional step when needed, stop her receiving new versions by re-keying (§4.3, §7.1, §7.3).
- **Press sealing keys outlive the governance record (R4-H4).** The press publishes its own sealing keys signed by its certificate key; the last key stays usable for trust-reducing requests (see `press_registry.md §8.1`).
- **Freeze and revocation details (R4-M1, M8, M11, M12).** A complete revocation by anyone allowed to revoke always ends a freeze; the state combinations of review 4 are settled (§7.2).
- **Caps and limits (R4-M6, M14).** The first revocation is accepted beyond every cap; recovery limits are listed once (§4.6).
- **Recovery values and index (R4-M5)**; **schemas for every signed object (R4-M9, new §4.8)**; **ten small fixes (R4-L1 to L10)**.
- **New:** wire changes W35 to W48 (§4.7), tests 208 to 238 (§12), implementation items 27 to 33 (§13), risks 29 to 33 (§14).

**Changes in 0.6 (third security review fixes and consistency scan; details in `plans/private-card-format/security-fix-log.md`, third table)**

- **Header lock-out closed (R3-H1).** Readers recompute the allowed-recipient list and refuse an update that omits the issuer, the issuer's recovery receiving key, a `key_recipients` entry or an auditor. The press always serves the frozen head's header to the signer of a valid freeze (§4.3, §7.2).
- **DID log hardened (R3-H3, R3-M4).** Only `updateKeys` and `nextKeyHashes` may change; deactivation, witnesses, method and portability changes are refused; time, epoch and reserve rules; a recovery hold of 10 minutes; a fixed "none" value at position 0 for a member with no recovery key (§3.2, §3.5).
- **Recovery receiving key bound to the DID log, issued-card index kept at the press (R3-H4)** (§3.5, §4.3, §5).
- **Reserve for revocation (R3-H5).** The last 50 versions and the last part of the blob size are reserved; a revocation and a clean update after it are never refused for caps or daily limits; warning at 80% (§4.6).
- **Recovery-key signatures, compromised rotations (R3-M1, R3-M2).** Header and link gain `signer: "recovery"` and `recovery_public_key`; the proof part gains `rotation_kind` and `compromised_since` (§4.0, §4.4, §4.2, §3.5).
- **Issuer revoked: members stay valid** if certified before the issuer's revocation effective date; a "compromised since" date backdates; policies must name another party who can revoke (R3-M8, §7.1).
- **Revoked cards follow the same update rules as any card; integrity fields stay frozen** (R3-M9, §7.1).
- **Freeze details (R3-M6, R3-M11).** Cooldown per card for named parties; one recovery-key entry per freeze; a signed `revocation_pending` answer, pending or not, with every head lookup that carries a fetch proof; without it the result is `unavailable` (§7.2, §2.3).
- **Byte layouts and a worked example (R3-M14)**; clock rules (R3-M15); generic refusals (R3-L2); at most three auditors (R3-L3); a revoked holder may delete older content (R3-L4) (§4.0, §4.3, §6.2, §7.2).
- **Consistency fixes** from `consistency-scan.md`: one spelling for contexts and JSON keys, `FREEZE_COOLDOWN`, update header as JSON, offer AAD, head attestation fields, the Beta sentence of §7.2.
- **Stapled certificates are cut from alpha** (deferred). The independent holder keeps a full copy of the public log. One person may hold two committee keys in alpha (accepted risk 23). Changing an existing successor link needs no recovery key.
- **New:** wire changes W20 to W34 (§4.7), tests 170 to 207 (§12), implementation items 21 to 26 (§13), risks 23 to 28 (§14). Pending owner: only the names, marked `[pending owner: P3.5-8]`.

**Changes in 0.5 (second security review fixes; details in `plans/private-card-format/security-fix-log.md`, second table)**

- Every key change must carry the recovery commitment forward; only the recovery key can change or remove it, and presses and verifiers check the whole log (§3.2, §3.5). The recovery key also restores the ability to open cards: a recovery receiving key and recovery-sealed envelopes (§3.5, §4.3).
- Every version carries the issuance block, so the latest version proves the issuer approved the card (§4.2, §2.3). The key commitment now covers the AAD (§4.0, L1).
- Current-key rule for every signed request (§4.0, §4.4). Self-revocation of policy, root and issuing cards needs the recovery key or the card above (§7.1). Successor links must appear in both cards, with a daily limit (§7.3).
- Freeze rules: 7 days, one renewal, cooldown, recovery-key key change allowed, cancel, expiring orders, limits, a signed `revocation_pending` flag (§7.2). People named by the policy may freeze (§4.3, §7.2).
- Results table completed: `invalid`, `chain_unconfirmed`, `revocation_pending`, `governance_unwitnessed`, with a fixed priority order (§7.1).
- Hash table completed; deletion entry format; envelope deletion order; allowed-recipient lists for header fetch (§4.0, §4.3, §6.1).
- **New section §4.7 lists every byte and schema change of 0.5.** Test vectors must be generated after it is frozen. Tests 130 onward are new in §12. Risks 15 to 22 are new in §14.
- Q2 (2-of-3 committee) and Q6 (freeze length) are answered and no longer pending. Only the names of the second committee member and the independent holder remain open, marked `[pending owner: P3.5-8]`.

**Changes in 0.4 (Phase 3 security review fixes; details in `plans/private-card-format/security-fix-log.md`)**

- One definition of the card key, the three hashes of an encrypted card, the certificate, and every hash and signature input (§4). Key envelopes live in the blob header and are covered by its hash (§4.2, §4.3).
- Recovery may keep the same DID with a recovery key committed in advance, required for issuer, policy and root cards (§3.5). A DID key change needs the previous ML-DSA card key or the recovery key (§3.2). Alpha DIDs use ML-DSA only, with the Ed25519 update-key fallback (§3.4).
- Revocation uses a freeze: the issuer's device builds the revoked version and the press keeps no content key (§7.2). Revoked cards never reactivate; only an issuer-signed link moves an identity to a new card (§7.3).
- Presentations are bound to the verifier (§2.2). Verifier result codes are fixed (§7.1).
- Cards are non-transferable and hold no personal details. There is no role-card type (§1.2).
- New sections: §13 Implementation requirements, §14 Risks accepted for alpha. New tests 85 onward in §12.
- Pending owner answers were marked `[pending owner: Q2]` and `[pending owner: Q6]`; both are now answered (0.5).

**Relationship to other documents**

- The companion to `press_registry.md` (0.10). This one covers the card; that one covers the press network. Together they are option H in `plans/chain-risk-decision.md`.
- Sub-cards and open offers: `plans/private-card-format/design-subcards-open-offers.md` (revision 7) is authoritative; §9 summarizes it.
- Would replace ADR-006 in `ARCHITECTURE.md`, which derives a card's encryption key from its public key.
- Replaces the hash-only DID idea in the 2026-12-29 interop notes: here the DID gives out the public key. It also reopens `did:webvh`, which those notes ruled out (§3).
- An alternative to `off_chain_registry_migration.md §11`, which gives every version its own key, held by the notary. This uses one key per card and no notary.

---

## 1. The idea

Today a card's public key also unlocks its contents, and the registry links to the card on IPFS. So a "public" key has to be treated as a secret, which clashes with identity standards.

This proposal separates the jobs:

| Item | Job | Who has it |
|---|---|---|
| **DID** | Names the card. Used to look up the public key and the encrypted card | Can be public |
| **Public key** | Checks signatures. Nothing else | Can be public |
| **Private key** | Signs, and proves ownership | Holder's devices and encrypted backup only |
| **Recovery key** | Takes over the DID if the private key is lost or stolen, and restores the ability to open cards through a recovery receiving key (§3.5) | Offline: paper or an offline device (§3.5, L8). Never in the wallet keyring |
| **Content key** | Encrypts and decrypts the card | Holder, issuer, people shown the card, and the reader presses (§8). Always sent encrypted |
| **Registry entry** | Shows the hash of the latest version | Public, listed under the card key (§4.0), a hash of the DID's identifier |

**Showing a card means sending a signed presentation that names the verifier (§2.2), the DID and a sealed content key.** Logs and relays in between see nothing useful.

### 1.1 What is decided and what is proposed

| Point | Status |
|---|---|
| The registry holds hashes only, with no link to the card | Decided (David, 2026-12-30) |
| Entries are listed by the card key, a hash of the DID's identifier, so scanning the registry does not reveal DIDs | Decided |
| The public key is only for signatures; a separate content key unlocks the card | Decided |
| **One content key per card, for all versions** | Decided. A separate key per version was considered and dropped (§6.4) |
| Presses host the encrypted cards, not IPFS | Decided |
| Someone shown a card can follow later updates, including revocation, until the content key changes | Decided |
| Someone who cannot open the latest version must not rely on the card, and is told so (§7.1) | Decided |
| Cards are encrypted on the updater's device; the reader presses (alpha: the one press) get the key for the policy check and discard it. **Presses never keep a content key, including to carry out a revocation** (§7.2) | Decided |
| Key envelopes live in the blob header, not in the registry entry. The blob hash covers them (§4.3) | Decided (David, 2026-12-30) |
| Community and policy cards are private like any other. Their content keys are shared along with the card being read (§10) | Decided |
| A card's policy defines who can order a deletion (§6.2) | Decided |
| **The latest version of a card can never be deleted.** To remove harmful content, publish a clean new version, then delete older ones | Decided |
| Anyone shown a member's card may read the community's policy and issuer cards | Accepted |
| Revocation and its effective date are inside the encrypted card, not public (§7) | Decided |
| **A revoked card never becomes active again.** It may carry a pointer to a new card; only an **issuer-signed** link moves an identity (§7.3) | Decided (Phase 0 Q2, Phase 3 Q4) |
| New reader presses for each update, not a fixed pair (§8) | Decided |
| Update frequency may be visible, if it is not clear which card is updating (§8) | Decided |
| Holder and issuer both back up the content key (§5) | Decided |
| `did:webvh` is the DID method. Alpha DIDs use ML-DSA only; the Ed25519 update-key fallback is available if the draft breaks, switched on only by a governance record (§3.4) | Decided (Phase 0 Q8, Phase 3 Q8: ML-DSA only for DIDs) |
| Recovery may keep the same DID when an offline recovery key was committed in advance. Required for issuer, policy and root cards, optional for members (§3.5) | Decided (Phase 3 Q1) |
| A community key change does not reliably cut anyone off from community cards. Say so and avoid such changes in alpha (§10.2) | Decided (Phase 3 Q5) |
| No special redaction power. A revoked card stays updatable (staying revoked) by the parties its policy allows, never the holder, **under the same update rules as any card**; the integrity fields stay frozen. Harmful content is removed by a clean update then deletion of older versions. The remaining gap is an accepted risk (§14, risk 14) | Decided (Phase 3 Q7 and follow-up; Phase 3.7 answer 3) |
| An independent holder keeps the press log checkpoints, a **full copy of the public log** (hashes only) and the governance records (`press_registry.md §8.1`, §10) | Decided (Phase 3 Q9, Phase 3.7 answer 6) |
| Freeze: 7 days, one renewal (14 at most), 30-day cooldown per card, the recovery key can still change keys (once per freeze), people the policy names may freeze, anyone with a fetch proof is told whether a revocation is pending (§7.2) | Decided (Phase 3 Q6, Phase 3.5 answers 3 to 5) |
| Policy and root cards are revocable by the card above them by default, not by their own daily key; the recovery key may also do it. By function, not by a type field (§7.1) | Decided (Phase 3.5 answer 2) |
| An issuer-signed link needs no extra co-signature; above a per-issuer daily limit the issuer's recovery key is required (§7.3) | Decided (Phase 3.5 answer 1) |
| Changing an existing successor link needs no recovery key, but it is noticed to both cards and counts against the daily limit (§7.3) | Decided (Phase 3.7 answer 5) |
| When an issuer's card is revoked, the cards it issued stay valid if their version 0 was certified before the revocation's effective date. A revocation carries only an effective date. **Only the card above (if it is revoked, the next card up that is not revoked) may backdate the revocation of a card that has issued others, and it or a higher card may correct a mistake with its recovery key; a card's own recovery key cannot backdate its own revocation** (§7.1) | Decided (Phase 3.7 answer 2; Phase 3.9 answer 1; Phase 3.11 answer 1) |
| **Every policy lists several people who can revoke** (several issuers and revokers, or the rule "all cards under this policy may revoke"), never a single card. Policies are updatable to add people. After an issuer is revoked a party the policy lists may revoke her members; moving them to new cards is a separate listed power; shutting her out of later versions is an optional step (§4.3, §7.1, §7.3) | Decided (Phase 3.9 answer 2, refined by Phase 3.11 answers 2 and 3) |
| **No protocol limit on who may revoke:** issuers, revokers and updaters are defined arbitrarily by the policy author, including the rule "all cards under this policy may revoke". Policy authors are warned. Permission to revoke does not give the power to issue or to sign successor links. These may become notary actions later (for example at least x holders of a card type must revoke) (§4.3) | Decided (Phase 3.11 answer 2) |
| **If the card above a revoked card is itself revoked, the next card up that is not revoked may set and correct the dates.** A policy may name a range of cards that can update it, so it is not limited to one admin by default (§7.1, §4.3) | Decided (Phase 3.11 answer 1) |
| **Shutting out a revoked issuer is optional** (a new content key and re-showing cards), never required to revoke an issuer (§4.3) | Decided (Phase 3.11 answer 3) |
| After a stolen press key, recent cards may show "cannot be confirmed" until their owners' wallets reconnect (§7.1, `press_registry.md §8.2`) | Decided (Phase 3.11 answer 4) |
| While an issuer's card is frozen its existing members still show valid; only cards certified after the freeze began show `revocation_pending` (§7.1, §7.2) | Decided (Phase 3.9 answer 5) |
| If the press key is lost while the independent holder is unreachable, all three committee keys may activate the standby press without the 21-day wait. If a press key is stolen, the committee may name an earlier counter-signed checkpoint as the last one trusted, and the standby re-certifies the honest entries after it (`press_registry.md §8.2`) | Decided (Phase 3.9 answers 3 and 4) |
| A standby press key, listed in advance, may replace a lost or stolen press key without the 7-day wait once the independent holder has seen the record (`press_registry.md §8.2`) | Decided (Phase 3.7 answer 1) |
| One person may hold two of the three committee keys in alpha; communities are told; the ideal is separate people (§14, risk 23) | Decided (Phase 3.7 answer 4) |
| Stapled certificates are cut from alpha. Verifiers always make a live head lookup | Applied as suggested, owner did not object (Phase 3.7, header-only fetch and staples) |
| Two-part blobs (§4), fetch proofs (§6.3), everything else | Proposed |

### 1.2 What a card is and is not

- **Cards are never transferable.** If a different person takes over a job, they get a new card and the old one is revoked.
- **Cards never contain personal details.** A card verifies one thing about a person, for example "this person is a member of this community", and nothing else. The content part holds only the fields a policy defines, and no policy may define a field that carries personal details.
- **There is no "role card" type.** Cards of any kind (member, issuer, policy, community, app) follow the same rules. Where this document or `plans/private-card-format/design-subcards-open-offers.md` mentions an issuer card, it means an ordinary card whose holder issues others.

---

## 2. How it works

### 2.1 Creating a card

1. The issuer and holder agree and sign, as today. Both sign the card's **version 0 terms**: `net`, DID identifier, policy and issuer references, `subcard_epoch`, and `content_commit` (§4.2). That value exists before anything is encrypted, so the order is possible. The signed terms and both signatures become the **issuance block**, which every later version carries unchanged (§4.2, H2). The holder's device makes the card's key pair, its DID and a recovery key commitment (§3.5).
2. The holder's device makes a content key: 32 bytes from a secure random generator (§13). It encrypts the proof and content parts (§4.2), builds the blob header with the key envelopes for the issuer and for every party the policy names (§4.3), and hashes the blob.
3. It **writes the new keys, the content key and the DID log to the keyring and waits for the wallet service to confirm** (§13), then sends a random press the blob, the DID log, a signed update header (§4.4) and the content key sealed to the reader presses.
4. The reader presses decrypt the card and check it against policy (`press_registry.md §6`). **In alpha there is one press, and it is both readers** (`press_registry.md §6.2`). The others, in beta, check signatures and hashes only.
5. The presses certify the entry as in `press_registry.md §5` and §5.7. Each stores the blobs and the DID log, and records the hashes. A reader press discards the content key and the decrypted card after its check. **No press keeps a content key.**
6. The holder is told the card is live. The issuer collects the content key from the envelope in the blob header (§5): it does not depend on a press having kept anything.

### 2.2 Showing a card

Showing a card means sending one signed **presentation**. It is bound to the person it is shown to, so a verifier cannot pass it on as live proof.

```json
{
  "v": 1,
  "net": "<network id>",
  "holder": "<card id>",
  "sub_obj": "<sub-card object id, or null when the card itself signs>",
  "verifier": "<verifier card id or its origin, as a text string>",
  "nonce": "<verifier's nonce, base64url 16 bytes or more>",
  "purpose": "<text: login | statement | message | ...>",
  "issued_at": "<date>",
  "key_hash": "<H('mcp/pres/v1/key', sealed content key bytes)>",
  "statement_hash": "<H of the signed statement>",
  "signature": "<ML-DSA-44 by the card key or the sub-card key, context mcp/pres/v1>"
}
```

- **Where `verifier` comes from (M9).** The wallet takes `verifier` only from an authenticated source: the origin of the connection it is in, or a request signed by the verifier's card. Never from unsigned text in a request. It shows the verifier's name to the user before signing. A relay that asks Alice to sign for Bob's name and nonce therefore fails at the wallet.
- **One-way messages with several recipients.** The `verifier` field then holds `multi:` followed by `H("mcp/pres/v1/recipients", sorted recipient card ids)`, and the message lists the recipients inside its signed body. Such a message is never accepted as live proof (below).
- The holder sends the presentation, the signed statement, the DID identifier, and the content key sealed to the verifier's encryption key (randomised sealing, §13). If a card above it has changed its key, the wallet adds that card's current key too (§10.2). If the verifier has no key on file, their request must include one.
- **Verifiers reject** a presentation with the wrong `verifier`, an unknown or reused `nonce`, a wrong `net`, a `key_hash` that does not match the key they received, or an `issued_at` outside their freshness window.
- **A one-way message with no verifier nonce** signs its recipients. It is never accepted as live proof of identity.
- A login is protected in the same way: `auth_response` signs the audience and nonce (`card_login.md`). This presentation extends that protection to every other use.
- Sub-card statements add the checks in the design document §1.9.

### 2.3 Checking a card

1. Look up the DID log at any press. Get the public key and the encrypted card. The presentation's `holder` must equal the card id computed from the DID identifier.
2. Check the presentation (§2.2) and the statement's signature with the public key from the DID log. For statements made now, the key must be the card's **current** key (§4.0).
3. Compute the **card id** from the DID's identifier (§4.0) and look it up in the registry, following the read rule in `press_registry.md §7`. After a DID move the DID text differs from the one given, so compare the identifier, never the full DID text. Accept only DID hosts listed in the governance record, and reject a name in the path.
4. Hash the blob and check the registry entry's `blob`, and check the DID log's latest `versionId` against the entry's `did_log` value (§4.1). This shows they are the current versions.
5. Unseal the content key and decrypt the proof part. **Inner version rule:** the inner DID identifier, version and `prev` must equal the entry's. A mismatch is a failure. If the latest version's content part is missing, that is a failure too (§6.1). **Issuance block (H2, R4-M9):** check that the block is present and has one of its two forms (§4.8), that the block's DID identifier equals the card's, and that its issuer and policy equal the ones this version names. In the **`direct` form** the issuer's and the holder's signatures verify over the version 0 terms, each under the key named by its own `key_ref`. In the **`offer` form** (an open-offer card, where the issuer was not present at the claim) the holder's signature verifies over the terms, the offer core's issuer signature verifies, `H(core)` equals the `offer_id` in the terms, and the core's issuer and policy equal the terms'. In both forms the issuer's key was valid at the time stated in the next sentence. A card whose latest version has no valid issuance block is `invalid`. **How a verifier dates the issuer's key (R4-M13):** the DID log's own times are written by its owner and are never used. The verifier fetches the issuer's registry entries (`GET /v1/obj/{card id}/entries?from=n`, a public endpoint for cards as well as sub-cards and offers), finds for each DID log version the first entry whose `did_log` value matches it, and takes that entry's certificate time as the time the key began. The key counts as valid at time `t` if its log version began before `t` and the next log version, if any, began after `t`. For the `direct` form `t` is the certificate time of version 0 of the card; for the `offer` form it is the certificate time of version 0 of the offer entry.
6. **If the latest version will not open, stop: the card cannot be relied on** (§7.1). Use the ancestor list inside the proof part (§10) to open the policy and issuer cards, applying the inner version rule to each, and check signatures and policy up to a trusted root.
7. Confirm that the card is not marked revoked, and that this verifier has not seen it revoked before (it remembers "seen revoked" per card, M3). For each card above it, apply the one rule of §7.1 and §10.2: compare that card's governing effective date and any freeze with the **version 0 certificate time of the card below it**. Return one of the results in §7.1.

The holder may send the encrypted card directly, so no press learns which blob was fetched. **The verifier still makes the head lookup, and sends a fetch proof (§6.3) with it for the card and for each card above it (R3-M11). It sends them in one combined request (`GET /v1/card/{card id}/status`, with the proofs of the card and of every card above it in one header list), which the press counts as one request and answers with the heads and the signed answers of every card in the list (R4-M7).** The press answers with a signed pending or not-pending flag for each (§7.2 item 10). Without that signed answer the result is `unavailable`, never `valid`. A card or blob offered by a holder is accepted only after the head check in step 4 against a fresh head (§7.1, `unavailable`). The press then learns that this card was checked, which a head lookup always shows.

---

## 3. The DID: `did:webvh`

### 3.1 Why it was ruled out, and what changed

The 2026-12-29 notes ruled out `did:webvh` for two reasons:

| Reason | Now |
|---|---|
| Version 1.0 allows only Ed25519 signatures, so every card would need an extra, non-post-quantum key | A draft version 1.1 adds ML-DSA-44, the signature cards already use. A DID can start on it, with no Ed25519 key |
| It adds a second set of signed documents | Still true, but smaller. The log changes only when keys change, and it replaces address forwards and key rotation statements |

This format removes a third obstacle: publishing the public key no longer exposes the card.

**So it looks possible, and it is the proposed method.** It was built for keys that change over time, and other identity tools can read it. A custom `did:mcard` would need everyone else to write new code.

### 3.2 How it works

`did:webvh:<identifier>:<host>:<path>`

- **The identifier** (the SCID) is a hash of the DID's first log entry, so nobody can swap in a different first key. It never changes, even if the DID moves to another host. **The registry lists cards by the card id (§4.0), a labelled hash of this identifier only,** so moving a DID does not break the link. Everywhere this document says "the DID's identifier" it means the SCID string as it appears in the DID, as UTF-8 text.
- **The log** lists every key the card has had, each change signed under webvh's rules. Old statements can still be checked against the key in use at the time.
- **Next-key commitments.** Each entry commits to the hash of one or more next keys. A thief with the current signing key alone cannot take over the DID. This closes a gap noted in `key_rotation.md §2.3`. **It does not stop a thief who unlocks a wallet**, because the daily next key is normally kept in the same keyring: he gets the current and the next key together and can rotate first. The protection against that is the recovery key (§3.5), which is kept outside the keyring, and the notice rule below.
- **The recovery commitment is carried forward (H1).** The first entry of the list of next-key hashes (position 0) is always the **recovery commitment**; later positions are daily next keys. **Every entry must repeat the same recovery hash at position 0, unless that entry is itself signed by the recovery key.** Only the recovery key can change or remove the commitment, and an entry it signs must commit a new, different one (the old key is revealed by use). Each version's proof part also carries `recovery_commitment` (the same hash, or `null` for a member who has none), signed with the rest of the proof body. **Presses and verifiers check this over the whole log**, not only the last entry, and refuse any entry that drops or changes the hash without the recovery key. A member who has no recovery key carries a fixed **"none" value** at position 0 (R3-M4). **Its exact text (R4-L2)** is the base58btc multibase text (prefix `z`) of the bytes `0x12 0x20` followed by the 32 bytes of `H("mcp/card/v1/no-recovery")`: `zQmaLb9etXq9hGW1iNd1uu6M3kvTqVdbb3iKLpkymNJUpye`. The multihash code `0x12` is used only so that the did:webvh library accepts the form; no key can hash to this value. The **two "none" values** (position 0, and `recoveryReceivingKeyHash`, whose "none" is the lowercase hex of `H("mcp/card/v1/no-recovery-kem")`, see §4.0) **may be replaced together, once,** by a real recovery hash and a real recovery receiving key hash in one entry signed by the card key (R4-M5); one without the other is refused. They are never put back (the press refuses a log that goes from a real hash to "none"). Once real hashes are there, only the recovery key can change them. **Disclosed:** anyone who has the DID log can see which cards have no recovery key.
- **Hash form of the commitment (R3-M1).** Position 0 uses did:webvh's own form (the multibase text of the multihash of SHA-256 over the multibase-encoded public key), not `H`. A signature "by the recovery key" is checked by taking the `recovery_public_key` given with it, computing that form and comparing it with position 0 of the **latest certified** entry. Using the recovery key to sign a request that is not a log entry (§4.4, §7.1, §7.3) does not use up the commitment; only a log entry signed by it must commit a new one.
- **Only known parameters may change (R3-H3).** After the first entry, a log entry may change only `updateKeys` and `nextKeyHashes`. The press and the verifier refuse any entry, **the first one included (R4-L6)**, that sets `deactivated: true`, holds a `witness`, or sets `portable` to false, and any later entry that changes `method` or `portable`. Deactivation and witnesses are not used in alpha; a later version may allow them only in an entry signed by the recovery key. `updateKeys` must be present, hold exactly one key and match a commitment in the previous entry; a missing `nextKeyHashes` counts as unchanged. `versionTime` must not be earlier than the previous entry's and not more than 5 minutes later than the press's own clock. **Our verifiers use only the log version named by the latest certified registry entry (`did_log`, §4.1)**, so any later entry a thief appended but the press never certified is ignored.
- **The epoch rises by at most 1 per version** (R3-H3; design document §1.8, E1). A jump cannot use up the counter.
- **Capacity for recovery (R3-H3, R4-M6).** **The recovery limits, listed once:** 8 of the 64 DID log entries are reserved for entries signed by the recovery key; at most 5 recovery entries a day; one recovery-key entry per freeze (§7.2 item 6); one recovery hold per card per hour, 10 minutes each; and **after a recovery entry the card gets 16 more ordinary log entries** so that a thief who filled the ordinary entries before cannot stop routine key changes for good. No other text repeats these numbers as "never refused". A **recovery hold** blocks a racing thief: the owner sends `{v: 1, kind: "recovery-hold", net, card, version, order_id, signed_at, expires_at, recovery_public_key, signature}` (context `mcp/recovery/v1/hold`, expiry at most 10 minutes after `signed_at`, signed by the recovery key as above) naming a recent certified version. For the next 10 minutes the press refuses every other key change and every ordinary update for that card, so the recovery entry can be built on the head that will stand. **A revocation is always accepted during a hold and during a freeze (R4-M11)**: a hold never delays one.
- **The recovery receiving key is bound to the log (R3-H4).** The DID document of every log entry (schema in §4.8) carries `recoveryReceivingKeyHash = H("mcp/card/v1/recovery-kem", the X-Wing public key)` (or the "none" value of §4.0). It follows the same carry-forward rule as position 0: it is the same in every entry unless the entry is signed by the recovery key. The proof part's `recovery_receiving_key` must hash to it (§3.5).
- **Key change authority (H7).** A DID log entry that changes any of the card's keys needs two things: a signature by the **previous ML-DSA card key, the one that was current just before the change** (or by the committed ML-DSA recovery key), and proof that the new key is held (a signature by the new key, in the `key_possession` list of the proof part, §4.8; the receiving key cannot sign, so the readers check only that the card's own envelope is sealed to it). A retired key signs nothing new (§4.0, H5). A webvh update key alone, whatever its algorithm, is not enough. Presses verify the whole log, that it extends the certified one, and that its identifier hashes to the card id (`press_registry.md §6.3`). The older wording "or by the recovery process" is withdrawn: the only alternative is the committed recovery key.
- **Notice on every key change.** Any change to the DID's keys posts a notice sealed to the **previous** receiving key, collectable with the **previous** signing key for 30 days. The wallet service also alerts the holder's other channels when a card's DID log changes. A thief who rotates therefore cannot silence the owner's warning.
- **A key change is a new registry entry.** The entry's `did_log` field names the latest log version (§4.1), so every key change produces a new entry. A card update that changes no keys repeats the previous log version.
- **Moving.** A DID can move only if it was marked portable when created, so every card must set that. A move has the same power as a key change and is authorised the same way. Verifiers compare by identifier and accept only hosts listed in the governance record (§2.3 step 3).
- **Separate keys per card.** Each card has its own signing, receiving, update and recovery keys, and its own recovery commitment. Sharing a receiving key across cards would link them.

**The registry fixes a known weakness.** webvh warns that a host can serve an old, shortened log. Here the registry entry names the log's latest version, so a verifier can tell. webvh's own witness feature is then not needed. This protects only verifiers that read our registry. **Outside tools have no protection** and can be given a shortened or stale log.

### 3.3 Who hosts it

A webvh DID contains a web address. Proposed: one neutral address for the network, served by the presses. The host for now is `did.membershipcard.io`, with DIDs created portable so it can move to a neutral holder before beta (Phase 0 Q5).

- **Not the community's domain by default.** That would show which community a card belongs to in the DID itself. The path must not contain names either, and verifiers reject DIDs whose path holds a name.
- **Our own verifiers do not depend on it.** They can get the log from any press, or from the holder. Outside tools use the web address, so for them it is a single point of failure.
- **The host sees lookups.** Holders can send the log directly to avoid that. Whoever later owns the domain can log lookups too.
- The host must not offer a list of DIDs, because someone could hash them all and match them to the registry.
- **Allowed hosts.** The governance record lists the hosts a verifier accepts (`press_registry.md §8.1`). A move to another host is accepted only if that host is listed.

### 3.4 What is settled and what is not

- **Version 1.1 is an unfinished draft.** As of 2026-12-30 its ML-DSA rules are in an open proposal, not in the main text, and may change. Version 1.0 is the published one.
- **It works today.** Phase 1 showed (test 15 passes) that an ML-DSA-44-only DID can be created portable, change keys with a next-key commitment, move host with an unchanged identifier, and resolve, using `@interop/did-method-webvh` 5.24.0 with `method: 'did:webvh:1.1'` on Node 24 or later. A plain install on Node 22 silently gets 5.22.1, which has no ML-DSA code. **Pin the version exactly and pass the method** (§13). One library is known to read 1.1 ML-DSA logs; the Rust library (`didwebvh-rs`) was not checked.
- **Alpha uses ML-DSA only for DIDs** (Phase 3 Q8). This narrows the earlier allowance and removes the weakness of H7 in alpha. **The Ed25519 update-key fallback stays available** if the draft breaks. It is switched on only by a governance record that lists it in `did_methods` (`press_registry.md §8.1`, R3-L1); nothing else may enable it. With the fallback, the rule in §3.2 still applies: a key change needs the previous ML-DSA card key or the recovery key, so an Ed25519 key alone can never replace the card key. Outside tools that see only the log still treat the DID as classical-only in that case.
- **Other tools must support 1.1** to read ML-DSA-only DIDs. Many may support only 1.0 today.
- **Size.** One key change is 19.2 KB (8.3 KB compressed) ML-DSA-only, and 6.2 KB (3.6 KB compressed) with the fallback. It is fetched only when keys are looked up.
- **A truncated or forked log is accepted by webvh alone** (test 16). It is caught only by the registry check. That check is required.
- **It does not make cards readable by standard tools.** They could resolve the DID and check signatures by its key, but the card is still our own format.
- **Keep our own verifier as a second check in CI,** reading serialised logs. It rejected valid in-memory logs in one trial (§13).

**If 1.1 stalls:** use the fallback above, or `did:mcard`. The fallback weakens the post-quantum position of outside tools only.

The DID document holds the card's current public key, a separate key for receiving sealed messages, and the address for fetching the encrypted card. It never holds the content key.

### 3.5 Recovery, rotation and the successor link

Phase 3 decisions Q1 and Q4 and the Phase 3.5 answers apply.

**Same-DID recovery with a recovery key.** A did:webvh log commits to several next keys. The one at position 0 is the **recovery key's hash**, committed in the first log entry and **carried forward in every later entry** (§3.2). The recovery key is kept **outside the wallet keyring**. A rotation signed by the recovery key alone is accepted by the library and by our verifier, and an uncommitted key is refused. The Phase 3.5 review showed that, without the carry-forward rule, a thief who rotates first could drop the commitment; §3.2 now forbids that, and only the recovery key can change or remove it.

| Card | Recovery key |
|---|---|
| Any card **used to issue others**, any **policy** card, any **root** card, and community cards | **Required.** A card without a committed recovery key is not accepted in that function. It is checked by function, not by a type field: when a card names another as its issuer or policy, the readers check that the named card has a non-null `recovery_commitment` (`RECOVERY_KEY_MISSING`) |
| Member cards | Optional |

- The holder of the recovery key can take over the DID. **Do not give it to the issuer of a member's card.**
- **Where the key lives (L8).** The recovery key and the committee keys are ML-DSA-44. Do not promise a hardware key (YubiKey or similar) until a device that signs ML-DSA-44 inside the device has been confirmed. If a device only unlocks a stored key, the secret is briefly on the host. Until then the key is on paper or an encrypted offline file, used on a computer that is not otherwise connected.
- Recovery by the recovery key keeps the same DID, so every card the issuer issued stays valid. The recovery key signs the key change, and the entry must also name the new keys (§3.2) and a **new recovery commitment**.
- **Recovery gives back the ability to open cards (H4).** The signing recovery key alone does not open envelopes. A card that must have a recovery key therefore also publishes an offline **recovery receiving key** (an X-Wing public key kept with the recovery signing key, never in the keyring), named in the proof part as `recovery_receiving_key`.
  - **Where the envelopes are.** Every version of such a card carries an envelope sealed to it for the card itself, and **every version of every card it issues carries an envelope sealed to the issuer's recovery receiving key** (§4.3).
  - **The recovery steps (R4-H1).** An issuer who lost the whole keyring and every backup, and holds only the DID and the two paper keys (recovery signing key and recovery receiving key), can: (0) **fetch her own card's header with a challenge signed by the committed recovery key** (§4.3, `signer: "recovery"`, `requester` = the card itself), open the envelope sealed to her recovery receiving key, and so regain the content key and, with it, a valid fetch proof for the card's blobs; (1) recover the DID with the recovery key, building the recovery entry on the opened current version (the entry is a new version of the card, so it needs the issuance block, the ancestor list and the content); (2) open each member card's header with the recovery receiving secret and so regain the content keys, using her new current key for the header challenge; (3) publish a new receiving key in the same recovery entry; and (4) freeze, revoke or update again.
  - **Binding.** The recovery receiving key is rotated only by a recovery-key entry, and **its hash is carried in the DID log (§3.2), so an ordinary update signed by the daily key cannot replace it** (R3-H4). Readers refuse a card whose issuer has a recovery receiving key if the header has no correct envelope for it, and refuse a card that has one if the header has no envelope for the card's own (§4.3). **For a card used as issuer, policy or root, readers check both values: the `recovery_commitment` and the `recovery_receiving_key` must both be non-null (`RECOVERY_KEY_MISSING`) (R4-M5).**

**The issuer's list of issued cards (R3-H4).** An issuer who lost everything must still know which cards to open. The press keeps, for each issuer card id, an **issued-card index**: one item per card issued, `{v: 1, kind: "issued-card", net, seq, sealed}`, where `sealed` holds the new card id sealed to the issuer's **recovery receiving key** and is added at each issuance, with the `card_issued` notice sealed to that key as well. The issuer collects it with a challenge signed by its current key (after recovery, the new key). Items are never compacted until the issuer signs a backup confirmation `{v: 1, kind: "issued-ack", net, issuer, up_to_seq, signed_at, signer: "recovery", recovery_public_key, signature}` (context `mcp/issued/v1/ack`). **The confirmation must be signed by the issuer's recovery key, never by the daily key (R4-M5)**, so a thief with the daily key cannot have the index deleted; the 180-day compaction of the `issuance` queue does not apply to items of the index.
- **Recovery after theft also cleans up (M16).** The thief may have copied the old receiving secret and every content key the card held. So after a recovery that follows theft the owner must: change the card's content key and receiving key; for an issuer, re-seal every card it issued to the new receiving key and change those cards' content keys, starting with its own card; and review the list of cards certified under the stolen key during the theft period (the issuer's list, built from claim receipts and `card_issued` notices) and revoke any that should not exist. **"Destroy old receiving keys after collection" means:** the issuer has backed up the content key of **every** card whose current head still names the old key. The recovery key may change `subcard_epoch` (design document §1.8, E2; by at most 1) in the same step, and the recovery entry also counts as a "compromised" rotation for open offers (design document §2.6) and carries `rotation_kind: "recovery"` with `compromised_since` (§4.2, R3-M2).
- After any recovery, bump `subcard_epoch` in the same step (design document §1.8, E4) and post the notice in §3.2.
- **Recovery during a freeze (R4-M11).** A recovery-key entry during a freeze keeps the same content key (§7.2 item 6), so the thief, if he copied it, can still read the card. The wallet tells the owner to change the content key once the freeze ends.
- **A thief who revokes a member by the daily key (R4-M11).** After a revocation the card's DID keys are fixed (§7.1), so the member's own recovery key cannot undo it. A member's revocation is final (risk 16, risk 18).
- **Recovery to a new DID is the last resort for a member who has no recovery key.** The new card is a new card. The old one is revoked if its issuer can, and the issuer may link the two (below). Never pass issuer authority to a new DID automatically.
- Losing all keys with no recovery key means a new DID.

**A thief with the current keys.** If a thief rotates first, he cannot drop the recovery commitment (§3.2), so the owner uses the recovery key to take the DID back. Without a recovery key, the DID is lost (accepted risks 10 and 18). This is why the recovery key must not be in the keyring.

**Successor link (Q4, H3).** A revoked card may point to a new active card (§7.3). The link is advice, never proof, until both cards agree.

- Only an **issuer-signed** link moves an identity (an account at a login site, for example) to the new card. No waiting period and no extra co-signature is required for a single link. **If the issuer's card is revoked (R4-M2), the link may instead be signed by a party the policy lists as a link signer (`parties.link_signers`; permission to revoke does not give this power) (`signer: "policy_party"`, §7.3).**
- **The link must be in both cards (H3).** The old card's latest version is revoked and carries an issuer-signed `successor` field naming the new card, and the new card's `replaces` names the old one. A site accepts a move only when both agree. This gives one successor per card, a certified time, and lets the issuer correct a mistake.
- **The issuer's key must be current** when the old card's entry is certified (§4.0).
- **Limits.** A per-issuer daily link limit applies (default 20, governance `limits`). Above it, the link must be signed by the issuer's **recovery key**. A rotation of the issuer's key whose proof part says `rotation_kind: "compromised"` or `"recovery"` **suspends every link made since `compromised_since`** until the new key confirms them; sites keep the old binding so that a move can be undone. **Only the recovery key can set these fields on a card that has one** (§4.2), so a thief with the daily key cannot mark his own rotation, end the owner's freezes or confirm his own links. Sites re-check the issuer's card at every login and at least every 24 hours while they hold a binding that came from a link.
- **Notice.** Making the link posts a `successor_link` notice to the old card's `security` queue and to the current successor card's, and alerts the holder's other channels (design document §1.11).
- **One step at a time, and only for an account still bound to the old card (R3-M3).** A site follows a link only for an account that is still bound to the old card. If A links to B and B links to C, an account bound to A moves to B first; the move to C is a second, separate step. An account already moved to B is not moved to a card that someone later "corrects" A's link to name. **Changing an existing `successor` does not need the issuer's recovery key** (owner, Phase 3.7 answer 5); it uses the same issuer-signed link, counts against the daily limit, and posts the notice to both cards. A stolen issuer key could still do this within the daily limit (accepted risk 24).
- The new card must verify fully by itself, have the same policy, name the old card, and have **the same issuer, or, when the old issuer is revoked, an issuer or link signer the policy lists (R4-M2, R5-H2)**. A link signed only by the holder is shown as "claimed by the holder" and moves nothing. Sub-cards, issuer rights and open offers never follow a link.

---

## 4. Formats

### 4.0 Hash and signature inputs

One table for every hash input. Everything in this document and in `press_registry.md` uses it. If another text disagrees, this table wins.

**The hash function.** `H(label, p1, p2, ...) = SHA3-256( u32be(len(label)) || label || for each part: u32be(len(p)) || p )`. Parts are byte strings. A value written as hex is decoded to bytes before use, and text is UTF-8. Output is 32 bytes, written as lowercase hex in JSON. The labelled, length-prefixed form is the only form: a bare `SHA3-256(x)` is not used for any identifier.

| Value | Definition | Used for |
|---|---|---|
| `scid` | The DID's identifier, as the text between `did:webvh:` and the host, UTF-8 | Input to the card id |
| **card id** (also "card key") | `H("mcp/card/v1/id", scid)` | The registry object id for a card, and the "hash of the DID" wherever older text says so. One id everywhere: the wallet, keyring and Matrix account ids use it too (Phase 0 Q14). It survives a host move |
| `content_commit` | `H("mcp/card/v1/content", salt, canonical content part)` | Signed by the updater. Lets the content be deleted later and the signatures still check |
| `aad_hash` | `H("mcp/blob/v1/aad", aad)` | Binds the AEAD context into the key and the commitment |
| `key_commitment` | `H("mcp/blob/v1/commit", K, nonce, blob label, aad_hash)` | Commits the blob to its key **and its AAD** (0.5, review-2 L1: the 0.4 text said it covered the AAD but the formula did not). Binds the nonce and label, so two blobs of one card cannot be grouped by it |
| encryption key | `HKDF-SHA3-256(K, salt = nonce, info = "mcp/blob/v1/enc" ‖ aad_hash)` | The AEAD key. The AAD hash is inside the derivation as well |
| AEAD context (AAD) | `aad = lp(net) ‖ lp(card id, 32 bytes) ‖ lp(version, u64be) ‖ lp(label)`, where `lp(x) = u32be(len(x)) ‖ x` and `net` and `label` are UTF-8 | Both parts are sealed with it, so a blob cannot be moved to another card or version (crypto review H1). Worked example below |
| `envelopes_hash` | `H("mcp/blob/v1/envs", canonical envelope list)` | Covered by the blob hash. Lets old envelopes be deleted and the entry still check |
| **`blob`** (registry field) | `H("mcp/blob/v1/proof", header core, proof ciphertext)` where the header core contains `envelopes_hash`, nonce and `key_commitment` | The hash of the **proof blob** only (§4.2). It does not cover the content part, so deleting content never breaks it |
| `content_ct_hash` | `H("mcp/blob/v1/content", content header, content ciphertext)` | Inside the encrypted proof part. Lets a press check a content blob it holds |
| `did_log` (registry field) | `H("mcp/registry/v1/did-log", utf8(versionId), blob)` | Names the latest DID log version without showing its counter (M5). Changes with every entry, so a key change looks like any other update. Verifiers recompute it |
| **entry digest** | `H("mcp/registry/v1/entry", RFC 8785 JSON of the entry)` | What presses vote on and what signed headers cover |
| recipient tag | `H("mcp/blob/v1/rcpt", nonce, ss)` where `ss` is the KEM shared secret of that envelope | Identifies an envelope to its recipient without naming it. Derived from the sealed secret, not from the public DID, so stored blobs cannot be grouped by community (M16). The recipient finds its envelope by trying each one; a header holds at most 12 |
| envelope | `sealed = X-Wing encapsulation of K to the recipient receiving key`; context `H("mcp/blob/v1/env", net, card id, version, recipient key hash)` as the KEM context (**`version` is 8 bytes, `u64be`, R4-L3; `net` is UTF-8 and `card id` and the key hash are 32 bytes, each a separate part**); wrap key `HKDF-SHA3-256(ss, salt = nonce, info = "mcp/blob/v1/wrap" ‖ context)`; seed for certified headers `H("mcp/blob/v1/env-seed", K, recipient key hash, nonce)` | Sealing K to one recipient (§4.3). The seed is used only for the deterministic form in certified headers |
| allowed-recipient entry | `H("mcp/blob/v1/allow", allow_nonce, recipient card id)` | The private list the press keeps for header fetch (§4.3, M13) |
| `allow_list_hash` (R4-M9) | `H("mcp/blob/v1/allow-list", allow_nonce, e_1, ..., e_n)`, where the `e_i` are the 32-byte allowed-recipient entries sorted bytewise, **each a separate part**, and `allow_nonce` is 16 bytes | Covered by the update header (§4.4) |
| `statement_hash` (R4-M9) | `H("mcp/pres/v1/statement", RFC 8785 JSON of the signed statement)` | The presentation (§2.2) |
| header challenge (R4-H1, R5-M4) | `{v, kind: "header-challenge", net, card, requester, press, nonce, time, signer, recovery_public_key}` signed under context `mcp/header/v1/challenge`; `card` is the card whose header is fetched and `requester` is the card id of the party asking (for `signer: "recovery"` it equals `card`); `signer` is `"current"` or `"recovery"`; `recovery_public_key` only with `"recovery"` | Header fetch by an allowed recipient, or by the committed recovery key for the card's own header (§4.3) |
| key possession (R4-M9) | `{v, kind: "key-possession", net, card, version, role, key_hash}` signed by the new key, context `mcp/card/v1/possession`, with `role` `"sig"` or `"update"` and `key_hash = H("mcp/card/v1/key", public key)` | Proof that a new signing or update key is held (§3.2, §4.8) |
| fetch proof | `{v, kind: "fetch", net, press, card, purpose, time, nonce}` signed with the derived fetch key, context `mcp/fetch/v1/proof`; `purpose` is `"blob"` or `"status"`, so a status proof cannot stand in for a blob download (R5-M4, scan 2 item 3.2); `nonce` is present for `"blob"` and null for `"status"` (§6.3) | Downloading the encrypted card |
| fetch key seed | `HKDF-SHA3-256(K, info = "mcp/fetch/v1/seed")` | Seeds the fetch ML-DSA-44 key pair (§6.3) |
| `fetch_pub_hash` | `H("mcp/fetch/v1/pub", fetch public key)` | Covered by the update header, so the fetch key cannot be swapped (§4.4) |
| deletion object id | `H("mcp/deletion/v1/obj", card id, order_id)` | Registry object id of a deletion order (§6.1) |
| `order_hash` | `H("mcp/deletion/v1/order", RFC 8785 JSON of the order)` | The only part of a deletion order that is public (M14) |
| revocation order, freeze, cancel | Signed objects with `kind: "revocation-order"`, `"freeze-cancel"`; contexts `mcp/revocation/v1/order`, `mcp/revocation/v1/cancel`; order id remembered by presses (§7.2) | Schemas in §7.2 |
| recovery hold, issued-card ack | `kind: "recovery-hold"`, `"issued-ack"`; contexts `mcp/recovery/v1/hold`, `mcp/issued/v1/ack` | §3.2, §3.5 |
| `revocation_pending` answer | `{v, kind: "revocation-pending", net, card, pending, frozen_since, freeze_until, press, as_of}` signed by the press attestation key, context `mcp/registry/v1/pending`. `pending` is true or false; `frozen_since` (the time the freeze began) and `freeze_until` are null when false (`frozen_since` is new in 0.7, R4-H3) | §7.2 item 10 |
| successor link | `{v, kind: "successor", net, old_card, new_card, old_version, key_ref, signer: "issuer", "issuer_recovery", "policy_party" or "policy_party_recovery", [recovery_public_key], signature}`, context `mcp/card/v1/successor`, signature over the RFC 8785 JSON of the object without `signature` (R4-M9) | §7.3. Carries no expiry: it is part of a certified proof part (exception to the expiry rule below) |
| head attestation | `{v, net, kind, obj, version, entry_digest, as_of, gov_version, press, tree_size, root, signature}`, context `mcp/registry/v1/head` | `press_registry.md §7`. One definition; the design document refers to it |
| recovery commitment, none value, recovery receiving key hash | Position 0 of `nextKeyHashes` in did:webvh's own SHA-256 multihash form (not `H`); "none" is the multihash `0x12 0x20 ‖ H("mcp/card/v1/no-recovery")` in base58btc **without** a multibase prefix, the form the did:webvh library writes and reads, and that is the form on the wire (W65; `z` + that text is a display form only; exact text in §3.2 and the vectors below); `recoveryReceivingKeyHash = H("mcp/card/v1/recovery-kem", X-Wing public key)` as lowercase hex, and its "none" value is `H("mcp/card/v1/no-recovery-kem")` = `181c166b2765e012ed9fd22765ae0416f660fe9c73f4d391c673fa72444642a2` | §3.2, §3.5 |
| issuance block | The version 0 terms and both signatures (§4.2); contexts `mcp/card/v1/issuer-approve` and `mcp/card/v1/holder-approve` | §4.2 |
| governance record hash | `H("mcp/gov/v1/record", RFC 8785 JSON of the record)` | `press_registry.md §8.1` |
| list hashes and list signature contexts | `H("mcp/gov/v1/app-list", canonical list)`, `H("mcp/gov/v1/login-list", canonical list)`. **The same strings are the signature contexts** of the two lists. The record witness receipt context is `mcp/gov/v1/witness`. The prefix is always `mcp/gov/`, never `mcp/governance/` | App list and login-site list (`press_registry.md §8.1`) |
| checkpoint, witness, leaf, receipt | `H("mcp/log/v1/leaf", certificate without its `log` field)`; checkpoint signature context `mcp/log/v1/checkpoint`; holder's counter-signature context `mcp/log/v1/witness`; the log receipt in a certificate (`log[].sig`) uses context `mcp/log/v1/receipt` over `(net, press, tree_size, leaf_index, root)` | `press_registry.md §3.2`, §5.7, §10 |
| offer package hash and key | `H("mcp/offer/v1/pkg", header core, ciphertext)`. Offer AAD: `lp(net) ‖ lp(offer_obj, 32 bytes) ‖ lp(version, u64be) ‖ lp("offer")`; `offer_aad_hash = H("mcp/blob/v1/aad", offer AAD)`; encryption key `HKDF-SHA3-256(k, salt = nonce, info = "mcp/offer/v1/enc" ‖ offer_aad_hash)`; commitment `H("mcp/blob/v1/commit", k, nonce, "offer", offer_aad_hash)` (design document §2.2) | Offers |
| receipt (claim) | Context `mcp/offer/v1/receipt` (design document §2.7 step 14) | Claim receipt |
| round 0.10 additions (W62), request and order contexts | Signature contexts (FIPS 204 context strings): `mcp/offer/v1/publish` (issuer's publish request), `mcp/offer/v1/delete` (offer package deletion), `mcp/offer/v1/claim` (claim), `mcp/offer/v1/update` (rotate, revoke, confirm), `mcp/offer/v1/issuer` (offer core), `mcp/offer/v1/receipt`; `mcp/deletion/v1/order`, `mcp/deletion/v1/envelope`, `mcp/deletion/v1/receipt` (the press's receipt over `{order_digest, versions, deleted_at, press}`), `mcp/deletion/v1/agreement` (the issuer's agreement, a signature over the envelope-deletion order id); `mcp/log/v1/witness`, `mcp/log/v1/misconduct`; `mcp/backup/v1/manifest` (backup manifest, signed by the press certificate key); the six `mcp/subcard/v1/*` contexts of the design document (`pop`, `app`, `holder`, `register`, `dereg`, `attest-proof`) | Every signed request has its own context; none is shared |
| round 0.10 additions (W62), labelled hashes | `H("mcp/offer/v1/id", RFC 8785 of the offer core)` (offer id), `H("mcp/offer/v1/reg-key", offer id)` (registry key), `H("mcp/offer/v1/details", details_salt, RFC 8785 of the details without the salt)`, `H("mcp/offer/v1/fetch", k, offer obj, press id)` and `H("mcp/offer/v1/fetch-check", token)`, `H("mcp/offer/v1/claim-digest", RFC 8785 of the claim)`; `H("mcp/revocation/v1/order-hash", RFC 8785 of a freeze order)` (the private hash a press keeps of a freeze order); `H("mcp/log/v1/node", left, right)` (interior node of the log, two 32-byte parts), `H("mcp/log/v1/empty")` (root of the empty log), `H("mcp/log/v1/checkpoint-hash", RFC 8785 of the checkpoint)`; `HKDF-SHA3-256(env-seed, info = "mcp/blob/v1/env-rand", 64 bytes)` (the 64 bytes of encapsulation randomness of the deterministic envelope form: the 32-byte seed of the envelope row is expanded to what X-Wing needs); `H("mcp/issued/v1/nonce", issuer card id, seq as decimal text)` (first 24 bytes: the nonce of an issued-card index item); `H("mcp/backup/v1/key", seed)` (backup key), `H("mcp/backup/v1/seg", segment bytes)`; the `mcp/subcard/v1/{reg-key, route, doc, dereg, attest, request-digest, dereg-digest}` hashes of the design document | Labels the code introduced in Phase 5 and the 0.9 text did not list. A verifier needs exactly these strings |
| signature context (rule) | The FIPS 204 context string is the label: `mcp/card/v1/proof`, `mcp/card/v1/proof-issuer`, `mcp/card/v1/update`, `mcp/pres/v1`, and so on | A signature made for one purpose cannot be replayed for another |

**Rules for every signed object.**

- **One spelling for names.** A card id is called `card` in every signed object and endpoint path (`card_id` only inside URL paths such as `/v1/card/{card_id}`); a successor link uses `old_card` and `new_card`. A list of sealed keys is always `sealed_keys: [{press, sealed}]`, and the issuer's own envelope in an offer package header is `sealed_k`. Every signed object carries `v: 1`, `net` and `kind`. **Stated exception (R5-M4):** the proof part, the content part and the version 0 terms are not self-describing objects; their type is fixed by the blob label or the signature context, and they carry `v` and `net` but no `kind`.
- It carries `net` (the network id), a `kind`, and an expiry or a freshness bound. **A restarted network gets a new network id**, so nothing signed for the old one verifies. The one stated exception is the successor link, which has no expiry because it lives inside a certified proof part.
- **Current-key rule (H5).** Every signed request that changes state (an update, a revocation order, a freeze, a cancel, a deletion order, a successor link, an offer order, a mailbox collection) must be signed by the signer's **current key**: the key named by the head of the signer's certified DID log at the time of certification, checked inside the transaction together with "the signer's card is not revoked". For a key change, the signer is the key in the certified log just before the change (or the committed recovery key). **A retired key signs nothing new.** **The recovery key is a second kind of signer (R3-M1).** Where a rule says "the recovery key may", the request carries `signer: "recovery"` and `recovery_public_key`; the press computes the hash form of §3.2 and compares it with position 0 of the latest certified log entry. This covers key changes, revocation of a policy, root or issuing card (§7.1), a recovery hold, a successor link above the daily limit (§7.3), **a header fetch of the card's own header (R4-H1, §4.3), an `issued-ack` (R4-M5), and the correction of a revocation date by a higher card that is not revoked (R4-H2, R5-H1, §7.1)**. **A revoked card signs nothing: a revoked card cannot set or correct a date (R5-H1).** **Two exceptions to "the signer's card is not revoked" (R3-L4):** a revoked holder may still order the deletion of its own older content where the policy allows it (§6.2), and a revoked primary's last key may deregister its sub-cards (design document §1.6, D2). Both are signed by the revoked card's last key. Verifiers of objects certified earlier accept historic keys, because the entry proves the check was made then. Where the key changed in the same period, the press rechecks inside the transaction.
- Signed data is checked **as received**: the decrypted or received bytes must equal the canonical form (RFC 8785) of the parsed object; hex and UTF-8 are decoded strictly; unknown fields and duplicate keys are rejected (L3). **Every date in a signed object is written `YYYY-MM-DDTHH:MM:SSZ` (UTC, no fraction, no offset) and any other form is refused. Base64url is unpadded and is refused if the unused trailing bits are not zero (R4-L4).** Version numbers and counters inside hash inputs are `u64be`, and a list of card ids in a hash input is one part per id, sorted bytewise (R4-L3).
- Where two numbers or hashes disagree between this document and the design document or the press spec, this table is the authority.

**Test vectors** (computed with the function above; every implementation must reproduce them):

| Input | Output |
|---|---|
| `H("mcp/card/v1/id", "QmExampleScid0001")` | `ad48c1667073e4602f2e0dc0091e1ef19b5d75bf1c3c5df292e462dd96e55a41` |
| `H("mcp/registry/v1/did-log", "3-QmExampleVersionId", 32 bytes of 0x11)` | `7ca49986972ccb03fd663dd05029a13bc884338e95a51afe973116aa4701b4b6` |
| `H("mcp/blob/v1/aad", 32 bytes of 0x03)` | `65018b314556e831852839386c0a4da9f028b4376f4fe11f6116343a85e18aa1` |
| `H("mcp/blob/v1/commit", 32 bytes of 0x01, 24 bytes of 0x02, "proof", aad_hash from the row above as 32 bytes)` | `4995ef3cf00e0b510e57c3ca0e4648eb96907932ef2ea775061978a94b1e7dfc` |
| "none" recovery value in did:webvh form (R4-L2, W65): the wire form, in the DID log and the proof part | `QmaLb9etXq9hGW1iNd1uu6M3kvTqVdbb3iKLpkymNJUpye` (display form `zQmaLb9etXq9hGW1iNd1uu6M3kvTqVdbb3iKLpkymNJUpye`, never on the wire) |
| `H("mcp/card/v1/no-recovery-kem")` (R4-L2) | `181c166b2765e012ed9fd22765ae0416f660fe9c73f4d391c673fa72444642a2` |

**Vector 3 of 0.4 is withdrawn.** It was `5c97a911...0567`, computed without the AAD hash; the commitment now includes it (review-2 L1). **The spike code (`spikes/private-card-format/crypto/src/aead.ts`) must be fixed to match:** it computes `H("mcp/pcf/v1/key-commit", K)` with no nonce, label or AAD, so it differs from this table in more than one way. The first three vectors above were checked by an independent implementation in this review. The full set of vectors, including the envelope and the AEAD, is an implementation requirement (§13) and is generated after §4.7 is frozen.

**Worked example of the AAD and the commitment (R3-M14; provisional until §4.7 is frozen, computed with the function above).** Net `mcp-test-net`, card id `H("mcp/card/v1/id", "QmExampleScid0001")` (vector 1), version 3, label `proof`:

| Step | Bytes (hex) |
|---|---|
| `aad` | `0000000c6d63702d746573742d6e6574` `00000020ad48c1667073e4602f2e0dc0091e1ef19b5d75bf1c3c5df292e462dd96e55a41` `000000080000000000000003` `0000000570726f6f66` |
| `aad_hash = H("mcp/blob/v1/aad", aad)` | `e81a3e29e3be5c36400583963f7748314ac97b2253d2e3a99f1a010eaba9c70a` |
| `key_commitment = H("mcp/blob/v1/commit", 32 bytes of 0x01, 24 bytes of 0x02, "proof", aad_hash)` | `44cefc84e0db4b7d2d2dec855ac7112e4d98f9872e018f9163d7efbfd791494b` |
| "none" recovery value `H("mcp/card/v1/no-recovery")` | `b24837e586f1af2a1c2693b59a030ceb16f8a2dcfd4d17bb1884b46bc13958d9` |

**Byte layouts, one per row of the table (R3-M14).**

- **Blob header core (proof blob):** `ver` (1 byte) ‖ `lp(label)` ‖ `nonce` (24 bytes) ‖ `key_commitment` (32) ‖ `envelopes_hash` (32). **Content header:** the same without `envelopes_hash`. The `blob` hash is `H("mcp/blob/v1/proof", header core, proof ciphertext)`.
- **Canonical envelope list:** the RFC 8785 JSON array of the envelopes `{tag, sealed}`, sorted by `tag` (byte order of the decoded tag), with `sealed` in base64url without padding.
- **Recipient key hash:** `H("mcp/blob/v1/rkh", recipient receiving public key bytes)`; it enters the KEM context and the envelope wrap.
- **Envelope inner encryption:** `okm = HKDF-SHA3-256(ss, salt = nonce, info = "mcp/blob/v1/wrap" ‖ context, length 56)`; the first 32 bytes are the wrap key and the last 24 the wrap nonce; `K` (32 bytes) is encrypted with XChaCha20-Poly1305 using the wrap key and nonce and `context` as the AAD. `context` is `H("mcp/blob/v1/env", net, card id, version, recipient key hash)`.
- **Signed votes and approvals:** the signed message is the RFC 8785 JSON of the object listed in `press_registry.md §5.7` (for a `commit`: `{net, gov_version, obj, version, entry_digest, round, clock}`; for a `reader_approval`: `{net, gov_version, entry_digest}` and, in beta, `now`), and the FIPS 204 context string is `mcp/vote/v1/<message type>`. Nothing is joined by hand.
- **Version 0 terms (§2.1, §4.2):** the RFC 8785 JSON `{net, scid, policy, issuer, subcard_epoch, content_commit}` in the `direct` form, and `{net, scid, policy, issuer, subcard_epoch, content_commit, offer_id}` in the `offer` form (§4.8); the signatures use it as the message and the contexts of §4.0.

### 4.1 Registry entry

```json
{
  "kind":    "card",
  "net":     "<network id>",
  "obj":     "<card id>",
  "version": 3,
  "blob":    "<hash of the proof blob (§4.0)>",
  "did_log": "<H(label, DID log versionId, blob), §4.0>",
  "prev":    "<entry digest of version 2; 32 zero bytes at version 0>"
}
```

- `kind` names the object type (`card`, `subcard`, `offer`, and the public deletion forms `deletion` and `envelope-deletion` of §6.1 and §4.3), because the press network also holds other object kinds with their own entry shapes (design document §1.3, §2.5). `obj` is the object id; for a card it is the card id. The earlier field name `card` is retired.
- The entry holds **no key envelope and no time**. Envelopes are in the blob header (§4.3). The time is the certificate's (`press_registry.md §5.7`).
- **The press certificate covers this entry.** Entries are append-only. **Nothing in an entry shows whether the card is revoked or whether its keys changed.**

### 4.2 The encrypted card

Each version is stored as two blobs, both encrypted with the content key and both committing to it (§4.0):

- **Proof blob.** Its encrypted body is the **proof part**: the DID identifier, version, `prev`, network id, policy and issuer references, dates (`valid_until` and the revocation dates, §4.8), **whether the card is revoked and from when**, `subcard_epoch` (design document §1.8), `recovery_commitment` (§3.2; null for a member with none), `recovery_receiving_key` (§3.5, where required; its hash is also in the DID log), `rotation_kind` (`"routine"`, `"compromised"` or `"recovery"`; default `"routine"`) and `compromised_since` (date or null) (R3-M2; any value other than `routine` is refused unless the version is signed by the recovery key of a card that has one), an optional `successor` link (§7.3), an optional `replaces` link (§7.3), the update code, the **issuance block** (below), the updater's signature, the **ancestor list** (§10.1), `content_commit`, and `content_ct_hash`. It holds no free text and no personal details: a policy reference, a DID or a number, never prose. The proof blob also carries the blob header with the key envelopes (§4.3). **The exact JSON field names and types of the proof part, the content part, the issuance block and the DID document are in §4.8 (R4-M9).**
- **Content blob.** Its encrypted body is the **content part**: the card's fields, any notes, and the salt. It can be deleted later (§6).

**Three hashes, three jobs.**

| Hash | Covers | Lives in | Used by |
|---|---|---|---|
| `blob` | Proof blob: header core and proof ciphertext | The registry entry | Everyone. Certified |
| `content_ct_hash` | Content blob | The encrypted proof part | A press holding the content blob |
| `content_commit` | Plain content and salt | The encrypted proof part, **inside the signed body** | Signatures. Survives re-encryption and deletion |

**What is signed.** Each version's proof body (everything above except `content_ct_hash`, which is a storage detail) is signed by the updater and, where the policy requires, by the issuer. Each such signature covers the DID identifier, `net`, version and `prev`, so it is good for one place in the history only (crypto review H1). Because the signatures cover `content_commit` and not the encrypted content, **a content key change re-encrypts the same body**: only `content_ct_hash`, `blob` and the envelopes change. A content key change is still a new version with a new `prev`, so **the updater signs it again**.

**The issuance block (H2).** Per-version signatures are not carried forward, so a card last updated by its holder would hold only the holder's signature, and a hostile press could invent a member. So **every version carries an unchanged issuance block**: the signed version 0 terms (DID identifier, policy and issuer references, `subcard_epoch` at issuance, version 0 `content_commit`), the issuer's signature and the holder's signature over them (contexts `mcp/card/v1/issuer-approve` and `mcp/card/v1/holder-approve`), each with the `key_ref` of the signing key. **An open-offer card has the `offer` form (R4-M9):** the issuer is not present at a claim and signs only the offer core, so the block holds the holder's signature over the terms and the issuer-signed offer core, and no issuer signature over the terms (§4.8). A verifier checks the block on **every** version it opens (§2.3 step 5), so the latest version alone proves the issuer approved the card. Readers refuse any update whose block differs from version 0's. Cost: about 5 KB per version.

**Why hash the encrypted form?** Encryption uses a random nonce, so nobody can guess a card's contents and test the guess against the registry. Presses can also confirm that a blob matches without being able to read it.

**The encryption commits to its key.** With plain AES-GCM, someone who controls the keys can craft one blob that opens as two different cards under two keys. The scheme must rule this out. The commitment sits **outside** the encrypted body, in the header, and is covered by `blob` (and by `content_ct_hash` for the content blob). A commitment inside the plaintext would not work, because each key would decrypt its own commitment. Every key envelope must open to the same key as the commitment.

**Padding.** The content part and the proof part are each padded to size steps, so a press cannot see that a note was added, or that a version is a revocation, from a changed length (§13). Presses accept a content or proof ciphertext only if its length minus 16 (the AEAD tag) is a multiple of 1024.

### 4.3 The blob header and key envelopes

```
header:   ver | label ("proof" or "content") | nonce (24 bytes) | key_commitment | envelopes_hash
envelopes (proof blob only): [ { "tag": "<recipient tag>", "sealed": "<hybrid sealing of K>" } ]
```

- **Envelopes live here, not in the registry entry** (David, 2026-12-30). The entry stays hash-only. `blob` covers `envelopes_hash`, so envelopes are still certified. Readers check that the issuer's envelope opens to the new key and matches `key_commitment`.
- **Who gets an envelope.** The issuer; **the issuer's recovery receiving key** (H4, §3.5); the card's own recovery receiving key where it has one; every party the policy names in `key_recipients`; and each auditor (**at most three**, R3-L3). The fixed envelopes are three (issuer, issuer's recovery receiving key, the card's own), `key_recipients` up to six and auditors up to three, so the header limit of 12 is never exceeded; **a policy that names more is refused when it is published**. Envelopes are sealed to the recipient's **current** receiving key, taken from the recipient's certified DID log, never from the holder's say-so. A key change seals the new key to designated parties only (§5). The header limit is 12 envelopes. **Readers refuse any version whose header lacks a correct envelope for each of these recipients, including the issuer's recovery receiving key and the card's own (R3-H4).** **A revoked card is never a required recipient, whichever list names it (R5-M1).** Once the issuer's card is revoked, the envelopes for the issuer and for the issuer's recovery receiving key are no longer required, and the same holds for a revoked card in `key_recipients` or in the auditor list. **Revoking an issuer needs no new content key.** **Shutting her out is an optional step** (owner, Phase 3.11 answer 3), taken only when a community needs it: a party the policy allows to update the card publishes a version with a **new content key** (an exclusion change, §6.5), sealed to the holder and the remaining recipients, and the wallets then show the card again to the people who still need it. Without that step she already holds the content key, an update keeps the same key (§5), and she can still open and fetch later versions. The other required envelopes stay. The policy's list is read from the **current** policy, so a party added later is required in every later version (below).
- **`key_recipients` (M2, R4-L5).** A policy lists up to **six** concrete recipients, each as `{card, scid}` (the card id and the DID identifier, because a sender needs the DID log, which is served by DID (or with a fetch proof, W67), to find the receiving key; the readers check that the card id equals `H("mcp/card/v1/id", scid)`). They get an envelope in every version of cards issued under the policy, and, **if the policy also lists them in `parties.revokers`, they may also freeze** (§7.2); the rule "all cards under this policy may revoke" alone gives no freeze (R5-H2). A policy that names a rule such as "holds a moderator card" does not name anyone to seal to, so a rule alone gives no envelope. The same list is who can open a revoked card to clean it (§6.1).
- **Several people who can revoke, and no protocol limit beyond that (R4-M2, R5-H2; owner Phase 3.9 answer 2 and Phase 3.11 answer 2).** A policy used to issue is refused when it is published (`POLICY_REVOKERS_MISSING`) unless `parties.revokers` (§4.8) is the rule `"all_under_policy"` or lists **at least two cards that are not revoked**, each also listed in `key_recipients` so that each holds an envelope. The check is computed from the policy text alone (R4-L7), counts only cards that are not revoked (R5-M1), and wallets flag an older policy that does not satisfy it. **Beyond that the protocol sets no limit.** The issuers (`parties.issuers`), revokers (`parties.revokers`), updaters of the policy (`parties.updaters`) and link signers (`parties.link_signers`) are whatever the policy author writes. The rule `"all_under_policy"` may cover any card under the policy, with no per-signer cap and no exclusion of policy cards, roots or cards that have issued others. In future these powers may be written as **notary actions**, for example "at least x holders of a card type must revoke"; that is a future extension, not part of this format.
- **Warning for policy authors (R5-H2).** If a policy lets every card under it revoke, then any member, or anyone who stole a member's key, can permanently revoke every card that member has been shown. A revocation cannot be undone, and the first revocation of a card is always accepted beyond every cap. If staff, policy or root cards sit under the same policy and the policy lets the rule cover them, they are exposed too. The protocol does not prevent this; the policy author decides, and the wallet shows this warning when such a policy is published. Prefer a named list of revokers unless every member can be trusted. **Permission to revoke gives no other power:** issuing under the policy, signing a successor link, being the issuer of the new card, freezing and removing an envelope are separate powers listed in the policy (`parties.issuers`, `parties.link_signers`, and a listing in both `key_recipients` and `parties.revokers` for a freeze). A member covered only by the rule has none of them (§7.3).
- **Policies are updatable to add people (R4-M2).** A policy card is an ordinary card that follows the policy above it (§6.2). A new version of it may add issuers, revokers and `key_recipients` (up to six), so a community can never be locked out. **A policy may name a range of cards that can update it (`parties.updaters`), so it is not limited to one admin by default (R5-H1, owner answer 1).** **Cards already issued:** the readers recompute the required envelopes from the **current** policy at every update, so every later version of an existing card must carry an envelope for the newly named party. An issuer can bring all existing cards up to date with one no-change update each (a wallet action); until a card has had its next version the new party cannot open it (accepted, risk 29).
- **Sealing.** ML-KEM-768 with X25519 in a hybrid (X-Wing when its construction is final, with the context bound as now). **Certified envelopes in a header are deterministic**, so a reader can recompute and check them; this is safe only for a random 256-bit `K`. **Every other use is randomised** (showing a card, §2.2).
- **Deleting envelopes (L3).** Deleting a version's content never touches the envelopes. The envelopes of old versions may be deleted once the key has changed, because `envelopes_hash` still checks, by an **envelope deletion order** `{v, kind: "envelope-deletion", net, card, versions, order_id, requester, expires_at, issuer_agreement, signature}` (context `mcp/deletion/v1/envelope`). A holder's order needs the issuer's agreement (a signature by the issuer's current key over the order id), so a holder cannot remove the issuer's copy before the issuer has collected it. An issuer's order needs none. Envelopes of the latest version are never deleted.
- **Rotation.** Receiving keys are rotated, and old ones destroyed after collection (§13). A leaked old receiving key plus a stored old blob should open as little as possible.
- **Header-only fetch (M13).** `GET /v1/card/{card id}/header` returns only the header, and **only to an allowed recipient**. With each version the updater gives the press a **private allowed-recipient list**: entries `H("mcp/blob/v1/allow", allow_nonce, recipient card id)` with the nonce, covered by the update header (§4.4) and stored encrypted at rest with the other private records. The requester proves its card id with a challenge signed by that card's **current** key, and the press recomputes the value and compares. A scanner who only knows card ids cannot collect envelopes. The endpoint is limited by card and by network address (`press_registry.md §10.2`). An issuer who lost the notice recovers through this path.
- **The list must contain the required recipients (R3-H1).** The updater chooses the list, so the readers **recompute it**: for the issuer, the issuer's recovery receiving key holder, every `key_recipients` entry and every auditor, they compute `H("mcp/blob/v1/allow", allow_nonce, recipient card id)` and require that value in the list. An update whose list omits any of them is refused (`ALLOW_LIST_INCOMPLETE`). The header signature alone proves only that the updater chose the list.
- **A frozen card always serves its signer.** Whatever the list says, the press serves the frozen head's header to the signer of a valid freeze (§7.2 item 4), after checking the signer's challenge as above.
- **The recovery key can fetch its own card's header (R4-H1).** Whatever the list says, the press serves **a card's own header** to a header challenge (§4.0) with `signer: "recovery"` and `recovery_public_key`, signed by the card's committed recovery key. The press computes the hash form of §3.2, compares it with position 0 of the **latest certified** log entry, and checks the signature and the challenge's `press`, `time` (60-second window) and `nonce`. Using the key this way does not use up the commitment. The envelope sealed to the card's own recovery receiving key opens with the recovery receiving secret, which gives back the content key, and the normal fetch proof (§6.3) then works. This is the first step of recovery (§3.5). It has **its own allowance of 10 per hour per card (R5-L4)**, outside the 60 per hour of the other header fetches, so a hostile allowed recipient cannot use it up; it is also limited by network address, and a wrong key gets the generic `REFUSED` (§7.2 item 12). It serves nothing but the card's own header.

### 4.4 The update header

The person making an update signs a small header, over the canonical form of:

```json
{ "v": 1, "net": "<network id>", "kind": "update", "entry_digest": "<hex32>",
  "updater": "<card id>", "key_ref": "<versionId>", "signer": "current",
  "update_kind": "<code from update_codes.md>", "expires_at": "<date>",
  "fetch_pub_hash": "<hex32>", "allow_list_hash": "<hex32>" }
```

`signer` is `"current"` (default) or `"recovery"`; with `"recovery"` the header also carries `recovery_public_key` (§4.0, R3-M1). The signature is ML-DSA-44 over the RFC 8785 form, context `mcp/card/v1/update`.

- `entry_digest` already covers the card id, version, `prev`, `blob` and `did_log`, so the header cannot be applied to another card, version or network. `fetch_pub_hash` and `allow_list_hash` cover the fetch public key (§6.3, L2) and the private allowed-recipient list (§4.3), so neither can be swapped. `expires_at` stops a press from holding a lost update and publishing it later when the head has not moved.
- `updater` and `key_ref` tell a press which DID log and which key to check. **The key must be the updater's current key (§4.0, H5), and the updater's own card must not be revoked** (the rule of `card_protocol_spec.md`, update step 3). When the issuer is the updater this is the issuer's DID, not the card's. **For an update that itself changes DID keys, the key that was current just before the change (or the recovery key) signs** (§3.2); the header names that key.
- The header has no separate time. The time is the certificate's.
- Every press can check the header. Whether the updater is **allowed** to make the update depends on the policy, so only the reader presses check that.

**Request fields that carry a content key (W63, Phase 5 Q-sealed-key, Q-prev-key).** A press never keeps a content key, so a request that needs one carries it sealed to the press. There is one form, the same everywhere:

```json
{ "tag": "<base64url, 32 bytes>", "sealed": "<base64url, 1168 bytes>", "seq": 4 }
```

- `sealed` is an X-Wing envelope **in the random form** of §4.0 to the press's **sealing key** (`press_registry.md §8.1`): the KEM ciphertext (1120 bytes) followed by the XChaCha20-Poly1305 encryption of `K` (48 bytes), with the context `H("mcp/blob/v1/env", net, card id, version, rkh)` and the nonce of **the proof blob header of the version it opens**, exactly as for the envelopes in a blob header; `rkh` is the hash of the sealing public key. `tag` is the recipient tag of §4.0 for that envelope. Both are unpadded base64url. For an offer package the card id is the offer object id and the version is the offer's version, with the offer package nonce.
- `seq` is an optional hint: the sequence number of the sealing-key set the key was sealed to (W56). A request that opens under no live key and names an older `seq` than the newest published one is answered `SEALING_KEY_STALE` with the press's time, so the client refetches the set.
- **`sealed_key`** (an update, a deletion order, a recovery or an offer request) is the content key of the version the request names: for an update, of the new version; for a deletion order, of the card's head, so the press can read the policy. **`prev_sealed_key`** (an update) is the content key of the **current head**, sent only when it differs from the new version's key; without it a key-changing update is refused (`PREV_KEY_REQUIRED`). A deletion order by a holder also carries **`version_keys`**, an object from each named version number to that version's sealed key.
- **`sealed_keys`** and **`ancestor_keys`** of a revocation order (§7.2) are lists `[{press, sealed}]` of the same envelopes, one per reader press: `sealed_keys` opens version V, `ancestor_keys` the ancestor entries needed to read the policy. A press in alpha reads the policy from the opened proof part's own ancestor list (§10.1) and does not need `ancestor_keys`; the field stays for the beta, where readers differ.

### 4.5 The certificate

The registry entry is certified by the presses (`press_registry.md §5.7` gives the schema). In this document a certificate is "the signed proof that enough presses committed to this entry digest, with the time the network gave it". It replaces the press signature that cards carry today.

### 4.6 Blob and DID log limits

Blob size, version count, DID log length and update rates are capped (`press_registry.md §10.2`). A cap never blocks an emergency key change or a revocation (R3-H3, R3-H5):

- **DID log:** 8 of the 64 entries are reserved for entries signed by the recovery key; the other recovery limits are listed once in §3.2 (R4-M6).
- **Versions:** of the 1,000 versions per card, **the last 50 are reserved** for the issuer, the people the policy lets revoke, and the recovery key. An ordinary updater (the holder, or anyone else) can use at most 950. **Blob size:** the last 16 KiB of the proof blob limit and the last 32 KiB of the content blob limit are reserved the same way, so a revoked version always fits.
- **The first revocation of a card is always accepted, beyond every cap** (version cap, size cap, daily limit), whoever signs it (R4-M6). **After it, permitted parties may add 50 more versions and 5 a day**, beyond the caps; these are the updates of a revoked card (§7.1) and are counted separately from the reserve above, so one named party cannot add versions without end. **A date correction (§7.1) and the first successor link (§7.3) have their own allowance outside these 50 versions and 5 a day (R5-M5)**, so a hostile named party who has used up the allowance cannot stop the card above from correcting the date or the first link from being added. The daily limit of ordinary updates counts ordinary updaters only. "Clean" is not a test the press can apply, so it is not used: the rule is the count.
- **New cards per issuer (R4-M14).** At most **200 new cards a day** per issuing card (a policy may raise it, `parties.new_cards_per_day` in §4.8), an alarm to the issuer's `security` queue at 80% of the day's limit, and a storage budget of **1 GiB per community** (the overall budget is the operator's; `press_registry.md §10.2`), so a stolen issuer key cannot fill a community's storage.
- **Warning at 80%.** When a card passes 800 versions or 80% of a size limit, the press posts a `card_near_limit` notice to the issuer's `issuance` queue (design document §1.11).

### 4.7 Wire format changes in 0.5, 0.6, 0.7, 0.8, 0.9 and 0.10

Every change to bytes or schemas made in 0.5 (W1 to W19), 0.6 (W20 to W34), 0.7 (W35 to W48) 0.8 (W49 to W58), 0.9 (W59), 0.10 (W60 to W66), 0.11 (W67 to W78), 0.12 (W79 to W84), 0.13 (W85 to W88), 0.14 (W89 to W94), 0.15 (W95 to W100), 0.16 (W101 to W106), 0.17 (W107 to W109), 0.18 (W110 to W116), 0.19 (W117), 0.20 (W118 to W120) and 0.21 (W122 and W123), in one list. **This is the one place where byte and schema changes are settled.** **They must be settled before any test vector is generated** (review-2 §8). Implementations built from 0.4 text must be revised.

| # | Change | Where | Finding |
|---|---|---|---|
| W1 | `key_commitment = H("mcp/blob/v1/commit", K, nonce, label, aad_hash)`. Vector 3 replaced, new `aad_hash` vector added; the spike code must be fixed | §4.0 | L1 |
| W2 | Position 0 of every DID log entry's next-key hashes is the recovery hash; proof part gains `recovery_commitment` (hash or null) | §3.2, §4.2 | H1 |
| W3 | Proof part gains the **issuance block** (version 0 terms, issuer and holder signatures, offer core), identical in every version; new contexts `mcp/card/v1/issuer-approve`, `mcp/card/v1/holder-approve` | §4.2 | H2 |
| W4 | Proof part gains `recovery_receiving_key`; every version carries an envelope to the issuer's recovery receiving key; **header limit raised from 8 to 12 envelopes** | §3.5, §4.3 | H4 |
| W5 | Successor link gains `kind: "successor"`, `signer`, and no expiry; `successor` (old card) and `replaces` (new card) must both be present; `successor_link` notice | §3.5, §7.3 | H3 |
| W6 | `limits` in the governance record gains successor links per day, open freezes per issuer, header fetch limits and the table of `press_registry.md §10.2` | `press_registry.md §8.1`, §10.2 | H3, H8, M11 |
| W7 | Governance record: `witness` receipts, `retired_presses[{press_id, key, final_checkpoint}]`, `unwitnessed_delay_days` (the receipts travel beside the record, not inside it: W30), `net` replaces `network_id`; app and login lists carry `min_version` and `min_hash` in place of `latest_*`; per-press `attest_key` | `press_registry.md §8.1` | H7, M5, M6, M12, M15 |
| W8 | Checkpoint, witness counter-signature and log leaf defined; certificate leaf is the certificate without `log`; head attestation gains `tree_size` and `root` and its `as_of` is the Durable Object read time | `press_registry.md §3.2`, §5.7, §7 | M6, M15 |
| W9 | Revocation order, freeze cancel, `revocation_pending` flag, expiry of at most 10 minutes; the order carries the key reference and the order id | §7.2 | H8 |
| W10 | Policy gains `key_recipients` (up to six card ids) | §4.3 | M2 |
| W11 | Update header gains `fetch_pub_hash` and `allow_list_hash`; private allowed-recipient list; `ClaimRequest` gains the fetch public key | §4.4, design document §2.12 | M13, L2 |
| W12 | Fetch proof gains `v`, `kind` and `net`, with context `mcp/fetch/v1/proof` | §6.3 | L2 |
| W13 | Deletion registry entry is `{kind, net, obj, order_hash, prev}` only; new envelope deletion order | §4.3, §6.1 | M14, L3 |
| W14 | Results: new `invalid` (with reason code), `chain_unconfirmed`, `revocation_pending`, `governance_unwitnessed`; lower-case names; priority order | §7.1 | M4 |
| W15 | Mailbox recipient list signed by the primary; `OfferUpdateOrder` gains `action: "confirm"`; `OFFER_FROZEN` carries a reason; freshness stamp defined | design document §1.11, §1.12, §2.6, §2.12 | M7, M10, L5, L6 |
| W16 | Presentation: `verifier` source rule; `multi:` form for one-way messages | §2.2 | M9 |
| W17 | Hash table completed: envelope, fetch proof and seed, lists, checkpoint, receipts, offer package, orders (§4.0) | §4.0 | M12 |
| W18 | Beta `reader_approval` signs `(entry digest, now)` | `press_registry.md §5.2` | L4 |
| W19 | Revocation-time fields frozen after revocation; `revoked_at_original` kept next to a corrected date | §7.1 | M3 |
| W20 | Update header is JSON `{v, net, kind, entry_digest, updater, key_ref, signer, update_kind, expires_at, fetch_pub_hash, allow_list_hash}` with optional `recovery_public_key`; `signer: "recovery"` allowed; allowed-recipient list recomputed by readers (`ALLOW_LIST_INCOMPLETE`) | §4.4, §4.3 | R3-H1, R3-M1, scan 3.5 |
| W21 | Checkpoints on a fixed cadence (every 60 seconds when the log grew, and hourly), never triggered by the kind of action; no per-action checkpoint | `press_registry.md §3.2`, §10 | R3-H2 |
| W22 | DID log: only `updateKeys` and `nextKeyHashes` may change; `deactivated`, `witness`, `method`, `portable` refused; `versionTime` and epoch rules; reserved entries and a separate recovery allowance; `recovery-hold` object (context `mcp/recovery/v1/hold`) | §3.2, §4.6 | R3-H3 |
| W23 | DID document carries `recoveryReceivingKeyHash`, carried forward like position 0; readers require envelopes for the issuer's recovery receiving key and the card's own; issued-card index `{v, kind: "issued-card", net, seq, sealed}` and `issued-ack` (context `mcp/issued/v1/ack`) | §3.2, §3.5, §4.3 | R3-H4 |
| W24 | Version cap reserve (last 50 versions, 16 KiB and 32 KiB of blob size), `card_near_limit` notice | §4.6, `press_registry.md §10.2` | R3-H5 |
| W25 | Governance record gains `standby_presses` and an emergency `swap` record; `retired_presses.final_checkpoint` is the holder's last counter-signed checkpoint | `press_registry.md §8.1`, §8.2 | R3-H6 |
| W26 | `signer: "recovery"` and `recovery_public_key` in the header and the link; hash form of the commitment; no new commitment for non-log requests | §3.2, §4.0, §4.4, §7.3 | R3-M1 |
| W27 | Proof part gains `rotation_kind` and `compromised_since` | §4.2, §3.5 | R3-M2 |
| W28 | Fixed "none" value at position 0 for members without a recovery key | §3.2 | R3-M4 |
| W29 | `revocation_pending` answer gains `pending` (true or false) and is returned with every head lookup that carries a fetch proof; `{v, kind, net, card, pending, frozen_since, freeze_until, press, as_of}` (`frozen_since` added by W37) | §7.2 item 10, `press_registry.md §7` | R3-M11, scan 3.4, scan 2 item 3.1 |
| W30 | Governance record gains `min_format`, `did_methods`, per-list contexts renamed to `mcp/gov/v1/app-list` and `mcp/gov/v1/login-list`; witness receipts travel beside the record, not inside it; a date-only renewal is a distinct record type | `press_registry.md §8.1`, §8.2 | R3-M7, R3-L1, scan 3.3 |
| W31 | AAD layout, header core layout, canonical envelope list, recipient key hash, envelope wrap (XChaCha20-Poly1305), vote and approval JSON, version 0 terms gain `net`; offer AAD and key (`mcp/offer/v1/enc` ‖ offer AAD hash); log receipt context `mcp/log/v1/receipt`; head attestation gains `v` | §4.0, design document §2.2 | R3-M14, scan 3.1, 3.2, 3.9 |
| W32 | Gap record schema `{v, kind: "gap-record", net, press, from_position, to_position, from_checkpoint, to_checkpoint, cards, signatures}` | `press_registry.md §10.1` | R3-M13 |
| W33 | `v: 1` and `kind` added to `freeze-cancel`, offer orders, `ClaimRequest` and the app list; sealed-key list is `sealed_keys: [{press, sealed}]`; card id is `card` | §4.0, design document §1.5, §2.12, §1.13 | scan 3.6 to 3.8, 3.13 |
| W34 | Notices are encrypted once and the notice key wrapped per device; overflow stubs; `(epoch, seq)` compared together; error `CLOCK_SKEW` returns the press time; generic refusal before permission is checked | design document §1.11, §1.12; `press_registry.md §10` | R3-M12, R3-M15, R3-L2, R3-L9 |
| W35 | Header challenge `{v, kind: "header-challenge", net, card, press, nonce, time, signer, recovery_public_key}`, context `mcp/header/v1/challenge`; the committed recovery key may fetch its own card's header whatever the allowed list says | §4.0, §4.3, §3.5 | R4-H1 |
| W36 | Revocation date rules: a revocation carries only an effective date; it may not be earlier than the certificate time (minus the clock tolerance) when signed by the card itself or by a party other than the date-setting party (second exception: a member that has issued nothing, 24 hours, R5-L1); only the date-setting party may backdate, and it or a higher card that is not revoked may correct the date with its recovery key (`signer: "recovery"` on the update header); refusal `BACKDATE_NOT_ALLOWED` (amended by W51); `compromised_since` stays on rotations only | §7.1, §4.2 | R4-H2, R4-H3 |
| W37 | `revocation_pending` answer gains `frozen_since`; result `invalid` gains reason `ISSUED_AFTER_ISSUER_REVOKED`; the chain rule compares each ancestor's governing date and freeze with the version 0 certificate time of the card below it | §4.0, §7.1, §10.2 | R4-H3 |
| W38 | The press publishes its own sealing keys, `{v: 1, kind: "press-sealing-keys", net, press, keys: [{alg, key, valid_from, valid_until}], issued_at, signature}`, context `mcp/press/v1/sealing`, signed by the press certificate key; `enc` is removed from `presses` and `standby_presses` in the governance record | `press_registry.md §8.1` | R4-H4 |
| W39 | Policy gains the rule `"all_under_policy"` (moved to `parties.revokers` by W52); `key_recipients` entries are `{card, scid}`; a policy without two listed revokers is refused (`POLICY_REVOKERS_MISSING`) | §4.3 | R4-M2, R4-L5, R4-L7 |
| W40 | Successor link `signer` gains `"policy_party"` (extended by W53); link fields and signature rule defined | §3.5, §7.3, §4.0 | R4-M2, R4-M9 |
| W41 | Governance record `swap` object defined: `{remove, add, reason, route: "holder" or "committee-3", final_checkpoint, recertified: [entry digest]}`; re-certified certificates carry `recertified: true` and keep the original time | `press_registry.md §8.1`, §8.2, §5.7 | R4-M3, R4-M4, R4-M9 |
| W42 | Login-site list witness receipt `{v: 1, kind: "list-witness", net, list, list_version, list_hash, seen_at, signature}`, context `mcp/gov/v1/list-witness`; the 24 hours count from `seen_at` | `press_registry.md §8.1` | R4-M10 |
| W43 | `issued-ack` carries `signer: "recovery"` and `recovery_public_key`; the two "none" values are replaced together once; `recoveryReceivingKeyHash` has its own "none" value; readers check both recovery values for issuing, policy and root cards | §3.2, §3.5, §4.0 | R4-M5 |
| W44 | New endpoints: combined `GET /v1/card/{card id}/status` (one request for a card and its chain) and `GET /v1/obj/{card id}/entries?from=n` for cards; the status answer is valid for a time window and needs no nonce | §2.3, §2.3 step 5, `press_registry.md §7` | R4-M7, R4-M13 |
| W45 | Schemas written: DID document, proof part, content part, issuance block in two forms (`direct`, `offer`), `key_possession` | §4.8 | R4-M9 |
| W46 | Formulas for `allow_list_hash` and `statement_hash`; fields of the successor link signature; `key_possession` object and context `mcp/card/v1/possession` | §4.0 | R4-M9 |
| W47 | Exact text of the "none" value, `u64be` for versions in hash inputs, one part per sorted card id, one date format, no leftover base64url bits | §3.2, §4.0 | R4-L2, L3, L4 |
| W48 | Limits table gains new cards per issuer per day, storage per community, status lookups, post-revocation versions; the recovery limits are listed once | §4.6, §3.2, `press_registry.md §10.2` | R4-M6, R4-M7, R4-M14 |
| W49 | Header challenge gains `requester` (amends W35); the recovery fetch of the card's own header has its own allowance of 10 per hour per card | §4.0, §4.3 | R5-M4, R5-L4 |
| W50 | Names: fetch proof fields are `press`, `card` and gain `purpose` (`"blob"` or `"status"`, nonce only for `"blob"`); the revocation order's `signer` is `signer_card`; its `ancestors` is `ancestor_keys: [{press, sealed}]`, a field also carried by any update to a revoked card; the proof part's `updater` is `updater_ref`; `issuer_signature` of the proof part has its own context `mcp/card/v1/proof-issuer` over the same body | §4.0, §4.8, §7.1, §7.2 | R5-M4, scan 2 items 3.2, 3.3 |
| W51 | Revocation date rules: date-setting party (the card above, or the next card up that is not revoked); a higher card may correct with its recovery key; a revocation signed after its signer's own governing date reads as its certificate time; a future date is refused (`REVOCATION_DATE_IN_FUTURE`); the 24 hours of a member is a second exception; a date correction and the first successor link have their own allowance outside the 50 versions and 5 a day | §7.1, §4.6, §7.3 | R5-H1, R5-M5, R5-L1, R5-L2 |
| W52 | Policy gains the object `parties` `{issuers, revokers, updaters, link_signers, new_cards_per_day}`; `revokers` is `"all_under_policy"` or a list; no protocol limit beyond `POLICY_REVOKERS_MISSING` counting only cards that are not revoked; the text value of `revocation_permissions` is withdrawn (the old predicate object stays for code ranges) | §4.3, §4.8 | R5-H2, R5-M1, R5-M4 |
| W53 | Successor link `signer` gains `"policy_party_recovery"` (with `recovery_public_key`) above the daily limit; `policy_party` means a card listed in `parties.link_signers` and not revoked; permission to revoke gives neither this nor the issuer role | §7.3, §4.0 | R5-H2, R5-L7 |
| W54 | Governance record gains `retired_roots: [{scid, effective_date}]`; a `committee-3` swap may change nothing except the swap and the dates and is accepted after expiry; the re-certification list is a separate signed object `{v, kind: "recertified-list", net, swap_version, entries, batch, signatures}` | `press_registry.md §8.1`, §8.2 | R5-M2, R5-M3, R5-M8 |
| W55 | Certificate gains `recertified` and `original_leaf` (hash of the removed press's original leaf); the time rule has a stated exception for re-certified certificates | `press_registry.md §5.7` | R5-M2, R5-M4 |
| W56 | `press-sealing-keys` gains `seq`; wallets refuse a lower `seq`; the press answers `SEALING_KEY_STALE` with the current set; the certificate key named in an expired record is still accepted for checking the list | `press_registry.md §8.1` | R5-L3 |
| W57 | Login-site list entries gain `status_per_hour` (the site's own status allowance) | `press_registry.md §8.1`, §10.2 | R5-M4 |
| W58 | Result `chain_unconfirmed` gains reason `RECERTIFICATION_PENDING`; `min_format` example is the current format and an earlier format is never valid in a network that names a later one | §7.1, `press_registry.md §8.1` | R5-M2, R5-L5 |
| W59 | The proof part gains the member `padding` (base64url of zero bytes, any length, always present, may be empty); it is not part of the signed body (like `content_ct_hash` and the signatures, it is removed before signing); the canonical proof part is padded to a multiple of 1024 bytes, minimum 1024; presses refuse a proof ciphertext whose length minus 16 is not a multiple of 1024 (`PROOF_NOT_PADDED`) | §4.2, §4.8, §13 item 7 | Phase 5.1 Q-proof-length |
| W60 | One policy content schema: the **policy document** `{v: 1, key_recipients, parties, [auditors], [deletion_permissions], [subcard_capabilities], [subcard_max_validity_days], [max_active_subcards], [accept_t1], [dns_admin], [allow_open_offers], [open_offer_limits], [field_definitions], [revocation_permissions], [requester_predicate]}`, kept in the policy card's content part as `fields["mcp.policy"]`; unknown members refused; `parsePolicyParties` input is its first two members. Ancestor-key reader rule for obtaining a policy | §4.8, §10.1 | Phase 5 A1 |
| W61 | The offer core (v 2) schema is part of §4.8: `{v, net, offer_type, issuer: {scid, key_ref}, policy: {scid, version}, max_acceptances, expires_at, [claim_rate_per_minute], details_hash, offer_nonce, issuer_signature}`; no free text, no claim code; offer id, registry key and details hash defined | §4.8, §4.0 | Phase 5 A4 |
| W62 | Signature contexts and hash labels added to the §4.0 tables: `mcp/offer/v1/{publish, delete, claim, claim-digest, update, details, id, reg-key, fetch, fetch-check}`, `mcp/deletion/v1/{receipt, agreement}`, `mcp/revocation/v1/order-hash`, `mcp/log/v1/{node, empty, checkpoint-hash, misconduct}`, `mcp/blob/v1/env-rand`, `mcp/issued/v1/nonce`, `mcp/backup/v1/{key, manifest, seg}`, `mcp/subcard/v1/*` | §4.0 | Phase 5 A5 |
| W63 | Envelope form of `sealed_key`, `sealed_keys`, `ancestor_keys` and `prev_sealed_key` (`{tag, sealed, [seq]}`, X-Wing random form to the press sealing key) | §4.4, §7.2 | Phase 5 A3 |
| W64 | Public deletion entry is `{kind, net, obj, order_hash, prev}` with `prev` 32 zero bytes and certificate version 0; deletion order `expires_at` at most 365 days ahead; `reason` is `[a-z0-9_]{1,64}`; request fields `sealed_key` and `version_keys` | §6.1 | Phase 5 A6 |
| W65 | The "none" recovery commitment is `QmaLb9etXq9hGW1iNd1uu6M3kvTqVdbb3iKLpkymNJUpye` on the wire, in the DID log and in the proof part; `z` + that text is a display form only | §3.2, §4.0 | Phase 5 A2 |
| W66 | Alpha accepts T1 attestation only, when the policy sets `accept_t1`; T2 is refused (no proof format is defined); a policy with `dns_admin: true` refuses primaries (`DNS_ADMIN_PRIMARY_REFUSED`) | §4.8 | Phase 5 A7 |
| W67 | The DID log is read with `POST /v1/card/{card}/did` `{card, scid?, proof?}`: the DID must hash to the card id, or a valid fetch proof for the card is shown | §6.3, §8 | M1 |
| W68 | New result `expired` (a card past `valid_until`), thirteen results in all | §7.1 | M2 |
| W69 | New refusals `UPDATER_REVOKED`, `ISSUER_REVOKED`; a revocation date or correction before version 0 is `BACKDATE_NOT_ALLOWED`; a correction needs the recovery key of the date-setting party or a higher card that is not revoked | §7.1, §7.2 | C3, M3, L2 |
| W70 | A verifier keeps only the served DID entries up to the certified one; a recovery key counts only if it matches the commitment in the certified log | §3.5, §7.1 | C1, C2 |
| W71 | Policy field patterns must be linear-time (`POLICY_PATTERN_UNSAFE`, `FIELD_REGEX_UNSAFE`); field values are capped at 4096 characters | §4.8 | C6 |
| W72 | The notices route is removed | §4.7 | C4 |
| W73 | Address counters and nonces are not journaled; an address is kept as a daily keyed hash | `press_registry.md §10` | C5 |
| W74 | Journal-head note `{v, kind: "journal-head", net, press, head, at}` (context `mcp/backup/v1/journal-head`); restore refusals `CHECKPOINT_REQUIRED`, `JOURNAL_BEHIND_HOLDER`, `ROOT_DIFFERS_FROM_CHECKPOINT` | `press_registry.md §10.1` | C9, M11 |
| W75 | `PRESS_NOT_CONFIGURED` in production without governance, timer, backup or an outside clock; repeated-byte seeds refused | `press_registry.md §10` | C7, C8 |
| W76 | Sealing key 1 is random; `publicKeys` has no `sealing` member | `press_registry.md §8.1` | M9 |
| W77 | A governance record counts from its active time; a later valid witness is added to a held record | `press_registry.md §8.2` | M4 |
| W78 | Claim rows deleted after the retry window; the gateway allowance (`gateway_multiplier`); `KEY_SHARED`; a verifier needs an id and the purpose asked for is compared | §13 item 14, `press_registry.md §10.2` | M5, M6, M8, L3, L4, L5 |
| W79 | Field and sub-card patterns run on a linear-time matcher with a step budget; a pattern outside the supported subset is refused | §4.8 | C6 (second review) |
| W80 | Restore needs the holder's journal head (`HOLDER_HEAD_REQUIRED`); the head is handed over with every shipment; holder acknowledgement context `mcp/backup/v1/journal-head-ack` | `press_registry.md §10.1` | C9 (second review) |
| W81 | `REQUESTER_REVOKED` for deletion, envelope-deletion and offer orders from a revoked card; a revoked issuer's agreement counts for nothing | §6.1, §6.2 | C3 (second review) |
| W82 | `VALID_UNTIL_EXTENDED` (holder), `ISSUER_EXPIRED` (new card under an expired issuer) | §4.8, §7.1 | Q2, Q3 |
| W83 | The DID of a named revoker or updater comes from the policy party lists | §7.1 | N1 |
| W84 | `holder_link` control; the outside clock must have answered; routing table keeps `scid` | `press_registry.md §10` | C8, N2 |
| W85 | **[OWNER] provisional:** `parties.revokers: "all_under_policy"` refused in the alpha: `POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA` at publication and in evaluation (press), `POLICY_VIOLATION` (verifier); schema unchanged | §4.3, §4.8 | N1 (third review) |
| W86 | Pattern limits (nesting 12, 200 atoms, 2048 states, 20,000 build steps), `[]` refused, card matching budget, `FIELD_BUDGET_EXCEEDED` | §4.8 | R1, C6, R4 |
| W87 | (`CLOCK_UNVERIFIED` and the alarm are replaced by W95 and W96) 5 second limit on outside calls, `CLOCK_UNVERIFIED`, alarm `clock_unverified_clamped`, a source's answer kept 5 minutes | `press_registry.md §10`, §10.1 | R2 |
| W88 | (`startup_check` is replaced by W95; the closed store by W97) Refused restore leaves the store closed, head 0 is no acknowledgement, `startup_check` control | `press_registry.md §10.1` | C9, C8 |
| W89 | **Replaced by W96.** **[OWNER] provisional:** with a silent outside clock, a revocation date is checked against the press clock (tolerance as usual); certificate time stays clamped | `press_registry.md §10` | S1 |
| W90 | The 5 second outside-call limit covers the response body; clock refresh has an overall limit | `press_registry.md §10` | S2 |
| W91 | One matching budget for all sub-card limitation patterns of a statement, `LIMITATION_BUDGET_EXCEEDED` | §4.8, §1.9 of the sub-card design | S3 |
| W92 | **Replaced by W95.** **[OWNER] provisional:** a press that passed the startup check once holds only ordinary writes after a restart with the backup down | `press_registry.md §10.1` | S4 |
| W93 | **Replaced by W97.** A restore closes the store in the loading transaction and opens it last | `press_registry.md §10.1` | S5 |
| W94 | `VALID_UNTIL_EXTENDED` does not apply to a revoked version | §7.1 | R3 |
| W95 | One stored press state `CLOSED`/`DEGRADED`/`OPEN`; an empty store is `CLOSED`; a fixed class for every operation (ordinary, protective, read); health test = outside sources agree and a shipment with the holder's acknowledgement within 5 minutes; ordinary writes pause while `DEGRADED`; `PRESS_CLOSED`, `PRESS_DEGRADED`; missing settings stop the program. **Replaces W87 (clock part), W88 (`startup_check`), W92, and W75's `PRESS_NOT_CONFIGURED`** | `press_registry.md §10.0` | S4, owner Q2 |
| W96 | One time rule: dates are checked against the press clock; not `OPEN` means a revocation is dated now within 30 seconds, nobody backdates, a date correction waits, a date refusal returns the press time, certificate time stays at the last certified time. **Replaces W89 and the `CLOCK_SKEW` branch of an ordinary write** | `press_registry.md §10` | S1, owner Q1 |
| W97 | An empty store is `CLOSED` and never writes off-site; only the operator's signed `init` (once) and `restore` leave `CLOSED`; a restore reads the holder's signed head and the checkpoint from files, refuses a non-empty store except its own unfinished attempt, writes the state last. **Replaces W93 and the typed holder head** | `press_registry.md §10.1` | B2, S5, owner Q3 |
| W98 | The backup is append-only: new names for segments and numbered manifests, never replaced; one shipment at a time; no manifest with a gap or going back | `press_registry.md §10.1` | B1 |
| W99 | Outside time: `Date` header of three unrelated HTTPS providers, median, 5 minutes; no NTP or Roughtime in the alpha | `press_registry.md §10` | owner decision B |
| W100 | `was_valid_at` of a revoked card uses the earlier `valid_until` of the revoked version and the version before it | §7.1 | R3 |
| W101 | A certificate is dated by the press clock in every state; only an `OPEN` press moves the stored last certified time (provisional) | `press_registry.md §10` | G4, G6 |
| W102 | A restarted press acts as `DEGRADED` until its first health test has run | `press_registry.md §10.0` | G6 |
| W103 | `UPDATE_EXPIRED`, `ORDER_EXPIRED` and `SUBCARD_STALE_REQUEST` carry the press time | `press_registry.md §10` | G5 |
| W104 | A revocation with a new content key carries the earlier `valid_until` (`VALID_UNTIL_REQUIRED`); `was_valid_at` is false when the earlier version cannot be read and the revoked one names no date | §7.1, `press_registry.md §5` | G7 |
| W105 | Backup: call limits, manifest numbers above the store's, bounded manifest, newest valid manifest, rows reach the head, `init` refused over a copy (`BACKUP_NOT_EMPTY`) | `press_registry.md §10.1` | G2, G3, G8, G9 |
| W106 | Gap record: operator `gap` command, the press's own committee, no empty range, `lost_private` when private rows are lost, notices `freeze_lost` and `journal_rows_lost` (provisional) | `press_registry.md §10.1` | G1 |
| W107 | `DeregistrationOrder` carries the signed `document`; the press keeps no `sc/<obj>/priv` record and checks `H(document) == order.doc == head.doc` (`SUBCARD_DOC_MISMATCH`) | §1.5/§1.6 of the design, `press_registry.md §5` | owner request |
| W108 | The sub-card head row names no holder card | `press_registry.md §5` | owner request |
| W109 | App role refused for `purpose: device` at deregistration, from the document | design 1.6 D3 | owner request |
| W110 | A revoked newest version reads `revoked` at once whatever its date; the date-setting party's daily key moves a future revocation date back to now | §7.1, `press_registry.md §10.0` | J2 |
| W111 | No `valid_until` in the past except to repeat the stored one (`VALID_UNTIL_IN_PAST`); a revocation never moves it later; a revocation with a new content key carries the earlier date or `NO_EXPIRY` | §4.8, §7.1, `press_registry.md §5` | J6, J7 |
| W112 | Gap record `lost_private.none_lost: true` required with `freezes: []` (`GAP_NONE_LOST_REQUIRED`) | §10.1, `press_registry.md §10.1` | J4 |
| W113 | `subcard_registered` and `subcard_deregistered` notices carry no object id and no purpose | design 1.11, `press_registry.md §5` | J5 |
| W114 | Replay of a registration after deregistration is `SUBCARD_TERMINAL` | design 1.4, `press_registry.md §5` | J3 |
| W115 | A raised `subcard_epoch` resets the active sub-card count; older-epoch deregistrations do not lower it | design 1.8, `press_registry.md §5` | E1 |
| W116 | Backup segments and merges are limited by bytes (about 4 MB); a failed merge does not block new rows | §10.1, `press_registry.md §10.1` | J1 |
| W117 | One `Transport` interface (Direct, Ohttp, Tor). Alpha: OHTTP through the relay everywhere, including press reads and Matrix fetches. Beta: native Tor on iOS, Android, desktop | §8, `press_registry.md §1.4` | owner request |
| W118 | The verifier takes `valid_until` from earlier revoked versions when the newest has none | §4.8, §7.1 | K4 |
| W119 | A gap record carries `restore_command`; a record for another restore is refused (`GAP_RESTORE_MISMATCH`) | §10.1, `press_registry.md §10.1` | K7 |
| W120 | A gap record's named freezes must be known cards (`GAP_UNKNOWN_CARD`); `freeze_lost_unknown` for every lost range | §10.1, `press_registry.md §10.1` | K7 |
| W122 | A revocation or deregistration dated after the verifier's time is not accepted on the relying party's own receipt; `was_valid_at` is false while a revocation date lies in the future | §7.1, design §1.9 (V5, V6) | K2 |
| W123 | While the press is not `OPEN`, the date of a revocation is judged against the later of the press time and the last certified time; `revocation_clock_in_doubt` answer, notice and alarm | `press_registry.md §10.0` | K3 |

### 4.8 Schemas of the signed and encrypted objects (R4-M9)

§4.7 is meant to settle every byte before vectors are made, so every object that is signed or hashed has one schema here. All rules of §4.0 apply: RFC 8785 JSON, unknown fields and duplicate keys refused, one date format, unpadded base64url. A field written `<x or null>` must be present.

**The DID document** (the `state` of each did:webvh log entry). Exactly these members, and no others:

```json
{ "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
  "id": "did:webvh:<scid>:<host>:<path>",
  "verificationMethod": [
    { "id": "#sig-1", "type": "Multikey", "controller": "<id>", "publicKeyMultibase": "<ML-DSA-44 public key>" },
    { "id": "#kem-1", "type": "Multikey", "controller": "<id>", "publicKeyMultibase": "<X-Wing public key>" } ],
  "authentication": ["#sig-1"], "assertionMethod": ["#sig-1"], "keyAgreement": ["#kem-1"],
  "service": [ { "id": "#card", "type": "McardCard", "serviceEndpoint": "https://<press host>/v1/card/<card id>" } ],
  "recoveryReceivingKeyHash": "<hex32>" }
```

- **One signing key and one receiving key only.** The document holds exactly one `verificationMethod` whose id starts `#sig-` and exactly one that starts `#kem-`; a second signing key, any other method, any other `service` or any other top-level member is refused by the press and by our verifier. This closes the gap of R4-M9: the rule of §3.2 limits the log parameters, and this one limits the document.
- **The webvh update key is a different key** from the card signing key (they must differ). It appears only in the log parameter `updateKeys` and signs log entries; the card key signs requests. A key change needs both: the log entry signed by the update key as webvh requires, and the previous card key's signature or the recovery key's (§3.2).
- The card's current signing key is the one at `#sig-N` of the **latest certified** log entry (§3.2, §4.0). `recoveryReceivingKeyHash` follows the carry-forward rule of §3.2.

**The proof part** (the encrypted body of the proof blob; §4.2):

```json
{ "v": 1, "net": "<network id>", "scid": "<DID identifier>", "version": 3, "prev": "<hex32>",
  "policy": { "scid": "<text>", "version": 12 }, "issuer": { "scid": "<text>" },
  "valid_until": "<date or null>",
  "revoked": false, "revoked_at": "<date or null>", "revoked_at_original": "<date or null>", "revocation_code": "<integer 800 to 999, or null>",
  "subcard_epoch": 0,
  "recovery_commitment": "<did:webvh multihash text or null>", "recovery_receiving_key": "<base64url X-Wing public key or null>",
  "rotation_kind": "routine", "compromised_since": "<date or null>",
  "successor": "<successor link object (§4.0) or null>", "replaces": "<card id or null>",
  "update_code": 100,
  "key_possession": [ { "role": "sig", "key_hash": "<hex32>", "signature": "<base64url>" } ],
  "issuance_block": { "<below>" },
  "ancestors": [ { "card": "<card id>", "scid": "<text>", "version": 4, "blob": "<hex32>", "key": "<base64url 32 bytes>" } ],
  "content_commit": "<hex32>", "content_ct_hash": "<hex32>",
  "updater_ref": { "card": "<card id>", "key_ref": "<versionId>", "signer": "current", "recovery_public_key": "<only when signer is recovery>" },
  "updater_signature": "<base64url, ML-DSA-44, context mcp/card/v1/proof>",
  "issuer_signature": "<null, or {key_ref, sig} where the policy requires the issuer's signature>",
  "padding": "<base64url, zeros, to the size step>" }
```

- **The signed body** is the RFC 8785 JSON of every field except `content_ct_hash`, `updater_signature`, `issuer_signature` and `padding`. `updater_signature` uses context `mcp/card/v1/proof` and `issuer_signature` uses its own context **`mcp/card/v1/proof-issuer`** over the same body, so one signature cannot stand in for the other (R5-M4). `updater_ref` is the proof part's name for what the update header (§4.4) calls `updater` (a card id string) plus its key reference. `recovery_commitment` is the multihash text of §3.2, or null. `key_possession` is empty unless the version changes the card's signing or update key (§3.2, §4.0). `revoked_at` is the **effective date** of §7.1; `revoked_at_original` is null until the card above corrects the date. `compromised_since` is null unless `rotation_kind` is not `routine`, and it is **never set on a revocation** (§7.1).
- **Padding (W59).** The canonical proof part (with its `padding`) is a multiple of 1024 bytes, minimum 1024, by the same rule as the content part: compute the canonical form with `"padding": ""`, then fill `padding` with `A` characters up to the next step. The member is always present, so a revoked version and an ordinary one have the same size (test 13). Presses accept a proof ciphertext only if its length minus 16 is a multiple of 1024.
- **Free text is not allowed here** (§4.2): every field is a reference, a hash, a date or a number.

**The content part** (the encrypted body of the content blob; §4.2):

```json
{ "v": 1, "net": "<network id>", "scid": "<text>", "version": 3, "salt": "<base64url 16 bytes>",
  "fields": { "<name>": "<value defined by the policy>" },
  "authors": { "<name>": "<card id of the card that wrote the field>" },
  "notes": [ { "id": "<text>", "author": "<card id>", "text": "<text>" } ],
  "padding": "<base64url, zeros, to the size step>" }
```

`content_commit` is `H("mcp/card/v1/content", salt, the canonical content part with its padding field removed)`, so the padding can change without a new signature.

**The policy document (W60; R5-M4, R5-H2; Phase 5 Q-policy-source, Q-policy-members, Q-auditors).** One schema for everything a press or verifier reads from a policy. It is the member `fields["mcp.policy"]` of the policy card's content part (§4.2), found by the reader rule of §10.1. The older `revocation_permissions` predicate object of `card_protocol_spec.md` stays and still says which code ranges (8xx, 9xx) each party may post, while **who** may revoke, issue, update and sign links comes from `parties`:

```json
{ "v": 1,
  "key_recipients": [ { "card": "<card id>", "scid": "<text>" } ],
  "parties": {
    "issuers":      [ { "card": "<card id>", "scid": "<text>" } ],
    "revokers":     "\"all_under_policy\" or [ { \"card\": \"<card id>\", \"scid\": \"<text>\" } ]",
    "updaters":     "<null, or [ { \"card\": \"<card id>\", \"scid\": \"<text>\" } ], a range of cards that may update this policy>",
    "link_signers": [ { "card": "<card id>", "scid": "<text>" } ],
    "new_cards_per_day": 200 },
  "auditors": [ { "card": "<card id>", "scid": "<text>" } ],
  "deletion_permissions": { "holder_may": true, "named": [ "<card id>" ] },
  "subcard_capabilities": [ "<message type>" ], "subcard_max_validity_days": 365, "max_active_subcards": 64,
  "accept_t1": false, "dns_admin": false,
  "allow_open_offers": false,
  "open_offer_limits": { "max_acceptances_cap": 1000, "max_validity_days": 90, "allow_unbounded": false,
                         "max_active_offers_per_issuer": 20, "claim_rate_cap_per_minute": 1200 },
  "field_definitions": [ "<as card_protocol_spec.md>" ], "revocation_permissions": "<as card_protocol_spec.md>", "requester_predicate": "<as card_protocol_spec.md>" }
```

- **Versioned, strict.** `v` is 1 and is required, with `key_recipients` and `parties`; every other member is optional. **Unknown members, a missing required member, a `v` other than 1 and a duplicate key are refused**, and a reader that cannot parse the document treats the policy as unknown (§10.1). A later format raises `v` together with `min_format`. Every party is `{card, scid}` with `card = H("mcp/card/v1/id", scid)` (`PARTY_CARD_SCID_MISMATCH`), including `auditors`.
- **`parties`.** Each list is present and may be empty, except as §4.3 requires of `revokers`. `updaters: null` means the policy above's `update_policy` decides; otherwise any listed card may publish a new version of the policy, so it is not limited to one admin. `new_cards_per_day` is the per-policy issuing limit of §4.6 (it may raise the default; 1 to 100000). `link_signers` are the `policy_party` of §7.3.
- **`auditors`** (absent: none; at most three at publication, `TOO_MANY_AUDITORS`; the schema allows up to eight so that a policy can be parsed and refused with a reason). Each auditor receives an envelope in every version (§4.3). They are part of the policy, not a separate input.
- **`deletion_permissions`** (absent: the default rule of §6.2). `holder_may: false` forbids a holder's deletion order (`DELETION_NOT_ALLOWED`); `holder_may: true` or absent leaves the default rule (a holder may delete only versions with no field written by anyone else). `named` lists cards (up to 16, by card id) that may order deletions as "named parties" (§6.2); the issuer needs no listing.
- **Sub-cards** (design document §1.13). `subcard_capabilities`: the message types a sub-card of a card under this policy may carry; **absent or empty means none allowed** (this is the reading the presses implement and it is the safe one: it replaces the older text "absent means no limit" of `protocol-objects.md`, which no press can check against an unlisted type). `subcard_max_validity_days` (absent: no limit): a document with no `valid_until`, or a later one, is refused (`SUBCARD_SCOPE_EXCEEDED`). `max_active_subcards` (absent: the governance default 64).
- **Attestation and DNS (W66, Phase 5 Q-attest-proof, Q-dns-admin).** **Alpha ships T1 only.** A T1 sub-card is accepted only when the policy sets `accept_t1: true` (absent: false). **T2 is not defined in this format** (no platform proof format is fixed) and is refused (`ATTESTATION_LEVEL_INSUFFICIENT`) until a later version defines it. `dns_admin: true` marks a policy whose primaries administer a DNS domain; presses refuse to register sub-cards for it (`DNS_ADMIN_PRIMARY_REFUSED`) until domains exist in the private format. **`dns_admin` is a policy flag, not a card property.**
- **Open offers** (design document §2.10). `allow_open_offers` (absent: false) is the kill switch: with it off, no offer is published and no claim is accepted (`OFFERS_NOT_ALLOWED`). `open_offer_limits` members are optional and default to the values shown (the governance defaults); an offer may be stricter than the policy, never looser.
- **Evaluated by wallets, not presses.** `field_definitions`, `revocation_permissions` and `requester_predicate` keep the meaning they have in `card_protocol_spec.md`; the presses carry them and do not evaluate them (`requester_predicate` evaluation is a wallet check).

**The offer core (W61; Phase 5 Q-offer-core, Q-offer-fields).** The signed core of an open offer (design document §2.5), version 2. It has **no free text and no claim code**; any other member is refused (`OFFER_MALFORMED`):

```json
{ "v": 2, "net": "<network id>", "offer_type": "open",
  "issuer": { "scid": "<text>", "key_ref": "<versionId>" },
  "policy": { "scid": "<text>", "version": 12 },
  "max_acceptances": 100, "expires_at": "<date or null>", "claim_rate_per_minute": 300,
  "details_hash": "<hex32>", "offer_nonce": "<base64url 16 bytes>",
  "issuer_signature": "<ML-DSA-44, context mcp/offer/v1/issuer>" }
```

- `max_acceptances` is an integer from 1 to 2^32 - 1, or null (uncounted); `expires_at` a date or null; both null is refused unless the policy's `open_offer_limits.allow_unbounded` is true. `claim_rate_per_minute` is optional (at most the policy's `claim_rate_cap_per_minute`). `issuer.key_ref` names the issuer card's current key at publication; later checks accept the key that was current then.
- `issuer_signature` is over the RFC 8785 JSON of the core without that member. **Offer id** `= H("mcp/offer/v1/id", RFC 8785 of the whole core, signature included)`; **registry key** `= H("mcp/offer/v1/reg-key", offer id)`; `details_hash = H("mcp/offer/v1/details", details_salt, RFC 8785 of the details without `details_salt`)`. The details object `{details_salt, proposed_fields, [display_message], [redirect_url], [terms]}` is in the encrypted package, not in the core, and **the proposed fields live there** (`details.proposed_fields`); the press does not compare them with a card's content (it cannot read it).
- The encrypted package, the private offer record, the claim and the receipt stay in the design document (§2.5 to §2.9).

**The issuance block**, in two forms (§2.3 step 5). Both start from the **version 0 terms** `{net, scid, policy: {scid, version}, issuer: {scid}, subcard_epoch, content_commit}` (the `offer` form adds `offer_id`, and §4.0 lists both layouts); the signature objects carry the `key_ref` of the signing key beside the signature, outside the signed bytes.

```json
{ "form": "direct",
  "terms": { "net": "...", "scid": "...", "policy": { "scid": "...", "version": 12 }, "issuer": { "scid": "..." }, "subcard_epoch": 0, "content_commit": "<hex32>" },
  "issuer_signature": { "key_ref": "<versionId>", "sig": "<base64url, context mcp/card/v1/issuer-approve>" },
  "holder_signature": { "key_ref": "<versionId>", "sig": "<base64url, context mcp/card/v1/holder-approve>" } }
```

```json
{ "form": "offer",
  "terms": { "net": "...", "scid": "...", "policy": { "scid": "...", "version": 12 }, "issuer": { "scid": "..." }, "subcard_epoch": 0, "content_commit": "<hex32>", "offer_id": "<hex32>" },
  "offer_core": { "<the signed offer core of this section, with its issuer_signature>" },
  "holder_signature": { "key_ref": "<versionId>", "sig": "<base64url, context mcp/card/v1/holder-approve>" } }
```

- **`direct`** is for a card the issuer approved at issuance. Checks: both signatures verify over the RFC 8785 JSON of `terms`; the issuer key at its `key_ref` was valid when version 0 was certified (§2.3 step 5).
- **`offer`** is for a card made by claiming an open offer, where the issuer is **not present** and signed only the offer core. Checks: the holder's signature verifies over `terms`; `offer_core.issuer_signature` verifies under the issuer key at `offer_core.issuer.key_ref` (context `mcp/offer/v1/issuer`); `terms.offer_id` equals `H("mcp/offer/v1/id", RFC 8785 of offer_core)` (design document §2.2); `terms.issuer.scid` and `terms.policy` equal the core's `issuer.scid` and `policy`; and that issuer key was valid when the offer's version 0 entry was certified. Before this form existed, §2.3 step 5 demanded an issuer signature over the terms, so every open-offer card read as `invalid`.
- Readers refuse an update whose block differs from version 0's, and a block whose `form` differs.

---

## 5. Updates by someone else

**The holder and the issuer both keep the content key, and both include it in their encrypted backups.** If one loses it, the other can supply it.

A holder must not be able to change the key and keep it from the issuer, which would block revocation. So **every version carries an envelope for the issuer in its blob header** (§4.3), built on the updater's device, **and one for the issuer's offline recovery receiving key** (§3.5), so an issuer who lost its keyring can still open the card. The reader presses check that the issuer's envelope opens to the key that the blob's `key_commitment` commits to, and that the issuer's key used is the one in the issuer's certified DID log. A version without a valid issuer envelope, **or without an envelope for the issuer's recovery receiving key or for the card's own where it has one (R3-H4)**, is refused. **No press keeps the key or seals it later:** presses never hold a content key beyond one check. The issuer collects the key by reading the header, or from the `card_issued` and key-change notices (design document §1.11).

An issuer who updates or annotates a card uses the same content key and signs with **their own** private key.

Anyone who has the content key could encrypt a fake version. It would do nothing: without a valid signature from someone the policy allows, the readers refuse it and it never reaches the registry. Replaying an old signed proof as a new version is refused too, because the signature covers the version and `prev` and the inner version rule applies (§2.3).

**A holder can still outrun an issuer by changing the key on every update.** The issuer collects key K7, but by the time it acts the card is at K8. §7.2 handles this with a freeze, so a revocation does not depend on winning a race. People named in the policy's `key_recipients` who may revoke have the same envelope and the same freeze right (§4.3, §7.2).

**Lost ties.** An update is built and encrypted against a specific prior version. If it loses to a competing one, the updater's device must rebuild it. Revocations avoid this problem (§7.2).

---

## 6. Keeping and deleting

### 6.1 Deleting a version

Suppose someone adds personal information to a card to dox another person.

1. **Publish a clean version.** Each version carries the card's full current state, so harmful content may have been copied forward. **The latest version of a card can never be deleted** (Phase 0 Q15). Deletion never stands in for revocation or for a clean update.
2. **Issue a signed deletion order** naming every older version that contains it (below).
3. **Every press deletes** the content part of those versions, including caches, the off-site journal and backups, by a deadline counted from the order's certificate time (proposed: 7 days for live copies, 30 for backups), and signs a receipt `{order digest, versions, deleted_at}`.
4. **The registry keeps the hashes,** so the history still shows that those versions existed and were removed.

The proof blob stays, so issuer and holder signatures and the issuance block still check. If harmful text is in the proof blob, for example in a DID or a policy reference, it needs a different fix. No free text is allowed there (§4.2).

**The deletion order.** A deletion order is its own object kind, certified like an update:

```json
{ "v": 1, "net": "<network id>", "kind": "deletion",
  "card": "<card id>", "versions": [0, 2], "order_id": "<random 16 bytes>",
  "requester": "<card id>", "key_ref": "<versionId>", "reason": "<code from a fixed list>",
  "expires_at": "<date>", "signature": "<ML-DSA-44, context mcp/deletion/v1/order>" }
```

- The reader presses check the order against the card's **current** policy (§6.2) and refuse it if any named version is the **latest** (`DELETION_LATEST_VERSION`), if the card does not have that version, or if the requester's key is not current. Orders mixing allowed and refused versions are refused whole, and the result names the reason.
- **Presses stop serving content only once the order is certified.** A bogus order that fails the reader check therefore cannot make any press hide real content.
- **Limits and shape (W64, Phase 5 Q-deletion-entry).** `reason` is a code of the form `[a-z0-9_]{1,64}`; the order carries it in the private order only, so no reason shows in public. This version fixes the form, not a list of codes: any code of that form is accepted, and a list may be added later without a format change. `versions` has 1 to 64 entries. `expires_at` must be in the future and **at most 365 days** after the press's time (`ORDER_EXPIRED` otherwise). The public deletion entry is **not** a §4.1 registry entry: it has no `version`, `blob` or `did_log`, `prev` is 32 zero bytes (a deletion object has exactly one entry), and the certificate's `version` is 0. The press's receipt is signed under `mcp/deletion/v1/receipt`; a holder's order for an envelope deletion carries the issuer's agreement under `mcp/deletion/v1/agreement` (§4.3). The request carries `sealed_key` and `version_keys` as in §4.4.
- **The public entry holds only `{kind: "deletion", net, obj, order_hash, prev}`** (M14), with object id `H("mcp/deletion/v1/obj", card id, order_id)` and `order_hash` as in §4.0. The order itself, with its `card`, `requester` and `reason`, is **not public**: it is served only against a valid fetch proof for the card (§6.3), so the entry does not link a member to an issuer. The object id includes the random `order_id`, so a scanner who knows a card id **cannot** compute which orders exist for it. (The 0.4 sentence saying the opposite was wrong and is removed.)
- Envelope deletion orders (§4.3) follow the same entry shape with `kind: "envelope-deletion"`.
- A card's **sub-card or offer object** can never be named in a deletion order (`DELETION_TARGET_INVALID`). A revoked open offer's package is the one stated exception, in the design document §2.6.

**Verifier result states for content (crypto review H2).** A content part is `present`, `deleted` (only with a certified order for that version, and only when that version is not the latest), or `missing`. **On the latest version, `missing` is a failure**, never "deleted". A holder who shows a card directly cannot strip a note by leaving the content part out.

**Deleting a policy version.** Cards issued under it can no longer be fully checked. A verifier then returns `issuance_policy_unavailable`, never plain `valid`. A policy deletion keeps the rule fields and deletes only text wherever possible, requires a signed reason, and warns how many cards depend on it where the community knows. The weaker check rests on the press alone in alpha (§14).

**No special redaction power.** Nobody can replace a latest version outside the normal update rules (Phase 3 Q7, it could be abused). Removing content from a card, revoked or not, is a normal update by a party the policy allows, followed by deletion orders for older versions. A revoked card is updated under the **same update rules as any card** (§7.1); no removal-only restriction applies. The remaining gap is a card whose policy names nobody but a hostile holder to update it (§14, risk 14).

**Note on "update code".** The update code is the numeric code in the proof part naming the kind of update (`update_codes.md`). It always stays, so verifiers can see that a note once existed.

### 6.2 Who can order a deletion

The card's policy says, in a new field, `deletion_permissions`. It works like `revocation_permissions`: a rule about which cards the requester must hold. A community could name the holder, the issuer or a moderator role (a moderator is a holder of an ordinary card with that standing, not a separate card type). Requiring several people to agree would need a new kind of rule, because today's rules look at one requester at a time.

- **Checked like an update.** The reader presses check the order against the community's **current** policy, so a community can fix a bad rule for cards it has already issued.
- **Policy cards** follow the policy above them.
- **A revoked holder may still delete its own older content** where the policy lets holders delete (R3-L4). The order is signed by the revoked card's last key and is the one exception to the revoked-signer rule (§4.0).
- **No holder deletion during a freeze (R4-M11).** While a card is frozen (§7.2) the press refuses the **holder's own** deletion orders for it, so a holder who has been warned cannot remove older evidence. Deletion orders by the issuer or a named party stay allowed.
- **The person harmed may have no standing.** Someone doxxed on another person's card must ask whoever the policy names. Policies should say how to reach them.
- **Deleting is not hiding.** The order, who signed it, the version numbers and each version's update code all stay. A holder can remove the text of a negative note, but not the fact that one was added.
- **Whoever holds deletion permission needs an envelope** in the blob header (§4.3), so they can open the card to find what to delete.

**The unit of deletion is a version's whole content part.** A single note cannot be deleted alone. The content part records, per field, which card wrote it (`authors`).

**If a policy does not say** (proposed): the issuer can delete any version. The holder can delete only a version whose content part holds **no field written by anyone else**. A version that carries forward an issuer's note can therefore be deleted by the issuer only. This closes the route by which a holder could delete a version they authored and so remove an earlier negative note. Letting holders delete everything would let them remove criticism of themselves.

**Out of scope:** cases where the people a policy names are the ones causing the harm. These are handled separately (David, 2026-12-30).

### 6.3 Stray copies

| Someone kept | Can they read it? |
|---|---|
| The encrypted blob, no content key | No. But if they ever get the card's content key, yes |
| The blob and the content key | Yes. Deletion cannot undo this |
| The decrypted card | Yes. No system prevents this |

To make the first case rare, **presses do not hand blobs to everyone who knows a DID.** A **fetch proof** is required (Phase 0 Q11), and blobs are served by card id only, never by blob hash, so a scanner cannot download every blob.

- **Derivation.** The device derives a signing key pair from the content key: `fetch seed = HKDF-SHA3-256(K, info = "mcp/fetch/v1/seed")` seeds an ML-DSA-44 key pair. The public key is carried in the update request (and in `ClaimRequest`, L2), **its hash `fetch_pub_hash` is covered by the update header** (§4.4), and the reader presses check that it is the one derived from `K` (readers recompute what is registered). **Every press stores the public key**, so a press added later can check proofs too (M15).
- **Use.** To fetch, the verifier's software signs `{v: 1, kind: "fetch", net, press, card, purpose, time, nonce}` with the derived key (`purpose` is `"blob"` or `"status"`; the nonce is null for `"status"`, §4.0), context `mcp/fetch/v1/proof`, and sends it in a header, never in a URL or a log. (In this document and in `press_registry.md` this is always called a **fetch proof**. Offers and delivery manifests use a different **fetch token**, a hash derived from their own key; the two are not the same thing.) The press checks the signature, the time window and that the nonce is new. A proof for one press is useless at another, and a replayed proof expires.
- The press cannot work out the content key from the public key.
- Someone with only the DID can still get the DID log (public keys) and check signatures. They just cannot download the encrypted card.
- A key change sends a new public key in the same update.

This limits casual copying. It does not stop a dishonest press from leaking its blobs, and a request log at a press can show who fetched.

### 6.4 Why not a key per version?

With a key per version, locked by a longer-lived read key, destroying one key would make every stray copy of that version unreadable. But anyone with the read key could already have saved the version key. It helps only if blobs spread more widely than version keys, as they would on IPFS. Since presses host the blobs and can delete them, it adds complexity for little gain.

**What is given up:** a stray blob stays readable by anyone who has, or later gets, the content key.

### 6.5 Cutting off past viewers

Choose a new content key with the next update and send it, sealed, to those who should keep access, as new envelopes in the blob header (§4.3). Others:

- can see that the card changed, and are told they no longer have access, so they cannot rely on it (§7.1)
- are not told whether it was later revoked
- cannot read new versions
- can still read versions they had the key for, if they saved them or if presses still host them

Old versions are not re-encrypted. To close them off as well, delete them.

**This works for the card itself, not for the cards above it.** Changing a member's own content key cuts off whoever should not see that card. Changing a community's or issuer's key does **not** reliably exclude anyone from the community cards, because the next member shown a card carries the community's current key (§10.2).

**Two kinds of key change.** A *routine* change goes to the same parties as before. An *exclusion* change goes to designated parties only. Which one it is, is the updater's statement inside the update, never inferred.

---

## 7. Revocation

Revocation and its effective date are inside the encrypted card. The registry shows only that an unknown card got a new version, the same as for any update.

### 7.1 If you can't read it, don't trust it

A verifier always checks the **latest** version. Software returns exactly one of these results (Phase 3 M9, review-2 M4), keeps them apart, and shows them plainly. **All result names are lower case.** `REVOKED_FINAL`, `PRESS_RULE_VIOLATION` and the other upper-case codes are **reason codes** carried inside `invalid`, not results.

| Result | Meaning | What the person sees |
|---|---|---|
| `invalid` | A bad signature, broken chain, missing or bad issuance block, policy violation, bad certificate or inner version mismatch. Carries a `reason` code (`SIGNATURE_INVALID`, `CHAIN_NOT_TRUSTED`, `ISSUANCE_BLOCK_INVALID`, `POLICY_VIOLATION`, `CERT_INVALID`, `REVOKED_FINAL`, `PRESS_RULE_VIOLATION`, and so on; `CHAIN_NOT_TRUSTED` is the one reason for a chain that does not reach a root; `ISSUED_AFTER_ISSUER_REVOKED` is the reason for a card whose version 0 was certified on or after the effective date of a card above it, R4-H3) | Not a valid card. Do not rely on it |
| `revoked` | Opens, revoked | Revoked, from this date (and the certificate time, §7.2) |
| `governance_expired` | The governing record has expired (`press_registry.md §8.5`) | Do not treat as valid; only trust-reducing results are final |
| `governance_unwitnessed` | A record changes who is trusted but the independent holder has not seen it, and the fallback delay has not passed (`press_registry.md §8.2`) | The network's trust list is changing; the change is not yet in force |
| `expired` | The card is past its `valid_until` (0.11, W68). Only the card shown is checked | Expired; do not treat as valid |
| `unavailable` | The registry or presses could not be reached, or no fresh head could be had | "Could not confirm. Don't rely on it yet" |
| `not_latest` | The version offered is not the head | The card was updated; ask for the current one |
| `unreadable` | The latest version does not open, or access was refused and the head changed | **"You no longer have access to this card. Don't rely on it. Ask the holder to share it again."** |
| `content_missing` | The latest version's content part is missing (§6.1) | Don't rely on it |
| `chain_unconfirmed` | The community or an issuer above the card cannot be confirmed as current (§10.2), for example the wallet has not collected a new community key. **After a press swap (R5-M2)** it also covers an entry made after the last trusted checkpoint that the standby has not yet re-certified, with reason `RECERTIFICATION_PENDING` | "Community status cannot be confirmed. Don't rely on it yet" (after a swap: "cannot be confirmed until its owner's wallet reconnects") |
| `revocation_pending` | A valid fetch proof was shown and the press returned a signed answer with `pending: true` for **the card itself**, or for a card above it **when the card was certified after the freeze began** (`frozen_since`, §7.2 item 10, R4-H3): the card is frozen so that it can be revoked (§7.2). A card above that is frozen does **not** change the result for a card certified before the freeze began (it is shown only as a note). **If no signed answer (pending or not) comes back, the result is `unavailable`** | "A revocation is pending. Don't rely on this card" |
| `issuance_policy_unavailable` | The policy version it was issued under was deleted (§6.1) | Valid by signatures only; weaker check |
| `valid` | Opens, not revoked, passes the issuance block and chain checks, checked against a **fresh head** | Valid |

**Priority.** When several apply, the result is the first in the table above, top to bottom. A revocation is therefore never hidden behind a weaker result, and `valid` is returned only if nothing above it applies. Every result is shown with its own name; software does not merge them.

So if a card's content key is changed and the card is then revoked, someone with the old key is not told about the revocation, but is told to stop relying on the card. That is the safe result. If the holder shares it again, the new key shows the revocation.

**Rules that keep this right**

- Software never falls back to the last version it could read, and never returns cached data as current. Cached data carries its `as_of` time.
- A refused fetch proof together with a changed head is `unreadable`, never "network error".
- A blob supplied by a holder is accepted only against a fresh head (§2.3). A holder's old blob without a current head is `not_latest` or `unavailable`.
- The verifier remembers the highest version it has seen per card and rejects a lower one.
- A site that keeps a login session re-checks the card within the session's `max_age` and ends the session when access ends.
- It must not guess why access ended, because a key change is not a sign of wrongdoing.

**Revoked stays revoked.** Once a card is revoked, every later version stays marked revoked, and presses and verifiers refuse any update that clears it (`REVOKED_FINAL`). A revoked card stays updatable by the parties its policy allows to update it, except the holder, who can no longer update it (David, Phase 3 follow-up). **Those updates follow the same update rules as for any card** (owner, Phase 3.7 answer 3): the policy's `update_policy` and field rules decide who may change what, and the content key may be changed. Every such update must keep the card revoked.

**What else is frozen once revoked (M3, R3-M9).** After revocation these **integrity fields** cannot change: the revoked flag, the issuance block, `replaces`, `recovery_receiving_key`, the ancestor list, the policy, issuer, `subcard_epoch`, DID keys, revocation code and recovery commitment. The revocation **date** may be changed only as the next paragraph says, and both dates are then kept (`revoked_at` and `revoked_at_original`). **Only the issuer, or, when the issuer is revoked, a party the policy names, may set `successor`** (§7.3). **When a revoked card's content key or ancestors have changed above it (R4-M11),** the ancestor list is fixed, so the reader of an update to a revoked card cannot open the current policy from it: the request that carries the update also carries the **current ancestor keys** in the field `ancestor_keys: [{press, sealed}]` (R5-M4), sealed to the readers and not stored in the proof part. Everything else follows the ordinary update rules. A permitted party who may change the content key can make a viewer see `unreadable` instead of `revoked`; that is accepted (§14, risk 25) and the safe result still applies: do not rely on the card. Presses report `REVOKED_FINAL` as before, and **a verifier remembers "seen revoked" per card**, as it already remembers the highest version, so a later version that appears to clear the flag, or a copy of the card that does not show the earlier revoked version, is `invalid`. A verifier that reads only the latest version thus catches an un-revocation it has seen before; one that has never seen the card relies on the press rule and the issuer's own watching.

**Who may self-revoke (H6, Phase 3.5 answer 2).** A holder's self-revocation by the daily card key is safe for ordinary members and stays as it is. It is **not** allowed for a card **used by function** as a policy, a root, or an issuer of other cards: there, a thief with the daily key could destroy the card and stop it issuing or being relied on. For those cards a revocation needs **the recovery key, or the card above it (its issuer; if that card is revoked, the next card up that is not revoked)**, and the policy's `revocation_permissions` default is set that way. **The card's own recovery key may revoke it but may not backdate the revocation (R4-H2, below).** This is decided by function and not by a type field: the readers keep a private flag on a card the first time another card, offer or policy names it as issuer, policy or root (alpha: the one press; the beta carrying of this flag is a Phase 4 task). A root card has no card above it: it can be revoked by the recovery key, or by a governance record that removes it from `root_policies`. The recovery key can still be stolen or misused; that is a residual risk (§14, risk 15). This is how harmful content is removed from a revoked card: publish a clean version that is still marked revoked, then delete older versions with deletion orders (§6.1). The latest version is never deletable. A revoked card never becomes active again; a new card is a new card (§7.3).

**What happens to the cards an issuer issued (R3-M8, R4-H2, R4-H3; owner Phase 3.7 answer 2, Phase 3.9 answers 1, 2 and 5).** One rule. `process_specs/card_validation.md` Stage 4 (0.4) matches it exactly (R5-M6). `process_specs/card_updates.md §Revocation Semantics` agrees on the main case, but it lacks the correction exception, and `card_protocol_spec.md` ("Verification rule for revocations") and `card_verifier.md` ("the earliest `effective_date` across the whole chain governs") still apply an ancestor's date to everything below it; all three are on the Phase 4 change list (design document §3.2). It has four parts.

*A revocation carries only an effective date (R4-H3).* There is no "compromised since" on a revocation. A **quiet** revocation (8xx, for example a staff change) trusts everything before `effective_date`. A **loud** revocation (9xx) marks the same date as the time from which the card is suspect; things before it are trusted. A loud date earlier than the revocation is simply a backdated `effective_date` and follows the backdating rule below. `compromised_since` exists only on **rotations** (§3.5, §4.2). When several revoked versions exist, the governing date is the **earliest** `effective_date`, **except a correction by the card above** (below).

*Who may set the date (R4-H2, R5-H1; owner Phase 3.9 answer 1 and Phase 3.11 answer 1).* A revocation is signed by the card itself, by the card above it, or by another party the policy names (§4.3). The **date-setting party** of a card is the card above it; **if that card is revoked, it is the next card up that is not revoked**, and at the top it is the committee by governance record. A policy may name a range of cards that can update it (§4.3), so this is not limited to one admin by default. The `effective_date` may not be earlier than the certificate time the revoked version will get, less the press clock tolerance of 30 seconds, **unless the signer is the date-setting party of the revoked card**, with the second exception below:
- **A card that has issued others** (by function, see "Who may self-revoke" above) **cannot backdate its own revocation, with its daily key or with its own recovery key.** A revocation it signs takes effect from the certificate time. A named party other than the date-setting party cannot backdate either.
- **A member that has issued nothing** may revoke itself by its own keys, dated at most 24 hours before the certificate time, so a holder cannot disown old signatures by backdating (the **second exception** to the 30 seconds, R5-L1).
- **Only the date-setting party may backdate** the revocation of a card that has issued others, with its current (daily) key. **For a root card, which has no card above it, only a governance record signed by the committee may do it,** by removing the card from `root_policies` and listing it in `retired_roots` with an effective date (`press_registry.md §8.1`).
- **Correction, and why the two keys differ (R5-H1).** The date-setting party, or **any card higher in the chain that is not revoked**, may correct a date with its **recovery key** (`signer: "recovery"` on the update that carries the corrected `revoked_at`), in either direction. The corrected date then **governs** and both dates are kept (`revoked_at_original`); a correction by a higher card governs over one by a lower card. This is the one exception to "the earliest date governs". Backdating needs only the daily key, so an honest emergency is not held up by a paper key. Correcting needs the recovery key, so a thief with a daily key cannot move a date later once it is set. A card's own recovery key cannot correct its own revocation.
- **A single hostile card above cannot make permanent damage (R5-H1).** If an admin backdates the revocation of ten staff cards and is then revoked herself, her card signs nothing (§4.0), so the **next card up that is not revoked** takes over and corrects each date with its own recovery key, which the hostile admin never held. If the admin's own governing date is on or before the time she signed those revocations, they still stand but **their dates are read as their certificate time** until a date-setting party sets another, so her backdating cannot invalidate the community in the meantime.
- **A date later than the certificate time plus the 30-second tolerance is refused** (`REVOCATION_DATE_IN_FUTURE`, R5-L2), so a verifier that reports `revoked` for a date and one that waits for it never disagree.
- A date that breaks the rules above is refused (`BACKDATE_NOT_ALLOWED`). **Before signing, the wallet shows how many cards the chosen date would invalidate** (from the issuer's list of issued cards) **and how many cards, and which policy cards, would become `chain_unconfirmed` because the revoked issuer updated them after the date** (R5-L6). When the card was frozen it suggests the time the freeze began as the date (R4-M8; only the date-setting party may use it). **If a named party's complete revocation dated now ended the freeze (§7.2 item 7), the date-setting party must use its recovery key, not its daily key, to set the earlier date (R5-L9).**
- **A date correction and the first successor link have their own allowance** outside the 50 versions and 5 a day that permitted parties share after a revocation (§4.6, R5-M5).

*How a verifier uses the date (R4-H3, owner answer 5).* One table, used here and in §10.2. For each ancestor A of the card C being checked, and for each card X on the chain with its card below it Y (the card, then its issuer, then the issuer's issuer, up to the root; **the policy card and the root follow the same rule: the policy card is compared like any other card, with the version 0 certificate time of the card below it, and a root's date is the `effective_date` of its entry in `retired_roots` of the governance record that removed it, R5-M8; a chain that ends at a retired root is checked by this same table and is not `CHAIN_NOT_TRUSTED` for cards certified before that date**):

| A's state | Version 0 of Y certified... | Result for Y |
|---|---|---|
| A revoked, governing date D | before D | Carry on. A revoked issuer does not by itself change the result for cards issued earlier |
| A revoked, governing date D | on or after D | `invalid`, reason `ISSUED_AFTER_ISSUER_REVOKED` |
| A frozen since F (`frozen_since` of the signed answer, §7.2 item 10) | before F | Carry on; A's freeze is reported as a **note** only. The existing members of a frozen issuer show `valid` |
| A frozen since F | on or after F | `revocation_pending` |
| A is the card itself and is frozen | any | `revocation_pending` |
| A not revoked and not frozen | any | Carry on |

**Which time?** Always the certificate time of **version 0** of the card below, never the latest version, so a later update does not move a card across the line. **Later changes by a revoked issuer:** a thief with an issuer's key can edit existing members after the compromise date, and version 0's time does not show it. So a version of a card that was **signed by an updater whose governing effective date is on or before that version's certificate time** does not count as confirmed: the verifier returns `chain_unconfirmed` for that card until an **issuer, or a revoker the policy lists,** re-signs a newer version. **A holder's own later update does not clear it (R5-M7).** A verifier that reads only the latest version checks that version's updater, so in alpha it can miss an edit hidden under a later holder update (accepted, §14 risk 34); a full-history check (beta, §7.2 Beta) checks every version. The wallet of whoever sets the date lists the cards the revoked issuer edited after it (R5-L6).

*Several people who can revoke (R4-M2, R5-H2, R5-M1; owner Phase 3.9 answer 2 and Phase 3.11 answers 2 and 3).* An issuer's role never changes, and a staff change must not leave her members stuck, so **every policy lists several people who can revoke its members** (§4.3: the rule "all cards under this policy may revoke", or at least two listed cards that are not revoked), and policies are updatable to add people, by a range of cards the policy names. When an issuer is revoked, **a party the policy lists may**: revoke her members (it holds an envelope, or the rule covers it); **move them to new cards** only if it is a listed link signer (`parties.link_signers`), by signing the successor link and being the issuer of the new card (§7.3); and, **optionally**, shut her out of later versions with a new content key (§4.3). **Revoking an issuer rotates no key.** Permission to revoke does not by itself give the second or third power. A policy that lists fewer than two (and does not use the rule) is refused when it is published (`POLICY_REVOKERS_MISSING`), and wallets flag an older policy that has none.

### 7.2 Getting a revocation published: the freeze flow

This is about the step **before** any verifier is involved. A revocation is a new version of the card, and presses accept only one new version at a time. If the holder changes the content key in every update, the issuer's key could be one step behind forever: the issuer collects key K7 but the card is already at K8. **Presses never keep a content key**, so the press cannot build the revoked version itself (it would have to read and re-encrypt the card, and keep what it read). The fix is to stop the card moving, then let the issuer's own device finish.

**A complete revocation needs no freeze.** An issuer that can open the current head builds the revoked version and sends it as an ordinary update. The freeze exists only for the case where the head moves faster than the issuer can follow. It is **not** a revocation: unlike a revocation it is silent, can be renewed, and need never end in one, so it has its own limits (review-2 H8).

1. **The order.** The signer's device builds a **revocation order** and signs it with its **current** key (§4.0):

```json
{ "v": 1, "net": "<network id>", "kind": "revocation-order",
  "card": "<card id>", "version": 7, "key_ref": "<versionId of the signer, current>",
  "signer_card": "<card id of the issuer, or of a party named in key_recipients and listed in parties.revokers>",
  "order_id": "<random 16 bytes>", "signed_at": "<date>", "expires_at": "<signed_at + at most 10 minutes>",
  "sealed_keys": [ { "press": "<id>", "sealed": "<K for version 7, sealed to the readers: the envelope form of §4.4>" } ],
  "ancestor_keys": [ { "press": "<id>", "sealed": "<the current ancestor keys needed to check policy, sealed to the readers>" } ],
  "signature": "<ML-DSA-44, context mcp/revocation/v1/order>" }
```

   It names a **certified version V that the signer can open**. **Orders expire within 10 minutes of signing**, and presses **remember each order id until its own expiry plus 10 minutes, and in any case at least 30 minutes**, so a saved order cannot freeze the card again. **A `signed_at` more than 2 minutes ahead of the press's clock is refused** (R3-M15), so an order cannot outlive the remembered ids. A refusal for a wrong clock is `CLOCK_SKEW` and carries the press's time so that the wallet can correct itself.
2. **Authority check.** The reader presses open version V and check that the signer is the card's issuer (an issuer never changes) **or a card the current policy lists in `key_recipients` and also in `parties.revokers`** (M2, Phase 3.5 answer 4; a card covered only by the rule "all cards under this policy may revoke" may revoke completely but may not freeze, R5-H2), that the signer's key is current and its card is not revoked, and that the limits below allow another freeze. They discard the key.
3. **The freeze.** A valid order **freezes** the card in the same transaction. While frozen the press accepts **no ordinary update and no key change, except the recovery-key change in item 6** (`CARD_FROZEN`). The press keeps only the freeze (with the time it began, `frozen_since`) and the order. **It keeps no key.** Nothing is added to the registry entries, certificates or public logs. The holder is told by a notice (`card_frozen`, design document §1.11).
4. **The signer gets the current key.** It fetches the frozen head's header, opens its envelope and gets the current content key. **The press serves that header to the signer of a valid freeze whatever the head's allowed-recipient list says (R3-H1)**, and readers have already refused any head whose list omitted the issuer (§4.3).
5. **The signer's device builds the revoked version** on the frozen head, signs it and sends it as an ordinary update. **The press writes nothing into the card.** When the revoked version is certified the freeze ends.
6. **The holder is not locked out (H8).** During a freeze the only update accepted is a **key change signed by the committed recovery key, once per freeze (R3-M6)**, which raises `subcard_epoch` (by 1), **keeps the same content key** (the readers check that `K` still opens the frozen head's `key_commitment`), and commits a new recovery key. It does not change the content, so the revocation race does not return; the issuer's envelope still opens. A thief of the holder's daily key therefore cannot block the owner's recovery.
7. **Length.** The freeze lasts **7 days**. It may be renewed **once** (14 days at most) by a new order from the same signer. **After any freeze ends without a revoked version (with or without a renewal), the card cannot be frozen again by the same signer for 30 days, and for anyone other than the issuer the cooldown applies per card: no named party may freeze it until the 30 days have passed (R3-M6).** A refused freeze returns **`FREEZE_COOLDOWN`**. The signer can still revoke directly (a complete revocation, item above), or send an order that already carries the finished revoked version. A renewal cannot shorten the freeze. **While the card is frozen the press accepts a complete revocation signed by anyone who is allowed to revoke the card, not only the freeze's signer, and that revocation ends the freeze (R4-M1; `press_registry.md §5.4`).** A named party who is friendly to the member therefore cannot freeze a card to shield it from the issuer's revocation. The signer of the freeze finishes it with the revoked version of item 5; anyone else allowed to revoke may send their own. **Such a revocation is dated now, so the date-setting party must use its recovery key to set an earlier date (§7.1, R5-L9).**
8. **Cancel.** The signer's **current** key can cancel its freeze (`{v: 1, kind: "freeze-cancel", net, card, order_id, key_ref, signed_at, expires_at, signature}`, context `mcp/revocation/v1/cancel`, same 10-minute expiry). A rotation of the issuer's key with `rotation_kind` `compromised` or `recovery` (§4.2) **ends every freeze made with older keys** at once.
9. **Limits.** Each issuer (and each named party) has a limit on **open freezes**, default 20 (`limits`). Capacity is **reserved for complete revocations**, which need no freeze and are never counted against it, and the revocation-order endpoint checks the signature first and then applies a per-signer allowance (`press_registry.md §10.2`, M11).
10. **Verifiers are told (H8, Phase 3.5 answer 5, R3-M11).** The freeze stays private to the presses: it appears in no entry, certificate or public log. **A press gives anyone with a valid fetch proof for the card** (§6.3), in every head response, a **signed answer** `{v: 1, kind: "revocation-pending", net, card, pending, frozen_since, freeze_until, press, as_of}` (context `mcp/registry/v1/pending`, signed by the press attestation key), with `pending: true` or `false` (`frozen_since` and `freeze_until` are null when false). A verifier that has the content key always sends the proof, for the card and for each card above it, even when the holder sent the blob directly; **without a signed answer the result is `unavailable`**. With `pending: true` software returns `revocation_pending` for the card itself, and for a card above it only as §7.1 says (R4-H3): the answer carries `frozen_since`, and a card certified before that time shows the freeze as a note. **A freeze, a renewal, a cancel or an expiry clears the head cache at once, like a commit, and the 60-second limit applies to the pending answer too (R4-M12)**, so a cached "not pending" cannot outlive a freeze. This resolves the earlier conflict between this document and `press_registry.md §7`: private from the registry and the logs, visible to those who can already open the card.
11. **An offline signer** has to come back once, to finish steps 4 and 5.
12. **Error order (R3-L2).** Until the press has checked that the requester is allowed to act on the card, it returns one generic refusal (`REFUSED`) for every reason, so a stranger cannot learn from `CARD_FROZEN`, `FREEZE_COOLDOWN`, `RECOVERY_KEY_MISSING` or `SCID_IN_USE` that a revocation is coming or that a card exists. The specific codes are returned only to a requester who passed the permission check. **The press refusal codes in one table (scan 2 item 4.1):**

| Code | Meaning |
|---|---|
| `REFUSED` | Generic refusal before the permission check |
| `CARD_FROZEN` | Ordinary update or key change while frozen |
| `FREEZE_COOLDOWN` | A new freeze inside the 30-day cooldown |
| `CLOCK_SKEW` | A `signed_at` is more than 2 minutes ahead of the press clock; carries the press time |
| `PRESS_CLOSED` | The press is `CLOSED` (empty store, or a restore that left it closed); nothing is served (W95) |
| `PRESS_DEGRADED` | An ordinary write while the press is `DEGRADED`; carries the press time (W95) |
| `SCID_IN_USE` | The DID identifier is already registered |
| `RECOVERY_KEY_MISSING` | A card used to issue, or a policy or root, lacks a recovery commitment or receiving key |
| `DELETION_LATEST_VERSION` | Deletion of a latest version |
| `ALLOW_LIST_INCOMPLETE` | The allowed-recipient list omits a required recipient |
| `POLICY_REVOKERS_MISSING` | A policy used to issue lists too few revokers |
| `REVOKED_FINAL` | An update clears the revoked flag |
| `BACKDATE_NOT_ALLOWED`, `REVOCATION_DATE_IN_FUTURE` | A revocation date breaks §7.1 |
| `SEALING_KEY_STALE` | A request sealed to a key older than the current one (`press_registry.md §8.1`) |

13. **State combinations (R4-M11).** The rules for the cases the numbered items do not say:

| Combination | Rule |
|---|---|
| Recovery hold + revocation | A revocation is always accepted during a hold (§3.2) |
| Freeze + the holder's deletion order | Refused during the freeze (§6.2) |
| Freeze + the signer is revoked or changes key | Anyone allowed to revoke finishes it (item 7) |
| Freeze + recovery | The content key stays the same; the wallet tells the owner to change it once the freeze ends (§3.5) |
| Thief's daily-key revocation + recovery | DID keys are fixed after revocation, so a member's recovery key cannot undo it (§3.5, risk 18) |
| Successor link + backdated issuer revocation | The link's certificate time is compared with the date like any card's version 0 time (§7.1): a link certified on or after the date is not confirmed |
| Community key change + revoked card | The update carries the current ancestor keys in its request as `ancestor_keys: [{press, sealed}]`, sealed to the readers and not stored (§7.1, R5-M4) |
| Epoch + freeze | +1 with the recovery entry (§7.2 item 6); no other rule |

Presses taking part can infer that an order is a revocation. That must not appear in the certificates or public logs. In alpha, with one press, the order is checked and the freeze recorded in one transaction. In beta the order goes to every press (the key inside it is sealed to the readers only), and every press refuses ordinary updates to the card while the freeze stands (`press_registry.md §5.4`).

**Dates.** The revocation date inside the card is stated by the issuer and can be backdated. Verifiers show **both** the stated date and the certificate time (L8).

**Beta.** Each press that saw a revocation keeps a private final flag for that card and refuses any update that clears the revoked flag (`REVOKED_FINAL`); updates by permitted parties that keep it revoked, and deletion orders, stay allowed (§7.1). Issuer wallets watch the entries of cards they revoked. A verifier may run a full-history check over the proof parts (M2).

### 7.3 After revocation: the successor link

A revoked card never reactivates. It may carry a **link** to a new active card. Rules (Phase 0 Q2, Phase 3 Q4, review-2 H3):

- The link is advice until **both cards agree** (§3.5). The old card's latest version is revoked and carries the issuer-signed `successor` field; the new card's proof part carries `replaces`. The new card must verify fully by itself, have the **same policy**, and **name the old card**. It must have the **same issuer, or, when the old issuer's card is revoked, an issuer or link signer the policy lists** (R4-M2, R5-H2).
- **Only an issuer-signed link moves an identity.** The link is `{v: 1, kind: "successor", net, old card id, new card id, old version, issuer key_ref, signer}` signed with the issuer's **current** key (context `mcp/card/v1/successor`), or with the issuer's **recovery key** (`signer: "issuer_recovery"`, with `recovery_public_key`, §4.0) when the per-issuer daily limit is exceeded. **If the issuer's card is revoked, a party the policy lists in `parties.link_signers` and that is not revoked signs it instead with its own current key (`signer: "policy_party"`, `key_ref` its own; R4-M2, R5-H2), or, above the daily limit, with its own recovery key (`signer: "policy_party_recovery"`, with `recovery_public_key`; R5-L7)**. **Permission to revoke does not by itself give the power to sign a link or to be the issuer of the new card;** a member covered only by the rule "all cards under this policy may revoke" has neither (R5-H2); the daily limit counts per signing party. The issuer, or that party, builds it into the old card's revoked version, using the update rights it keeps on a revoked card (§7.1). **The first link has its own allowance outside the 50 versions and 5 a day (R5-M5).** **A link whose certificate time is on or after the effective date of a revocation of its signer does not count (R4-M11)**, the same comparison as for any card (§7.1). No waiting period is required, and no co-signature for a single link.
- **Notice and suspension.** A `successor_link` notice goes to the old card's `security` queue and to the holder's other channels. A rotation with `rotation_kind` `compromised` or `recovery` suspends links made since `compromised_since` until the new key confirms them (§3.5); sites keep the old binding so the move can be undone.
- A link signed only by the holder, or present in only one of the two cards, is shown as **"claimed by the holder"** and moves nothing. Two links naming the same old card cannot both count: the one in the old card's latest version wins, and the issuer may correct it later.
- **The new card's holder sends the old card's current content key** when claiming a move, so a site can read the old card's link even if its key changed before the revoked version (R3-L11).
- Sub-cards, issuer rights and open offers never follow a link. They are registered fresh on the new card.

---

## 8. What each party can see

| Who | Sees |
|---|---|
| Someone scanning the registry | Hashed entries, and when and how often each changes. No DIDs, no contents, no key envelopes, and no sign of which are revoked or which changed keys (`did_log` is a hash that changes with every entry). Deletion orders are public entries (§6.1) |
| Someone who knows a DID | When that card changes, and its public keys. Not its contents or whether it is revoked |
| Someone with an older content key | The above, plus any old versions they kept. They are told not to rely on the card |
| Someone shown the card | The card, its future versions until the key changes, and its status. Also its policy and every card above it (§10). **They can link the person across sites by the DID.** If they keep the content key they can read later versions and all ancestors until the keys change |
| A verifier or login site | The same as "someone shown the card", plus the presentation (§2.2). It cannot pass the presentation on as live proof |
| Relays and logs between them | A DID at most. Sizes, timing and route ids |
| Presses that did not read it | The DID log, the public key, who signed updates, and lookups. Not its contents |
| Presses that read it for a policy check | The card **and every ancestor card** (policy, issuer, community). See below |
| Every press, for a freeze | That a revocation order exists for a card (§7.2). Not the content. Anyone with a valid fetch proof for the card receives a signed `revocation_pending` answer, pending or not |
| The press, for header fetches | Which issuer or named party fetches which card's header, and which verifier checks which card. In alpha it knows this anyway; in beta non-reader presses would learn it too (R3 metadata note) |
| A press, for mailbox lists | The device keys of each card that registered a mailbox recipient list (M7): it knows each card's devices, not their documents |
| The hosting provider and its account holder | Everything the press can see: it runs the code and holds the press keys |
| The wallet service | A random `wallet_id` slot with its devices and recovery backups, and, separately, per-card manifests. It holds **no account that links cards**: no table, token or call joins a card to a slot (`wallet.md §4.1`). What it can still infer is by timing, padded blob size and, with the relay, push tokens (`wallet.md §4.1` item 7). It cannot read the keyring or forge a manifest |
| A scanner who knows card ids | Cannot fetch headers or envelopes: header fetch needs an allowed recipient (§4.3, M13) |
| Former viewer | Versions they had keys for; when the card changes; the device list until the key changes |

**Network transport (W117).** Alpha: every wallet connection to infrastructure goes through OHTTP via the relay (press reads and Matrix fetches included; Direct only in tests). Beta: native Tor on iOS, Android and desktop; the browser stays on OHTTP. Until beta, OHTTP does not hide IP addresses from one operator who runs both the relay and the gateway. See `press_registry.md §1.4`.

**In alpha one person may run the press, wallet service, relay, DID host, off-site store and committee.** The separations in the table then do not exist. Communities must be told this as one fact (§14).

**One key opens every version, so reader presses gain lasting access.** Each update goes to the readers (alpha: the one press). In beta, two presses read each update, one of them chosen by rule, so after ten updates nearly every press has held the key at some point. Presses must discard it after each check, but nobody can prove that they did. A reader also receives the keys of every ancestor card the update needs (policy, issuer, community), so the lasting access extends to those cards too. Changing the content key resets it for that card; for an ancestor it takes a key change of that card (§10.2). Today's design has the same exposure, because a press reads each card it updates. Using new readers each time is the chosen approach (David, 2026-12-30), so no pair has lasting control over a card.

**Update frequency.** Scanners cannot tell which card is updating. Someone who knows a card's DID can, because they can compute its card id. This is accepted (Phase 3 risk 13). If it were not, the registry could list cards by a hash that also uses a secret inside the card, so only people shown the card could find its entries.

**Timing.** On a quiet registry, activity can be linked by timing: a new card certified while an offer was open is a candidate member of that offer's community (design document §2.8).

---

## 9. Effect on the rest of the specs

`press_registry.md` (version 0.10) reflects this format. Version numbers: this document and `press_registry.md` are both 0.10.

**Sub-cards and open offers are designed** in `plans/private-card-format/design-subcards-open-offers.md` (revision 7, authoritative for both). In short:

- A **sub-card** is a signed document plus a one-way registry entry. It has no DID, no blob, no content key and no directory in the primary card. The primary card holds only `subcard_epoch` (a number the holder can raise to invalidate all older sub-cards).
- An **open offer** is a signed core and details inside an encrypted package opened by a link key, plus one public registry object that shows only existence, state, epoch and blob hash. Counters are private to the press. A claim writes only the new card's entry.
- Neither is a card, and neither follows a successor link (§7.3).

Still to change if adopted: ADR-006, `object_specs/ipfs_card.md`, `protocol-objects.md` §1 to §5, `key_rotation.md`, messaging and login. They all assume that the public key opens the card. The full list is in the design document §3.2 (Phase 4).

---

## 10. The chain of trust

Checking a card means also reading its policy, the issuer's card, and so on up to a trusted root. Those cards are private too, so whoever is shown a card needs their content keys as well.

### 10.1 How the keys are shared

Each version of a card carries an **ancestor list** inside its encrypted proof part, **inside the signed proof body** (crypto review M2). It is not a separate object and it has no signature of its own. For each card needed to reach the root it gives the card id, the version relied on, that version's `blob` hash, and its content key.

- **The holder still sends one key.** It opens their card, and the card holds the keys to the rest.
- **The list is signed** along with the rest of the card. A swapped key or version fails the signature or the hash check.
- **Every reader and verifier checks each ancestor in three steps:** fetch its entry and check that `blob` matches the ancestor list; check that the listed key opens it (and matches its `key_commitment`); check that its inner DID identifier, version and `prev` equal the entry's (the inner version rule). A list taken from another card by the same signer fails, because it is inside this card's signed body.
- The reader presses open the chain the same way.
- Ancestor keys come only from that ancestor's **current** key envelope, never from a holder's say-so.

**The policy reader rule (W60, Phase 5 Q-policy-source).** A verifier or press obtains a card's policy from the card's own ancestor list, never from a say-so:

1. The proof part names the policy as `policy: {scid, version}`. Find the ancestor entry whose `scid` and `version` equal it. **There must be exactly one**, and its `card` must equal `H("mcp/card/v1/id", scid)`. No entry, two entries or a wrong card id mean the policy is unknown, and the reader fails closed (a press answers `POLICY_UNKNOWN`; a verifier returns `issuance_policy_unavailable`).
2. Fetch that version's registry entry and check that its `blob` equals the entry's `blob` (the three steps above).
3. Open the policy card's proof part with the listed key and check it as for any card (hash, signatures, inner identifiers). Then open its content part with the same key: the content hash must equal `content_ct_hash`, the content commit must match, and the content must be present (a deleted or missing content part also means "unknown").
4. The policy document is the member `fields["mcp.policy"]` of that content part. Parse it with the schema of §4.8: unknown members, a `v` other than the reader's own, or a party whose card id is not `H(scid)` make the policy unknown.
5. **Which version.** A card relies on exactly the policy version it names. A new policy version applies to a card only when that card's next version names it (a press reads the version named by the version it is checking). Whether a revoked or deleted policy version still lets a card be `valid` is decided by §6.1 and §7.1, not here.

The reader does not walk the policy card's own ancestors for this read; chain checks of the policy card (is it revoked, does its own chain reach a trusted root) are the chain rules of §7.1 and `process_specs/card_validation.md`.

This matches today's `ancestry_pubkeys`, which gives the same access using public keys.

### 10.2 When a community changes its key

**Plainly: changing a community's key does not reliably cut anyone off from community cards** (Phase 3 Q5, M1). A person cut off from the community card gets the new key from the next member they meet, because every member who shows a card includes the community's current key. Changing the key hides only later versions from people who never see the new key. Exclusion works for a **member's own card** (§6.5), not for ancestor cards.

It also causes an outage. While members' wallets have not collected the new key, every member is unverifiable. Anyone who holds the community's keys can cause that on purpose.

**Decision: avoid community, policy and issuer key changes in alpha.** Treat them as routine or emergency only, and make them in two steps: deliver the new key to members first, then publish the version that uses it. Issuers must back up their list of issued cards, because nothing else can produce it.

Two different questions need two different versions of the community's card:

| Question | Version needed | Key |
|---|---|---|
| Did this card follow the policy when it was issued? | The policy in force **at issuance** (`card_protocol_spec.md`, "Policy compliance is always anchored to `policy_id`") | In the member's card already |
| Is the community or issuer card still good **today**? | The **latest** version | The current key |

"Still good today" does **not** mean "not revoked or frozen today" (R4-H3). It means that the latest version opens (so a changed key not yet collected gives `chain_unconfirmed`), and that the revocation and freeze state of each card above is applied **by the one table of §7.1**: compare each card's governing effective date, and any freeze, with the **version 0 certificate time of the card below it**. A card issued before the date stays `valid`; a revoked or frozen ancestor never makes an earlier member invalid or pending by itself. The old reading, in which any revocation of an ancestor made every member invalid, is withdrawn.

So after a community changes its key, members need the new one, or people they meet will get `chain_unconfirmed` (§7.1).

1. The community's device seals the new key to each card it issued, as a notice in each member's mailbox (design document §1.11, queue `keys`). The copies wait with the presses until collected. Nothing is added to the registry entries.
2. Each member's wallet collects it automatically.
3. The wallet includes the current key whenever it shows the card. The member's card does not need reissuing.
4. An issuer further down the chain passes the new key on to the cards it issued in the same way.

A member whose wallet has not collected the new key cannot fully prove their card until it does. The same key is needed to update a card, because updates are checked against the current policy. Open offers carry stale ancestor keys after such a change; the issuer rotates them (design document §2.6).

This makes changing a community's key a real event for everyone below it. It should be rare.

### 10.3 What this means for communities

- **Community cards are private from the public, not from people its members meet.** Everyone shown a member's card can read the community's policy and every card above it. Changing the key hides only later versions, and does not exclude people (§10.2).
- **An issuer's own card is exposed the same way.** Like every card it holds no personal details (it verifies one thing: that the holder has this standing in the community), so exposure reveals that, and the issuer's DID. A new person taking over the work gets a new card; cards are never transferred, and the old one is revoked.
- **A policy version cannot be deleted without cost.** Cards issued under it could no longer be fully checked, and verifiers return `issuance_policy_unavailable` (§6.1). Such a deletion should warn how many cards depend on it, where the community knows.
- **The app-certification branch is public by design** (Phase 2 Q3). Its DIDs and content keys are published through the governance record's app list (`press_registry.md §8.1`), with no exception in the registry.
- **Cards get slightly larger,** by roughly 200 bytes for each ancestor.

### 10.4 Alternatives not chosen

- **Making community and policy cards public.** Simpler and closer to standard tools, but ruled out: they should not be public (David, 2026-12-30).
- **A press-certified summary of the chain.** Ancestors would stay hidden from verifiers, but verifiers would have to trust the presses for it. It could be offered later to communities that need more privacy.

---

## 11. Open questions

Most questions were answered between 2026-12-30 and 2026-12-31 (§1.1). Closed: fetch proof required (Q11); DID host for now (Q5); the update-frequency exposure is accepted (§8); a revoked card never reactivates (§7); sub-cards and open offers are designed (§9); **Q2** (the committee is 2-of-3 on separate keys, accepted by the owner; see `press_registry.md §8.1`); **Q6** (freeze: 7 days, one renewal, §7.2). Remaining:

1. **`[pending owner: P3.5-8]` Names.** Who is the second committee member, and who is the independent holder of checkpoints and governance records? Two different people, neither running the press. David is talking to candidates. **Alpha may ship with one person holding two committee keys (§14, risk 23); the ideal, which the owner is working towards, is separate people. This does not block alpha.** The holder must be named in governance record version 1 (`press_registry.md §8.1`).
2. **DID method.** Is it acceptable to depend on a draft of `did:webvh`, and to wait for it to be final before real use? Alpha uses ML-DSA only with the Ed25519 fallback (§3.4). One library is known to read 1.1.
3. **Beta carrying of the issuing flag** (§7.1, H6): how readers other than the alpha press learn that a card is used as an issuer, policy or root. Phase 4.
4. **Hardware for recovery and committee keys** (§3.5, L8): confirm a device that signs ML-DSA-44 inside the device before promising a hardware key.
5. **Issuer-signed fields (R3-M5), required before beta.** A field only the issuer may change should carry the issuer's signature over card, field, value and version, so a verifier of the latest version can see who set it. Alpha discloses the gap (§14, risk 20).

---

## 12. Tests to add to the prototype

**Numbering.** Tests 1 to 18 are below. **Tests 19 to 84 are in `plans/private-card-format/design-subcards-open-offers.md` §3.3** (sub-cards, open offers, and the review fixes of revision 2). **Tests 85 to 129 are new in version 0.4** and cover the Phase 3 security review; some of their wording is amended in 0.5 where the second review changed a rule (numbers kept). **Tests 130 to 169 are new in 0.5** and cover the second review. **Tests 170 to 207 are new in 0.6** and cover the third review and the consistency scan; some wording of earlier tests is amended in place where a rule changed (numbers kept). **Tests 208 to 238 are new in 0.7** and cover the fourth review; tests 102, 124, 130, 143, 145, 147, 154, 177, 178, 179 and 189 are amended in place. **Tests 239 to 257 are new in 0.8** and cover the fifth targeted check; tests 145, 153, 154, 208, 211, 212, 220, 221, 222, 224, 229 and 236 are amended in place (numbers kept). Press-network rules have their tests here as well (marked PR) so that the numbering stays in one place; `press_registry.md §11` lists the scenario tests for voting.

1. Scanning the full registry reveals no DID and no link to a stored card.
2. A person with only the DID can check a signature but cannot read the card.
3. Showing a card through a logging relay leaks no content key.
4. An old version shown after an update or a revocation is detected.
5. A blob built to open as two different cards is rejected.
6. After a deletion order, no press serves the content, and the card's current version still checks.
7. After a content key change, a past viewer is told they no longer have access and must not rely on the card, whether or not it was then revoked. The software never falls back to an older version.
8. A revocation succeeds while the holder is submitting updates continuously (see 101).
9. A press that is not a reader can check a signature but not decrypt.
10. A verifier given one content key can check a card all the way to the root.
11. After a community changes its key, a member whose wallet has collected the new key can prove and update their card without reissuing. One whose wallet has not gets "community status cannot be confirmed".
12. A card with an altered ancestor key or version is rejected.
13. From the registry and public logs, **including the timing of checkpoints**, a revocation cannot be told apart from an ordinary update (see 171).
14. After a holder changes the content key, the issuer can still get it and revoke.
15. A `did:webvh` 1.1 DID using only ML-DSA-44 can be created, change keys with a next-key commitment, move host and resolve. (Passes in Phase 1.)
16. A shortened DID log is detected using the registry.
17. A deletion order from someone the policy does not allow is refused.
18. After a holder deletes a negative note they are allowed to delete, verifiers still see that one existed.

**Tests 19 to 84:** see the design document §3.3.

**New in 0.4 (Phase 3 security review)**

*Formats and crypto*

85. (§4.0) The three test vectors reproduce byte for byte; an id built with a bare `SHA3-256` instead of the labelled `H` is rejected; the card id uses the identifier only, not the DID text.
86. (crypto H1) A signed proof moved to another card or version, or re-encrypted as a newer version, is rejected: the signature covers the version and `prev`, and the AAD binds net, card id, version and label.
87. (crypto H2) The latest version's missing content part is a failure; `deleted` is returned only with a certified order for a non-latest version; a content part that is the text "deleted" is a different result.
88. (crypto M1, review-2 H2) A content key change is a new version with a new `prev`: the **issuance block** stays valid and unchanged, the updater signs again, and only `content_ct_hash`, `blob`, the envelopes and the updater's signature change. The issuer's creation signature is made before encryption.
89. (crypto M2) The ancestor list is inside the signed body: a list grafted from another card fails; an ancestor whose blob hash, key or inner DID and version does not match is rejected; no plaintext copy of the keys exists.
90. (§4.3) The registry entry contains no envelope; the blob hash covers `envelopes_hash`; deleting an old version's envelopes keeps its entry valid; the latest version's envelopes cannot be deleted; an issuer envelope that opens to a different key than the commitment is refused.
91. (L1, L2, review-2 L1) The commitment differs between the proof blob and the content blob and between versions; one blob cannot open under two different AADs, **because the commitment itself contains `aad_hash`**: the review-2 construction (one ciphertext, one key, opened under version 3 and version 5) is refused.
92. (M16) Two blobs for the same recipient carry different tags; the recipient finds its envelope by trial opening; a holder of stored blobs and a community's DID cannot group them.
93. (M5) `did_log` is a hash that recomputes from the log's versionId and the blob; a scan cannot count a card's key changes; a key change looks like any other update.
94. (M4, M15) A fetch proof works at one press for one card for a short time; a replayed proof, a proof for another press, and a proof sent in a URL are refused; a press added later can check proofs; a registered public key that does not derive from the content key is refused.
95. (L3) A signed object with a duplicate key, an unknown field, a non-canonical form, invalid hex or invalid UTF-8 is rejected.
96. (L4) Envelopes in certified headers are deterministic and checked by readers; every envelope made for showing a card is randomised (two shows of one card differ); a content key not from a secure generator is refused where checkable.

*DID keys, recovery and notices*

97. (H7) A key change signed only by a webvh update key (Ed25519 fallback included) is refused; it needs the previous ML-DSA card key or the committed recovery key; the "recovery process" exception is absent; a log that does not extend the certified one, or whose identifier does not hash to the card id, is refused.
98. (H1, Q1, review-2 H4) A rotation by the committed recovery key keeps the same DID: every card the issuer issued stays valid; an uncommitted key is refused; an issuer, policy or root card without a committed recovery key is not accepted. **Envelopes sealed to the lost receiving key are not opened by the recovery signing key; the issuer opens them with the recovery receiving key (test 130).** (0.6: a thief cannot replace the recovery receiving key; test 176.)
99. (H6, review-2 H1) A key change posts a notice sealed to the previous receiving key and collectable with the previous signing key for 30 days; when a thief rotates first **and tries to drop or replace the recovery hash, the press and the verifier refuse the entry**; when a thief rotates and keeps the hash, the owner sees the notice and takes the DID back with the recovery key; the recovery key is not in the keyring backup.
100. (H6) The wallet writes new keys and the content key to the keyring and gets confirmation before it submits a rotation or a content key change. (Implementation test.)
101. (H4, test 8) A revocation succeeds when the holder changes the content key in every update: the order names a certified version V; the freeze refuses ordinary updates and ordinary key changes (the one exception is test 134); the issuer's header fetch works even if the holder left the issuer out of the list (test 170); the press store holds no content key; the issuer opens the head's envelope, builds and sends the revoked version; the freeze ends.
102. (H4) A second order cannot replace or shorten a freeze; **one renewal by the same signer extends it to 14 days at most**; an order with zero lifetime, another network id, or another card cancels nothing; the holder gets a `card_frozen` notice. The 7-day length is final (Q6). (The cooldown is tested in 150 only, R4-L10.)
103. (M2, L8) A version that clears `revoked` is refused (`REVOKED_FINAL`); a revoked card can still receive an update from a party its policy allows (not the holder), **under the same update rules as any card**, as long as it stays revoked, and then older versions can be deleted; verifiers show both the stated revocation date and the certificate time.
104. (Q7, M3) No special redaction path exists: an update by a party the policy does not allow is refused even on a revoked card, and one that changes a frozen integrity field (§7.1) is refused; a deletion order naming the latest version is refused (`DELETION_LATEST_VERSION`).

*Presentation, results and links*

105. (H5) A presentation shown to one verifier and forwarded to another fails (wrong `verifier`); a reused or unknown nonce, a `key_hash` that does not match, or a stale `issued_at` is refused; a one-way message with no nonce is not accepted as live proof.
106. (H3, Q4) An issuer-signed link moves an account to a new card with no waiting period **once both cards carry it (tests 136 to 139)**; a holder-only link is shown as "claimed by the holder" and moves nothing; the new card must verify by itself with the same issuer and policy and name the old card; sub-cards, issuer rights and offers do not follow.
107. (M9, review-2 M4) Verifiers return the thirteen results of §7.1 and no others, in the priority order given there, with `invalid` carrying a reason code; a cached card is never returned as current; a refused fetch proof plus a changed head is `unreadable`; the highest version seen per card is remembered; a long login session is re-checked.
108. (L2) A DID that moved host verifies by identifier; a host not in the governance record is refused; a name in the path is rejected.
109. (L3) No two cards share a receiving, update or recovery key or a recovery commitment.
110. (§1.2) A card with a field that carries personal details, or free text in the proof part, is rejected by the readers; there is no role-card type and no transfer operation.
111. (M1, Q5) After a community key change, a person cut off from the community card still obtains the new key from the next member; the two-step delivery works; alpha policy forbids such changes.

*Deletion*

112. (§6.1) Presses stop serving content only after the deletion order is certified; a bogus order that fails the reader check hides nothing; an order mixing allowed and refused versions is refused whole; each press returns a receipt; the order reaches the journal and backups within the deadlines.
113. (§6.2) A holder cannot delete a version whose content part holds a field written by another card; the issuer can.
114. (M13) A card issued under a deleted policy version returns `issuance_policy_unavailable`, never `valid`; the deletion needed a signed reason.

*Press network (PR)*

115. (PR §6.2) With one press the reader set is that press alone; with `n >= 2` the two-pass vote runs even when `f = 0`.
116. (PR §5.7) A certificate verifies with the data in it and the governance chain only; an alpha certificate has the bytes of a beta `commit`; the reader class is absent from certificates and logs; certificate time is the (f+1)-th smallest clock reading.
117. (H8, review-2 M6, R3-H2) A checkpoint is published on the **fixed cadence of `press_registry.md §3.2`** (every 60 seconds when the log grew, and hourly), **never because of the kind of action**, to the independent holder, who checks it extends the last and counter-signs; a certificate carries the log size and root; certificates of a retired press key count only with an inclusion proof in its `final_checkpoint` from the governance record's `retired_presses`.
118. (H10, review-2 M8) Restore from a backup older than a revocation, a key change, a deletion order and a full offer: the journal replays blobs, DID logs, freezes, deletion orders, token checks, mailbox items and the adopted governance version in order; **blobs deleted by an order replay as tombstones and count as success**; one failed item keeps the press closed; a journal shorter than the published checkpoint refuses service until the committee-signed gap procedure is applied (test 149).
119. (H2, Q3, Q2) The app-list key and the login-site key cannot change presses, roots or the committee; a record signed by fewer than 2 of 3 committee keys is rejected; the records are published at a second place the press does not control. **The delay rule is now counted from the independent holder's time stamp (tests 140 to 143), not from `not_before`.**
120. (M8, Q10, review-2 M1) After a record expires, trust-reducing actions (revoke, deregister, delete, remove a press, **recovery-key rotation**) still work and are certified validly, nothing else does, and verifiers return `governance_expired` for anything that depends on the record; alerts fire at 30, 14 and 3 days; no record lasts more than 90 days.
121. (M11) A DID log cap leaves room for an emergency key change; a large forward clock jump is refused for ordinary writes and does not block revocations; an off-site store failure returns `committed_not_backed_up` with an alarm for trust-reducing actions; heads are served from a cache outside the Durable Object.
122. (M14) A server signs for an app only after attestation bound to the same nonce, holder and key; a T1 app sub-card is shown as "app not verified"; an expired app list is refused.
123. (M10) The off-site journal is encrypted before it leaves the press with a key kept elsewhere; claim detail is dropped when no longer needed for retries.
124. (L5, R4-H4) The press sealing key rotates monthly and old keys are destroyed **only after a newer key has been published**; the press publishes its keys itself, signed by its certificate key (`press-sealing-keys`); the governance record no longer lists them (tests 217, 218).
125. (L6, L7) CI pins the did:webvh library exactly, passes `did:webvh:1.1`, and runs our own verifier against serialised logs; `wipe`, `rawPut` and `setClock` do not exist on the production class.
126. (M4, M7, review-2 M10) An offer claim yields a press-signed receipt `{net, offer_id, card_obj, claim_no}` for the holder and issuer; two cards with one number, or a number above the limit, show misconduct; a rotation marked "compromised" (**and every recovery-key rotation**) freezes open offers signed by older keys until the new key confirms each with `action: "confirm"`; "list my offers" is authenticated. (Design document §2.6.)
127. (H9) Collection and cursor moves are signed by a device sub-card with a narrow capability; the primary signs a manifest only when devices, keys or the epoch change; there is no 24-hour refresh rule; a thief's early deletion of notices still fails. (Design document §1.11, §1.12.)
128. (M6) `wallet_id` is random, the account key can be replaced, and every full recovery replaces it; approvals and cancellations in the recovery spec use it, not a card key.
129. (L1) A primary's revocation does not trigger automatic bulk deregistration of its sub-cards.

**New in 0.5 (second security review, Phase 3.5)**

*Recovery, keys and issuance*

130. (H4, R3-H4, R4-H1) An issuer who lost the whole keyring and every backup **and has no list of its cards, and starts with only the DID and the two paper keys (recovery signing key and recovery receiving key), fetches her own card's header with a recovery-key challenge (test 208),** recovers the DID with the recovery key, reads its issued-card index from the press (sealed to the recovery receiving key), opens every issued card's header with the recovery receiving key, publishes a new receiving key in the recovery entry and then freezes, revokes and updates again. After a theft recovery the content and receiving keys are changed, and old receiving keys are destroyed only after every card whose head names them has its key backed up.
131. (H1) A thief who rotates first with the daily key cannot leave out, replace or move the recovery hash: presses and verifiers refuse the entry over the whole log; the owner then recovers. An entry signed by the recovery key must commit a new, different recovery hash. A member with no recovery key may add one, and then only the recovery key can change it.
132. (H2) A latest version signed only by its holder, with no valid issuance block, is `invalid`; a block grafted from another card or with a changed issuer or policy fails; a block whose issuer key was not valid when version 0 was certified fails; every version's block equals version 0's.
133. (H5) A retired key cannot sign a card update, a revocation order, a freeze, a cancel, a deletion order or a successor link; each is refused inside the transaction; a card update by a revoked updater card is refused; historic keys still verify objects certified earlier.
134. (H8) During a freeze a key change signed by the recovery key, with a raised epoch and the **same** content key and a new recovery commitment, is accepted; one that changes the content key, or is signed by the daily key, is refused (`CARD_FROZEN`).
135. (H6) A holder's daily-key self-revocation of a policy card, a root card, or a card that has issued others is refused; the recovery key, or the issuer above, may revoke; a member keeps self-revocation by the daily key; a card is treated as issuing by function, with no type field.

*Links*

136. (H3) A link counts only when the old card's latest version is revoked and carries the issuer-signed `successor`, and the new card's `replaces` names it; either alone is "claimed by the holder".
137. (H3) The issuer's key must be current when the old card's entry is certified; two links naming one old card and two new cards cannot both count; the issuer can correct the pointer later.
138. (H3) Above the per-issuer daily limit a link is refused unless signed by the issuer's recovery key; each link posts a `successor_link` notice to the old card's `security` queue and the holder's other channels.
139. (H3) A `compromised` issuer rotation suspends links made since the stated time until the new key confirms them; sites keep the old binding and can undo.

*Governance, checkpoints and results*

140. (H7) A record backdated by its signer takes effect only after the independent holder's first-publication time stamp plus the delay; the holder is the one named in the **previous** record.
141. (H7) The delay applies to a new committee, new root policies, new limited keys, new DID hosts, a new independent holder, a changed `f`, new presses and new rules; removing a press takes effect at once.
142. (H7) A record the holder has not seen returns `governance_unwitnessed` until the longer unwitnessed delay (measured by the client from first sight) has passed; until then clients keep the previous record for trust-adding parts.
143. (H7, R4-M4) If the holder is offline the network can still change governance after the fallback delay; the holder cannot block a change forever, **and a receipt dated in the future does not postpone it (test 223)**.
144. (M1) A revocation or a recovery-key rotation certified after governance expiry is accepted and not skipped; other entries after expiry are refused; a verifier never falls back past a head whose certificate fails.
145. (M3, R3-M9, R4-H2) After revocation the revoked flag, issuance block, `replaces`, `recovery_receiving_key`, ancestor list, policy, issuer, epoch, DID keys, revocation code and recovery commitment cannot change; only **the date-setting party or a higher card that is not revoked, by its recovery key,** can correct the date (both dates kept), and only the issuer, or a party the policy names when the issuer is revoked, can set `successor`; a verifier that has seen a card revoked rejects a later version or copy that does not show it.
146. (M4) Each result of §7.1 is reachable by one test path, and the priority order is applied when several apply.
147. (M5, R4-M10) The record gives a minimum list version; the current list is also published through the independent holder; a list **below `min_version`, or older than `max_age_days` (30)**, is refused; an app counts only if its card signatures chain to the root; a new login site is usable only after the **independent holder's receipt** shows its list was public for 24 hours (test 230).
148. (M6) The checkpoint, the leaf (certificate without `log`) and the holder's consistency check are defined and tested; an inconsistent checkpoint is a signed proof against the press.
149. (M8) A committee-signed gap procedure lists a lost journal range; affected cards need their issuer's confirmation before they count again; deleted blobs replay as tombstones.

*Freeze and revocation details*

150. (H8, R3-M6) After a freeze ends without a revoked version (with or without a renewal) the same signer cannot freeze the same card for 30 days (`FREEZE_COOLDOWN`), and no named party can either (cooldown per card), but the signer can still revoke directly; the issuer's current key cancels a freeze; a `compromised` rotation ends older freezes.
151. (H8) An order older than 10 minutes, or with an expiry beyond 10 minutes from signing, is refused; a replayed order id is refused for at least 30 minutes.
152. (H8, M11) The per-signer limit of open freezes refuses a further freeze while complete revocations still succeed; a revocation order signature is checked before any allowance is spent.
153. (H8, M2, R5-H2) A party the policy lists in `key_recipients` and in `parties.revokers` may freeze and revoke; a party covered only by the rule "all cards under this policy may revoke" may revoke a card completely but may not freeze it, sign a successor link, be the issuer of a new card or remove an envelope; a party that is neither listed nor covered may do none of these; a policy with more than six recipients is refused.
154. (H8, R3-M11, R4-H3) A verifier presenting a valid fetch proof (purpose `"status"`) receives a signed answer `{v, kind, net, card, pending, frozen_since, freeze_until, press, as_of}`, `pending: true` and `frozen_since` for a frozen card (result `revocation_pending` for the card itself; test 214 for cards above) and `pending: false` otherwise; a verifier with no valid proof receives none and cannot return `valid` (`unavailable`); no public entry, certificate or log shows the freeze.

*Other mediums and lows*

155. (M7) The press stores the primary-signed mailbox recipient list; notices are sealed to the listed device keys; the privacy table reflects it.
156. (M9) The wallet takes `verifier` only from the connection origin or a signed request and shows it; a `multi:` one-way message lists its recipients.
157. (M10) A routine issuer key rotation does not break open offers published under the earlier key; a `compromised` or recovery rotation freezes them until each is confirmed with `action: "confirm"`; `OFFER_FROZEN` carries a reason.
158. (M11, R3-L10) The limit table has a value for every item; header fetches are limited by card (counting only allowed recipients) and by network address; revocation orders are limited per signer after the signature check.
159. (M12) Every hash input of the table is covered by a vector generated after §4.7 is frozen, including the envelope, fetch proof, lists, checkpoint, offer package and orders.
160. (M13) A scanner holding card ids but no allowed-recipient proof cannot fetch any header; an allowed recipient can; the list is stored encrypted at rest.
161. (M14) The public deletion entry holds only `{kind, net, obj, order_hash, prev}`; the order is served against a fetch proof; a scanner cannot compute which deletion orders exist.
162. (M15) A head attestation has the fields of `press_registry.md §7` (including `v`, `tree_size` and `root`); its `as_of` is the Durable Object read time; a commit clears the cache in the same step; an attestation older than 60 seconds is refused; the attestation key differs from the certificate key.
163. (M16) After theft, recovery changes content and receiving keys; the issuer's list of cards certified under the stolen key and period is produced from claim receipts and notices; the recovery key may change the epoch.
164. (L2) The fetch proof carries `net`, `kind` and the named context; the fetch public key is covered by the update header and by `ClaimRequest`; a swapped key is refused.
165. (L3) A holder's envelope deletion order without the issuer's agreement is refused; an issuer's order is accepted; the latest version's envelopes are never deleted.
166. (L4) A beta reader approval signs the entry digest and `now`; two readers use the same `now`.
167. (L6) The `manifest_freshness` stamp has the format of design document §1.12 and cannot add or remove a device.
168. (L8) The recovery and committee key procedures state that ML-DSA-44 is required and do not claim a hardware key unless the device signs inside itself.
169. (L9) A revoked self-issued card has no permitted updater; the policy must say so (risk 14).

**New in 0.6 (third security review, Phase 3.7, and the consistency scan)**

*Header, checkpoints, DID log and recovery*

170. (R3-H1) A holder who omits the issuer, the issuer's recovery receiving key holder, a `key_recipients` entry or an auditor from the allowed-recipient list is refused (`ALLOW_LIST_INCOMPLETE`); the signer of a valid freeze can still fetch the frozen head's header; the freeze then ends in a revocation.
171. (R3-H2) Checkpoints appear on the fixed cadence only. A revocation, a freeze, a deregistration and a recovery rotation produce no early checkpoint and no checkpoint without a new entry; alarms and backup messages follow the same rule; an observer cannot tell which entries are revocations (extends test 13).
172. (R3-H3) A log entry with `deactivated`, a non-empty `witness`, a changed `method` or a changed `portable` is refused by the press and by our verifier; an uncertified later entry in a served log is ignored.
173. (R3-H3) `updateKeys` missing, with two keys, or not matching the previous commitment is refused; a missing `nextKeyHashes` counts as unchanged; `versionTime` earlier than the previous entry or more than 5 minutes ahead is refused; an epoch jump above +1 is refused.
174. (R3-H3) A thief who fills the 56 ordinary DID log entries or uses the 20 daily updates cannot stop a recovery-key entry: the 8 reserved entries and the daily recovery allowance are for the recovery key only.
175. (R3-H3) A valid recovery hold refuses every other key change and ordinary update for that card for 10 minutes, the recovery entry then lands, and a second hold within the hour is refused.
176. (R3-H4) An ordinary update signed by the daily key that changes `recovery_receiving_key` is refused, because its hash is carried in the DID log; a version with no envelope for the issuer's recovery receiving key, or for the card's own, is refused.
177. (R3-H4, R4-M5) The issued-card index holds one sealed item per issued card; it is not compacted until the issuer signs `issued-ack` **with the recovery key (a daily-key ack is refused)**; an issuer with no other list recovers it after recovery (with 130).
178. (R3-H5, R4-M6) At 1,000 versions and at the size limits, **the first revocation** is still accepted; an ordinary updater is refused from version 951; the daily limit does not refuse a revocation; the issuer gets `card_near_limit` at 800 versions. (After the revocation the 50 versions and 5 a day of §4.6 apply: test 226.)
179. (R3-H6, R4-M3) Lost press key: an emergency swap record to the standby press takes effect once the independent holder has seen it, with no 7-day wait and no confirmation by the removed press; a checkpoint signed later by the removed key is not accepted; **entries certified after the last counter-signed checkpoint are re-certified by the standby from the journal (test 222)**.
180. (R3-H6) Stolen press key: the same swap; the removed key's certificates count only with an inclusion proof in the holder's last counter-signed checkpoint.
181. (R3-H6) Planned change of the press certificate key by the same path; all three cases are rehearsed before the first real card.

*Signers, rotations, links and revocation rules*

182. (R3-M1) A request with `signer: "recovery"` is accepted only when the hash of `recovery_public_key` equals position 0 of the latest certified entry; using the key for a request that is not a log entry leaves the commitment unchanged; a log entry signed by it commits a new one.
183. (R3-M2) `rotation_kind` other than `routine`, and `compromised_since`, are refused unless the recovery key signed; a thief's daily-key rotation cannot end freezes or confirm links; sites re-check the issuer's card at each login and at least every 24 hours.
184. (R3-M3) A site follows a link one step at a time and only for an account still bound to the old card; changing an existing `successor` by the issuer's current key is accepted, counts against the daily limit and posts notices to both cards.
185. (R3-M4) A member with no recovery key shows the fixed "none" value at position 0; it may be replaced once by a real hash; going back to "none" is refused; the DID log shows who has none (disclosed).
186. (R3-M5) Placeholder: risk 20 states that a hostile press working with a holder can raise that member's standing; issuer-signed fields are required before beta (§11 item 5).
187. (R3-M6) Cooldown is per card across named parties; a frozen press accepts the revoked version from the freeze's signer; one recovery-key entry per freeze, a second is refused.
188. (R3-M7) A new install uses the records shipped with it; the holder is named in record version 1; a date-only renewal is accepted after expiry; witness receipts travel with the record (`press_registry.md §8.1`).
189. (R3-M8, R4-H3, R4-M2) A card certified before the issuer's revocation effective date stays valid; a 9xx date makes later cards suspect; the earliest effective date governs except the recovery-key correction by the date-setting party or a higher card; **a revocation has no `compromised_since`**; a policy that lists fewer than two people who can revoke is refused at publication.
190. (R3-M9) On a revoked card a permitted party's update follows the ordinary update rules; changing the revoked flag, issuance block, `replaces`, `recovery_receiving_key` or ancestor list is refused.
191. (R3-M10) The alpha statement to communities says that one person may hold two committee keys and so be the committee.
192. (R3-M11) A verifier with the content key sends a fetch proof with every head lookup, for the card and each card above it, also when the holder sent the blob; no signed answer gives `unavailable`.

*Operations, formats and lows*

193. (R3-M12) A full mailbox queue or storage budget neither drops a security notice nor blocks a revocation: overflow stubs are stored from the reserve; blobs and certificates live outside the Durable Object; each notice is encrypted once.
194. (R3-M13) After a store loss the committee-signed gap record lists the exact card ids, found by comparing the independent holder's full log copy with the journal, and each affected issuer is told.
195. (R3-M14) The worked example of §4.0 reproduces; the layouts of the header core, envelope list, recipient key hash, envelope wrap, votes and version 0 terms reproduce byte for byte in a second implementation.
196. (R3-M15) Ordinary writes are refused when the press clock differs from the outside time source by more than 5 minutes (a quiet weekend is not a jump); a `signed_at` more than 2 minutes ahead is refused; order ids are remembered until expiry plus 10 minutes; `CLOCK_SKEW` returns the press time.
197. (R3-L1) 0.5 objects are never valid in a 0.6 network; the record gives `min_format` and `did_methods`; only a record can switch on the Ed25519 fallback.
198. (R3-L2) Before the permission check a stranger gets the same `REFUSED` for a frozen card, a missing recovery key, a cooldown and a used `scid`.
199. (R3-L3) A policy with more than six `key_recipients` or three auditors is refused at publication; no card needs more than 12 envelopes.
200. (R3-L4) A revoked holder can still order deletion of its own older content where the policy allows it, and a revoked primary's last key can deregister its sub-cards; nothing else.
201. (R3-L5) The journal replays the issuing flag, allowed-recipient lists, mailbox recipient lists, link counts, remembered order ids, cooldowns, recovery holds and the issued-card index.
202. (R3-L9) A manifest or mailbox list with a very high `seq` cannot hide the owner's later one at a higher epoch; `(epoch, seq)` is compared together.
203. (R3-L10) Refused header requests do not use up a card's allowance; a stranger cannot exhaust the issuer's 60 per hour during a freeze.
204. (R3-L11) The new card's holder sends the old card's current key and the site can read the old card's link.
205. (Phase 3.7, staples) A staple is not accepted in alpha; a bare certificate is never proof of current state; the verifier makes a live head lookup.
206. (R3-L7) Our own verifier, run in CI, refuses an entry signed with only the current key when `updateKeys` is missing, and refuses deactivation, witnesses, method changes and future dates, like the library.
207. (R3-L8) The key list of `press_registry.md §8.6` exists with owner, storage, backup, rotation and loss procedure for every key, and has been rehearsed once before the first real card.

**New in 0.7 (fourth security review, Phase 3.9)**

*Recovery, revocation dates and the chain*

208. (R4-H1) An owner who starts with **only the DID and the two paper keys** fetches her own card's header with a `header-challenge` signed by the recovery key (`signer: "recovery"`, `requester` equal to `card`; a challenge whose `requester` is another card is refused), opens the envelope sealed to her recovery receiving key, gets the content key and a working fetch proof, and builds the recovery entry; a challenge signed by any other key, or whose `recovery_public_key` does not hash to position 0 of the latest certified entry, gets the generic `REFUSED`; the fetch does not use up the commitment; the endpoint serves nothing but the card's own header.
209. (R4-H1) The same owner, after the recovery entry, fetches each issued card's header with her new current key and finds it on the allowed list; the whole path of test 130 works with no keyring, no backup and no list.
210. (R4-H2) A card that has issued others cannot backdate its own revocation with its daily key or with its own recovery key (`BACKDATE_NOT_ALLOWED`); the revocation takes effect from the certificate time. A member that has issued nothing may date its self-revocation at most 24 hours back.
211. (R4-H2, R5-H1) The date-setting party (the card above, or the next card up that is not revoked) may backdate the revocation of a card that has issued others with its daily key; a named party who is not the date-setting party cannot; a root is backdated only by a committee-signed record; the wallet shows how many cards the date would invalidate and suggests the freeze start.
212. (R4-H2, R5-H1) The date-setting party, or a higher card that is not revoked, corrects a mistaken date with its **recovery key**: the corrected date governs, both dates are kept, a higher card's correction governs over a lower card's, and a correction by a daily key, by a named party or by the revoked card's own recovery key is refused.
213. (R4-H3) A member certified (version 0) before the issuer's effective date is `valid` after the issuer is revoked, however often it was updated later; a member certified on or after it is `invalid` with `ISSUED_AFTER_ISSUER_REVOKED`; the same holds for a policy card and a root.
214. (R4-H3, owner answer 5) While an issuer is frozen its existing members are `valid` (the freeze is a note); a card certified after `frozen_since` is `revocation_pending`; the frozen card itself is `revocation_pending`; after the issuer is revoked with a date at the freeze start the cards issued during the freeze are `invalid`.
215. (R4-H3) A version of a member signed by an issuer whose governing date is on or before that version's certificate time is `chain_unconfirmed` until a permitted party re-signs; a link certified on or after its signer's date does not count.
216. (R4-H3) A revocation that carries `compromised_since` is refused; `compromised_since` is accepted on rotations only; `process_specs/card_validation.md` Stage 4 returns the same result as §7.1 for an old member of a revoked issuer.

*Press keys and governance*

217. (R4-H4) Move the clock **120 days past the last governance record**: a revocation order and a recovery entry still succeed, sealed to the press's published sealing key; no listed key has expired for trust-reducing requests.
218. (R4-H4) A standby press listed six months before the swap takes over, publishes a fresh sealing-key object signed by its certificate key before serving, and reads cards; the last published key is not destroyed before a newer one exists.
219. (R4-M1) During a freeze a complete revocation by anyone allowed to revoke is accepted and ends it; a friendly named party's freeze cannot keep the issuer's revocation out.
220. (R4-M2, R5-H2, R5-M1) A policy with one listed revoker and no rule, or with a single card, is refused (`POLICY_REVOKERS_MISSING`); a policy with two listed cards that are not revoked, or with the rule "all cards under this policy may revoke" (alone, with no protocol limit and no per-signer cap), is accepted; a listed card that is revoked is not counted; a new policy version adds a revoker; the next version of each existing card must carry an envelope for the new party.
221. (R4-M2, R5-M1, R5-H2) After an issuer is revoked, a revoker the policy lists revokes her members; a party listed in `parties.link_signers` signs a successor link (`signer: "policy_party"`) and is the issuer of the new card, and a revoker who is not a listed link signer cannot; revoking the issuer changes no key and the issuer's members stay readable; **optionally** a permitted party publishes a version with a new content key sealed to the holder and the remaining recipients, and she receives no later key; a revoked card is never a required recipient.
222. (R4-M3, R5-M2) Stolen press key: the committee names an earlier counter-signed checkpoint and the swap takes effect at once; later entries show `chain_unconfirmed` with `RECERTIFICATION_PENDING`; test 245 covers the re-certification; the thief's entries do not count. Lost press key: the last counter-signed checkpoint is used and the later honest entries are re-certified the same way. An alarm fires after 1 hour without a counter-signature and trust-adding writes are refused after 24 hours.
223. (R4-M4) A receipt dated in the future is ignored; a trust-adding record takes effect 21 days after the client first saw it whatever the receipts say.
224. (R4-M4, R5-M3) Press key lost while the independent holder is unreachable: all three committee keys activate the standby with no wait, from the journal alone, and publication to the holder follows when it is back; two keys cannot.

*Mediums and lows*

225. (R4-M5) An `issued-ack` signed by the daily key is refused; a card used as issuer, policy or root with a recovery commitment but no recovery receiving key (or the reverse) is refused (`RECOVERY_KEY_MISSING`); the two "none" values are replaced together once and not separately.
226. (R4-M6) The first revocation of a card is accepted beyond every cap; after it a permitted party can add at most 50 versions and 5 a day; a card gets 16 more ordinary DID log entries after a recovery entry; the recovery limits are the single list of §3.2.
227. (R4-M7) A card and its whole chain are checked with one status request counted once; a known login site has its own allowance; a status lookup is valid for its time window and needs no nonce; nonces for blob downloads are kept outside the main object.
228. (R4-M8) A frozen card that is then revoked by the date-setting party is suggested the freeze start as its date; a named party cannot use it.
229. (R4-M9, R5-M4) Each object of §4.8, including the policy `parties` object, reproduces byte for byte in a second implementation; a DID document with a second signing key, a `#sig-` or `#kem-` count other than one, or any other member is refused; **an open-offer card with the `offer` form issuance block verifies as `valid`, and the same card with a `direct` form is refused**; a version 0 whose block form differs from later versions is refused; `key_possession` is required for a changed signing or update key.
230. (R4-M10) The independent holder signs a `list-witness` receipt for each login-site list version; a site counts only 24 hours after `seen_at`; a backdated `added_at` does not help; if the holder cannot be reached the verifier keeps the previous list until it expires.
231. (R4-M11) Each row of the state-combination table (§7.2 item 13) has a test: hold and revocation, freeze and the holder's deletion order, freeze and a revoked signer, freeze and recovery, link and backdated revocation, community key change and revoked card.
232. (R4-M12) A freeze, a renewal, a cancel and an expiry clear the head cache; a "not pending" answer older than 60 seconds is refused.
233. (R4-M13) A verifier dates the issuer's key from the issuer's registry entries (`entries` endpoint for cards), not from the DID log's own times; a key whose log version began after version 0 was certified fails.
234. (R4-M14) A stolen issuer key cannot certify more than 200 cards in a day; an alarm fires at 80%; a community stays within its storage budget and the clean-up after a recovery is bounded.
235. (R4-L2 to L4, L6) The "none" text `QmaLb9etXq9hGW1iNd1uu6M3kvTqVdbb3iKLpkymNJUpye` (the `z` form is display only, W65) and `181c166b...42a2` reproduce; versions in `H("mcp/blob/v1/env", ...)` and the rank hash are `u64be`; a list of card ids in a hash input is one sorted part per id; a date in any other form, or base64url with non-zero trailing bits, is refused; a first DID log entry with a witness or `deactivated` is refused.
236. (R4-L5, L7, R5-H2) `key_recipients` entries carry `{card, scid}` and the readers check the card id against the identifier; the policy check "at least two revokers, or the rule" is computed from the policy text alone.
237. (R4-L8, L9) Order ids are remembered until expiry plus 10 minutes and at least 30 minutes (one rule in §7.2 and §13); a recovery hold is accepted after the governance record expired.
238. (R4-M1, M11; property test) A random sequence of freeze, renewal, cancel, hold, recovery, revocation, deletion and key change, run against a model of one card (about ten states): a permitted revocation always lands, and a revoked card is never `valid`.

---

**New in 0.8 (fifth targeted check, Phase 3.11)**

*Dates, powers and keys*

239. (R5-H1) A community admin backdates the revocation of ten staff cards and is then revoked: the next card up that is not revoked corrects each date with its own recovery key and the members are `valid` again; a correction by the revoked admin's own recovery key, by her card, or by the next card's daily key is refused; at the top the committee fixes it by record.
240. (R5-H1) A revocation signed while its signer's own governing date is on or before the signing time stands, but its date is read as its certificate time until a date-setting party sets another; a higher card that is not revoked corrects a wrong date set by the card above while that card is still active.
241. (R5-H1) A policy that names a range of cards in `parties.updaters` accepts a new version from any of them and refuses one from a card outside it; with `updaters: null` the policy above decides; no single admin is required by default.
242. (R5-H2) The rule `"all_under_policy"` has no protocol limit: no per-signer cap, and it may cover policy cards, roots and issuing cards if the policy says so; an ordinary member tries each power (complete revocation: allowed; freeze, sign a link, be the issuer of the new card, remove an envelope, issue under the policy: refused); the wallet shows the plain warning when such a policy is published.
243. (R5-H2) A revoker who is not a listed link signer cannot sign a link or be the issuer of the new card, so a revoker cannot move a victim's account; a listed link signer can, and above the daily limit signs with its own recovery key (`policy_party_recovery`, R5-L7).
244. (R5-M1) Revoking an issuer needs no new content key and her members stay readable; the optional shut-out publishes a version with a new content key sealed to the holder and the remaining recipients, after which she opens no later version and her envelope is not required; the "at least two revokers" count ignores revoked cards.

*Press swap, certificates and fields*

245. (R5-M2) After a stolen press key the swap takes effect at once at the chosen checkpoint; later entries show `chain_unconfirmed` with `RECERTIFICATION_PENDING`; each affected wallet sends its content key again sealed to the standby, which runs the full checks of `press_registry.md §6.1`; the committee signs `recertified-list` objects in batches; a thief's entry signed with a real card key that fails the policy check is not on the list; revocations, freezes and deletions in the journal stay in force while waiting.
246. (R5-M2, R5-M4) A re-certified certificate names the new record, keeps the original time, carries `recertified: true` and `original_leaf`, and is checked against the record in force at the original time; an ordinary certificate with such a time is refused.
247. (R5-M3) A `committee-3` swap needs only the journal, publication to the holder follows when it is back, it is accepted after the record expired and may set new dates, and it is refused if it changes anything else.
248. (R5-M4) A header challenge needs `requester` (a challenge for another requester is refused); `issuer_signature` and `updater_signature` use different contexts and one cannot stand in for the other; the `offer` form of the terms has its own layout row; the proof part, content part and terms follow the stated `kind` exception; an update to a revoked card carries `ancestor_keys`; a fetch proof with `purpose: "status"` cannot download a blob; a login site's `status_per_hour` is honoured; unknown policy members are refused.
249. (R5-M5) A hostile named party uses up the 50 versions and 5 a day after a revocation; a date correction and the first successor link still succeed from their own allowance.
250. (R5-M6) `process_specs/card_validation.md` Stage 4 returns the same result as §7.1 in four cases: a card certified after the issuer was frozen (`revocation_pending`), a version signed by a revoked issuer after her date (`chain_unconfirmed`), who may backdate (the date-setting party only, a member 24 hours), and whose recovery key corrects a date (the date-setting party's or a higher card's, never the revoked card's).
251. (R5-M7) A holder's own later update does not clear `chain_unconfirmed` caused by an edit of a revoked issuer; an issuer, or a revoker the policy lists, re-signing a newer version does; the wallet of whoever sets the date lists the cards the issuer edited after it.
252. (R5-M8) A root removed by a record that lists it in `retired_roots` with an effective date: members certified before the date stay `valid` and are not `CHAIN_NOT_TRUSTED`; members certified on or after it are `invalid` with `ISSUED_AFTER_ISSUER_REVOKED`.

*Lows*

253. (R5-L1, L2) A member that has issued nothing may date its self-revocation 24 hours back (second exception, not 30 seconds); a revocation dated later than the certificate time plus 30 seconds is refused (`REVOCATION_DATE_IN_FUTURE`).
254. (R5-L3, L4) The sealing-key list carries `seq`; a wallet refuses a lower one; the press answers `SEALING_KEY_STALE` with the current set; the certificate key named in an expired record still checks the list; a hostile allowed recipient who uses up the 60 header fetches an hour cannot stop the recovery header fetch (its own 10 an hour).
255. (R5-L5, L6, L9) A format named lower than `min_format` is never valid; the wallet counts the cards, and any policy card, that would become `chain_unconfirmed`; a friendly named party's revocation dated now ends a freeze and the date-setting party sets the earlier date with its recovery key, not its daily key.
256. (R5-L8) An open offer is refused when any ancestor of its issuer is revoked, while that issuer's existing members stay `valid` (design document checks P5 and A1 to A8).
257. (R5-H1, R5-H2; property test) Test 238 extended: random sequences of revocations by a card, the card above, a higher card and a rule-covered member, date sets and corrections, and revocation of the card above; the community is never left with an uncorrectable date, and a revoked card is never `valid`.

---

## 13. Implementation requirements

Findings that are rules for the code, not for the format. They are binding for the Phase 5 library and wallet. The press side is in `press_registry.md §13`.

1. **Content key.** 32 bytes from a secure random generator. Never from a password, a weak generator, or a derivation from public data. Envelopes are deterministic only in certified headers (§4.3); the encapsulation randomness is derived from the message, which is acceptable for a high-entropy key and is not covered by the standard HPKE or X-Wing proofs. State this in the library's documentation (crypto review, deterministic envelopes).
2. **Keyring first.** Before a rotation or a content key change is submitted, the wallet saves the new keys to the keyring and gets confirmation (H6). The same rule covers card creation and offer claims.
3. **Recovery key outside the keyring.** The wallet must not offer to store it in the keyring or in the wallet's backup (H6).
4. **Sealing library.** Use X-Wing from `@noble/post-quantum` (already installed) for the KEM, with the committing AEAD on top and the context bound as in §4.0 (crypto M6). `encapsulate(pk, seed)` overwrites the caller's seed buffer, so pass a copy. Catch invalid recipient keys and return a structured failure; add a range check on the 12-bit ML-KEM public key coefficients, because the installed version accepts out-of-range values (L4). Report it upstream. X-Wing is an individual draft, not a standard.
5. **Typed contexts.** Contexts are typed and length-prefixed (network id, card id, version, role). `cardKey` and card id are parsed and validated from a DID identifier; passing a full DID must fail (L5).
6. **Known-answer vectors and mutation tests.** Vectors for every derivation and for the envelope. Tests that fail when: either half of the hybrid is dropped; the salt appears in the proof part; a fixed salt is used; the salted content hash check is removed; ciphertexts and public keys are dropped from the combiner; the card id is returned unhashed. Add the attacks of crypto H1 and H2 as tests (crypto M5).
7. **Padding.** Pad the content part and the proof part to size steps of 1024 bytes (L6, W59); presses refuse a content or proof ciphertext whose length minus 16 is not a multiple of 1024.
8. **Versions.** Exact versions for crypto libraries, no `^` ranges. Pin `@interop/did-method-webvh` exactly and pass `method: 'did:webvh:1.1'`. Keep our own verifier as a second check in CI, reading serialised logs (L6, Phase 1).
9. **Verifier results.** Implement §7.1 as thirteen separate results in the stated priority order. Label cached data with its `as_of` time. Remember the highest version seen per card. Test each path: unreachable press, refused token, changed head, holder-supplied old blob, long login session (M9).
10. **Key hygiene.** Rotate receiving keys and destroy old ones after collection (M16). Fetch proofs never go in URLs or logs (M4).
11. **Test hooks.** `wipe`, `rawPut` and `setClock` live in a test-only class, never the production class (L7).
12. **Attestation.** The server that signs for an app (including the wallet vendor's) checks platform attestation bound to the same nonce, holder and key before signing (M14).
13. **Sub-card revocation hygiene.** Do not deregister all sub-cards automatically when a primary is revoked: it creates a public burst (L1).
14. **Per-card keys.** Generate separate receiving, update and recovery keys and a separate recovery commitment for every card (L3).
15. **Recovery key and receiving key offline.** The recovery signing key and the recovery receiving key are never written to the keyring, the wallet backup or a log (H4, H6). The wallet checks, on every rotation, that position 0 of the next-key hashes is unchanged unless the recovery key signed (H1).
16. **Current-key rule.** Every signed request is checked against the signer's current key and revoked state inside the transaction (H5). The test list has one test per request kind (test 133).
17. **Fix the spike.** `spikes/private-card-format/crypto/src/aead.ts` must compute the commitment as in §4.0 (including nonce, label and `aad_hash`) before vectors are regenerated (L1).
18. **Wallet `verifier` source.** The wallet shows the authenticated verifier before signing a presentation and refuses unsigned verifier text (M9).
19. **Freeze handling.** Orders are rejected after 10 minutes; ids are remembered until their expiry plus 10 minutes and at least 30 minutes (R4-L8: this is the one rule, §7.2 item 1); the freeze, its renewal count, its start time and its cooldown are in the journal (H8).
20. **Results.** Implement the thirteen results of §7.1 in the stated priority order and remember "seen revoked" per card (M3, M4).
21. **DID checks.** The press and our own verifier refuse `deactivated`, witnesses, method and portability changes, a missing or multiple `updateKeys`, future `versionTime`, and an epoch jump above 1; they use only the log version named by the latest certified entry (R3-H3, R3-L7).
22. **Readers recompute the allowed-recipient list** and refuse an update that omits a required recipient or a required envelope (R3-H1, R3-H4).
23. **Reserve.** Version, size and DID log reserves are checked inside the transaction and are used only by the issuer, named revokers and the recovery key (R3-H3, R3-H5).
24. **Head lookups carry a fetch proof** for the card and each card above it, and a missing signed pending answer gives `unavailable` (R3-M11).
25. **Generic refusal** until the requester's permission is checked (R3-L2).
26. **Clock.** Compare the press clock with an outside time source; refuse `signed_at` more than 2 minutes ahead; return `CLOCK_SKEW` with the press time (R3-M15).
27. **Recovery header challenge.** The press serves a card's own header to a challenge signed by the card's committed recovery key, checked against position 0 of the latest certified entry, without using up the commitment; the wallet's recovery tool needs only the DID and the two paper keys (R4-H1; test 208).
28. **Backdating.** The revocation date rules of §7.1 are checked inside the transaction: who signed, the certificate time, the 24-hour limit for a member, `BACKDATE_NOT_ALLOWED`; the wallet shows how many cards a date would invalidate before signing (R4-H2).
29. **Chain results.** Verifiers compare each card above with the version 0 certificate time of the card below, use `frozen_since` from the signed answer, and return `ISSUED_AFTER_ISSUER_REVOKED` and `revocation_pending` as §7.1 says; `process_specs/card_validation.md` Stage 4 is implemented the same way (R4-H3).
30. **Sealing keys.** The press publishes its own sealing keys signed by its certificate key, publishes the next one at least 7 days before the last expires, and never destroys the last published key before a newer one exists; the standby publishes a fresh set before serving (R4-H4).
31. **Strict schemas.** Every object of §4.8 is parsed against its schema, and a second implementation reproduces the bytes (R4-M9, R4-L2 to L4).
32. **Policy publication check.** A policy used to issue is refused unless it lists at least two cards that may revoke, each with an envelope (R4-M2).
33. **Status and entries.** One combined status lookup per card chain; nonces kept outside the main object; the `entries` endpoint for cards (R4-M7, R4-M13).
34. **Date-setting party.** The press computes the date-setting party of a revoked card (the card above, or the next card up that is not revoked), allows backdating only to it with its current key, allows correction by it or a higher card that is not revoked with its recovery key only, refuses a future date, and reads a revocation signed after its signer's own date as its certificate time (R5-H1, R5-L2).
35. **Policy `parties`.** The readers parse `parties` (§4.8), apply no limit beyond `POLICY_REVOKERS_MISSING`, and give a revoke-only party none of the other powers (R5-H2, R5-M4).
36. **Shut-out is optional.** Never require a new content key to revoke an issuer; a revoked card is never a required recipient; the shut-out is an exclusion change (R5-M1).
37. **Swap states.** Entries after the last trusted checkpoint are `chain_unconfirmed` (`RECERTIFICATION_PENDING`) until re-certified; the journal's revocations, freezes and deletions stay in force (R5-M2).
38. **Strict fields.** `requester`, `purpose`, `ancestor_keys`, `updater_ref`, `signer_card`, `retired_roots`, `seq`, `recertified`, `original_leaf` and `status_per_hour` are parsed and reproduced byte for byte (R5-M4, R5-M8, R5-L3).
39. **Allowances.** A date correction and the first successor link have their own allowance; the recovery header fetch has 10 an hour per card (R5-M5, R5-L4).
40. **Alpha gap.** A verifier that reads only the latest version cannot see an edit hidden under a later holder update; the wallet list of cards edited after the date and the full-history check cover it (R5-M7).
41. **Policy document and reader rule (W60, round 0.10).** Presses and verifiers parse the policy with the §4.8 schema (strict, `v: 1`) and obtain it only by the reader rule of §10.1; a policy they cannot read is unknown and the answer is fail-closed. The press has no built-in or injected policy in production.
42. **Wire forms promoted from code (W61 to W66).** The offer core schema, the contexts and labels of the §4.0 round 0.10 rows, the sealed-key envelope form of §4.4, the deletion entry of §6.1 and the library form of the "none" commitment are normative; the Python second implementation (`press-core/fixtures/second_impl.py`) reproduces the hash vectors and canonical forms of the new objects.

---

## 14. Risks accepted for alpha

These are the risks the owner accepts for the alpha test, and **that every alpha community must be told, in one plain statement** (including that in alpha one person may be all of them at once). Fixing some of them is a beta task; none is hidden.

| # | Risk |
|---|---|
| 1 | The operator, and the hosting provider (Cloudflare), can read every card and policy, and see each lookup |
| 2 | One operator may run the press, relay, wallet service, DID host, off-site store and committee, so the privacy separations between them do not apply |
| 3 | If the press is down, nothing can be revoked |
| 4 | The press can break policy, exceed an offer's limit or drop a claim. Some of this cannot be proven afterwards (the issuer's claim receipts and notices help detect it) |
| 5 | Certificate time is the press's clock |
| 6 | Presses cannot prove that they discarded keys or deleted content |
| 7 | Anyone shown a card, including each login site, can read later versions until its key changes, and can link the person by DID |
| 8 | Anyone shown a member's card, or holding an open-offer link, can read the policy and issuer cards. Community key changes do not reliably end that (§10.2) |
| 9 | Someone with only the DID, including outside tools, cannot tell that a card was revoked. Outside tools can also be given an old DID log |
| 10 | A holder who loses all keys and has no recovery key gets a new DID |
| 11 | The format relies on a draft DID method that one library is known to read |
| 12 | Deleted content survives with anyone who saved it. A deleted policy version weakens checks on its cards |
| 13 | Card activity can be linked by timing on a quiet registry |
| 14 | **Harmful content in the latest version of a card whose policy lets only a hostile holder update it cannot be removed.** The latest version is never deletable and there is no special redaction power (Phase 3 Q7). A revoked card can be cleaned by a party its policy allows to update, which keeps it revoked. **A revoked self-issued card has no permitted updater at all**, because issuer and holder are the same person (L9) |
| 15 | **Whoever holds a recovery key controls the card.** Nothing can reverse its theft. It can also be misused to revoke an issuer, policy or root card |
| 16 | A stolen issuer key can always revoke members, and those revocations are final |
| 17 | An issuer can keep a card frozen for up to two weeks without revoking it. During that time anyone with a fetch proof is told a revocation is pending; people without one are not |
| 18 | A member with no recovery key loses the DID to a thief who moves first. **A thief who revokes a member's card with the daily key cannot be undone by the member's recovery key, because the DID keys are fixed after revocation** (R4-M11) |
| 19 | The independent holder becomes a point of trust and of failure. It must not be the operator, and ideally not the second committee member |
| 20 | A hostile press can still leave out a note or a revocation if it works with the holder. Only the issuer, or a full-history check, would notice. **It can also raise a member's standing** (for example "member" to "moderator") by certifying a holder-signed version, because fields are not signed by the issuer yet (R3-M5). Issuer-signed fields are required before beta (§11 item 5) |
| 21 | Content keys a thief copied open everything saved before the key change |
| 22 | After governance expiry, revocations and recovery-key rotations are recognisable as such, because only they are accepted. **Version numbers are public, so a card at version 951 or above was changed by its issuer, a revoker or a recovery key** (R4-L1) |
| 23 | **One person may hold two of the three committee keys in alpha, and is then the whole committee.** One break-in at that person's home can be enough. The owner accepts this for alpha and communities are told; the ideal is separate people (R3-M10). The independent holder together with two committee keys can also skip the governance delay (extends risk 19) |
| 24 | A stolen issuer key can move up to 20 members a day to new cards until it is noticed, which in a small community is everyone, and can change an existing link within the same limit (R3-M3, Phase 3.7 answer 5). Large link batches also bring the issuer's recovery key out of storage, when it is easiest to steal |
| 25 | A party the policy lets update a revoked card can change its content key, so viewers see `unreadable` instead of `revoked` (R3-M9). Only the press checks that a policy, root or issuing card was revoked by the right key |
| 26 | Anyone with a member's DID log can see whether the member has no recovery key, because position 0 shows a fixed "none" value (R3-M4) |
| 27 | Stapled certificates are not in alpha, so every check needs a live head lookup with a fetch proof, and the press learns which card was checked (R3-M11) |
| 28 | A lost or stolen press key is handled by the standby key only if the independent holder sees the swap record, or all three committee keys sign it; until then a stolen key still signs (R3-H6, R4-M4). **The entries after the chosen checkpoint are re-certified from the journal, so their times rest on the journal and on the committee's list alone** (R4-M3). **Until then recent cards show "cannot be confirmed" (`chain_unconfirmed`, `RECERTIFICATION_PENDING`) and each owner's wallet must reconnect** (risk 36) |
| 29 | **A party added to a policy later cannot open a card already issued until that card has had its next version**, so it cannot revoke it in the meantime. An issuer can bring cards up to date with one no-change update each (R4-M2) |
| 30 | **Only the date-setting party (the card above, or the next card up that is not revoked) may backdate a revocation.** If a frozen issuer's freeze was started by a named party that is not that party, the cards the issuer certified during the freeze stay valid unless it sets the date (R4-H2, R4-M8) |
| 31 | The card above's recovery key can set and correct any revocation date for the cards below it. A thief who holds it can invalidate a community or bring bad cards back (extends risk 15) (R4-H2). **The daily key is enough to backdate** (R5-H1): a hostile or stolen card above can invalidate a community until a higher card that is not revoked corrects the dates with its recovery key. If every card above is hostile, only the committee's record at the top can repair it |
| 32 | **Press sealing keys are published by the press itself, signed by its certificate key, not by the governance record.** A thief of the press certificate key can publish keys he holds; he could read cards anyway (risk 1), but the independent holder no longer has a copy of the keys (R4-H4) |
| 33 | A revoked issuer keeps the content key of every member version published before her revocation; "stop her receiving new versions" is an optional step with a new content key (R5-M1), and **without it she keeps reading later versions too** (R4-M2) |
| 34 | **A later holder update hides an edit made by a compromised issuer.** A verifier that reads only the latest version sees a clean updater; only the wallet list, the full-history check and the issuer's own watching catch it (R5-M7) |
| 35 | **A policy that lets every card revoke lets any member, or a thief of one member's key, permanently revoke every card that member has been shown.** The protocol sets no limit; the policy author is warned (R5-H2) |
| 36 | **After a stolen press key, recent cards show "cannot be confirmed" until their owners' wallets reconnect and the committee signs the re-certification list.** Revocations, freezes and deletions stay in force meanwhile (R5-M2) |
| 37 | **Proof and content sizes still show coarse size.** Both parts are padded to steps of 1024 bytes, so a press sees only the step, not the exact size; a revocation is the same size as an update, but a very large content part still reveals its step (Phase 5.1 Q-proof-length) |

---

## Sources

- [did:webvh specification repository](https://github.com/decentralized-identity/didwebvh), including the version 1.0 text and the version 1.1 draft
- [did:webvh 1.1: proposal to add ML-DSA](https://github.com/decentralized-identity/didwebvh/pull/324) (read from its source files; the discussion page could not be loaded)
- [did-method-webvh, TypeScript library](https://github.com/interop-alliance/did-method-webvh)
- [didwebvh-rs, Rust library](https://github.com/decentralized-identity/didwebvh-rs)
- [2026-12-29 interop notes](https://app.notion.com/p/4454481583f781c59933c9c08eb4e235) (private)
