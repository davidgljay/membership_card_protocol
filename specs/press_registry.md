# Press-Hosted Registry — Exploratory Spec

**Version:** 0.20 (draft) — uses the private card format 0.21
**Date:** 2026-12-31
**Status:** Exploratory. For review. Nothing here is built, and no code should be written from it until David approves it.

**Changes in 0.20 (W123 in `private_card_format.md`, "Changes in 0.21")**

- **Revocation date while not `OPEN` (§10, W96, W123).** "Now" is the later of the press time and the last certified time. The window of 30 seconds is around that time, a refusal returns it as `press_time`, and the check of the DID log in an update uses it too. The answer of a revocation dated this way has `revocation_clock_in_doubt: {dated, press_time, last_certified}`; the notice `revocation_clock_in_doubt` goes to the card and to its issuer, and the alarm `revocation_dated_clock_in_doubt` is raised.

**Changes in 0.19 (transport decision, W117 in `private_card_format.md`)**

- **Transport (§1.4, W117).** One `Transport` interface (Direct, Ohttp, Tor); alpha uses OHTTP through the relay only, beta adds native Tor.

**Changes in 0.18 (seventh code review; W110 to W116 in `private_card_format.md`, "Changes in 0.18")**

- **Dates (§7, §10.0, W110, W111).** A revoked card reads `revoked` at once whatever the date; the date-setting party's daily key moves a future revocation date back to now; no `valid_until` in the past except to repeat the stored one (`VALID_UNTIL_IN_PAST`); a revocation never moves the stored date later; a revocation with a new content key carries the earlier date or `9999-12-31T23:59:59Z`. The sentence "a press clock that really is wrong delays a revocation by one retry and does not block it" in the one time rule stays true for the retry; what the retry leaves behind (a future date) is now corrected by W110.
- **Sub-cards (§5, W113 to W115).** Notices name no object and no purpose; a replayed registration after deregistration is `SUBCARD_TERMINAL`; a raised epoch resets the active count (`scc/<card>`) and the card state keeps the current epoch (`epoch`).
- **Backup and gap (§10.1, W112, W116).** Segments and merges are limited by bytes (4 MB); a failed merge does not block new rows; a gap record with `freezes: []` needs `none_lost: true`.

**Changes in 0.17 (owner request, no private sub-card record; W107 to W109 in `private_card_format.md`, "Changes in 0.17")**

- **Sub-cards (§5, W107 to W109).** The press holds nothing private per sub-card: only the hash-only entries, the request-digest row for idempotent registration, the deregistration digest and a bare per-primary count. A deregistration order carries the signed document; the press compares its hash with the entry and reads the parties from it. The app role is refused for a device sub-card.

**Changes in 0.16 (sixth code review; rule changes W101 to W106 in `private_card_format.md`, "Changes in 0.16"; provisional where marked, owner unconfirmed)**

- **Certificate time (§10, W101).** The certificate time is the press clock in every state; only an `OPEN` press moves the stored last certified time. This replaces the last certified time while not `OPEN` of W96.
- **Restart (§10.0, W102).** A restarted press acts as `DEGRADED` until its first health test has run.
- **Press time on every clock refusal (§10, W103).**
- **Backup (§10.1, W105).** Call limits, numbering above the store's manifests, bounded manifest, newest valid manifest, rows reach the head, `init` refused over a copy.
- **Gap record (§10.1, W106).** Operator `gap` command, the press's own committee, `lost_private`, notices.

**Changes in 0.15 (fifth code review, "Press state redesign"; rule changes W95 to W100 in `private_card_format.md`, "Changes in 0.15")**

- **One stored press state (§10.0, W95).** `CLOSED`, `DEGRADED` or `OPEN`, kept in the store, so a restart changes nothing and there is no startup check. A fixed table gives each operation one class (ordinary, protective, read). Missing settings stop the program at start; they are not a state. This replaces `startup_check`, `PRESS_NOT_CONFIGURED`, `CLOCK_UNVERIFIED`, the `CLOCK_SKEW` branch of the clock rule, and the rule that guessed "trust-reducing" from storage keys (W87, W88 in part, W89, W92, W75 in part).
- **One time rule (§10 "Time", W96).** Dates are always checked against the press's own clock. The outside sources decide only between `OPEN` and `DEGRADED`. While the press is not `OPEN` a revocation must be dated now, within 30 seconds, whoever signs it; nobody backdates; a refusal for a date returns the press time.
- **Empty store (§10.1, W97).** An empty store is `CLOSED` and never writes to the off-site copy. Only the operator's signed `init` (once) and `restore` leave `CLOSED`. A restore is an operator ceremony on an empty store (or its own unfinished attempt), reads the holder's signed head and the latest checkpoint as files, and writes the rows and the state in one step, the state last.
- **Backup (§10.1, W98).** Append-only: a segment or manifest is written under a new name and never replaced; one shipment at a time; a manifest with a gap is never recorded.
- **Time sources (§10, W99, owner decision B, 2026-12-31).** The press clock plus the HTTPS `Date` header of three unrelated providers, median, 5 minutes. A Worker cannot use UDP, so there is no NTP or Roughtime in the alpha.
- **Health test (§10.0, W95).** `OPEN` needs the sources to agree with the press clock **and** a shipment with the holder's acknowledgement within the last 5 minutes. Owner answers applied: nobody backdates while the clock is in doubt; ordinary writes pause while the press is `DEGRADED`; an empty store opens only by a signed operator command.

**Changes in 0.14 (fourth code review; rule changes W89 to W94 in `private_card_format.md`, "Changes in 0.14")**

- **Clock (§10, W89, W90). W89 is replaced by W96 in 0.15.** With the outside clock silent, revocation dates are checked against the press clock (provisional, owner unconfirmed). The 5 second limit covers the body, and the refresh has an overall limit.
- **Restart and restore (§10.1, W92, W93). W92 and W93 are replaced by W95 and W97 in 0.15.** After a restart with the backup down, a press that passed the startup check once still takes trust-reducing writes and holds ordinary ones (provisional, owner unconfirmed). A restore is closed from the moment its rows are loaded.

**Changes in 0.13 (third code review; rule changes W85 to W88 in `private_card_format.md`, "Changes in 0.13")**

- **Outside services (§10, W87; the clock and the closed rules are replaced by W95 and W96 in 0.15).** Every call to the outside clock, the backup and the holder has a 5 second limit; the holder hand-over and the shipment run at once. A silent outside clock does not close the press: ordinary writes are refused (`CLOCK_UNVERIFIED`), freezes, revocations and other trust-reducing writes commit at the last certified time and raise `clock_unverified_clamped`.
- **Restore and start (§10.1, W88; replaced by W95 and W97 in 0.15).** A refused restore leaves the store closed. The press serves only after one shipment and one holder acknowledgement have worked since it started (`startup_check`).

**Changes in 0.12 (second code review; wire changes W79 to W84 in `private_card_format.md`, "Changes in 0.12")**

- **Restore (§10.1, W80).** A restore without the holder's journal head stays closed (`HOLDER_HEAD_REQUIRED`). The press hands the holder the head with every backup shipment (not only after trust-reducing writes), the holder acknowledges with a signature, and a failure of either half raises an alarm.
- **Production controls (§10, W84).** Governance, an outside clock that has answered, a backup, the holder link and the timer. The endpoints come from the environment, never from `wrangler.jsonc`.

**Changes in 0.11 (code review; wire changes W67 to W78 in `private_card_format.md`, "Changes in 0.11")**

- **Restore (§10.1, W74).** A restore without a checkpoint stays closed (`CHECKPOINT_REQUIRED`). The press signs a journal-head note `{v, kind: "journal-head", net, press, head, at}` (context `mcp/backup/v1/journal-head`) after every trust-reducing write and gives it to the independent holder; a restore whose head is lower is closed (`JOURNAL_BEHIND_HOLDER`). The checkpoint root is compared at the checkpoint size, also when the restored log is longer (`ROOT_DIFFERS_FROM_CHECKPOINT`).
- **Production fails closed (W75; in 0.15 the program does not start without these, W95).** Without governance, the timer, off-site backup and an outside clock the press answers `PRESS_NOT_CONFIGURED`; it refuses repeated-byte test seeds. The deployable configuration carries no keys.
- **Routes.** The notices route is removed (W72). The DID log is a POST that needs the DID or a fetch proof (W67). The press publishes no seed-derived sealing key (W76).
- **Volatile and short-lived rows (W73, W78).** Address counters and nonces are outside the journal; claim rows are deleted after the retry window; a governance record counts from its active time, and a later witness is added to it (W77).
- **Rate limits (W78).** The gateway has its own allowance (`gateway_multiplier`, default 100), and the header limit per address is enforced.

**Changes in 0.10 (Phase 5 review, section A items 1 to 7; wire changes W60 to W66 in `private_card_format.md §4.7`)**

- **Where a press gets a policy.** A press reads a policy from the ancestor list of the proof part that names it, with the schema and the rule of `private_card_format.md` §4.8 and §10.1. It has no built-in policy source; a policy it cannot read gives `POLICY_UNKNOWN` (fail closed).
- **Names the press uses are now in the contexts table** (`private_card_format.md §4.0`): the offer, deletion, revocation, log and backup contexts and labels, including `mcp/log/v1/node` and `mcp/log/v1/empty` for the Merkle tree of §3.2.
- **Content keys in requests** use one envelope form (`private_card_format.md §4.4`, `sealed_key`, `sealed_keys`, `prev_sealed_key`).
- **The public deletion entry** is `{kind, net, obj, order_hash, prev}` (§6.1 of the card format); alpha sub-cards accept T1 attestation only.

**Changes in 0.9 (Phase 5.1 finding Q-proof-length)**

- **Acceptance rule for blobs.** A press accepts a proof ciphertext only if its length minus 16 is a multiple of 1024 (minimum 1024), the same rule as for the content ciphertext; otherwise it answers `PROOF_NOT_PADDED`. This keeps a revocation the same size as an update (`private_card_format.md` W59, §4.8).

**Changes in 0.8 (fifth targeted check and the owner's fifth answers; details in `plans/private-card-format/security-fix-log.md`, fifth table)**

- **Press swap after a stolen key (R5-M2, R5-M3, owner answer 4).** The swap takes effect at once with the chosen checkpoint; later entries show `chain_unconfirmed` (`RECERTIFICATION_PENDING`) until each owner's wallet sends its content key again, sealed to the standby, which runs the full checks; the committee signs a separate `recertified-list` in batches; revocations, freezes and deletions in the journal stay in force. The three-key route needs only the journal and is accepted after the record expired (§5.7, §8.1, §8.2, §8.5).
- **Readers' checks (R5-H1, R5-H2, R5-M1).** Date-setting party and corrections, a revoke-only party has no other power, a revoked card is never a required recipient, no protocol limit on who may revoke (§6.1, §8.4).
- **Fields (R5-M4, R5-M8, lows).** `retired_roots`, `recertified` and `original_leaf`, sealing-key `seq` and `SEALING_KEY_STALE`, `status_per_hour` in the login-site list, the allowance for date corrections and the recovery header fetch (§5.7, §8.1, §10.2).
- **Consistency scan 2:** file tags, `<date>` placeholders, `min_format` example.
- New wire changes are W49 to W58 in `private_card_format.md §4.7`; new tests are 239 to 257 there.

**Changes in 0.7 (fourth security review fixes and the owner's fourth answers; details in `plans/private-card-format/security-fix-log.md`, fourth table)**

- **Press sealing keys outlive the governance record (R4-H4).** The press publishes its own sealing keys, signed by its certificate key; they are no longer in the record. The last key stays usable for trust-reducing requests until a newer one exists; the standby publishes a fresh set when it takes over (§8.1, §8.2, §8.5, §8.6).
- **Press swap (R4-M3, R4-M4, owner answers 3 and 4).** For a stolen key the committee may name an earlier counter-signed checkpoint as the last one trusted, and the standby re-certifies the honest entries after it from the journal (also for a lost key); if the independent holder is unreachable all three committee keys may activate the standby at once; receipts dated in the future are ignored and the 21-day fallback runs from first sight whatever a receipt says; an alarm after 1 hour without a counter-signature and no trust-adding writes after 24 hours (§3.2, §8.2, §5.7).
- **Freeze (R4-M1, R4-H3).** A complete revocation by anyone allowed to revoke is accepted during a freeze and ends it; the pending answer carries `frozen_since` (§5.4, §7).
- **Readers' checks (R4-H2, R4-M2, R4-M5).** Backdating rules, policy publication check (several revokers), both recovery values, `issued-ack` by the recovery key, no issuer envelope after her revocation (§6.1).
- **Governance and lists (R4-M9, R4-M10).** The `swap` schema; a witness receipt for each login-site list version (§8.1).
- **Limits and lookups (R4-M6, R4-M7, R4-M12, R4-M14).** First revocation beyond every cap; one combined status lookup; the head cache cleared by freeze events; new cards per issuer per day and a storage budget per community (§7, §10.2).
- **Lows:** recovery hold after governance expiry (R4-L9); the wording "hourly checkpoints" in §1, §1.3 and §13 now says what the cadence is (R4 review §1, R3-H2 note).
- New wire changes are W35 to W48 in `private_card_format.md §4.7`; new tests are 208 to 238 there.

**Changes in 0.6 (third security review fixes and consistency scan; details in `plans/private-card-format/security-fix-log.md`, third table)**

- **Checkpoint cadence (R3-H2).** Checkpoints are sent on a fixed cadence (every 60 seconds when the log grew, and hourly), never because of the kind of action, so they cannot show which entries are revocations (§3.2, §10).
- **Readers' new checks (R3-H1, R3-H3, R3-H4, R3-M2).** The allowed-recipient list and required envelopes, DID log parameters, the recovery receiving key hash, `rotation_kind` and the reserves (§6.1, §6.3, §8.4).
- **Reserve for revocation (R3-H5).** The last 50 versions and part of the blob size are reserved; a storage budget with a reserve for trust-reducing writes (R3-M12); header limits count allowed recipients only (R3-L10) (§10.2).
- **Standby press key and emergency swap (R3-H6)**, planned rotation, and a key list (§8.1, §8.2, new §8.6).
- **Governance (R3-M7, R3-L1).** First record names the holder, receipts travel beside the record, date-only renewal after expiry, `min_format`, `did_methods`, shipped records for new installs (§8.1, §8.2, §8.5).
- **Gap record schema and the holder's full log copy (R3-M13)**; clock rules (R3-M15); journal list completed (R3-L5) (§10, §10.1).
- **Stapled certificates are cut from alpha** (§7). Head attestation has `v`; the pending answer is returned with every head lookup that has a fetch proof (§7).
- **Consistency fixes:** `mcp/gov/v1/login-list`, beta approval signs `now` in §5.7 too, `reader_approval` signed bytes defined, revocation freeze text corrected for the freeze's signer (§5.4), committee capture reworded (§8.5), DSO revision 5.
- New wire changes are W20 to W34 in `private_card_format.md §4.7`; new tests are 170 to 207 there.

**Changes in 0.4 (Phase 3 security review fixes; details in `plans/private-card-format/security-fix-log.md`)**

- One certificate schema (§5.7), certificate time rule (§10), and the alpha rules for `n = 1` made explicit, including the second-reader rule (§1.3, §6.2).
- Governance record schema completed: algorithms, sealing keys, separate limited keys for the app list and the login-site list, DID host list, independent checkpoint holder, limits, 90-day expiry (§8.1). Trust-reducing actions continue after expiry (§8.5).
- Registry key is the **card id**, a labelled hash of the DID's identifier, everywhere (`private_card_format.md §4.0`).
- Revocation uses a freeze; the press keeps no content key (§5.4, `private_card_format.md §7.2`). Revoked stays revoked, deregistered is final, the latest version is never deletable (§8.4).
- Hourly signed log checkpoints, kept by an independent holder, and a Merkle log from the start (§3.2, §10). Restore replays an ordered journal and compares it to the published checkpoint (§10.1).
- New sections: §10.1 restore, §10.2 limits, §13 implementation requirements. Sub-card and open-offer rows follow the design document revision 3 (§9).
- Q2 (2-of-3 committee keys) and Q6 (freeze length) were recommendations only in 0.4. *(Both are answered in 0.5, see below.)*

**Changes in 0.5 (second security review fixes; details in `plans/private-card-format/security-fix-log.md`, second table)**

- The governance delay is counted from the first publication as time-stamped by the independent holder named in the **previous** record, and applies to every change that adds trust. Press removal is immediate. A longer unwitnessed delay is the fallback, and clients return `governance_unwitnessed` while a record is unseen (§8.1 to §8.3, H7).
- Records accepted after expiry for trust-reducing actions and recovery-key rotations, with valid certificates (§5.7, §8.5, M1). Q2 (2-of-3) and Q6 (7-day freeze, one renewal) are decided.
- Checkpoint, witness and log leaf defined; retired presses and their final checkpoint listed in the record; attestations carry the log size and root (§3.2, §5.7, §7, §10, M6, M15).
- Press checks added: the recovery commitment carries forward, the current-key rule, the issuance block, the successor link, self-revocation by function, and the freeze rules of `private_card_format.md §7.2` (§6.1, §6.3, §8.4, H1, H2, H3, H5, H6, H8).
- Limits table with default values (§10.2, M11). App and login-site lists have a full schema, a minimum version, a previous-hash link and an independent-holder copy (§8.1, M5). Restore has a gap procedure and tombstones (§10.1, M8).
- Remaining `[pending owner: P3.5-8]`: the names of the second committee member and the independent holder.

**Relationship to other documents**

- The full design for option H in `plans/chain-risk-decision.md`, which builds on option G ("no chain").
- An alternative to the gossip design in `off_chain_registry_migration.md`. That design catches conflicting updates afterwards. This one prevents them, within the limits in §4.
- `private_card_format.md` (0.18) is the companion document. It covers the DID, the content key, deletion and the chain of trust. This one covers the press network. Together they are option H. **Where the two disagree on a hash input, `private_card_format.md §4.0` wins.**
- `plans/private-card-format/design-subcards-open-offers.md` (revision 7) is authoritative for sub-cards and open offers.
- Would replace `object_specs/registry_contract.md` if adopted. That contract stays the system of record until then.

---

## 1. Summary

A small network of presses keeps the registry together, with no chain and no gas.

1. A wallet sends a signed update to a random press.
2. That press and one other, which the wallet does not choose (§6.2), are given the card's content key. They read the card and check it against policy and then discard the key. **Presses never keep a content key.** The rest check signatures and hashes without reading it.
3. The presses vote in two passes. With six presses, four must agree in each pass.
4. The result is a **certificate** (§5.7) that anyone can check. Each press stores it and adds it to its own public append-only Merkle log, and signs checkpoints on a fixed cadence (every 60 seconds when the log grew, at least hourly) that an independent holder keeps (§3.2, §10).
5. A governance committee, separate from the presses, signs the records that say who the presses are and which rules apply. Two limited keys, separate from the committee, sign the app list and the login-site list (§8.1).

### 1.1 What is decided and what is proposed

| Point | Status |
|---|---|
| One network-wide press list; communities do not choose presses | Decided (David, 2026-12-30) |
| Wallet sends each update to a random press on the list | Decided |
| Majority threshold: four of six | Decided "for now" |
| Governance records signed by a committee that need not be the presses; the press list lives in them | Decided |
| Two presses read each card: the submitting press and one assigned press (alpha: the one press is both, §1.3) | Decided |
| Presses host the encrypted cards; the registry holds only hashes, listed by the card id, a labelled hash of the DID's identifier | Decided |
| A separate content key opens a card; the public key only checks signatures. **Presses never keep a content key** | Decided |
| Key envelopes live in the blob header, covered by the blob hash | Decided (David, 2026-12-30) |
| Presses stay serverless | Requirement |
| Two-pass voting (§5) | **Proposed** |
| Alpha runs on a single press (`n = 1`, `f = 0`), then grows into the network by governance records (§1.3) | Decided (David, 2026-12-30) |
| The app list and the login-site list are signed by separate limited keys: not the press key, not the committee root. They cannot change presses, roots or the committee. Lists carry a version and an expiry | Decided (Phase 3 Q3) |
| Governance records last 90 days. Trust-reducing actions remain allowed after expiry | Decided (Phase 3 Q10) |
| An independent holder keeps the log checkpoints, **a full copy of the public log (hashes only)** and the governance records, and acts as press auditor. **Its time stamp is required before a trust-adding record takes effect; a longer unwitnessed delay is the fallback** | Decided (Phase 3 Q9, Phase 3.5 answer 6, Phase 3.7 answer 6) |
| ML-DSA only for DIDs in alpha, with the Ed25519 update-key fallback if the draft breaks | Decided (Phase 3 Q8) |
| The committee is 2-of-3 on separate keys, one held by a second person. **In alpha one person may hold two keys** (the ideal is separate people; communities are told; `private_card_format.md §14` risk 23) | Decided (Phase 3 Q2, Phase 3.7 answer 4). `[pending owner: P3.5-8]` The second member is not named yet |
| A revocation order may freeze a card for 7 days, renewable once (14 at most), with a 30-day cooldown and the limits of `private_card_format.md §7.2` | Decided (Phase 3 Q6, Phase 3.5 answer 3) |
| Recovery-key rotations stay allowed after a governance record expires | Decided (Phase 3.5 answer 7) |
| A **standby press key**, listed in advance, replaces a lost or stolen press key without the 7-day wait once the independent holder has seen the record (§8.2) | Decided (Phase 3.7 answer 1) |
| If a press key is lost while the independent holder is unreachable, **all three committee keys** may activate the standby press at once. If a press key is stolen, the committee may name an earlier counter-signed checkpoint as the last one trusted and the standby re-certifies the honest entries after it (§8.2) | Decided (Phase 3.9 answers 3 and 4) |
| A complete revocation by anyone allowed to revoke is accepted during a freeze and ends it. Existing members of a frozen issuer stay valid (`private_card_format.md §7.1`, §7.2) | Decided (Phase 3.9 answer 5; R4-M1) |
| Press sealing keys are published by the press, signed by its certificate key, and the last one stays usable for trust-reducing requests (§8.1) | Proposed (R4-H4) |
| Stapled certificates are not in alpha | Applied as suggested; owner did not object (Phase 3.7) |
| One governance committee instead of three | Assumed for the test version; not confirmed |
| Everything else | Proposed |

### 1.2 Out of scope for the test version

Domains (DNS), batch updates, notary integration, gated reads, post-quantum vote signatures beyond ML-DSA-44, migration of existing data.

**Domains (DNS) are paused (owner, 2026-12-31) and would have to be added back** before this could replace the registry contract. They are left out only to keep the test version small (David, 2026-12-30). See §9 and `plans/TODO.md`. Alpha login uses a stop-gap list of domains, signed by the login-site key and listed in the governance record (Phase 0 Q1, §8.1).

### 1.3 Alpha: one trusted press, then the network

Added 2026-12-30 (David): the alpha test runs a few initial communities on **a single press run by David**. Those communities trust the operator; this is the early days of the protocol. Beta moves to the network described in the rest of this spec.

**Alpha is the same protocol with `n = 1`, `f = 0`, so `q = 1`.** It is not a separate design, so nothing written for alpha is thrown away.

| | Alpha | Beta |
|---|---|---|
| Presses (`n`) | 1 | 6 or more, independent operators |
| Dishonest presses tolerated (`f`) | 0 | 1 |
| Signatures per certificate (`q`) | 1 | 4 of 6 |
| Voting | The press runs round 0 internally: it emits `prepare` and `commit` and the certificate holds the signed `commit` (§5.7) | Two passes (§5) |
| Readers | The one press is both the submitting and the second reader. **The second-reader rule** (§6.2) | Two different presses (§6) |
| Governance record | Same format; one press in the list; committee as in §8.1 | Same format; full list; committee separate from the presses |
| Card format, DIDs, content keys, certificates, logs | Unchanged | Unchanged |
| Time | The press's clock, with the monotonic and jump rules of §10 | The (f+1)-th smallest clock reading (§10) |
| Checkpoints | Signed on the fixed cadence of §3.2 (every 60 seconds when the log grew, at least hourly) and kept by an independent holder (§10) | Same, plus the other presses compare logs |

**The alpha rules, stated once.**

- **Second reader.** If fewer than two presses can read (`n = 1`, or `f = 0` with one press), the reader set is the submitting press only. `reader_approval` is signed once, and the second-reader checks in §6.3 item 2 are skipped. The same rule is referred to from `private_card_format.md §2.1`.
- **Certificate.** In alpha the press emits a round 0 `prepare` and `commit` internally. The certificate holds only the signed `commit` (and the approval), so its signed bytes equal a beta commit and verifiers do not change. Verifiers compute `q` from the record.
- **Class and round changes** are not needed in alpha. The rule that a press holding a valid revocation order approves no ordinary update still applies (`private_card_format.md §7.2`).
- **The log.** The press keeps a public append-only log. **A rewrite of history is detected only through checkpoints that someone else holds** (§10, H8). An unwitnessed log proves nothing.

**What stays the same.** Wallets, verifiers and the card format. A certificate is already "a list of signatures from presses in the governance record, at least `q`", so an alpha certificate is a valid certificate with one signature.

**What alpha gives up, and the communities must be told** (the full list is `private_card_format.md §14`):

- The press can read every card (it sees every content key during checks), can refuse to certify or serve a card, and can go offline, which stops all updates including revocations.
- Nothing stops the press from certifying a card that breaks policy. The check in §6.4 needs a second reader.
- A lost or damaged press store loses cards unless backed up. Alpha needs the journal of §10.1, and the issuer and holder content-key backups still apply.
- Time is whatever the press's clock says.
- One person may run the press, wallet service, relay, DID host, off-site store and committee. The separations of this design then do not exist.

**Moving from alpha to beta** uses the ordinary governance process (§8.2), one step at a time, with no change to cards already issued:

1. Publish a new governance record that adds a second press. The new press copies every certificate and card before it votes (§8.2).
2. While `n` is small the record uses `f = 0`. With `f = 0`, `q = floor(n/2) + 1`: two presses need both, three need two. This tolerates a press being offline but not a dishonest one. **The two-pass vote runs whenever `n >= 2`**, because a single pass can deadlock when two valid updates split the vote (§5.1), even at `f = 0`. Only the second reader and the Byzantine thresholds wait for `f = 1`. **`n = 2` is less available than `n = 1`** (`q = 2`: any outage stops every write, including revocations), so go from one press to three.
3. Add presses one per record until there are six or more, from independent operators. Then publish a record that sets `f = 1`.
4. Turn on the second reader when `f` becomes 1.
5. Hand the committee seats to the beta committee in a governance record signed by the alpha committee (§8.1).

Cards certified during alpha keep their single-signature certificates. They remain valid if they were valid under the record in force when issued **and** the press's log still shows them. A certificate made by a press key later retired counts only with proof that it is in that press's final published checkpoint (§10, H8). A verifier who wants beta-level assurance for an old card can ask for it to be re-certified by the network at the cut-over (one statement over the alpha log head) or when the card next changes (§12).

---

### 1.4 Transport: how a wallet reaches the press and other infrastructure (W117)

Owner preference: all outbound wallet connections to infrastructure should ideally go through Tor. This plan is coordinator-approved and can be changed. Analysis: `plans/private-card-format/tor-outbound-analysis.md`.

- **One interface.** A `Transport` (Direct, Ohttp, Tor) sits under the press client (`HttpPress`) and the SDK call sites. The host app picks the transport; the SDKs hold no such choice. A sensitive call never falls back silently to Direct.
- **Alpha.** OHTTP through the relay is the only transport on every platform. Press reads (`status`, `entry`, `entries`, `subHead`, blob, DID, header) and the Matrix session and discovery fetches must be added to it; today they are direct. Direct is for tests and public data only.
- **Beta.** Native Tor on iOS, Android and desktop, with the relay also reachable as an onion service. The browser stays on OHTTP (no browser can speak Tor without experimental code).
- **Not wallet traffic.** The relay's push to APNs and FCM. Mobile background fetch happens when the wallet is open, after a content-free push.
- **Alpha consequence, stated plainly.** Until beta, OHTTP does not hide IP addresses from a single operator who runs both the relay and the gateway, and in alpha one person may run both (§1.3). OHTTP protects only when the two are run by separate parties; Tor does not need that separation.

## 2. Terms

| Term | Meaning |
|---|---|
| **Object** | Anything with its own version history: a card, a sub-card registration, an open offer, a deletion order. (The earlier "network snapshot" object is dropped, §6.2) |
| **Version** | An object's position in its history. Genesis is version 0 |
| **Card id** (also "card key") | `H("mcp/card/v1/id", scid)`, a labelled hash of the DID's identifier. The registry key for a card. Defined once in `private_card_format.md §4.0`; every older "hash of the DID" means this |
| **Entry** | One line in the registry: `kind`, `net`, object id, version, hash of the proof blob, `did_log` value and previous entry (`private_card_format.md §4.1`). It has no time and no envelope, and does not show whether a card is revoked |
| **Entry digest** | `H("mcp/registry/v1/entry", RFC 8785 JSON of the entry)`. This is what presses vote on |
| **Content key** | The one key that opens every version of a card |
| **Submitting press** | The press the wallet contacted |
| **Second reader** | The other press that reads the card, chosen by rule (§6.2). In alpha there is none and the submitting press is the whole reader set |
| **Reader** | A press that opens a card during a check. It discards the key afterwards |
| **Certificate** | Proof that enough presses committed to one entry digest for one version of one object. Schema in §5.7 |
| **Commit, prepare, round, status, prepared proof** | Voting messages and terms of §5.2 |
| **Receipt** | A press's signed promise to log a certificate within 60 seconds, with the log position (§3.2) |
| **Checkpoint** | A press's signed log size and root, sent to the independent holder on a fixed cadence that does not depend on what was logged (§3.2, §10). Format in §3.2 |
| **Witness** | The independent holder's signed counter-signature on a checkpoint or a governance record: when it first saw it, and (for a checkpoint) that it extends the last (§3.2, §8.1) |
| **Verifier queries** | How many presses a verifier asks for the latest entry (§4, §7). Not card reads |
| **Fetch proof** | A signature that lets a verifier download an encrypted card (`private_card_format.md §6.3`) |
| **Governance record** | The committee-signed record of the press list and rules (§8.1) |
| **n, f, q** | Number of presses; number assumed dishonest; signatures needed |

---

## 3. What is stored and where

| Data | Where | Who can read it |
|---|---|---|
| Encrypted cards (proof and content blobs, with the blob header and key envelopes) | Each press's blob storage, not IPFS, so they can be deleted | Anyone with a valid fetch proof, and then only the key holders can open them |
| DID logs (public keys) | Each press | Anyone with the DID |
| Registry entries (hashes only) | Each press | Anyone |
| Fetch public keys (one per card) | Each press | That press; they let it check fetch proofs |
| Current version of each object, votes, locks and freezes | Each press's own strongly consistent store | That press; served on request. A freeze is private to the presses |
| Certificates | Each press's store and public log | Anyone |
| Governance records | Every press, every press's log, **and the independent holder's copy** | Anyone |
| Log checkpoints, and a full copy of each press's public log (certificates, hashes only) | Every press, and the independent holder | Anyone |
| Notice mailboxes and the private offer records | The press (alpha) | The primary holder; the press |
| The off-site journal | A store in a separate account (§10.1) | Encrypted before it leaves the press |

**A press stores no content key, ever.** It holds one only in memory during a check. Revocation (`private_card_format.md §7.2`) is built so that no press needs to keep a key.

### 3.1 The voting store must be strongly consistent

A press must never vote for two different entries in the same round, even when two requests arrive together. Presses today use Cloudflare Workers KV (`press/wrangler.toml`), which is [eventually consistent][kv] and which Cloudflare advises against for atomic operations. It **must not** hold votes or locks.

Proposed: one [Durable Object][do] per press (alpha: one for the whole press, so a claim is one transaction; design document §3.1), which gives transactional, strongly consistent storage and stays serverless. A press on another host needs an equivalent, such as a conditional write in DynamoDB or a Postgres row lock. A vote must be durable before it is sent. **No outbound call is awaited inside a transaction.**

### 3.2 Each press keeps its own log

There is no shared log and no leader. Each press appends every certificate and governance record it accepts to its own **Merkle log**, in the [tlog-tiles][tiles] format, and signs checkpoints of it. A plain hash chain is **not** used, because it cannot give short inclusion proofs (H8). The logs may order entries differently. Each object's own version chain gives the order that matters.

Logs add audit, not agreement:

- Presses fetch each other's checkpoints and check that each log only grows.
- A press that accepts a certificate returns a signed receipt, with the log position, promising to log it within a set time (proposed: 60 seconds). A receipt with no matching log entry after that is evidence against the press.
- Presses compare logs to find certificates they missed.
- **Every press signs a checkpoint on a fixed cadence and sends it to the independent holder** (§10): every 60 seconds if the log grew since the last one, and at least hourly. The cadence never depends on what was added, so a checkpoint does not show a revocation (R3-H2). The holder keeps a **full copy of the public log** as well, which holds only hashes. In alpha that is the only defence against a rewritten log. **If the holder has not counter-signed a checkpoint for 1 hour, the press raises an alarm; after 24 hours it refuses trust-adding writes** (trust-reducing writes continue), so the window in which a stolen key's entries can sit unwitnessed is bounded (R4-M3).

**Formats (M6).**

- **Leaf.** A log leaf is `H("mcp/log/v1/leaf", RFC 8785 JSON of the certificate without its `log` field)`. A governance record's leaf is `H("mcp/log/v1/leaf", RFC 8785 JSON of the record)`. Removing `log` breaks the circle: a certificate lists the receipts of logs that include it.
- **Checkpoint.** `{v: 1, kind: "checkpoint", net, press, tree_size, root, issued_at, signature}`, ML-DSA-44, context `mcp/log/v1/checkpoint`. **Log receipt** (`log[]` in a certificate, §5.7): `{press, tree_size, leaf_index, root, sig}` with `sig` over `(net, press, tree_size, leaf_index, root)`, context `mcp/log/v1/receipt`.
- **Witness.** The independent holder returns `{v: 1, kind: "witness", net, checkpoint_hash, press, seen_at, consistent_from: <previous tree_size>, signature}`, context `mcp/log/v1/witness`. **Before counter-signing it checks that the new checkpoint extends the last one it holds** (a consistency proof); an inconsistent checkpoint is a signed proof of misconduct against the press and is published.
- **Retired presses.** The governance record lists `retired_presses: [{press_id, key, final_checkpoint}]` (§8.1). A certificate made by a retired key counts only with an inclusion proof in that `final_checkpoint`, and only up to the time the next record took effect.

**Tooling.** No off-the-shelf option fits serverless Cloudflare presses today:

| Option | Fit |
|---|---|
| [Tessera][tessera] | Maintained and described as production ready. A Go library with AWS, GCP and POSIX storage drivers. No Cloudflare driver, and the press is TypeScript |
| [serverless-log][sl] | **Not usable.** Its README says it is sunsetting, will be archived in early 2027 and must not be used for new logs |
| Write tiles from the press | tlog-tiles is a published format of static files. The hashing is small but must be written and tested |
| Presses host on AWS or GCP | Tessera would fit better, but the press would need a Go component |

The test version writes a Merkle log in tlog-tiles format from the start. The choice of tooling for beta stays open (§12).

---

## 4. Thresholds

`q = floor((n + f) / 2) + 1`. Any two groups of `q` presses then share more than `f` members, so at least one honest press is in both.

With `f = 1`:

| Presses (n) | Must sign (q) | Can be offline if none is dishonest | Verifier queries needed to be sure (§7) |
|---|---|---|---|
| 4 | 3 | 1 | 3 |
| 5 | 4 | 1 | 3 |
| **6** | **4** | **2** | **4** |
| 7 | 5 | 2 | 4 |
| 8 | 5 | 3 | 5 |

- Four of six is the smallest majority of six, and it also holds against **one** dishonest press.
- Five presses need four signatures. Three of five is not safe against a dishonest press.
- Two dishonest presses out of six can break it. If they are run by one organization, that counts as one failure in practice, so operators need to be independent.
- Six presses tolerate two offline, **or** one dishonest and one offline. Beyond that, nothing can be certified, including revocations.
- **Verifier queries** `= n - q + f + 1`. This reproduces the table (4/3, 5/3, 6/4, 7/4, 8/5). In alpha (`n = 1`, `q = 1`, `f = 0`) it gives 1. A verifier computes it from the governance record, including during the transition.
- With `n = 2`, `q = 2`: any outage stops every write, including revocations. Skip `n = 2` (§1.3).

---

## 5. Agreeing on an update

### 5.1 Why two passes

Suppose two valid updates to one card arrive together and the presses split three to three. With a single pass and "one signature per version", the card is stuck forever.

This can be done on purpose. A holder who expects a revocation could submit competing updates to jam their own card. Letting presses switch votes after a tie is not safe with one pass either: a press asked to switch cannot tell whether the first choice had already gathered four signatures.

Two passes fix this. Presses commit only after seeing proof that enough of them prepared the same entry, so a later round can always discover an entry that might have been committed. This is the approach of PBFT and Tendermint, applied to each object separately with no leader and no global order.

### 5.2 Messages

Every message is signed by a press and names the network ID, governance version, object, version, round and message type. Signatures use the press's key from the governance record (§8.1) under a context string `mcp/vote/v1/<message type>`.

| Message | Meaning |
|---|---|
| `reader_approval` | "I read this entry and it passes the rules." **The signed message is the RFC 8785 JSON `{net, gov_version, entry_digest}`, and in beta `{net, gov_version, entry_digest, now}`, where `now` is the certificate time the update will get, so both readers use the same value (L4).** Alpha signs without `now`. A class field, `priority` (the revoked version that ends a freeze) or `normal`, is carried **outside the signed bytes**, goes only to presses, and is dropped before the certificate is built. It must not appear in certificates or public logs. **Alpha omits it** |
| `prepare` | "I vote for this digest in this round" |
| `commit` | "I have seen `q` prepares for this digest in this round." Signs `(entry digest, round, clock reading)`. In alpha the press emits it itself (§1.3) |
| `status` | "I have moved to this round. Here is the highest prepared proof I hold, if any" |

### 5.3 Normal path

1. The submitting press and the second reader check the update (§6) and sign `reader_approval` over the same entry digest.
2. The submitting press sends both approvals to all presses. Each checks them (§6.3) and returns `prepare`.
3. With `q` prepares, the submitting press sends them to all presses. Each stores that proof, then returns `commit`.
4. `q` commits form the **certificate**. The submitting press sends it to all presses, which store and log it, and returns it to the wallet.

Any press or the wallet can take over collecting if the submitting press stops.

### 5.4 When updates collide

If no certificate forms within a timeout, anyone holding the messages may start the next round:

1. Collect `status` for the new round from `q` presses. A press that sends `status` for a round no longer votes in earlier rounds.
2. If any `status` carries a prepared proof, the new round must use the digest from the highest-round proof.
3. Otherwise choose among the approved entries: revocations first, then the lowest digest.
4. Presses check the `q` statuses themselves before voting. Then repeat §5.3 from step 2.

What happens to the losing update depends on its kind:

- **A revocation** is not built by a press. A valid revocation order **freezes** the card at every press it reaches (`private_card_format.md §7.2`), and a frozen press approves nothing but **a complete revocation signed by anyone allowed to revoke the card, which ends the freeze (R4-M1; a named party who froze it cannot shield a member from the issuer's revocation)**, and one recovery-key key change. The order goes to **every** press, because it holds no content key for the non-readers (the key for the version it names is sealed to the readers only). A press that holds the order forwards it to a changed second reader. Test 101 asserts that this holds when the holder uses every press. The issuer's device builds the revoked version on the frozen head and submits it as an ordinary update; it has no competitor while the freeze stands. The one other update a frozen press accepts is a recovery-key key change that keeps the same content key, **once per freeze** (`private_card_format.md §7.2` item 6). The freeze is 7 days with one renewal, has a cooldown and per-issuer limits, and ends early if the signer cancels it or the issuer's key is rotated as compromised.
- **Any other update** was built and encrypted against a specific version, so the updater's device must rebuild it and send it again. The wallet should do this automatically unless both updates changed the same field.

### 5.5 Press rules

A press:

- votes `prepare` at most once per round for a version of an object
- never votes in a round lower than its current one
- sends `commit` only with a valid prepared proof for that round
- votes only for the version after its latest certified one
- keeps its votes and locks across governance changes

### 5.6 What has been checked

A randomized simulation (2026-12-30) of the voting rules, 60,000 runs per row, with dishonest presses voting for both sides and hiding what they prepared:

| Setup | Runs with two conflicting results |
|---|---|
| 6 presses, 4 sign, 1 dishonest, two passes | 0 |
| 5 presses, 4 sign, 1 dishonest, two passes | 0 |
| 6 presses, 4 sign, 2 dishonest, two passes | 4,070 |
| 5 presses, 3 sign, 1 dishonest, two passes | 6,060 |
| 6 presses, 4 sign, 1 dishonest, one pass with retries | 7,249 |

This is evidence, not proof. It was a simplified model and did not cover governance changes, crashes or timing. A formal model (TLA+ or similar) should come before any production use.

### 5.7 The certificate

A certificate is the proof that `q` presses committed to one entry digest. This is the only schema; `private_card_format.md §4.5` refers here.

```json
{
  "v": 1,
  "net": "<network id>",
  "gov_version": 12,
  "kind": "card",
  "obj": "<object id; for a card, the card id>",
  "version": 3,
  "entry": { "<the registry entry, private_card_format.md §4.1>" },
  "entry_digest": "<hex32>",
  "round": 0,
  "commits":   [ { "press": "<press id>", "alg": "ML-DSA-44", "clock": "<date>", "sig": "<base64url>" } ],
  "approvals": [ { "press": "<press id>", "alg": "ML-DSA-44", "sig": "<base64url>" } ],
  "time": "<ISO 8601, the certificate time>",
  "recertified": false,
  "original_leaf": "<null, or the hash of the removed press's original leaf when recertified is true>",
  "log": [ { "press": "<press id>", "tree_size": 1042, "leaf_index": 1041, "root": "<hex32>", "sig": "<base64url receipt signature>" } ]
}
```

- **Commits.** At least `q` commits, all for the same entry digest and the same round. Each signs the RFC 8785 JSON `{net, gov_version, obj, version, entry_digest, round, clock}` under context `mcp/vote/v1/commit`. The `alg` field names the signature algorithm, so a later algorithm needs no format change.
- **Approvals.** The reader approvals, signed over the JSON of §5.2 (`{net, gov_version, entry_digest}`, plus `now` in beta) under context `mcp/vote/v1/reader_approval`. **The class is not signed and is not in the certificate.** In alpha there is one approval and one commit, both by the one press. Prepares never travel with a certificate.
- **Time.** `time` is the **(f+1)-th smallest** `clock` among the commits (§10). In alpha it is the single press's clock reading.
- **Re-certified entries (R4-M3, R5-M2, R5-M4).** After an emergency swap the standby may re-certify an honest entry that the removed press certified after the chosen checkpoint (§8.2). Such a certificate has `recertified: true`, is signed by the standby, **keeps the original `time` taken from the journal**, carries `original_leaf` (the hash of the removed press's original leaf, `leaf = H("mcp/log/v1/leaf", ...)`, §3.2), and counts only if its entry digest is on a committee-signed `recertified-list` of the swap (§8.2). **Exception to the time rule below:** its `gov_version` names the swap record, but its `time` is checked against the record that was in force at that original time (the one named by the original leaf's `gov_version`), not against the validity of the record it names. An ordinary certificate whose time lies outside the record it names is still refused.
- **Log.** Each press that logged the certificate adds its signed receipt with the log position and root, so wallets can compare logs (H8). The leaf is the certificate **without** `log` (§3.2), so receipts do not refer to themselves. Receipts are advisory in the vote, and required to prove inclusion after a press key is retired (§10).
- **A verifier needs no other data** than the certificate and the governance chain: it checks that `gov_version` is a valid record, that each commit is from a press listed in it, that the `q` computed from the record is met, and that the time lies inside the record's validity (§8.5; for a re-certified certificate, the exception above). **After the record expired (M1)** a later certificate time is still accepted when the opened content is trust-reducing (a revocation, a recovery-key rotation, a deletion, a deregistration); otherwise it is refused. A verifier **never falls back past a head whose certificate fails**: it returns `invalid` or `governance_expired`, not the last unrevoked version. Under an older record, a certificate counts only up to the time the next record took effect.

---

## 6. Checking an update

### 6.1 What the readers check

The submitting press and the second reader (alpha: the one press) each, independently:

1. fetch the current version and confirm its certificate and the DID log it names
2. open the content key sealed to them and decrypt the proof part
3. confirm the blob and the DID log match the hashes in the proposed entry: `blob`, and `did_log` recomputed from the log's latest versionId and the blob (`private_card_format.md §4.0`)
4. **apply the inner version rule:** the inner DID identifier, version and `prev` must equal the entry's, and on the latest version a missing content part is a failure. This applies to every ancestor opened (crypto review H1, H2)
5. check the signatures inside the card, and the updater's signed header. Each signature covers the version and `prev`. **The updater's key must be its current key and its card not revoked (H5, `private_card_format.md §4.0`).** For a key change, the **recovery commitment** at position 0 of the next-key hashes must equal the previous entry's unless the recovery key signed, over the whole log (H1). **Check the issuance block** (H2, `private_card_format.md §2.3` step 5): present, valid, equal to version 0's, issuer and policy equal to the ones named. A card that names an issuer, policy or root must find that card's `recovery_commitment` **and `recovery_receiving_key` both non-null** (`RECOVERY_KEY_MISSING`, R4-M5), and the press records a private "issuing" flag on it (`private_card_format.md §7.1`). **`rotation_kind` other than `routine`, and `compromised_since`, need the recovery key's signature (R3-M2); a revocation carries no `compromised_since`, and its `revoked_at` obeys the backdating rules of `private_card_format.md §7.1` (`BACKDATE_NOT_ALLOWED`, R4-H2); a policy used to issue uses the rule "all cards under this policy may revoke" or lists at least two cards that may revoke and are not revoked (`POLICY_REVOKERS_MISSING`, R4-M2, R5-M1), and the readers apply no further limit on who the policy lists as issuer, revoker, updater or link signer (R5-H2). `recovery_receiving_key` must hash to `recoveryReceivingKeyHash` in the DID log (R3-H4). A revoked card's integrity fields must be unchanged (`private_card_format.md §7.1`, R3-M9)**
6. check that every key envelope opens to the key the blob's commitment names, and that the **issuer's envelope** is present and sealed to the issuer's current receiving key from its certified DID log (**not required once the issuer's card is revoked, R4-M2, nor the issuer's recovery receiving key's; a revoked card is never a required recipient, whichever list names it, R5-M1**), that **the envelope for the issuer's recovery receiving key and the card's own are present** (R3-H4), and that the **allowed-recipient list** (recomputed from the issuer, the recovery holder, every `key_recipients` entry of the **current** policy and every auditor) contains each required recipient (`ALLOW_LIST_INCOMPLETE`, R3-H1); **a party added to the policy after a card was issued is required in every later version of it (R4-M2)**
7. evaluate the community's policy, including its `parties` object (`issuers`, `revokers`, `updaters`, `link_signers`, `new_cards_per_day`, `private_card_format.md §4.8`), `update_policy`, `revocation_permissions`, `deletion_permissions`, `key_recipients` and issuance predicates. "Now" is the certificate time the update will get: the prior certificate's time and the proposer's time within the tolerance (§10). **In beta it is signed into the approval (§5.2, L4)** so both readers use the same value. A self-revocation of a policy, root or issuing card by the card's own daily key is refused; it needs the recovery key or the card above (H6); **the card's own recovery key may revoke it but not backdate the revocation (R4-H2)**. A revocation date is checked as in `private_card_format.md §7.1` (the date-setting party, corrections by it or a higher card with its recovery key, a future date refused with `REVOCATION_DATE_IN_FUTURE`, R5-H1, R5-L2). A successor link is accepted only as in `private_card_format.md §7.3`, and permission to revoke gives neither the power to sign a link nor the issuer role (R5-H2)
8. confirm the policy chains to a recognized root, using the ancestor list inside the signed proof body (`private_card_format.md §10`)
9. check that the registered fetch public key derives from the content key (`private_card_format.md §6.3`)
10. apply the permanent rules (§8.4) and the reserves of §10.2 (an ordinary updater cannot use the last 50 versions or the reserved blob size; **the first revocation of a card is always accepted beyond every cap, and after it a permitted party may add 50 versions and 5 a day, R3-H5, R4-M6**)
11. **discard the content key and the decrypted card.** No press keeps a content key, including for a pending revocation

**Error order (R3-L2):** until the readers have checked that the requester may act on the card, every refusal is the one generic `REFUSED`; the specific codes follow only after that check.

The updater's device builds and encrypts the card once, so every press sees the same bytes and gets the same entry digest. A retry through another press therefore joins the same vote and does not compete with the first attempt. **Presses add nothing inside the card**, including for a revocation: the issuer's device builds the revoked version (`private_card_format.md §7.2`). Their approval is the certificate.

**Policy conditions must fail closed.** The press today passes any predicate type it does not recognize, and `field_match` is not implemented (`press/src/functions/predicates.ts`). Here a reader must reject what it cannot evaluate.

### 6.2 Choosing the second reader

**If fewer than two presses can read** (`n = 1`, as in alpha), the reader set is the submitting press only. `reader_approval` is signed once and the second-reader checks in §6.3 item 2 are skipped. This is the whole rule for alpha; §1.3 and `private_card_format.md §2.1` refer here.

Otherwise rank all presses except the submitting one by

`H("mcp/press/v1/rank", card id or object id, current entry digest, governance version, press id)`

The lowest is the second reader. **For version 0 there is no current entry digest, and the input is the entry digest of the proposed first entry.** The earlier "snapshot" object (a certified object holding every press's checkpoint) is **dropped**: it had no schema, author, readers or definition of "current", and nothing needs it. The independent holder and the presses' own checkpoint exchange (§3.2, §10) replace it.

If the second reader does not answer, the next in rank may act, but other presses accept it only after they have themselves waited a set time since first seeing the request.

**Limits**

- **The wallet chooses one reader and the rule fixes the other, given that choice.** A colluding wallet can choose the lowest-ranked press so that the second reader becomes the next, and can grind the rank input on an existing card with no-change updates. This weakens "the wallet does not choose".
- **New cards can be steered.** A dishonest issuer working with a holder can generate keys until the rule picks a friendly press. One fix is to register a commitment first and use the next checkpoint, which adds delay. The test version accepts and records this weakness.
- A dishonest submitting press can claim the second reader is offline. The wait limits this but does not prevent it.

### 6.3 What the other presses check

They never get the content key, so they do **not** read the card. They can still check signatures, because a public key no longer opens a card.

They check:

1. the governance version is current and both readers are on the press list
2. the second reader is the one the rule picks (skipped when the reader set is one press, §6.2)
3. both approvals are over the same digest
4. the version follows the latest certified one
5. the updater's signature on the header, using the **current** public key in the updater's certified DID log, and that the updater's card is not revoked (H5; the 0.4 wording "the public key in the updater's DID log" allowed retired keys). **For an update that changes DID keys, the key signing is the previous ML-DSA card key (the one current just before) or the committed recovery key** (`private_card_format.md §3.2`), plus proof that the new key is held. There is no "recovery process" exception. For a revocation, the order names the card and a certified version and is checked by the readers (`private_card_format.md §7.2`)
6. **the whole DID log verifies, extends the certified one, and its identifier hashes to the card id** (a press never trusts a log only because the holder supplied it). **Over the whole log, position 0 of the next-key hashes (the recovery commitment) and `recoveryReceivingKeyHash` are the same in every entry unless that entry is signed by the recovery key, which must commit a new one** (H1, R3-H4). **Only `updateKeys` and `nextKeyHashes` may change; `deactivated`, `witness`, `method` and `portable` changes are refused; `updateKeys` holds exactly one key matching a previous commitment; `versionTime` is not earlier than the previous entry and at most 5 minutes after the press's clock; the epoch rises by at most 1** (`private_card_format.md §3.2`, R3-H3)
7. the DID host is in the governance record's list, and the DID path holds no name
8. the blob matches the hash in the entry, and `did_log` recomputes
9. their own voting rules (§5.5)

Whether that person is **allowed** to make the update depends on the policy, so only the readers check it.

### 6.4 What this protects against

| Problem | Outcome |
|---|---|
| Submitting press approves a card that breaks policy | Stopped by the second reader (beta). Alpha has none |
| Both readers are dishonest | They can approve an update the policy forbids, but cannot invent a member nobody signed: **every version carries the issuance block with the issuer's signature over the version 0 terms, and verifiers check it** (H2, `private_card_format.md §4.2`). The approvals name both presses. **A verifier reading only the latest version sees the card's fields, not who was allowed to change them**, so it may not notice a dropped note: the permanent rules (§8.4), the verifier's "seen revoked" memory (`private_card_format.md §7.1`) and the issuer's own watching of its entries cover this, and a verifier may run a full-history check over the proof parts. The card needs repair by a later update |
| A third press is dishonest | Cannot create conflicting versions (§4) |
| A press refuses an update | The wallet tries another |

For comparison, one bad press can do this alone today: the contract does not check community policy or the holder's signature.

**Readers gain lasting access.** One content key opens every version, and each update goes to the readers. After about ten updates nearly every press has held a card's key at some point, and a reader also receives the keys of every ancestor it needs. Presses must discard them, but cannot prove they did. Changing a card's key resets this for that card (`private_card_format.md §6.5`, §8).

### 6.5 Wallet behavior

- Pick a random press from the current list. On failure or timeout, try another with the same signed update, with the content key sealed to the new press.
- Random choice spreads load. It is **not** a security check, because the wallet does the choosing.
- Rate limits counted by each press separately would allow up to `n` times the limit. Count from certificates across the logs. Counts will lag slightly.
- The wallet saves new keys to the keyring and gets confirmation before it submits (`private_card_format.md §13`).

---

## 7. Reading and verifying

To verify a card, a verifier:

1. receives a presentation (`private_card_format.md §2.2`), a statement, a DID identifier and a sealed content key from the holder, and checks that the presentation names it
2. checks the governance chain and press list (§8), including that the record has not expired (§8.5)
3. gets the DID log and encrypted card from any press, or from the holder directly. A press serves the card only against a fetch proof (`private_card_format.md §6.3`)
4. asks several presses for the latest entry under the card id, and takes the highest version. **Each press returns the entry, its certificate and a signed head attestation** (below), for every object kind. If the verifier shows a valid fetch proof, the press also returns the signed `revocation_pending` answer, with `pending` true or false and, when true, `frozen_since` (`private_card_format.md §7.2` item 10). **A verifier asks for a card and every card above it in one combined `GET /v1/card/{card id}/status` request with the proofs in one header list; the press counts it as one request and returns each head, certificate, attestation and answer (R4-M7). A status lookup is valid for its time window (60 seconds) and needs no nonce, because a replayed proof only returns the same answer; nonces are kept only for blob downloads, outside the main object.** **A verifier that holds the content key always shows the proof, for the card and for each card above it; without the signed answer the result is `unavailable` (R3-M11)**
5. checks that the certificate has `q` valid commits from listed presses, that the hashes match, and that the DID log's latest versionId and the blob recompute `did_log`. A record that adds trust and has no independent-holder witness yet gives `governance_unwitnessed` (§8.2)
6. decrypts the latest version and applies the inner version rule. If it does not open, the card cannot be relied on. Otherwise checks the issuance block, that it is not revoked (and was not seen revoked before), and checks signatures, policy and issuer chain up to a root. **For each ancestor card it also looks up the ancestor's latest entry** and checks that the version relied on is still current for the "today" question (`private_card_format.md §10.2`), asking as many presses as step 4 requires
7. returns one of the thirteen results of `private_card_format.md §7.1`, in its priority order. Only a card checked against a fresh head is `valid`

**Head attestation.** A certificate is made once, so it cannot show that an entry is still the latest. A press returns with every head lookup a signed attestation. **This is the one definition** (`private_card_format.md §4.0` lists it; the design document refers here):

```json
{ "v": 1, "net": "...", "kind": "card", "obj": "<object id>", "version": 3, "entry_digest": "<hex32>",
  "as_of": "<ISO 8601, the time of the last read from the Durable Object>", "gov_version": 12, "press": "<press id>",
  "tree_size": 1042, "root": "<hex32, the press log at that time>",
  "signature": "<ML-DSA-44 by the press attestation key, context mcp/registry/v1/head>" }
```

**Freshness (M15).** `as_of` is the time the press **last read the head from the Durable Object**, never the time of signing, and the head cache is cleared in the same step as any commit **and as any freeze, renewal, cancel or expiry (R4-M12), so a cached "not pending" cannot outlive a freeze**. A verifier refuses an attestation whose `as_of` is older than the default **60 seconds** (a caller may set a shorter one), and that 60 seconds is the stated delay by which a cached head can lag a revocation. Attestations are signed by a separate **press attestation key** (`attest_key` in the governance record), not the key that certifies entries, so the edge that serves heads cannot certify anything.

**Stapled certificates are cut from alpha (deferred; Phase 3.7).** A **staple** would be the certificate plus attestations from as many presses as the read rule needs (alpha: one), with a `max_age` on `as_of`; no verifier accepts one in alpha, and every check makes a live head lookup. Their requirements and the staple gap for the pending flag return when staples are designed. A bare certificate proves "registered at time t" and, for a deregistered sub-card entry, that it is dead; it is never proof of current state. A staple can hide a revocation for up to `max_age`; say so to integrators. Fetching a staple just before each login moves the surveillance to the wallet; it does not remove it.

**How many presses to ask.** The number is `n - q + f + 1` (§4). With six presses and one dishonest, asking **four** guarantees that at least one honest press involved in the latest completed update answers. In alpha it is one. Asking fewer is faster and usually right, but can miss a recent revocation. The caller should be told which was done.

If a press reports a prepared but uncertified entry, the verifier can help finish the vote. A press that holds a valid revocation order **gives anyone who shows a valid fetch proof a signed answer with `pending: true` and `frozen_since`** (`private_card_format.md §7.2` item 10), and software returns `revocation_pending`. The answer is not given to anyone else, and it appears in no entry, certificate or public log.

**Offline verification** needs a stated time limit on how old the certificates and governance record may be. Default: a certificate is accepted offline if its time lies inside its governance record's validity (§8.5) and the record chain is valid, and its head attestation (if any) is no older than the caller's `max_age`.

---

## 8. Governance

### 8.1 The governance record

A hash-chained record that replaces the governance parts of the logic contract:

```json
{
  "v": 1,
  "net": "<network id: fixed for the life of the network; a restart gets a new id. Called `network_id` in 0.4>",
  "version": 7,
  "prev_record": "<H('mcp/gov/v1/record', canonical record of version 6)>",
  "alg": "ML-DSA-44",
  "committee": {
    "members": [{ "key_id": "<text>", "alg": "ML-DSA-44", "public_key": "<base64url>" }],
    "threshold": 2
  },
  "presses": [
    { "press_id": "<press id>", "alg": "ML-DSA-44", "public_key": "<base64url, the press certificate key>",
      "attest_key": { "alg": "ML-DSA-44", "public_key": "<base64url, signs head attestations only>" },
      "url": "<https endpoint>", "operator": "<organization>" }
  ],
  "f": 1,
  "root_policies": ["<policy scid>"],
  "retired_roots": [{ "scid": "<policy scid>", "effective_date": "<date>" }],
  "app_list":   { "key": { "alg": "ML-DSA-44", "public_key": "<base64url>" }, "min_version": 41, "min_hash": "<hex32, H('mcp/gov/v1/app-list', list at min_version)>", "max_age_days": 30 },
  "login_sites": { "key": { "alg": "ML-DSA-44", "public_key": "<base64url>" }, "min_version": 12, "min_hash": "<hex32>", "max_age_days": 30 },
  "did_hosts": ["did.membershipcard.io"],
  "auditors": [{ "id": "<text>", "alg": "ML-DSA-44", "public_key": "<base64url>", "url": "<https endpoint>" }],
  "retired_presses": [{ "press_id": "<press id>", "key": "<base64url>", "final_checkpoint": { "<checkpoint, §3.2>" } }],
  "swap": { "remove": "<press id>", "add": "<standby press id>", "reason": "lost | stolen | planned",
            "route": "holder | committee-3",
            "final_checkpoint": { "<a checkpoint counter-signed by the independent holder, §3.2; the last one, or for a stolen key an earlier one the committee names>" },
            "recertified_lists": "<the swap itself carries no list; the entries are listed in separate recertified-list objects, §8.2>" },
  "standby_presses": [{ "press_id": "<press id>", "alg": "ML-DSA-44", "public_key": "<base64url>", "attest_key": { "alg": "ML-DSA-44", "public_key": "<base64url>" }, "listed_in_version": 6 }],
  "min_format": "<lowest accepted format version, for example the current one>",
  "did_methods": [{ "method": "did:webvh:1.1", "update_key_algs": ["ML-DSA-44"] }],
  "unwitnessed_delay_days": 21,
  "limits": { "<the table of §10.2>" },
  "protocol_version": "<text>",
  "rules": { "version": "<text>", "digest": "<H('mcp/gov/v1/rules', rules build)>" },
  "not_before": "<date>",
  "expires_at": "<ISO 8601, at most 90 days after not_before>",
  "signatures": [{ "key_id": "<text>", "alg": "ML-DSA-44", "sig": "<base64url>" }]
}
```

**Witness receipts are not inside the record.** A record cannot contain a receipt of its own hash. A record is published as a **package** `{record, witness: [<record-witness receipt>]}`; the receipts are not covered by the committee's signatures. (The 0.5 text said the record gains `witness` receipts; this is the corrected form, R3-M7.)

- Each record is signed by the threshold of the **previous** record's committee, under context `mcp/gov/v1/record`.
- Version 1 is built into released software.
- **Committee members are keys, not cards.** Checking a record must not depend on the registry it governs. Press, committee and root-policy identifiers are therefore public by design (review-2 item 8); content keys are never listed, except for the app branch below.
- **Algorithms.** Every key and signature names its `alg`. Hashes are the labelled SHA3-256 of `private_card_format.md §4.0` throughout; the older "sha256" for `rules.digest` is dropped.
- **Press sealing keys (L5, R4-H4).** The keys that content keys are sealed to are **not in the governance record** (0.6 listed them there, at most 31 days each and two months ahead, so after about 93 days from the last record no listed key was valid and nothing could be revoked, and a standby listed months before had expired keys). **The press publishes them itself,** as `{v: 1, kind: "press-sealing-keys", net, press, seq, keys: [{alg: "X-Wing", key: "<base64url>", valid_from, valid_until}], issued_at, signature}`, signed by its **certificate key** (the key the record already names; context `mcp/press/v1/sealing`) at `GET /v1/press/sealing-keys`. This adds no trust, because a press reads the cards it checks anyway. **Lifetime and rotation:** each key is valid for at most 31 days; the press publishes the next key **at least 7 days before** the current one expires, and destroys an old key only after a newer one is published and its own validity has ended (monthly rotation unlocks less recorded traffic, L5). **If a press has not published a new key, the last published key stays usable for trust-reducing requests** (revocation orders, freezes, recovery-key entries, deletion and deregistration orders, recovery holds) **until it is replaced, whatever its `valid_until` says; the press must not destroy it before then.** Ordinary requests need an unexpired key. **The standby publishes a fresh set, signed by its certificate key, when it takes over and before it serves anything** (§8.2); until then wallets cannot seal to it, which is why the swap record is applied only after the standby has published. **`seq` rises with every published set (R5-L3):** a wallet refuses a set whose `seq` is lower than one it has seen, and a request sealed to an older key gets `SEALING_KEY_STALE` with the current set, so someone who serves an old copy cannot make a wallet seal a revocation to a destroyed key. The certificate key named in an expired record is still accepted for checking the list. Because the keys do not depend on the record, a missed 90-day renewal does not stop revocation (§8.5).
- **Attestation key.** Each press names a separate `attest_key` that signs head attestations only (M15).
- **`[pending owner: P3.5-8]` Names.** The second committee member and the independent holder are not named yet. They must be two different people, neither running the press.
- **Format and DID methods (R3-L1).** `min_format` is the lowest object format version a verifier accepts: **An object of an earlier format is never valid in a network whose `min_format` names a later one (for example 0.7 objects in a 0.8 network), and a network with a new format gets a new `net`.** `did_methods` lists the DID methods and update-key algorithms accepted; the Ed25519 fallback is on only when a record lists it.
- **`retired_roots` (R5-M8).** A record that removes a root from `root_policies` lists it in `retired_roots` with an `effective_date`. A chain that ends at a retired root is checked by the table of `private_card_format.md §7.1`: members certified before the date stay valid and are not `CHAIN_NOT_TRUSTED`; members certified on or after it are `invalid`.
- `q` is computed from `n` and `f`, never set by hand.
- **Committee (Phase 3 Q2, accepted).** A **2-of-3 committee from the first real record**, on separate keys, at least one held by a second person; never the press key. **In alpha one person may hold two of the three keys (owner accepted, Phase 3.7 answer 4): that person is then the whole committee. The ideal is three people. Communities are told (`private_card_format.md §14`, risk 23).** The record shows `threshold: 2`. Committee keys are ML-DSA-44 and follow the key-storage note of `private_card_format.md §3.5` (L8): no hardware-key claim until a device that signs ML-DSA-44 inside itself is confirmed.
- **Limited keys (Phase 3 Q3).** The **app list** and the **login-site list** are signed by their own keys named in the record. They are not the press key and not the committee root, and they **cannot change presses, roots, the committee or any other field of the record**. A new app does not need a new governance version. **The record gives a minimum (M5):** `min_version` and `min_hash` are the lowest list a verifier accepts. A verifier takes the **current** list from the independent holder as well as from the press; a press that serves an older list than the holder's current one is not trusted, so a removed app or site cannot come back by serving an old list. Lists below the minimum, or expired, are refused.
- **List schemas (M5).** Both lists carry `net`, `list_version`, `gov_version`, `prev` (the hash of the previous version of the list, so the history chains) and `expires_at` (at most the record's `max_age_days`). The **app list** is the app-certification keyring (design document §1.13). The **login-site list** is:

```json
{ "v": 1, "net": "<network id>", "list_version": 12, "gov_version": 12, "prev": "<hash of version 11>",
  "sites": [ { "origin": "<https origin>", "added_at": "<date>", "status_per_hour": 600,
               "requester_did": "<the site's server card DID identifier>", "requester_pubkey": "<base64url ML-DSA-44 key of its server card>" } ],
  "expires_at": "<date>",
  "signature": "<ML-DSA-44 by the login-site key, context mcp/gov/v1/login-list>" }
```

  **`requester_did` and `requester_pubkey` (login-requester-binding.md, option A) are what a wallet checks a login request against: the request's origin, `requester_did` and `requester_pubkey` must equal one entry, and the request signature verifies against the listed key. A site without them is listed for its status allowance only and cannot be used for login. A key change is a new list version, shown publicly for 24 hours like any new site.** **A new login site is shown publicly before use:** it is usable only after the list that adds it has been public at the independent holder for 24 hours. **`status_per_hour` is the site's own status-lookup allowance (R5-M4); a site without it gets the default of §10.2.** **The 24 hours are counted from the independent holder's receipt, not from `added_at`, which the list's signer writes (R4-M10):** the holder signs, for each list version, a receipt `{v: 1, kind: "list-witness", net, list, list_version, list_hash, seen_at, signature}` (context `mcp/gov/v1/list-witness`; `list_hash` is `H("mcp/gov/v1/login-list", canonical list)`), and a site counts only once `seen_at` is 24 hours old. **A verifier that cannot reach the independent holder keeps the previous list until it expires** and does not add the new site. A stolen login-site key therefore cannot add a phishing domain without a day's notice, and cannot backdate `added_at` to skip it. **An app counts only if its own card signatures chain to a root**, not because the list names a `parent`; the list gives the content key, not the trust.
- **Independent holder (Phase 3 Q9, Phase 3.5 answers 6 and 8).** `auditors` names the independent holder of checkpoints and governance records. It **time-stamps each record at first publication and signs a witness receipt** `{v: 1, kind: "record-witness", net, record_hash, seen_at, signature}` (context `mcp/gov/v1/witness`) that travels with the record package. Clients check **both** the press's copy and the holder's copy of a record. The holder keeps a **full copy of the public log of every press** (certificates, hashes only) as well as the checkpoints and records (R3-M13). The holder is the one named in the **previous** record, never the one the new record introduces. **Record version 1 names the holder, and the software is not shipped before the holder is chosen** (R3-M7); naming it later is a trust-adding change that waits the unwitnessed delay. **A record the holder has not seen is `governance_unwitnessed`** (§8.2).
- **DID hosts.** `did_hosts` is the allow-list verifiers apply to DID moves and to resolution (`private_card_format.md §3.3`).
- **Delay rule (H7).** The 0.4 rule compared `not_before` with the previous record's `not_before`. The signer chooses `not_before`, so a record could be dated in the past and take effect at once. **In 0.5 the delay counts from the record's first publication as time-stamped by the independent holder (the witness receipt).** The **effective time** is the later of `not_before` and `seen_at` plus the delay its change requires (§8.2). A verifier ignores any record's trust-adding part before its effective time.

**Presses record governance changes. They do not approve them.** A press being removed must not be able to block its removal. A stolen press must not be able to hide its own removal: a verifier that finds the independent holder's copy newer than what the press serves does not trust that press.

### 8.2 Changing the press list, and every other change that adds trust

- **Add or remove one press per record.** Overlap between old and new voting groups is guaranteed for a single addition or removal. It is **not** guaranteed for a swap: replacing one of six leaves an overlap of only one press, which could be the dishonest one. A replacement is an addition, then a removal.
- **Adopt one version before starting the next.** The next record is valid only once `q` presses have confirmed adopting the current one. **Exception: the emergency swap below needs no confirmation from the press it removes.**
- **The delay applies to every change that adds trust (H7).** That includes: adding a press; a new committee, a new committee member or a lower threshold; new root policies; a new rules build; new limited keys (app list or login-site list); new DID hosts; a new independent holder or auditor; and a changed `f`. **(A press sealing key is no longer in the record and needs no delay, R4-H4.) The delay is 7 days, counted as in §8.1 from the holder's time stamp.** The effective time is the later of `not_before` and `seen_at + 7 days`.
- **Standby press key and emergency swap (R3-H6, Phase 3.7 answer 1).** A record may list **standby presses**: keys created offline and never used, with their public keys and attestation key (their sealing keys are published by the standby itself when it takes over, §8.1). Listing one is a trust-adding change and waits the delay (7 days from the holder's time stamp), so **the delay is already served when it is needed**. An **emergency swap** is a record signed by 2 of 3 committee keys with the `swap` object of §8.1 (`remove`, `add`, `reason: "lost" | "stolen" | "planned"`). It takes effect **as soon as the independent holder has time-stamped it**, with no 7-day wait and no confirmation from the removed press, and it counts as one change although it removes one press and adds one. The standby must have been listed in an earlier record at least 7 days before (or 21 days without a witness), and it is first restored from the off-site journal (§10.1) and, **when the holder can be reached,** the holder's full log copy, and must have published its sealing keys (§8.1). Details:
  - **The three-key route (R4-M4, R5-M3, owner Phase 3.9 answer 3).** If the independent holder is unreachable, a swap record signed by **all three** committee keys (`route: "committee-3"`) takes effect as soon as clients have it, with no witness receipt and no 21-day wait. The standby was already witnessed when it was listed. **The journal is enough** to restore it; the holder's copy and the publication of the lists to the holder follow when the holder is back. **An emergency swap is accepted after the record has expired and may set new `not_before` and `expires_at` dates** (otherwise a lost key plus a lapsed record would block it, since a renewal needs confirmation from the press that is gone). **A `committee-3` record may change nothing except the swap and those dates.** Two keys cannot use this route. (If one person holds two keys, the third is still needed; risk 23.)
  - **The final checkpoint, and the earlier one (R4-M3, owner answer 4).** By default the removed press's final checkpoint is the holder's last counter-signed checkpoint (`retired_presses`); certificates it signed later count only with an inclusion proof in that checkpoint, and a checkpoint signed later by the removed key is not accepted. **For `"stolen"` the committee may instead name an earlier counter-signed checkpoint** as the last one trusted, because a thief's entries may already be inside the last one (the holder counter-signs any checkpoint that extends the last).
  - **Re-certification is a second step, and entries wait in a named state (R5-M2, owner Phase 3.11 answer 4).** The standby cannot read cards without their content keys (no press keeps one), so it cannot check the entries after the chosen checkpoint at the moment of the swap. **The swap therefore takes effect at once, at the chosen checkpoint.** Every entry after it, in the journal or in the holder's copy, is shown as `chain_unconfirmed` with reason `RECERTIFICATION_PENDING` ("cannot be confirmed until its owner's wallet reconnects"). **Each affected wallet sends the card's content key again, sealed to the standby.** The standby then runs every reader check of §6.1 and, if the entry passes, signs a new certificate (§5.7: `recertified: true`, original time kept, `original_leaf`). **The committee signs a separate `recertified-list` `{v: 1, kind: "recertified-list", net, swap_version, batch, entries: [entry digests], signatures}`** (context `mcp/gov/v1/recertified-list`), in batches as they are ready, and the list is published to the independent holder; an entry that is not on a list and not in the final checkpoint does not count. The swap record itself carries no list, so it does not wait for the slowest step. **Revocations, freezes and deletions found in the journal are always kept in force** while an entry waits, so none is lost. A thief's entry that no owner confirms stays unconfirmed; cards whose entries are dropped are `chain_unconfirmed` until their issuer confirms them, as in the gap procedure (§10.1).
  - **Planned change** of a press certificate key uses the same record with `reason: "planned"`: the old press stops signing, sends its last checkpoint, and the swap follows. All three cases (lost, stolen, planned) are rehearsed before the first real card (tests 179 to 181, 222, 224, 245, 247). Until the holder has seen the swap (or all three keys signed it), a stolen key still signs (`private_card_format.md §14`, risk 28).
- **If the holder has not seen a record (the fallback) (R4-M4).** A client that cannot find the holder's witness receipt for a trust-adding record returns `governance_unwitnessed` for anything that depends on that part, and **keeps using the previous record for the trust-adding part**. **Whatever the receipts say, the record takes effect 21 days after the client first saw it** (`unwitnessed_delay_days`, default 21, measured by each client from **when it first saw the record**). **A receipt whose `seen_at` is later than the client's own clock plus 5 minutes is ignored,** so a hostile holder cannot date a receipt in 2099 to hold a change back; a receipt that is merely late counts from its date. **A new install does not start its own 21 days (R3-M7):** the software ships with the record chain as of its build, and every record in it counts as seen; only records newer than the build start the clock. The holder therefore cannot block a change forever, and a record signed by a captured committee still shows up for three weeks, not seven days, if the holder never saw it. Trust-reducing parts of a record take effect at once either way.
- **Removals take effect at once.** Removing a press (and removing a root policy, a list key, a DID host or a committee member) takes effect when each press receives the record. A press being removed cannot block its own removal. It is quick but not instant.
- **A renewal is not a trust-adding change.** A record that differs from the previous one only in `version`, `prev_record`, `not_before`, `expires_at` and its signatures is a **renewal**: it takes effect at once, and it may be signed by the committee **after** the previous record expired (R3-M7). Without this the network could never renew a missed date.
- A new press copies all current certificates and open votes before it votes.
- Every message and certificate names its governance version. After adopting version N+1, a press does not vote under N.

### 8.3 Rules

`rules.digest` names the build that presses are **supposed** to run. It does not prove that they run it. A press running something else shows up when its votes disagree with others, or when a verifier re-checks an entry. Proof would need attested hardware, as the notary uses.

The rules must be deterministic: no local clock, no unordered iteration, no floating point. Changing them waits (7 days, matching today's logic upgrade delay), counted from the independent holder's time stamp as in §8.2.

### 8.4 Permanent rules

The storage contract enforces these today even against a faulty logic contract. Without it, presses **and verifiers** must check them in every rules version:

- **the recovery commitment carries forward:** over a card's whole DID log, position 0 of the next-key hashes never changes except in an entry signed by the recovery key, which must commit a new one (`private_card_format.md §3.2`, H1)
- **every version carries a valid issuance block** equal to version 0's (`private_card_format.md §4.2`, H2)
- **every signed request uses the signer's current key**, and its card is not revoked, except the two exceptions of `private_card_format.md §4.0` (H5, R3-L4)
- **an update carries an allowed-recipient list that contains the issuer, the issuer's recovery receiving key holder, every `key_recipients` entry and every auditor** (`private_card_format.md §4.3`, R3-H1)
- **DID log parameters:** only `updateKeys` and `nextKeyHashes` change; no deactivation, witness, method or portability change; the recovery receiving key hash carries forward like the recovery commitment (`private_card_format.md §3.2`, R3-H3, R3-H4)
- **the first revocation of a card is never refused for the version cap, the size cap or the daily limit; after it a permitted party may add 50 more versions and 5 a day; a date correction and the first successor link have their own allowance** (§10.2, R3-H5, R4-M6, R5-M5)
- a card's registry entries cannot be deleted. The **content** of a version can be, by a signed order its policy allows, and the entry stays. **The latest version's content can never be deleted**
- a DID cannot be moved to another card, and **a key change needs a signature by the previous ML-DSA card key or the committed recovery key, plus proof that the new key is held** (`private_card_format.md §3.2`). There is no "recovery process" exception
- **revoked stays revoked:** once a card's latest version is revoked, no later entry for that card clears it. After revocation the card may still be updated, only by parties its policy allows (never the holder), **under the same update rules as any card**, and every such version must stay revoked; deletion orders for versions that are not the latest also stay allowed. A verifier reports `REVOKED_FINAL` for a version that clears the flag. A revoked card may carry an issuer-signed `successor` link to a new card, counted only when the new card's `replaces` agrees (`private_card_format.md §7.3`). After revocation the revoked flag, issuance block, `replaces`, `recovery_receiving_key`, ancestor list, policy, issuer, epoch, DID keys, revocation code and recovery commitment are fixed, and only the date-setting party or a higher card that is not revoked, by its recovery key, may correct the date, and only the issuer (or, once she is revoked, a link signer the policy lists) may set `successor` (M3, R3-M9, R4-H2, R4-M2, R5-H1, R5-H2). **Revocation dates follow `private_card_format.md §7.1`: a card that has issued others cannot backdate its own revocation, and only the date-setting party (the card above, or the next card up that is not revoked) may backdate it (R4-H2, R5-H1).** **A policy, root or issuing card cannot be self-revoked by its own daily key** (H6)
- **an entry with `state: deregistered` is final;** a later entry for the same `obj` is a protocol violation and the verifier reports `PRESS_RULE_VIOLATION`
- a sub-card's deregistration time cannot be cleared
- history cannot be shortened
- a DID log is verified as a whole, and extends the certified one (§6.3)

### 8.5 Expiry and known weaknesses

**Expiry (Phase 3 Q10, M8; review-2 M1; Phase 3.5 answer 7).** A governance record lasts at most **90 days** (`expires_at` is at most 90 days after `not_before`). When a record expires, **only actions that reduce trust, and recovery-key rotations, are allowed**: revoking a card, deregistering a sub-card, deleting content, freezing a card, removing a press, revoking an offer, **a recovery hold (R4-L9), and a key change signed by the committed recovery key** (so an owner whose keys are stolen can take the DID back without waiting for renewal). Sealing keys do not depend on the record (§8.1), so these requests can still be sealed to the press (R4-H4). Everything that grants trust (issuing, updating to new keys by the daily key, adding presses or committee members, registering, new offers) stops. **A renewal (§8.2) is the one record accepted after expiry** (R3-M7), **together with an emergency swap, which may set new dates (§8.2, R5-M3)**. **These allowed actions must still produce valid certificates:** a certificate whose time falls after `expires_at` is accepted when the opened content is trust-reducing or a recovery-key rotation (§5.7), and a verifier never falls back past a head whose certificate fails. Verifiers return `governance_expired`, never "valid", for anything else that depends on an expired record. **Privacy cost, stated:** any entry made after expiry is recognisable as a revocation, a deletion, a freeze outcome or a recovery rotation, because nothing else is accepted. The operator is alerted 30, 14 and 3 days before expiry, and the record is renewed on a calendar owned by a named person. Limited-key lists expire on their own schedule (`max_age_days`).

**Known weaknesses**

- **Old records.** An offline verifier or new press can be shown an old but validly signed record. `expires_at` limits this, and the independent holder's copy exposes it (§8.1).
- **Two records with the same version.** Provable afterwards, not prevented. Presses keep the first they accept and raise an alarm.
- **Committee capture.** The committee controls the press list and rules. Independent key holders (2-of-3), the delays (§8.2, now applying to a new committee, roots and holder as well), the independent holder's copy and the limits on the app and login-site keys are the main defences. **Two stolen committee keys name the thief as the whole committee,** and only a new software release undoes it. In alpha one person may hold two keys (accepted, `private_card_format.md §14`, risk 23), so one theft from that person can be enough. The independent holder together with two committee keys can also backdate `seen_at` and skip the delay (risk 23).
- **A stolen or compromised press can hide its own removal** by not serving the record that removes it. The independent holder's copy is the check.
- **Backdating.** See §10 and §8.2: a record's effective time comes from the independent holder's time stamp, not from the signer.

### 8.6 Key list (R3-L8)

One list of every key, owned by a named person, **rehearsed once before the first real card** (loss and rotation). Names are `[pending owner: P3.5-8]` where they depend on the people not yet chosen.

| Key | Made by, on what machine | Storage | Backup | Rotation | If lost or stolen |
|---|---|---|---|---|---|
| Committee keys (3) | Each holder, offline machine, with a witness | Paper or encrypted offline file (no hardware claim, `private_card_format.md §3.5`) | Sealed copy kept apart from the key | By governance record (7-day delay) | Replace in a record signed by the other two; the independent holder time-stamps it |
| App-list key, login-site key | Operator, offline machine | Encrypted file, used on demand | Sealed copy | By record | Remove in a record (takes effect at once) |
| Press certificate key | Press operator | Press secrets store | None by design; the standby covers it | Standby swap (§8.2) | Emergency swap |
| Standby press key | Operator, offline | Paper, never connected | Sealed copy | Replace by a new listing (7 days) | List a new standby |
| Press attestation key | Operator | Press secrets store | None | By record | Rotate in a record |
| Press sealing keys | Operator | Press secrets store | None | Monthly; the next key is published at least 7 days before the last expires, by the press, signed by its certificate key (§8.1) | Publish a new set; the last published key stays usable for trust-reducing requests until replaced |
| Journal key | Operator, separate account | Held elsewhere than the press | **Two copies in separate places; losing it makes every backup useless** | Yearly, with a re-encrypted journal | Restore from the live press and re-encrypt |
| Recovery keys of cards (signing and receiving) | The card holder | Offline, never in the keyring | Paper copy | By recovery entry | A new DID if there is no copy (`private_card_format.md §3.5`) |

---

## 9. What happens to each contract operation

| Contract operation | Here |
|---|---|
| `RegisterCard` | Version 0 of a card object |
| `UpdateCardHead` | Next version |
| `RegisterAddressForward` | Not needed. The DID stays the same when a card's key changes; the new key is a new entry in its DID log |
| `RegisterSubCard`, `DeregisterSubCard` | Version 0 and version 1 of a hash-only `kind: "subcard"` entry (design document §1.3). A sub-card has no DID, no blob and no content key; the entry names no primary. Non-reader presses check the entry shape, the version chain and permanence (design document §1.6 N1 to N5). Deregistered is final (§8.4). This is an intended change to §6.3 item 5: non-readers check no sub-card signature |
| `BatchUpdateCardHeads` | Not needed: it exists to save gas. Send updates separately |
| `ClaimOpenOffer` | **No offer entry is written by a claim.** The press keeps a private counter and writes only version 0 of the new card. See §9.1 |
| `AuthorizePress`, `RevokePress` | Governance record. No longer per policy |
| `RegisterPolicy`, `DeregisterPolicy`, `DisablePolicyDeletePermanently` | `root_policies` in the governance record |
| `RotateAuthorizerKey` | Dropped. No write check was found that uses this key; confirm before removing |
| `RotateGovernanceKeys`, `SetProtocolVersion` | Governance record |
| `ProposeLogicUpgrade`, `ConfirmLogicUpgrade`, `CancelLogicUpgrade` | A new `rules` value with a delay |
| `ProposeVerifierUpgrade`, `ConfirmVerifierUpgrade`, `CancelVerifierUpgrade` | Part of `rules` |
| `RotateOnChainKeyScheme` | Dropped. It always reverts today |
| Eight domain operations | **Add back later.** A domain is another object type; its committee and fraud suspensions need designing |
| Press sequence numbers, chain and registry binding | Replaced by object versions and `net` (called `network_id` in 0.4) |
| Gas payment and app gas balances | Dropped |
| *(new)* | Content deletion orders: their own certified object kind (`private_card_format.md §6.1`) |
| *(new)* | Revocation orders and freezes (`private_card_format.md §7.2`): private to the presses, no entry; a signed `revocation_pending` flag goes only to those with a valid fetch proof |
| *(new)* | Head attestations for every object kind (§7), and signed log checkpoints (§3.2, §10) |

**Policy change.** `approved_presses` is no longer needed in policies. It appears throughout the specs and in press and verifier checks, so removal is a cleanup task of its own.

**Notaries.** A notary that issues derived cards is approved today like a press, per policy. That limits what it can issue and has nothing to do with gas, so it should remain as a separate permission in the community's policy. Notaries do not vote.

### 9.1 Open offers

The design is `plans/private-card-format/design-subcards-open-offers.md` Part 2 (revision 7). In outline:

- An open offer is one public registry object (`kind: "offer"`) showing only existence, state, epoch and blob hash, plus an encrypted package opened by a link key. Its counters (`max`, `claims`, `expires`) are **private to the single alpha press**.
- **A claim writes only the new card's entry.** There is no public claim entry and no public counter. The press increments its private counter and writes the card in one Durable Object transaction, with a re-read of everything it relied on. The card entry's certificate is the evidence of the claim.
- **Claim receipt (M4).** The press signs a private receipt `{net, offer_id, card_obj, claim_no}` for the holder and the issuer. The issuer compares it with its `card_issued` notices. Two cards with one number, or a number above the limit, prove misconduct. Nothing public is added. The rest is disclosed: a hostile single press can issue past a limit.
- **Interrupted claims** are covered by idempotent retries with the same request digest, not by a half-written offer entry.
- **Beta.** A shared count across presses and claim voting are Phase 4 decisions (design document §2.14). Until then, offers run on the single alpha press.
- **Backup.** The private counters are in the journal (§10.1). After a restore, counted offers stay frozen until the journal replay brings each counter back (`OFFER_FROZEN`, reason `restore`).
- **Compromised issuer key (M7, review-2 M10).** A rotation marked "compromised", and **every recovery-key rotation (treated as compromised automatically)**, freezes all open offers signed by older keys until the new key confirms each one with an `OfferUpdateOrder` of `action: "confirm"`. An ordinary rotation does not: an offer stays valid if it was signed by the key that was current when it was published. An authenticated "list my offers" lets the issuer see what exists. `OFFER_FROZEN` carries a reason (`restore` or `compromised_rotation`).

---

## 10. Time, checkpoints and restore

### Time

There is no block time.

- **What a vote checks.** Each `commit` signs `(entry digest, round, clock reading)`. A press refuses to commit if the proposer's time is more than the tolerance (proposed: 30 seconds) from its own clock. The proposer's time is carried in the first `prepare`; the updater's header has no time. A retry through another press, a takeover or a round change reuses the same proposer time rather than failing the tolerance.
- **Certificate time** is the **(f+1)-th smallest** clock reading among the commits. With `f = 1` and four commits this is the second smallest, which a single dishonest press cannot move outside the honest readings. In alpha it is the one press's reading. (The earlier "median" was undefined for an even number of readings.)
- **Expiry dates and delays use certificate time.** Governance records, which are signed by the committee and not voted on, are checked against the delay rule of §8.1 and §8.2 (the effective time comes from the independent holder's time stamp), never against a certificate time.
- **Old certificates.** A verifier accepts a certificate if its governance version's record chain is valid and the certificate time lies inside that record's `[not_before, expires_at]`, **or later when the content is trust-reducing or a recovery-key rotation (§5.7, §8.5)**, and only up to the time the next record took effect.
- **Chain time uses with no replacement.** `deadline_block` and notarization block timestamps have no row here and are out of scope. Bracketing (from `chain-risk-decision.md`) is not adopted.
- **One time rule (0.15, W96).** **Dates are always checked against the press's own clock** (the 30 second tolerance of §7). The outside sources never touch a date; they only decide whether the press is `OPEN` or `DEGRADED` (§10.0). While the press is not `OPEN`: a revocation must be dated now, within 30 seconds either way, **whoever signs it** (the issuer, a moderator or the holder); **nobody backdates**, and a change of the date of a revocation (a date correction) waits for `OPEN`, when the existing correction rule applies. A refusal for a date (`REVOCATION_DATE_IN_FUTURE`, `BACKDATE_NOT_ALLOWED`) carries the press's time, so a wallet retries with it: a press clock that really is wrong delays a revocation by one retry and does not block it. **The certificate time is the press clock in every state (0.16, W101, provisional: nobody backdates a deregistration either)**; only an `OPEN` press moves the stored last certified time, and a certificate is never dated below it, so a wrong press clock cannot push later certificates forward. **Every refusal caused by the press clock (`UPDATE_EXPIRED`, `ORDER_EXPIRED`, `SUBCARD_STALE_REQUEST`, as well as the date refusals) carries the press time (0.16, W103).** A `signed_at` more than 2 minutes ahead of the press clock is refused (`CLOCK_SKEW`, with the press time); order ids are remembered until their own expiry plus 10 minutes (at least 30 minutes).
- **Outside time sources (0.15, W99; owner decision B, 2026-12-31).** The outside time is the **`Date` header of an HTTPS answer from each of three unrelated providers** (the list is configuration; fewer than three, or three names of one host, is not a clock), read with a hard limit for the whole call. Their **median** is compared with the press clock; the tolerance is **5 minutes**. With an even number of answers both middle ones must be inside it, and fewer answers than two is no agreement. One false or silent source of three cannot move the median. A Worker cannot use UDP, so there is no NTP or Roughtime in the alpha; the beta may add a signed-time relay (a small service that signs the time, so one source can be trusted for more than a `Date` header). The press does not compare with the last entry, so a quiet weekend is not a jump.

### 10.0 The press state (W95)

**One state, stored.** `CLOSED`, `DEGRADED` or `OPEN` is a value in the store. A restart changes nothing: there is no startup check and no state in memory. A store with no state is empty, and **an empty store is `CLOSED`**. Settings the press needs (governance, the operator key, the three time sources, the backup, the holder link and its key, the timer) are checked when the program starts; **a missing setting stops the program**. It is not a state.

| State | Ordinary writes | Protective operations | Reads |
|---|---|---|---|
| `CLOSED` | no (`PRESS_CLOSED`) | no (`PRESS_CLOSED`) | no (`PRESS_CLOSED`) |
| `DEGRADED` | no (`PRESS_DEGRADED`, with the press time) | yes | yes |
| `OPEN` | yes | yes | yes |

**One table gives each operation its class.** Protective: freeze and freeze cancel, revocation (an update that carries a revocation), a recovery (an update signed by the recovery key), deregistration of a sub-card, recovery hold, content deletion and envelope deletion, ending an offer (deleting its packages), governance records (adopting a record, accepting a witness, the app list, a takeover, recertification) and the cadence (checkpoints and key rotation). Ordinary: everything else that writes: a new card, an edit or a key change that is not a revocation or a recovery, a change of the date of a revocation, registering a sub-card, publishing, updating and claiming an offer, acknowledging an issued item, a verifier report. Read: every read. An update is classified by what it carries, so **an edit made together with a routine key change is an ordinary write**, whoever signs it. The table is in `press-service/src/state.ts`; the tests are generated from it.

**What moves the state.** `CLOSED` is left only by two commands signed by the operator's key: `init` (once per press, on an empty store) and `restore` (§10.1). Both leave the press `DEGRADED`. **One health test then moves it between `OPEN` and `DEGRADED`**, on the 60 second cadence and after every shipment: the outside sources agree with the press clock (§10, W99) **and** a shipment with the holder's acknowledgement succeeded within the last 5 minutes. The result is stored and an alarm (`press_open`, `press_degraded`) is raised on a change. **Ordinary writes pause while the press is `DEGRADED`** (owner decision, 2026-12-31): new cards stop during a long outage of a source or of the backup; freezes, revocations, deletions and recoveries do not. A committee-signed gap record (§10.1) is a governance record, not a command of the operator; it ends a `CLOSED` that a restore left only together with the operator's signed `gap` command (0.16, W106), and the press is then `DEGRADED` until the health test passes. **A restarted press acts as `DEGRADED` until its first health test has run (0.16, W102).**

### Checkpoints and backdating (H8)

A certificate is valid if its time lies inside its record's period, and the press writes that time. **Someone who steals the alpha press key, even years later, could sign certificates dated in the past, and nothing distinguishes them** unless the log is witnessed.

- **Publish a signed checkpoint** (format in §3.2) **on a fixed cadence that does not depend on what was logged (R3-H2): every 60 seconds if the log grew since the last checkpoint, and at least hourly**, to somewhere the operator cannot silently rewrite (M8). **There is no checkpoint for a revocation, freeze, deregistration, deletion order or recovery rotation as such**, so the timing of a checkpoint does not show which entries are revocations; a revocation reaches the holder within 60 seconds with every other entry. Alarms and backup messages follow the same cadence. The independent holder (`auditors` in the governance record, Phase 3 Q9) keeps copies, **checks that each checkpoint extends the last, and counter-signs it** (§3.2). An outside timestamp is better and is optional (§12).
- **Certificates and head attestations carry the log position and root** (§5.7, §7: `tree_size` and `root`) so wallets can compare them.
- **When a press key is retired,** the governance record names it in `retired_presses` with its **final checkpoint** (§8.1). After that, certificates made by that key count **only with an inclusion proof in that checkpoint**, and only up to the time the next record took effect. A press stops signing certificates before its key is listed as retired.
- The press uses a Merkle log from the start (§3.2). **The independent holder also keeps a full copy of the public log** (certificates, hashes only), so a lost range can be named exactly (§10.1).
- Two people compare heads: anyone shown two different heads for one log size has a signed proof of equivocation.

### 10.1 Restore and the journal (H10)

A restored press must not bring back deleted content or lose a revocation.

- **Journal every state change in order, including encrypted blobs and DID logs,** and also freezes, **cooldowns and renewal counts, remembered order ids, recovery holds, the "issuing" flag, allowed-recipient lists, mailbox recipient lists, successor-link counts, the issued-card index**, deletion orders, fetch public keys, mailbox items, private counters, claim logs and the adopted governance version (R3-L5). The journal is shipped off-site as an outbox: rows are written in the same transaction, and the press returns success to the client only after the off-site store confirms (nothing is awaited inside the transaction).
- **Replay in order.** A restore replays the journal in order. **A blob deleted by a deletion order is recorded as a tombstone, and a tombstone replays successfully** (M8): it is not a failed item. Any other failed or skipped item keeps the press closed (read-only, counted offers frozen).
- **Restore is an operator ceremony (0.15, W97).** The operator runs one command, with the press stopped, on an **empty store**. The command takes **files, not typed numbers**: the operator's signed `restore` command (context `mcp/press/v1/operator-command`, for this press and net, at most 5 minutes old), the **holder's signed journal head** (`{net, press, head}` under `mcp/backup/v1/journal-head-ack`) and the latest checkpoint, which must carry the press's own signature. Everything is checked first; **a refusal before the loading step writes nothing**, so the store is still empty and still `CLOSED` and the ceremony can be run again. A store that is not empty is refused (`STORE_NOT_EMPTY`), **except to repeat the same command's own unfinished attempt** (a marker `meta/restore` names the command and no state was written). The loading step writes the marker first, then the rows, then the comparisons below, and **the state last**: `DEGRADED` when every comparison passed, `CLOSED` (with the reason) when not. A crash at any step therefore leaves a store that reads as `CLOSED`. The normal health test then opens the press.
- **An empty store never writes to the off-site copy (0.15, W97, B2).** A press whose store was lost and which restarts is `CLOSED`: its shipper hands the holder nothing and writes nothing off-site, so the copy and the holder's head are what they were. A later restore reads them.
- **The backup is append-only (0.15, W98, B1).** Segments are named by range, generation and hash; manifests are numbered (`manifest-<seq>`) and signed; **a name that exists is never replaced** (the store refuses, `If-None-Match: *` over HTTP). A segment that a deletion order changed is shipped again under a new generation, and the superseded segment may then be removed (a manifest never is). The restore reads the **newest manifest that is valid** (a stray or damaged file with a higher number is skipped), and its rows must run from 1 to its head (0.16, W105). **One shipment runs at a time**, and the press records a manifest only if its segments run without a gap up to the shipped position and it does not go back. **Every off-site call has a limit, and the next manifest is numbered above every manifest the store lists (a number is never used up by a write that landed late). The manifest is bounded: a partial last segment is filled before a new one is cut, old segments are merged to at most 10,000 rows and about 4 MB (at most about 64 segments; with 4 MB segments the manifest can list about 600 before the value limit, 0.18, W116), and nothing new means no new manifest. `init` is refused (`BACKUP_NOT_EMPTY`) while the off-site copy holds a manifest. The store, not the press, must delay the deletion of a segment that the newest manifest needs (not in this repository).**
- **Compare the end of the journal with the latest published checkpoint** (above). Because checkpoints are sent every 60 seconds when the log grows, the window in which the last revocations could vanish is at most a minute. If the journal is shorter than the checkpoint, the press refuses to serve.
- **The way out: a committee-signed gap procedure (M8).** An update that returned `committed_not_backed_up` can sit in a checkpoint without being in the journal, and after a store loss the press would otherwise refuse to serve for ever, which with one press ends all revocation. The committee (2 of 3) may sign a **gap record** that lists the lost range (journal positions and the checkpoint it runs to) and reopens the press. **The record lists the exact card ids** that the lost range touched: the independent holder's full copy of the public log (§10) is compared with what the restored journal holds, and every certificate in the holder's copy but not in the journal names its card (R3-M13). Those cards are treated as `chain_unconfirmed` until their issuer confirms them (by a new update or a signed confirmation), and **each affected issuer is told** by a notice. The schema is `{v: 1, kind: "gap-record", net, press, from_position, to_position, from_checkpoint, to_checkpoint, cards: [<card id>], signatures}`, signed by 2 of 3 committee keys under context `mcp/gov/v1/gap`. A lost revocation is found the same way: the issuer's wallet compares its own list of orders with the record. The record is published to the independent holder. **0.16 (W106, provisional, owner unconfirmed).** The committee is the one in the press's **own** governance chain (or built-in record), never one passed in with the record; the **operator's signed `gap` command** (the same envelope as `init` and `restore`, kind `gap`) is needed as well, and an empty range is refused. When the restore ended before the journal head the holder signed (`JOURNAL_BEHIND_HOLDER`), a freeze or hold may be lost although no public log shows it: the record then carries `lost_private: {from_row, to_row, freezes: [{card}]}` naming the lost journal rows (the first row after the restored journal to the holder's signed head) and the cards whose freeze may be lost. Each such card is `chain_unconfirmed`, its issuer gets a `freeze_lost` notice in the security queue, and **every** issuer gets a `journal_rows_lost` notice: she sends her freezes and orders again. A record that does not carry `lost_private` is refused in that case (`GAP_LOST_PRIVATE_REQUIRED`). **0.20 (W119, W120, provisional).** The record also carries `restore_command`, the hash of the restore command that closed the press (`GAP_RESTORE_MISMATCH` otherwise, so an old record cannot be replayed after a second loss), and every card in `lost_private.freezes` must be known to the press or named in the record's lost range (`GAP_UNKNOWN_CARD`); the alarm `freeze_lost_unknown` is raised for every lost private range.
- **Apply deletion orders to the journal's blobs too,** within the 30-day backup limit. Point-in-time recovery also restores deleted content, so it is repeated after any restore.
- **Separate account and credentials.** The off-site store must not share the press's Cloudflare account, or one compromise takes both.
- **Encrypt the journal before it leaves the press,** with a key kept elsewhere (M10). The private offer record joins issuer, policy and card ids; one leaked file would map every open-offer member to a community. Drop claim detail once it is no longer needed for retries.
- **Backup failure.** If the off-site store cannot be reached, the press commits, returns `committed_not_backed_up` and raises an alarm for trust-reducing actions, so the store cannot block a revocation (M11). **If no shipment with the holder's acknowledgement has worked for 5 minutes the press is `DEGRADED` (§10.0)**: ordinary writes pause, protective operations continue.

### 10.2 Limits (M11)

Missing limits make one Durable Object an attack surface. Set and enforce, with these governance defaults (`limits` in §8.1; the record may set stricter values, and a looser value needs the delay of §8.2):

| Limit | Default |
|---|---|
| Proof blob size | 128 KiB; the last 16 KiB are reserved as above |
| Content blob size | 256 KiB; the last 32 KiB are reserved as above |
| Versions per card | 1,000, of which **the last 50 are reserved** for the issuer, named revokers and the recovery key; an ordinary updater has 950 (R3-H5). **The first revocation is accepted beyond every cap; after it a permitted party may add 50 more versions and 5 a day** (R4-M6). **A date correction and the first successor link have their own allowance outside these (R5-M5)** |
| DID log length per card | 64 entries, of which 8 are **reserved for entries signed by the recovery key**, with a separate daily allowance of 5 recovery entries; **16 more ordinary entries after a recovery entry**. The recovery limits are listed once in `private_card_format.md §3.2` (R3-H3, R4-M6) |
| Envelopes per header | 12 |
| Updates per card | 20 per day for ordinary updaters. **The first revocation is not counted and is never refused for a limit; recovery-key entries use their own allowance above** |
| New cards per issuing card | 200 per day (a policy may raise it); an alarm at 80% (R4-M14) |
| Registrations per primary (sub-cards) | 30 per day (design document §1.6 R12) |
| Active sub-cards per primary | 64 |
| Open offers per issuer | 20 |
| Successor links per issuer | 20 per day; above it the issuer's recovery key is required (`private_card_format.md §7.3`) |
| Open freezes per issuer | 20; capacity beyond it is reserved for complete revocations (`private_card_format.md §7.2`) |
| Revocation orders per signer | 100 per hour, counted **after** the signature is checked (a bad signature spends nothing and costs only the check) |
| Header fetches | 60 per hour per card, **counting only requests from allowed recipients**, and 600 per hour per network address for everyone else (R3-L10). **The recovery-key fetch of the card's own header has its own 10 per hour per card (R5-L4)** |
| Fetch proofs and head requests | 600 per hour per network address. **A combined status lookup for a card and its chain counts as one request; known login sites have their own allowance, set as `status_per_hour` in the login-site list (R5-M4); a status lookup needs no nonce (R4-M7)** |
| Ancestors per card | 16 |
| Allowed recipients per version | 12 |
| Head attestation maximum age | 60 seconds |
| Mailbox items | 4,096 per security or keys queue (design document §1.11) |
| Storage per community and overall | **1 GiB per community** (R4-M14); the overall budget is set by the operator. An alarm at 80% and a **reserve of 10% that only trust-reducing writes may use** (R3-M12) |
| Allowed auditors per policy | 3 |
| Recovery holds | 1 per card per hour, 10 minutes each (`private_card_format.md §3.2`) |

**Storage (R3-M12).** One Durable Object holds entries, hashes, freezes, cursors, nonces and order ids, so only small records live in it. **Blobs, certificates and journal files live in object storage outside it**, and the Durable Object holds their hashes. A notice is **encrypted once under a random notice key, and that key is wrapped for each device** (design document §1.11), so a notice for 64 devices costs one body plus 64 small wraps, not 64 copies. **When a queue or the store is full a security notice is never dropped and a revocation is never blocked:** the notice is kept as a compact stub from the reserve and the operator is alarmed.

Also set and enforce:

- limits on expensive checks **before** authentication: unauthenticated requests are dropped before any counter is touched. **Revocation orders are no longer exempt from limits (M11):** the issuer's signature is checked first, then the per-signer allowance applies, and capacity for complete revocations is reserved apart from freezes
- the header endpoint is limited by card and by network address, **not** by "any DID key", which anyone can create for free
- refuse ordinary writes when the press clock differs from the outside time source by more than 5 minutes; trust-reducing writes clamp and alarm instead (§10)
- serve **heads from a cache outside the Durable Object**, cleared in the same step as any commit (§7)

---

## 11. Test version

**Goal:** show that presses can agree on card updates without a chain, and see how it behaves when presses fail or misbehave.

**In scope:** six local presses with separate stores, one committee, card creation, updates, revocation, sub-cards, open offers (on the single alpha press, §9.1), adding and removing a press, and a verifier that reads from four presses.

**Must pass:**

1. Two competing updates end with exactly one certified, and the other rebuilt and applied, or rejected with a reason.
2. A holder submitting conflicting updates, or changing the content key in every update, cannot block a revocation (the freeze flow, `private_card_format.md §7.2`; test 101).
3. Two presses offline: updates still complete. Three offline: they stop cleanly and resume.
4. One press voting both ways cannot produce two certificates for one version.
5. The same update retried through another press gives one certificate.
6. A bad card approved by the submitting press alone is refused.
7. Non-reading presses can check an update's signature but never receive the content key.
8. A removed press's votes stop counting, and changing the list during a vote is safe.
9. A press restarted mid-vote does not vote twice.
10. An unknown policy condition is rejected.
11. *(replaced)* An offer with one place left, claimed by two people at once, creates exactly one card and writes **no offer entry** (design document tests 47 to 49).
12. *(replaced)* A claim whose response was lost, retried with the same request digest, returns the same certificate and uses one place (design document test 69).
13. *(replaced)* Twenty people claiming one offer at once all finish within the rate limit; record how long it takes (design document test 57).
14. With `n = 1` the reader set is the one press, and one approval and one commit make a certificate that verifies with the beta verifier (test 115, 116).
15. With `n = 3` and `f = 0` the two-pass vote runs; the `n = 2` setup is refused or documented as less available (test 115).
16. A certificate carries commits, approvals, time and log receipts, and no reader class (test 116).
17. Checkpoints on the fixed cadence, never early for a trust-reducing action, reach the independent holder, which checks consistency and keeps a full log copy; a rewritten log or a retired key's late certificate is caught (tests 117, 148, 171).
18. Restore from an old backup: ordered replay, tombstones, closed on any failure, compared against the checkpoint, and the gap procedure with exact card ids (tests 118, 149, 194).
19. Governance: limited keys cannot change presses, roots or the committee; the delay counts from the holder's time stamp for every trust-adding change; the unwitnessed fallback; 90-day expiry and expired-record behaviour including recovery-key rotations (tests 119, 120, 140 to 144).
20. The freeze rules, limits and `revocation_pending` answer (tests 150 to 154, 187, 192).
21. The third-review attacks: header lock-out, DID log blocking, recovery receiving key, version cap, standby press swap (lost, stolen, planned), clock and generic refusal (tests 170 to 181, 196, 198).
22. The fourth-review attacks: recovery with only the paper keys, backdating, members of a revoked or frozen issuer, sealing keys 120 days after the last record, the standby's keys, the earlier checkpoint and re-certification, the three-key swap, future-dated receipts, the combined lookup, the schemas and a random sequence of card events (tests 208 to 238).
23. The fifth-review attacks: dates and the next card up, the rule "all cards under this policy may revoke" with no other powers, optional shut-out of an issuer, the swap after a stolen key with `RECERTIFICATION_PENDING`, the three-key route after expiry, the new fields, the extra allowance, retired roots and the lows (tests 239 to 257).

The tests of `private_card_format.md §12` (numbers 1 to 257) cover the card format and the rules this document enforces.

**Suggested order:** the voting rules as a pure library with a formal or exhaustive model, then one press with durable storage, then six, then the verifier, then governance changes.

---

## 12. Open questions

1. **Is two-pass voting acceptable?** It adds one round trip between presses. The one-pass alternative is five of six signatures, which tolerates only one press offline and needs its own recovery design.
2. **Committee keys: decided (Phase 3 Q2).** 2-of-3, one key held by a second person. `[pending owner: P3.5-8]` The second person is not named yet. The earlier question "one committee or three" stays at one committee with limited keys for the lists.
3. **Who runs the first five or six presses,** and are they independent organizations?
4. **Log tooling:** write the tile format in TypeScript, or host the log part where Tessera runs? (§3.2)
5. **Steering the second reader for new cards** (§6.2): is the commitment step worth the delay?
6. **Beta shared offer count and claim voting** (design document §2.14).
7. **Vote signatures:** ML-DSA-44 signatures are 2,420 bytes each and certificates are long-term evidence. P-256 is smaller but not post-quantum.
8. **Outside timestamps:** none, a non-chain service, or OpenTimestamps, which uses Bitcoin? (§10)
9. **Alpha to beta:** should old single-signature certificates be re-certified by the network at the switch, or only when a card next changes?
10. **`[pending owner: P3.5-8]` Who is the independent holder** of checkpoints and governance records (Phase 3 Q9 requires one; unnamed; a different person from the second committee member and not the operator)?
11. **Freeze length: decided** (7 days, one renewal; `private_card_format.md §7.2`).
12. **Beta carrying of the "issuing" flag** (`private_card_format.md §7.1`): how readers other than the alpha press learn that a card issues, so they can refuse its self-revocation by the daily key. Phase 4.

Closed: governance expiry is 90 days (§8.5); a revoked card never becomes active again (§8.4); the privacy of the logs is accepted for alpha (`private_card_format.md §14`, risk 13); sub-cards and open offers are designed (§9, §9.1).

---

## 13. Implementation requirements

Findings that are rules for the code, binding for Phase 5. The card side is in `private_card_format.md §13`.

1. **Separate accounts for the off-site store.** Its own Cloudflare account and credentials, with a restore test from a backup older than a revocation, a key change, a deletion and a full offer (H10).
2. **Encrypted journal** with the key held elsewhere; claim detail dropped when not needed (M10).
3. **Durable Object.** No `await` on outbound calls inside a transaction. Heavy verification runs in the Worker; the transaction re-reads and compares (design document §2.7). The Durable Object serves no heads: they come from a cache outside it (M11).
4. **Backup wait.** Commit first, then confirm the off-site store before replying; on failure reply `committed_not_backed_up` and alarm for trust-reducing actions (M11).
5. **Test hooks** (`wipe`, `rawPut`, `setClock`) in a test-only class, never the production class (L7).
6. **Operator alerts** at 30, 14 and 3 days before a governance record or list expires (M8).
7. **Press sealing key rotation** monthly; publish the next key at least 7 days before the last expires, signed by the certificate key; destroy an old key only after a newer one is published; keep the last published key usable for trust-reducing requests (L5, R4-H4). The standby publishes its set before serving.
8. **Merkle log from the start,** tlog-tiles format, signed checkpoints on the fixed cadence of §3.2 sent to the independent holder (H8).
9. **Hosting provider.** The contract and account security of the hosting provider (Cloudflare) are part of the threat model. Use hardware-key logins and restricted tokens (hosting provider finding).
10. **Fail closed** on unknown predicates, unknown fields, and anything a reader cannot evaluate (§6.1).
11. **Two verifiers in CI:** the library and our own, reading serialised logs (L6).
12. **Ordered journal replay** with a gate that keeps the press read-only until complete (H10).
13. **Rate limits** are counted before any expensive check. A complete revocation always has reserved capacity; revocation orders and freezes are limited per signer after their signature is checked (M11).
14. **Attestation key.** Head attestations are signed by `attest_key`, never by the key that certifies entries; the head cache is cleared with every commit and attestations older than 60 seconds are refused (M15).
15. **Witness handling.** Presses and clients fetch the independent holder's copy of every record and checkpoint, apply the delay of §8.2 from its time stamp, and return `governance_unwitnessed` while a trust-adding record is unseen (H7).
16. **Whole-log checks.** The press checks the carry-forward of the recovery commitment and of the recovery receiving key hash over the entire DID log on every key change (H1, R3-H4), the permitted DID parameters (R3-H3), and the current-key and revoked-card rules inside the transaction (H5).
17. **Checkpoint cadence.** One timer, 60 seconds when the log grew and hourly otherwise; no code path sends a checkpoint because of an action's kind (R3-H2).
18. **Standby press.** The standby key is created offline, restored from the journal before it takes over, and the three swap cases are rehearsed (R3-H6).
19. **Reserves.** Version, size, DID log and storage reserves are enforced inside the transaction (R3-H5, R3-M12).
20. **Key list.** The key list of §8.6 is kept current and rehearsed (R3-L8).
21. **Sealing keys.** The press publishes `press-sealing-keys` signed by its certificate key, keeps the last key usable for trust-reducing requests, and a test moves the clock 120 days past the last record and revokes (R4-H4).
22. **Swap.** The swap record is applied only after the standby has published its sealing keys; the re-certification list is built from the journal and the holder's full log copy and published (R4-M3, R4-M4).
23. **Checkpoint alarms.** Alarm after 1 hour without a counter-signature; refuse trust-adding writes after 24 hours (R4-M3).
24. **Combined status lookup** counted once, the head cache cleared by freeze events, nonces outside the main object (R4-M7, R4-M12).
25. **Schemas and checks.** The readers validate the schemas of `private_card_format.md §4.8` and the policy publication check, and refuse backdated revocations that break `private_card_format.md §7.1` (R4-M2, R4-M9, R4-H2).
26. **Swap states.** After a swap, entries after the chosen checkpoint are `chain_unconfirmed` (`RECERTIFICATION_PENDING`) until the standby re-certifies them from the content keys the wallets send again; the committee signs `recertified-list` objects in batches; revocations, freezes and deletions in the journal stay in force (R5-M2).
27. **Emergency swap after expiry.** A `committee-3` swap works from the journal alone, is accepted after the record expired, may set new dates, and changes nothing else (R5-M3).
28. **Fields and allowances.** `retired_roots`, `recertified`, `original_leaf`, sealing-key `seq` with `SEALING_KEY_STALE`, `status_per_hour`, the 10-an-hour recovery header fetch, and the separate allowance for date corrections and the first successor link (R5-M4, R5-M5, R5-M8, R5-L3, R5-L4).

---

## Sources

- Repository: `plans/chain-risk-decision.md`, `specs/off_chain_registry_migration.md`, `specs/object_specs/registry_contract.md`, `specs/protocol-objects.md`, `contracts/logic-contract/src/`, `press/src/`
- [Cloudflare: How KV works][kv]
- [Cloudflare: Durable Objects][do]
- [Tessera][tessera]
- [serverless-log][sl]
- [C2SP tlog-tiles][tiles]

[kv]: https://developers.cloudflare.com/kv/concepts/how-kv-works/
[do]: https://developers.cloudflare.com/durable-objects/
[tessera]: https://github.com/transparency-dev/tessera
[sl]: https://github.com/transparency-dev/serverless-log
[tiles]: https://c2sp.org/tlog-tiles
