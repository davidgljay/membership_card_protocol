# Test matrix: private card format (tests 1 to 257, plus rows 258 to 274 added in Phase 4 and rows 275 to 287 added with the press state redesign)

**Task 4.2.** Source: `specs/private_card_format.md` 0.8 §12 (tests 1-18, 85-257), `plans/private-card-format/design-subcards-open-offers.md` rev 7 §3.3 (tests 19-84), `specs/press_registry.md` 0.8 (§11, §13), `plans/private-card-format/implementation-plan.md` (Phases 5, 6) and `plans/milestones/private-card-3-summary.md`. The test text in the specs is the authority; this table only assigns a home, a kind and a phase. Row descriptions are short and are not a substitute for the spec text.

**Legend.**
- *Package:* `core` = runtime-neutral press core library; `DO` = Durable Object adapter (run in workerd/miniflare); `node` = Node adapter (the core and DO tests listed as `core`/`DO` also run against it where the plan 5.2 says so); `ver` = verifier; `wsdk` = wallet-sdk; `wsvc` = wallet-service; `asdk` = app-sdk; `e2e` = `integration_tests`.
- *Kind:* unit, property, integration (integration in workerd for `DO`; in-process for others), load, rehearsal (human, see section 4).
- *Phase:* 5 = press (steps 5.1 to 5.4); 6 = verifier, SDKs, wallet-service, end to end (6.1 to 6.4).
- *Deps:* BV = byte-vector fixtures (section 1); SM = one-card state model (section 2); CLK = injectable clock; JR = journal replay and restore harness; GOV = governance record fixtures; HLD = independent-holder stub; DIDL = pinned `did:webvh` library plus our own verifier; OFF = offer fixtures; KR = keyring stub; MP = multi-press harness; `BV subcard` = sub-card vectors.
- Tests numbered 115 and 166 have a part that only exists with more than one press; that part runs in 6.4 (beta path), the single-press part in Phase 5. Tests 61 and 186 are placeholders (no behaviour yet).

Rows 258 to 274 (after the table below) were added in Phase 4 and rows 275 to 287 with the press state redesign (spec 0.15, W95 to W100); none of them is in spec 0.8; the totals count only rows 1 to 257. Totals: 257 rows. By package: DO 102, core 86, e2e 7, ver 40, wsdk 8, wsvc 14. By kind: unit 134, integration 109, load 8, rehearsal 4, property 2. By phase: 5: 188, 6: 69.

| # | Test | Spec | Package | Kind | Phase | Deps |
|---|---|---|---|---|---|---|
| 1 | Registry scan shows no DID and no link to a stored card | §4.1,§8 | core | unit | 5 | BV |
| 2 | DID-only party checks a signature, cannot read the card | §2.3 | core | unit | 5 | BV |
| 3 | Showing a card through a logging relay leaks no content key | §2.2 | e2e | integration | 6 | relay stub |
| 4 | Old version shown after update or revocation is detected | §2.3 | DO | integration | 5 | BV |
| 5 | Blob that opens as two cards is rejected (key commitment) | §4.2 | core | unit | 5 | BV |
| 6 | After deletion order no press serves content; current version still checks | §6.1 | DO | integration | 5 | BV |
| 7 | Past viewer after content key change: no access, never falls back to older version | §2.3,§7.1 | ver | unit | 6 | BV |
| 8 | Revocation lands while holder submits updates continuously | §7.2 | DO | integration | 5 | CLK |
| 9 | Non-reader press checks signature, cannot decrypt | §4.4 | core | unit | 5 | BV |
| 10 | Verifier with one content key checks card to the root | §10 | ver | unit | 6 | BV |
| 11 | After community key change, member with new key proves; without it gets cannot-be-confirmed | §10.2 | ver | unit | 6 | BV |
| 12 | Altered ancestor key or version is rejected | §4.2 | core | unit | 5 | BV |
| 13 | Revocation indistinguishable from ordinary update in registry, logs, checkpoint timing | §7.1 | core | unit | 5 | BV |
| 14 | After holder changes content key, issuer still gets it and revokes | §7.2 | core | unit | 5 | BV |
| 15 | did:webvh 1.1 ML-DSA-44 create, rotate, move, resolve | §3 | core | unit | 5 | DIDL (passes in Phase 1; port to CI) |
| 16 | Shortened DID log detected via registry | §3 | DO | integration | 5 | DIDL |
| 17 | Deletion order from a party the policy forbids is refused | §6.2 | DO | integration | 5 | BV |
| 18 | After holder deletes a negative note, verifiers still see one existed | §6.2 | DO | integration | 5 | BV |
| 19 | Sub-card scan shows no DID, card id, app id or link | Design §1.14 | DO | integration | 5 | BV subcard |
| 20 | Sub-card statement verifies from statement, document, sealed key plus registry | Design §1.9 | ver | unit | 6 | BV subcard |
| 21 | Document signed by a key not in primary DID log rejected | Design §1.9 | ver | unit | 6 | BV subcard |
| 22 | App card not in keyring fails APP_CARD_CHAIN_NOT_TRUSTED; wrong app signature fails | Design §1.9 | ver | unit | 6 | GOV |
| 23 | Document hash differs from entry doc: SUBCARD_DOC_MISMATCH | Design §1.9 | ver | unit | 6 | BV subcard |
| 24 | Routine primary rotation keeps statements valid; new registrations need new key | Design §1.8 | DO | integration | 5 | BV subcard |
| 25 | Revoked primary invalidates all its sub-cards, no per-sub-card change | Design §1.8 | ver | unit | 6 | BV subcard |
| 26 | Primary with changed content key, shown without key: does not open, no fallback | §2.3 | ver | unit | 6 | BV |
| 27 | subcard_epoch bump invalidates old documents; lowering refused | Design §1.8 | DO | integration | 5 | BV subcard |
| 28 | After recovery old documents fail; T2 attestation copy refused | Design §1.8 | ver | unit | 6 | BV subcard |
| 29 | Deregistration: SUBCARD_DEREGISTERED, second entry SUBCARD_TERMINAL, certificate conclusive | Design §1.7 | DO | integration | 5 | BV subcard |
| 30 | Content deletion order naming a sub-card refused DELETION_TARGET_INVALID | Design §1.7 | DO | integration | 5 | BV subcard |
| 31 | Stale press store restore: writes refused until journal replay; re-seed rule | Design §1.7 | DO | integration | 5 | JR |
| 32 | Deregistration allowed for holder, sub-card key, app role (purpose app only); notifies holder | Design §1.7 | DO | integration | 5 | BV subcard |
| 33 | Two devices register at once, primary version unchanged | Design §1.4 | DO | integration | 5 | BV subcard |
| 34 | Registration too old, expired, wrong net, or no request_signature rejected | Design §1.6 | DO | integration | 5 | BV subcard,CLK |
| 35 | Registration above subcard_register_rate or max_active_subcards refused | Design §1.13 | DO | integration | 5 | BV subcard |
| 36 | Mailbox carries subcard_registered for unknown sub-card; wallet reports unknown | Design §1.11 | wsvc | integration | 6 | BV subcard |
| 37 | Bare v0 certificate not proof of state; live head lookup; staples not in alpha | Design §1.9 | ver | unit | 6 | BV |
| 38 | Sender checks manifest, (epoch,seq), V5/V6/V7; refuses stale device | Design §1.12 | wsvc | integration | 6 | BV subcard |
| 39 | Capabilities and limits enforced; regex over 256 chars or non-linear refused | Design §1.13 | core | unit | 5 | BV subcard |
| 40 | Login-service sub-card with other holder refused LOGIN_SERVICE_SCOPE | Design §1.13 | core | unit | 5 | BV subcard |
| 41 | Offer scan shows no issuer, policy, card id, claim entry or counter | Design §2.8 | DO | integration | 5 | OFF |
| 42 | Holder of only o fetches nothing; wrong k fails commitment; wrong press/offer token refused | Design §2.3 | DO | integration | 5 | OFF |
| 43 | Link holder verifies offer from package and bundle alone | Design §2.3 | ver | unit | 6 | OFF |
| 44 | Rotation: OFFER_LINK_STALE, OFFER_EPOCH_STALE, counters carry over | Design §2.6 | DO | integration | 5 | OFF |
| 45 | Claim after content-key change needs issuer rotation, else KEY_STALE | Design §2.7 | DO | integration | 5 | OFF |
| 46 | 1,000 garbage claims leave claims unchanged, write no card | Design §2.10 | DO | load | 5 | OFF |
| 47 | Two claimants for last place: one card, other OFFER_FULL | Design §2.7 | DO | integration | 5 | OFF |
| 48 | max_acceptances = N allows exactly N under 25 concurrent claims (record time) | Design §2.9 | DO | load | 5 | OFF |
| 49 | Uncounted offer under 100 concurrent claims: 100 cards, no offer entry | Design §2.9 | DO | load | 5 | OFF |
| 50 | Claim after expires_at refused; judged by card v0 time | Design §2.9 | DO | integration | 5 | OFF,CLK |
| 51 | After offer revocation claims get OFFER_REVOKED; V-O5 for later v0 | Design §2.6 | DO | integration | 5 | OFF |
| 52 | allow_open_offers false stops new claims; earlier cards verify | Design §2.11 | DO | integration | 5 | OFF |
| 53 | Offer over open_offer_limits refused at publish; rate limits with retry-after | Design §2.10 | DO | integration | 5 | OFF |
| 54 | claim_code_hash in offer core or claim code rejected as unknown | Design §2.12 | core | unit | 5 | OFF,BV |
| 55 | After N counted claims public offer entry byte-identical; no per-claim log entry | Design §2.8 | DO | integration | 5 | OFF |
| 56 | Issuer recovers k by header-only fetch; non-recipient cannot fetch header | Design §2.6 | DO | integration | 5 | OFF |
| 57 | 20-person simultaneous claim finishes within rate limit (record time, DO CPU) | Design §2.10 | DO | load | 5 | OFF |
| 58 | Revoked/frozen issuer: claims fail CARD_REVOKED; earlier cards verify; frozen gives revocation_pending | Design §2.11 | DO | integration | 5 | OFF,SM |
| 59 | Press holds no k and no K after claim or publish (store inspection) | Design §2.4 | DO | integration | 5 | OFF |
| 60 | Claim timing correlation on quiet offer measured and documented | Design §2.8 | DO | load | 5 | OFF (measurement, no pass/fail) |
| 61 | Beta claim voting placeholder recording two requirements | Design §2.14 | core | unit | 6 | none (placeholder, beta) |
| 62 | Delivery endpoint without token: identical 401 for every card id | Design §1.12 | wsvc | integration | 6 | none |
| 63 | After rotation and epoch bump sender refuses old manifest; rogue device gets nothing | Design §1.12 | wsvc | integration | 6 | BV subcard |
| 64 | Rotated-out keys refused for new registrations, offers, rotations; historic keys verify | Design §1.8 | DO | integration | 5 | BV subcard |
| 65 | Deleting content part of open-offer card leaves only offer core | Design §2.4 | DO | integration | 5 | OFF |
| 66 | Revoked offer package deletable; non-revoked latest not | Design §2.6 | DO | integration | 5 | OFF |
| 67 | Issuer collects card_issued envelope for card claimed offline, derives K, revokes | Design §2.7 | wsdk | integration | 6 | OFF |
| 68 | Junk requests without token do not use rate bucket or slow valid claim | Design §2.10 | DO | load | 5 | OFF |
| 69 | Lost claim reply and retry: same certificate, one card, one place | Design §2.7 | DO | integration | 5 | OFF |
| 70 | Restore old backup of counted offer at 100/100: OFFER_FROZEN until replay | Design §2.9 | DO | integration | 5 | OFF,JR |
| 71 | Issuer head changed between Worker check and transaction: transaction refuses | Design §2.7 | DO | integration | 5 | OFF,race harness |
| 72 | Same new card submitted to two offers certifies one v0 | Design §2.7 | DO | integration | 5 | OFF |
| 73 | Notices undeletable early; thief ack does not move other cursor; queue overflow keeps issuance | Design §1.11 | wsvc | integration | 6 | none |
| 74 | Re-encrypted card with older signed proof as newest rejected (inner version) | §4.2 | core | unit | 5 | BV |
| 75 | App-role deregistration notifies holder; device sub-card not deregistrable by app | Design §1.7 | DO | integration | 5 | BV subcard |
| 76 | App-branch content-key change refused; app list rules; app-list key cannot sign governance | Design §1.13 | core | unit | 5 | GOV |
| 77 | Backdated statement from deregistered sub-card rejected unless relying party has own receipt | Design §1.9 | ver | unit | 6 | BV subcard |
| 78 | Link whose p is not in governance press list refused before connecting | Design §2.3 | wsdk | unit | 6 | GOV |
| 79 | DNS-admin primary refused for sub-card registration | Design §1.6 | core | unit | 5 | BV subcard |
| 80 | wallet_id has no registry entry; revoking card A ends only A bindings | Design §1.8 | wsvc | integration | 6 | none |
| 81 | Clock jump ahead does not block revocation or deregistration; alarm raised | Design §1.7 | DO | integration | 5 | CLK |
| 82 | Copied document and attestation under another holder refused; statement without holder id rejected | Design §1.9 | ver | unit | 6 | BV subcard |
| 83 | Routing header carries only route_id; doc_hash only inside encrypted parts | Design §1.12 | wsvc | unit | 6 | none |
| 84 | Re-seeding with deregistration certificate lacking v0 entry refused | Design §1.7 | DO | integration | 5 | BV subcard,JR |
| 85 | Three §4.0 vectors reproduce; bare SHA3-256 id rejected; card id uses identifier only | §4.0 | core | unit | 5 | BV |
| 86 | Proof moved or re-encrypted as newer version rejected (signature covers version, prev; AAD binds) | §4.0 | core | unit | 5 | BV |
| 87 | Missing latest content part is failure; deleted only with certified order; text "deleted" differs | §4.2 | core | unit | 5 | BV |
| 88 | Content key change is new version, issuance block unchanged, updater re-signs | §4.2 | core | unit | 5 | BV |
| 89 | Ancestor list inside signed body; grafted list or mismatched ancestor rejected | §4.2 | core | unit | 5 | BV |
| 90 | Registry entry has no envelope; envelopes_hash in blob hash; latest envelopes undeletable | §4.3 | core | unit | 5 | BV |
| 91 | Commitment differs per blob and version; one blob cannot open under two AADs (aad_hash) | §4.0 | core | unit | 5 | BV |
| 92 | Two blobs for one recipient carry different tags; trial opening; no grouping | §4.3 | core | unit | 5 | BV |
| 93 | did_log is a hash; scan cannot count key changes | §4.2 | core | unit | 5 | BV |
| 94 | Fetch proof: one press, one card, short time; replay, other press, URL refused | §6.3 | DO | integration | 5 | BV,CLK |
| 95 | Duplicate key, unknown field, non-canonical form, bad hex or UTF-8 rejected | §4.8 | core | unit | 5 | BV |
| 96 | Certified-header envelopes deterministic; show-time envelopes randomised; weak key refused | §4.3 | core | unit | 5 | BV |
| 97 | Key change signed only by webvh update key refused; needs prior ML-DSA or recovery key | §3.2 | core | unit | 5 | DIDL |
| 98 | Recovery-key rotation keeps DID; uncommitted key refused; issuer needs recovery key | §3.5 | core | unit | 5 | DIDL,BV |
| 99 | Rotation notice sealed to previous key, 30 days; thief dropping recovery hash refused | §3.5 | DO | integration | 5 | DIDL,KR |
| 100 | Wallet saves new keys to keyring and gets confirmation before submit | §13 item 2 | wsdk | unit | 6 | KR |
| 101 | Revocation succeeds while holder changes content key in every update (freeze flow) | §7.2 | DO | integration | 5 | SM,CLK |
| 102 | Second order cannot replace or shorten freeze; one renewal to 14 days; card_frozen notice | §7.2 | DO | integration | 5 | SM,CLK |
| 103 | REVOKED_FINAL; revoked card updated only by permitted party; both dates shown | §7.1 | core | unit | 5 | SM |
| 104 | No redaction path; frozen integrity fields; DELETION_LATEST_VERSION | §7.1,§6.1 | core | unit | 5 | SM |
| 105 | Presentation forwarded to other verifier fails; reused nonce, key_hash, stale issued_at refused | §2.2 | ver | unit | 6 | BV |
| 106 | Issuer-signed link moves account; holder-only link shown as claimed; sub-cards do not follow | §7.3 | ver | unit | 6 | BV |
| 107 | Twelve results in priority order with reason code; cached never current; highest version remembered | §7.1 | ver | unit | 6 | BV |
| 108 | Moved DID host verifies by identifier; unlisted host and path name refused | §3.3 | ver | unit | 6 | DIDL,GOV |
| 109 | No two cards share receiving, update or recovery key or commitment | §4.2 | core | unit | 5 | BV |
| 110 | Personal fields or free text in proof part rejected; no role-card type | §1.2 | core | unit | 5 | BV |
| 111 | Person cut off from community card gets new key from next member (two-step delivery) | §10.2 | wsdk | integration | 6 | BV |
| 112 | Presses stop serving only after certified deletion order; mixed order refused whole; receipts; deadlines | §6.1 | DO | integration | 5 | JR |
| 113 | Holder cannot delete version holding a field written by another card; issuer can | §6.2 | core | unit | 5 | BV |
| 114 | Card under deleted policy version returns issuance_policy_unavailable | §6.1 | ver | unit | 6 | BV |
| 115 | n=1 reader set is the press; n>=2 two-pass vote runs even if f=0 | PR §6.2 | core | unit | 5 | MP (n>=2 part is beta, 6.4) |
| 116 | Certificate verifies from its data and governance chain; alpha bytes equal beta commit; no reader class | PR §5.7 | core | unit | 5 | BV,GOV |
| 117 | Checkpoint on fixed cadence only; holder counter-signs; retired-key certificates need inclusion proof | PR §3.2 | DO | integration | 5 | CLK,HLD |
| 118 | Restore from backup older than revocation, key change, deletion, full offer: ordered replay, tombstones | PR §10 | DO | integration | 5 | JR |
| 119 | App-list and login keys cannot change presses/roots/committee; 2 of 3 rule; second publication place | PR §8 | core | unit | 5 | GOV,HLD |
| 120 | Expired record: trust-reducing actions work, others refused; alerts 30/14/3; 90-day cap | PR §8.5 | DO | integration | 5 | GOV,CLK |
| 121 | DID log cap leaves emergency room; clock jump rule; committed_not_backed_up; heads from cache | PR §10 | DO | integration | 5 | CLK,JR |
| 122 | Server signs for app only after attestation bound to nonce, holder, key; T1 shown unverified | Design §1.13 | wsvc | integration | 6 | none |
| 123 | Off-site journal encrypted before leaving press; claim detail dropped | PR §13 | DO | integration | 5 | JR |
| 124 | Sealing key rotates monthly; old destroyed only after newer published; press self-publishes | PR §8.6 | DO | integration | 5 | CLK,GOV |
| 125 | CI pins did:webvh exactly, passes 1.1, own verifier on serialised logs; test hooks absent from production class | §13 items 8,11 | core | unit | 5 | DIDL |
| 126 | Offer claim receipt; duplicate numbers show misconduct; compromised rotation freezes offers | Design §2.6 | DO | integration | 5 | OFF |
| 127 | Device sub-card collection and cursor moves; manifest only on change; no 24 h refresh | Design §1.11 | wsvc | integration | 6 | none |
| 128 | wallet_id random, account key replaceable, replaced on full recovery | Design §1.8 | wsvc | unit | 6 | none |
| 129 | Primary revocation triggers no automatic bulk deregistration | Design §1.7 | wsvc | unit | 6 | none |
| 130 | Issuer with only DID and two paper keys recovers, reads issued index, freezes, revokes, updates | §3.5,§7.2 | e2e | integration | 6 | DIDL,KR |
| 131 | Thief cannot leave out or move recovery hash; recovery entry commits new hash | §3.2 | core | unit | 5 | DIDL |
| 132 | Version with no valid issuance block invalid; grafted block fails; blocks equal v0 | §4.2 | core | unit | 5 | BV |
| 133 | Retired key cannot sign update, order, freeze, cancel, deletion, link; one test per request kind | §13 item 16 | DO | integration | 5 | BV |
| 134 | Freeze accepts recovery-key key change with same content key and new commitment | §7.2 | DO | integration | 5 | SM |
| 135 | Daily-key self-revocation of policy, root or issuing card refused | §7.1 | core | unit | 5 | SM |
| 136 | Link counts only if old latest revoked with successor and new replaces | §7.3 | ver | unit | 6 | BV |
| 137 | Issuer key current at old entry certification; two links one old card not both count | §7.3 | ver | unit | 6 | BV |
| 138 | Per-issuer daily link limit; recovery-key above limit; successor_link notice | §7.3 | DO | integration | 5 | BV |
| 139 | Compromised issuer rotation suspends links until confirmed | §7.3 | ver | unit | 6 | BV |
| 140 | Backdated record takes effect after holder time stamp plus delay | PR §8.2 | core | unit | 5 | GOV,HLD,CLK |
| 141 | Delay applies to trust-adding changes; removing a press is immediate | PR §8.2 | core | unit | 5 | GOV,CLK |
| 142 | Unseen record returns governance_unwitnessed until unwitnessed delay | PR §8.2 | ver | unit | 6 | GOV,HLD,CLK |
| 143 | Holder offline: change after fallback delay; future receipt ignored | PR §8.2 | core | unit | 5 | GOV,CLK |
| 144 | Revocation after governance expiry accepted; verifier never falls back past failed head | PR §8.5 | DO | integration | 5 | GOV,CLK |
| 145 | After revocation frozen fields unchanged; date correction only by date-setting party or higher | §7.1 | core | unit | 5 | SM |
| 146 | Each §7.1 result reachable by one path; priority applied | §7.1 | ver | unit | 6 | BV,SM |
| 147 | Min list version, max_age 30 days, app signatures chain to root, holder receipt for new site | PR §8.1 | ver | unit | 6 | GOV,HLD |
| 148 | Checkpoint, leaf, consistency check; inconsistent checkpoint is a signed proof | PR §3.2 | core | unit | 5 | BV |
| 149 | Committee gap procedure; affected cards need issuer confirmation; tombstones | PR §10.1 | DO | integration | 5 | JR,GOV |
| 150 | Freeze cooldown 30 days per card; issuer cancels; compromised rotation ends freezes | §7.2 | DO | integration | 5 | SM,CLK |
| 151 | Order older than 10 min or expiry beyond 10 min refused; replayed id refused 30 min | §7.2 | DO | integration | 5 | CLK |
| 152 | Per-signer open-freeze limit; revocation succeeds; signature checked before allowance | §7.2 | DO | integration | 5 | SM |
| 153 | key_recipients and revokers may freeze and revoke; rule-covered revoke only; over six refused | §4.3,§7.2 | core | unit | 5 | SM |
| 154 | Signed status answer for valid fetch proof; none without proof gives unavailable; freeze not public | §7.2 | DO | integration | 5 | BV |
| 155 | Press stores mailbox recipient list; notices sealed to device keys | Design §1.11 | wsvc | integration | 6 | none |
| 156 | Wallet takes verifier from origin or signed request; multi: lists recipients | §2.2 | wsdk | unit | 6 | none |
| 157 | Routine issuer rotation keeps open offers; compromised freezes them; confirm action | Design §2.6 | DO | integration | 5 | OFF |
| 158 | Limit table has every value; header fetch limits by card and address; orders per signer | PR §10.2 | DO | load | 5 | CLK |
| 159 | Every hash input has a vector generated after §4.7 freeze | §4.0 | core | unit | 5 | BV (generates the vectors) |
| 160 | Scanner without allowed-recipient proof fetches no header; list encrypted at rest | §4.3 | DO | integration | 5 | BV |
| 161 | Deletion entry holds only {kind,net,obj,order_hash,prev}; order served against fetch proof | §6.1 | DO | integration | 5 | BV |
| 162 | Head attestation fields, as_of, cache clear on commit, 60 s limit, separate key | PR §7 | DO | integration | 5 | CLK |
| 163 | After theft, recovery changes content and receiving keys; issuer lists cards from receipts | §3.5 | wsdk | integration | 6 | DIDL |
| 164 | Fetch proof carries net, kind, context; fetch public key in header and ClaimRequest | §6.3 | core | unit | 5 | BV |
| 165 | Holder envelope deletion order without issuer refused; latest envelopes never deleted | §6.1 | DO | integration | 5 | BV |
| 166 | Beta reader approval signs digest and now; two readers same now | PR §5.2 | core | unit | 6 | MP (beta, 6.4) |
| 167 | manifest_freshness format; cannot add or remove a device | Design §1.12 | wsvc | unit | 6 | BV |
| 168 | Key procedures state ML-DSA-44 required, no hardware claim unless device signs inside | PR §8.6 | e2e | rehearsal | 6 | none (document review) |
| 169 | Revoked self-issued card has no permitted updater; policy must say so | §7.1 | core | unit | 5 | SM |
| 170 | Holder omitting issuer, recovery holder, key_recipient or auditor refused ALLOW_LIST_INCOMPLETE | §4.3 | core | unit | 5 | BV |
| 171 | Checkpoints on fixed cadence only; no early checkpoint for revocation, freeze, recovery | PR §3.2 | DO | integration | 5 | CLK |
| 172 | DID log with deactivated, witness, changed method or portable refused | §3.2 | core | unit | 5 | DIDL |
| 173 | updateKeys rules, nextKeyHashes, versionTime and epoch jump rules | §3.2 | core | unit | 5 | DIDL |
| 174 | Thief filling 56 entries or 20 daily updates cannot stop recovery entry | §3.2 | DO | integration | 5 | DIDL |
| 175 | Recovery hold 10 minutes refuses other changes; second hold within hour refused | §3.2 | DO | integration | 5 | CLK |
| 176 | Daily key cannot change recovery_receiving_key; missing recovery or own envelope refused | §3.5 | core | unit | 5 | BV |
| 177 | Issued-card index sealed per card; compaction only with recovery-key issued-ack | §3.5 | DO | integration | 5 | BV |
| 178 | At 1,000 versions and size limits first revocation accepted; updater refused from 951; near-limit notice | §4.6 | DO | integration | 5 | BV |
| 179 | Lost press key: emergency swap once holder has seen it; removed key checkpoint refused | PR §8.2 | DO | integration | 5 | GOV,HLD,JR |
| 180 | Stolen press key: same swap; old certificates need inclusion proof | PR §8.2 | DO | integration | 5 | GOV,HLD,JR |
| 181 | Planned press certificate key change; all three swap cases rehearsed before first real card | PR §8.2 | e2e | rehearsal | 5 | GOV,HLD,JR |
| 182 | signer recovery accepted only when hash equals position 0; non-log use keeps commitment | §3.2,§4.0 | core | unit | 5 | DIDL |
| 183 | rotation_kind and compromised_since need recovery key; sites re-check issuer every 24 h | §3.5 | core | unit | 5 | DIDL |
| 184 | Site follows link one step; changing successor counts against limit; notices to both | §7.3 | ver | unit | 6 | BV |
| 185 | Member without recovery key shows "none"; replace once; return to none refused | §3.2 | core | unit | 5 | DIDL |
| 186 | Placeholder: hostile press can raise standing; issuer-signed fields before beta | §14 risk 20 | core | unit | 6 | none (placeholder) |
| 187 | Cooldown per card; frozen press accepts revoked version from freeze signer; one recovery entry per freeze | §7.2 | DO | integration | 5 | SM |
| 188 | New install uses shipped records; holder named in record v1; date-only renewal; receipts travel | PR §8.1 | ver | unit | 6 | GOV,HLD |
| 189 | Cards before issuer revocation date stay valid; 9xx date suspect; no compromised_since; fewer than two revokers refused | §7.1 | core | unit | 5 | SM |
| 190 | Update on revoked card follows ordinary rules; frozen fields refused | §7.1 | core | unit | 5 | SM |
| 191 | Alpha statement says one person may hold two committee keys | §14 risk 23 | wsdk | unit | 6 | none (statement text check) |
| 192 | Verifier sends fetch proof with every head lookup for card and each card above; none gives unavailable | §2.3 | ver | unit | 6 | BV |
| 193 | Full queue or storage never drops notice or blocks revocation; blobs outside DO | Design §1.11 | DO | integration | 5 | none |
| 194 | Gap record lists exact card ids from holder log copy vs journal; issuers told | PR §10.1 | DO | integration | 5 | JR,HLD |
| 195 | Worked example and layouts reproduce byte for byte in second implementation | §4.0 | core | unit | 5 | BV (second impl) |
| 196 | Ordinary writes refused when clock differs more than 5 min; signed_at 2 min ahead; CLOCK_SKEW | PR §10 | DO | integration | 5 | CLK |
| 197 | 0.5 objects never valid in 0.6 network; min_format and did_methods; only record enables Ed25519 | §4.7 | core | unit | 5 | GOV |
| 198 | Stranger gets same REFUSED for frozen, missing recovery key, cooldown, used scid | §7.2 | DO | integration | 5 | SM |
| 199 | More than six key_recipients or three auditors refused; no card needs over 12 envelopes | §4.3 | core | unit | 5 | BV |
| 200 | Revoked holder can still delete own older content where allowed; revoked primary deregisters sub-cards | §6.2 | DO | integration | 5 | SM |
| 201 | Journal replays issuing flag, lists, link counts, order ids, cooldowns, holds, index | PR §10 | DO | integration | 5 | JR |
| 202 | (epoch,seq) compared together; high seq cannot hide later higher epoch | Design §1.12 | wsvc | unit | 6 | none |
| 203 | Refused header requests use no allowance; stranger cannot exhaust issuer's 60 per hour | PR §10.2 | DO | integration | 5 | CLK |
| 204 | New card holder sends old card's current key; site reads old card's link | §7.3 | ver | unit | 6 | BV |
| 205 | Staple not accepted in alpha; bare certificate never proof of state | §2.3 | ver | unit | 6 | BV |
| 206 | Own verifier in CI refuses missing updateKeys, deactivation, witnesses, method change, future dates | §13 item 21 | ver | unit | 5 | DIDL |
| 207 | Key list of PR §8.6 exists with owner, storage, backup, rotation, loss for each key; rehearsed | PR §8.6 | e2e | rehearsal | 5 | none |
| 208 | Recovery header challenge from only DID and paper keys; wrong requester or key gets REFUSED | §4.0,§13 item 27 | DO | integration | 5 | DIDL,BV |
| 209 | After recovery entry, issuer fetches each issued card's header with new key | §3.5 | e2e | integration | 6 | DIDL,KR |
| 210 | Card that issued others cannot backdate own revocation; member limited to 24 h | §7.1 | core | unit | 5 | SM |
| 211 | Date-setting party may backdate; named party and root rules; wallet shows count | §7.1 | core | unit | 5 | SM |
| 212 | Date correction by recovery key of date-setting party or higher; both dates kept | §7.1 | core | unit | 5 | SM |
| 213 | Member certified before issuer date stays valid; after is ISSUED_AFTER_ISSUER_REVOKED | §7.1 | ver | unit | 6 | SM,BV |
| 214 | Frozen issuer: existing members valid, new cards revocation_pending; invalid after dated revocation | §7.1 | ver | unit | 6 | SM |
| 215 | Version signed after issuer governing date is chain_unconfirmed; late link does not count | §7.1 | ver | unit | 6 | SM |
| 216 | compromised_since on revocation refused; on rotations only; card_validation Stage 4 agrees | §7.1 | ver | unit | 6 | BV |
| 217 | Clock 120 days past last record: revocation and recovery entry still succeed with sealing key | PR §8.5 | DO | integration | 5 | CLK,GOV |
| 218 | Standby listed 6 months early publishes sealing keys before serving; last key kept | PR §8.6 | DO | integration | 5 | CLK,GOV |
| 219 | During freeze a complete revocation ends it; friendly freeze cannot block issuer | §7.2 | DO | integration | 5 | SM |
| 220 | Policy with one revoker refused POLICY_REVOKERS_MISSING; two or rule accepted; revoked not counted | §4.3 | core | unit | 5 | BV |
| 221 | After issuer revoked, listed revoker revokes members; link signers; optional shut-out | §7.3 | core | unit | 5 | SM |
| 222 | Stolen press key swap at counter-signed checkpoint; entries chain_unconfirmed; alarms at 1 h, 24 h | PR §8.2 | DO | integration | 5 | GOV,HLD,JR |
| 223 | Receipt dated in future ignored; trust-adding record takes effect 21 days after first seen | PR §8.2 | core | unit | 5 | GOV,CLK |
| 224 | Press key lost, holder unreachable: three committee keys activate standby; two cannot | PR §8.2 | DO | integration | 5 | GOV,JR |
| 225 | issued-ack by daily key refused; RECOVERY_KEY_MISSING; none values replaced together | §3.2 | core | unit | 5 | DIDL |
| 226 | After first revocation 50 versions and 5 a day; 16 more DID log entries after recovery | §4.6 | DO | integration | 5 | SM |
| 227 | One status request counted once; known site allowance; nonces outside main object | PR §10.2 | DO | integration | 5 | BV |
| 228 | Frozen then revoked by date-setting party is suggested freeze start; named party cannot | §7.1 | core | unit | 5 | SM |
| 229 | Every §4.8 object reproduces; DID document rules; offer vs direct issuance block; key_possession | §4.8 | core | unit | 5 | BV (second impl) |
| 230 | Holder signs list-witness; site counts 24 h after seen_at | PR §8.1 | ver | unit | 6 | GOV,HLD |
| 231 | One test per state-combination row of §7.2 item 13 | §7.2 | DO | integration | 5 | SM |
| 232 | Freeze, renewal, cancel, expiry clear head cache; 60 s limit on not-pending answers | PR §7 | DO | integration | 5 | CLK |
| 233 | Verifier dates issuer key from registry entries, not DID log times | §7.1 | ver | unit | 6 | BV |
| 234 | Stolen issuer key cannot certify over 200 cards a day; alarm at 80%; storage budget | PR §10.2 | DO | load | 5 | CLK |
| 235 | "none" strings, u64be versions, sorted-id parts, date format, base64url bits, first-entry rules | §4.0 | core | unit | 5 | BV |
| 236 | key_recipients carry {card, scid}; two-revoker check from policy text alone | §4.3 | core | unit | 5 | BV |
| 237 | Order ids remembered expiry + 10 min and at least 30 min; recovery hold after record expiry | §7.2 | DO | integration | 5 | CLK |
| 238 | Property test: random freeze, hold, recovery, revocation, deletion, key change against one-card model | §7.2 | core | property | 5 | SM (build model first) |
| 239 | Backdating admin revoked; next card up corrects dates with recovery key; other keys refused | §7.1 | core | unit | 5 | SM |
| 240 | Revocation after signer's own date reads as certificate time; higher card corrects wrong date | §7.1 | core | unit | 5 | SM |
| 241 | Policy range in parties.updaters accepts any in range; updaters null defers upward | §4.3 | core | unit | 5 | BV |
| 242 | all_under_policy: no cap; member may revoke completely only; wallet warns on publish | §4.3 | core | unit | 5 | SM |
| 243 | Revoker not link signer cannot sign link or issue new card; link signer above limit uses recovery | §7.3 | core | unit | 5 | SM |
| 244 | Issuer revocation needs no new content key; optional shut-out; revoked not counted | §7.3 | core | unit | 5 | SM |
| 245 | Stolen-press swap: wallets resend key to standby; recertified-list; thief entries excluded | PR §8.2 | e2e | rehearsal | 6 | GOV,JR,wallet reconnect |
| 246 | Re-certified certificate names new record, keeps time, recertified true, original_leaf | PR §5.7 | core | unit | 5 | BV,GOV |
| 247 | committee-3 swap needs only journal, accepted after expiry, may set dates only | PR §8.2 | core | unit | 5 | GOV |
| 248 | Header challenge requester, signature contexts, offer terms row, kind exceptions, status purpose, unknown members | §4.0 | core | unit | 5 | BV |
| 249 | Hostile party uses 50 versions and 5 a day; date correction and first link still succeed | §4.6 | DO | integration | 5 | SM |
| 250 | card_validation.md Stage 4 matches §7.1 in four cases | card_validation §Stage 4 | ver | unit | 6 | SM |
| 251 | Holder update does not clear chain_unconfirmed; issuer re-sign does; wallet list of edited cards | §7.1 | ver | unit | 6 | SM |
| 252 | retired_roots: earlier members valid, later ISSUED_AFTER_ISSUER_REVOKED | PR §8.1 | ver | unit | 6 | GOV |
| 253 | Memberless self-revocation 24 h back; REVOCATION_DATE_IN_FUTURE beyond 30 s | §7.1 | core | unit | 5 | SM |
| 254 | Sealing-key seq, SEALING_KEY_STALE, expired-record key checks list, recovery fetch allowance | PR §8.1 | DO | integration | 5 | GOV,CLK |
| 255 | min_format enforced; wallet counts cards that would become chain_unconfirmed; friendly revocation ends freeze | §7.1 | wsdk | unit | 6 | SM |
| 256 | Open offer refused if any issuer ancestor revoked; existing members valid | Design §2.11 | DO | integration | 5 | OFF,SM |
| 257 | Property test extending 238: revocations, date sets, corrections; never uncorrectable or valid-after-revoked | §7.1 | core | property | 5 | SM (extends 238) |

### Rows added in Phase 4, not in spec 0.8 (258 onward)

These rows close gaps G1 to G4 and G7 of section 6. They are **added in Phase 4, not in spec 0.8**: spec `private_card_format.md` 0.8 §12 and `press_registry.md` 0.8 §11 do not list them, so they are not counted in the 257 above or in the totals line. Phase 5 and 6 plans must include them. The *Spec* column cites the requirement the row tests.

| # | Test | Spec | Package | Kind | Phase | Deps |
|---|---|---|---|---|---|---|
| 258 | Alpha risk statement exists, is plain-language, and lists every row of the 36 in PCF §14 (none dropped, none reworded to hide the risk) | §14 (G1) | wsdk | unit | 6 | none |
| 259 | Every alpha community is shown the statement before its first issued card or policy; creation cannot complete without it shown; the wallet records that it was shown (version of the statement, time) | §14 (G1) | e2e | integration | 6 | wallet |
| 260 | Beta, 6.4: update with quorum votes (4 of 6) is certified; 3 votes is not | PR §11 item 1 | core | unit | 6 | GOV, multi-press harness |
| 261 | Beta, 6.4: one press down, the other five still reach quorum; reads and writes continue; the down press catches up from the journal on return | PR §11 item 3 | DO | integration | 6 | GOV, multi-press harness |
| 262 | Beta, 6.4: two presses down (below quorum): no certificate is issued, no write is accepted, a read gives `unavailable`, never `valid` | PR §11 item 4 | DO | integration | 6 | GOV, multi-press harness |
| 263 | Beta, 6.4: conflicting votes for two updates at the same version: at most one is certified, never both; the loser gets a refusal with a reason code | PR §11 item 5 | core | unit | 6 | GOV, multi-press harness |
| 264 | Beta, 6.4: a press votes twice (same or different updates): the second vote is ignored and recorded as double voting | PR §11 item 7 | core | unit | 6 | GOV, multi-press harness |
| 265 | Beta, 6.4: press restarts mid-vote: resumes from its journal, does not vote twice, does not lose its earlier vote | PR §11 item 8 | DO | integration | 6 | JR, multi-press harness |
| 266 | Beta, 6.4: standby takeover after the active press is lost: standby certifies only after re-certification; entries made after the last trusted checkpoint show `chain_unconfirmed` with `RECERTIFICATION_PENDING` until re-certified | PR §8.2, PCF §7.1 | DO | integration | 6 | GOV, JR, multi-press harness |
| 267 | Beta, 6.4: governance record adds a second press; no card, DID or verifier changes; the same card checks before and after | plan 6.4, PR §11 item 10 | e2e | integration | 6 | GOV, multi-press harness |
| 268 | Content padding: two cards whose content parts differ in length but fall in the same size bucket give blobs of equal length; the length shows only the bucket | §13 item 7 (L6) | core | unit | 5 | BV |
| 269 | Padding is inside the encrypted part and covered by authentication: removed, extended or altered padding fails to open; unpadded content is refused by presses | §13 item 7 (L6) | core | unit | 5 | BV |
| 270 | Padding bucket is the same for update and for issuance of equal content; a card growing across a bucket boundary shows only the new bucket | §13 item 7 (L6) | core | property | 5 | BV |
| 271 | Step 6.2 adapters: every call site in the coupling table (`readCard.ts`, `offerVerification.ts`, `targetedOffer.ts`, `discovery.ts`, `room-discovery.ts`, `fetch-subcard-document.ts`, `subcard-uuid-signature.ts`, `CardVerifier.ts`) reads only through `RegistryReader`, `BlobReader` and `ContentKeySource` (and `PressClient` for writes), proved by a fake of each interface | plan 6.2 (G4) | ver | integration | 6 | interface fakes |
| 272 | Step 6.2: no SDK or wallet-service source computes a card id as `keccak256(pubkey)`; static scan of the changed files fails on `keccak256` of a public key, `card-content-v1` or `ancestry_pubkeys` outside labelled legacy code; card ids come from the DID identifier | plan 6.2, §4.0 (G4) | wsdk | unit | 6 | none |
| 273 | Step 6.2: no call site fetches from an IPFS gateway or an Arbitrum RPC; a network stub that fails on any such host leaves every adapter test passing | plan 6.2 (G4) | wsvc | integration | 6 | network stub |
| 274 | Step 6.2: adapters return structured results and codes only; no UX text or decision is added in an SDK (the 2026-12-16 rule) | plan 6.2 (G4) | wsdk | unit | 6 | none |
| 275 | Press state table: every operation in `OP_CLASS` in every state (`CLOSED` refuses all, `DEGRADED` refuses only ordinary writes, `OPEN` refuses none); the table lists every `exec` and every entry is used | PR §10.0, W95 | DO | property | 5 | CLK |
| 276 | An update is classified by what it carries: a new card, an edit and an edit with a routine key change wait for `OPEN`; a revocation and a recovery do not; deregistration and recovery hold pass while `DEGRADED` | PR §10.0, W95 | DO | integration | 5 | CLK |
| 277 | An empty store is `CLOSED` and stays empty under every call; `init` only with the operator's signature, for this press and net, of the right kind and recent; once | PR §10.0, W97 | DO | integration | 5 | CLK |
| 278 | Health test: OPEN needs sources agreeing with the press clock and a shipment within 5 minutes; either missing is `DEGRADED`; the state is stored; median of three outvotes one false source | PR §10.0, W95, W99 | DO | integration | 5 | CLK |
| 279 | One time rule: while not `OPEN` a revocation dated now (within 30 s) is accepted from the issuer, a moderator and the holder; any other date, and any correction, is refused; the press time comes back; certificate time stays at the last certified time | PR §10, W96 | DO | integration | 5 | CLK |
| 280 | Property: for every kind of outside source (honest, silent, one false, two disagreeing, all false, year 2100, 1970) and every signer, a revocation dated now and a freeze are never blocked and no date beyond 30 seconds is accepted unless the press is `OPEN` | PR §10, W96 | DO | property | 5 | CLK |
| 281 | State persists across a restart at every storage step of `init`, the health test, a restore and a protective write; no startup check changes an `OPEN` press | PR §10.0, W95 | node | property | 5 | JR |
| 282 | An empty store never writes to the off-site copy or sends the holder anything; after the store is lost the copy is byte for byte what it was | PR §10.1, W97 | DO | integration | 5 | JR, HLD |
| 283 | Restore ceremony: operator command, holder's signed head and checkpoint all required and checked before anything is written; a non-empty store is refused except the same command's own unfinished attempt; the state is written last | PR §10.1, W97 | node | property | 5 | JR, HLD |
| 284 | Append-only backup: no name is replaced, manifests are numbered, the restore reads the newest, a manifest of an unrecorded attempt takes the next number, one shipment at a time | PR §10.1, W98 | DO | integration | 5 | JR |
| 285 | Time sources: three unrelated HTTPS providers required, the `Date` header of a HEAD request, a hard overall deadline, a stalled or silent source adds nothing | PR §10, W99 | node | unit | 5 | none |
| 286 | A press with a missing setting does not start (`MISSING_SETTINGS`), on Node and in the Durable Object | PR §10.0, W95 | DO | unit | 5 | none |
| 287 | Verifier: a holder's revocation does not erase the card's earlier `valid_until` | §7.1, W100 | ver | unit | 6 | BV |
| 288 | G4, G6: while `DEGRADED` a deregistration is dated by the press clock; a press clock 20 days ahead does not move the stored time (deregistration, recertification); a restarted production press takes no ordinary write before its first health test | PR §10, W101, W102 | both | unit | 6 | none |
| 289 | G5: a press clock ahead of the wallet returns the press time on `UPDATE_EXPIRED` and `ORDER_EXPIRED`; one retry works | PR §10, W103 | both | unit | 6 | none |
| 290 | No-backdating rule with a 6 hour old card (fails against the mutated rule); a shipment counts only with the holder's acknowledgement (fails against the mutated rule) | PR §10, W96, W99 | both | unit | 6 | none |
| 291 | G7: a revocation with a new key needs the earlier `valid_until` (press); an unreadable earlier version is never read as valid (verifier) | §7.1, W104 | both, ver | unit | 6 | BV |
| 292 | G2, G3, G8, G9: late manifests do not use up numbers, a hung put is cut off, the manifest stays bounded over 600 and 4,000 shipments, a compacted backup restores, a stray manifest is skipped, a head the rows do not reach is refused, `init` is refused over a copy | PR §10.1, W105 | both | unit | 6 | none |
| 293 | G1: a gap record from any other committee, without the operator's `gap` command, with an empty range or without `lost_private` is refused; the right one reopens, the lost freeze reaches the issuer's security queue | PR §10.1, W106 | both | unit | 6 | none |

### Load test pass/fail targets (G7)

Every number below is a **placeholder, to be set by first run**: run the test once on the target hardware, record the result, then replace the placeholder with a value the first run beats with margin. Until then a test that records a number but breaches its placeholder is reported, not failed. Tests 60 and 48 had no pass/fail before; they now have the placeholders below.

| Test | Measures | Placeholder pass | Placeholder fail | Status |
|---|---|---|---|---|
| 46 | 1,000 garbage claims: valid-claim p95 latency while under flood | p95 at most 2,000 ms; 0 cards written; 0 changes to counters | any card written or counter changed | to be set by first run |
| 48 | N-acceptance offer under 25 concurrent claims: accepted count and total time | exactly N accepted; total time at most 10 s | N+1 accepted or N-1 with free capacity | to be set by first run |
| 49 | 100 concurrent claims on an uncounted offer | exactly 100 cards, 0 offer entries; total time at most 30 s | any other count | to be set by first run |
| 57 | 20-person simultaneous claim: wall time and DO CPU per claim | wall time at most 15 s; CPU at most 100 ms per claim | wall time over 30 s or any claim dropped | to be set by first run |
| 60 | Claim timing correlation on a quiet offer | measured; correlation coefficient below 0.2 | coefficient above 0.5 | to be set by first run |
| 68 | Junk requests without token during one valid claim | valid claim finishes within 2x its unloaded time; junk uses 0 rate-bucket tokens | valid claim slowed over 5x or bucket drained | to be set by first run |
| 158 | Limit table: every value enforced at the limit and refused at limit+1 | all limits enforced exactly | any limit unenforced | to be set by first run |
| 234 | Stolen issuer key: certificates per day cap and alarm | cap 200 per day; alarm at 160 (80%); storage within budget | 201st certified or no alarm | to be set by first run |

No row is owned by `asdk`: the 257 tests are about the format, and `app-sdk` only changes at its call sites (Phase 6.2). See gap G4.

---

## 1. Byte-vector fixtures to create first

Rule from PCF §4.7 and §13: settle W1 to W58, then generate vectors, then reproduce them in a **second implementation** (a small independent script, not the press code). Nothing in Phase 5 is written before vectors 1 to 4 exist. Store under `press/test-vectors/` (or the core package's `fixtures/`), one JSON file per object with the input, the canonical bytes in hex and the hash.

1. **Hash and label vectors (§4.0):** the three existing vectors, the replaced vector 3 (W1 `key_commitment` with nonce, label, `aad_hash`), the `aad_hash` vector, card id from identifier only, the two "none" values (`zQmaLb9...`, `181c166b...42a2`), `u64be` version inputs, sorted-id part lists. Tests 85, 91, 159, 195, 235. First fix `spikes/private-card-format/crypto/src/aead.ts` (§13 item 17).
2. **Sealing and envelope vectors:** X-Wing envelope wrap (deterministic form), recipient key hash, envelope list canonical form, header core, AAD layout, committing-AEAD known answers, and the mutation-test set of §13 item 6 (drop a hybrid half, fixed salt, unhashed card id). Tests 86 to 96, 164.
3. **§4.8 object schemas:** DID document, proof part, content part, issuance block in `direct` and `offer` forms, `key_possession`, policy with `parties`, successor link, header challenge (with `requester`), `recovery-hold`, `issued-ack`, `issued-card` index item, gap record, `recertified-list`. Tests 95, 229, 248, 225, 177, 194, 245.
4. **Registry entry, update header, certificate, checkpoint, leaf:** includes `recertified` and `original_leaf`, `log` receipts, head attestation. Tests 1, 90, 116, 148, 162, 246.
5. **Orders and answers:** revocation order (`signer_card`, `ancestor_keys`), freeze, freeze-cancel, deletion order and public deletion entry, envelope deletion order, fetch proof (`purpose` blob/status), signed status answer. Tests 94, 101, 154, 161, 165, 227.
6. **Governance objects:** governance record (limits, `retired_presses`, `retired_roots`, `standby_presses`, `swap`, `min_format`, `did_methods`), `press-sealing-keys` with `seq`, app list, login list with `status_per_hour`, `list-witness`, witness receipt. Tests 119, 124, 140 to 147, 230, 254.
7. **Sub-card and offer objects:** `SubCardDocument` v2, registration, deregistration, manifest and freshness stamp, offer core, package, link, `ClaimRequest`, `OfferUpdateOrder` with `confirm`. Tests 19 to 40, 41 to 72, 167.
8. **DID log fixtures:** valid logs, plus one bad log per refusal of tests 172, 173, 185 (deactivated, witness, method, portable, missing `updateKeys`, future `versionTime`, epoch jump), serialised for the second verifier (tests 125, 206).

## 2. Order of work for Phase 5 (what the press core needs first)

0. **Pre-work (before 5.1):** test harness skeleton with injectable clock (CLK), journal replay harness (JR) and a test-only class for `wipe`/`rawPut`/`setClock` (§13 item 11, test 125); fixtures 1 and 2 above; fix `aead.ts`.
1. **Canonical encoding and strict parser** (tests 95, 235): everything else signs or hashes through it.
2. **Hash table, AAD and key commitment** (85, 86, 91, 5), then **envelopes and sealing** (90, 92, 96, 164).
3. **Registry entry, proof part and content part, issuance block** (1, 87 to 89, 93, 132, 109, 110, 74).
4. **DID layer** with the pinned library and our own verifier side by side (15, 97, 172, 173, 182, 185, 125, 206), then recovery commitment rules (98, 131, 225, 176).
5. **The one-card state model (SM) as an executable model** (tests 238, 257 depend on it, and rows tagged SM use it as an oracle). Build it before the revocation code; it is the largest correctness risk the summary names.
6. **Policy parsing and checks** (153, 170, 199, 220, 236, 241 to 243, 248).
7. **Revocation rules and dates** (103, 104, 135, 145, 189, 190, 210 to 212, 239, 240, 253), then freeze rules (101, 102, 134, 150 to 152, 187, 219) and limits.
8. **Certificate, checkpoint and leaf, n=1 vote** (115, 116, 148, 246).
9. **DO adapter**: atomic version check and single-writer ordering (4, 8, 16, 17, 18, 6), current-key checks inside the transaction (133), clock rules (196, 81), fetch proofs and status answers (94, 154, 192-side), then sub-cards and offers (5.4: 19 to 35, 41 to 72).
10. **Governance, checkpoints, backup and restore** (5.3: 117 to 124, 140 to 149, 171, 179 to 181, 194, 201, 217 to 224, 254), then the swap tests.
11. **Load tests** (46, 48, 49, 57, 68, 158, 234) once limits exist; their results set the numbers in the limits table (summary item "Load tests").

Phase 6 order: verifier results (107, 146, then chain tests 213 to 216, 233, 250) before wallet-sdk and wallet-service adapters, then `integration_tests`.

## 3. Rows that cannot be fully automated

See section 4. Besides the four rows marked `rehearsal`, these rows have a human part: 119 (second publication place is a real site), 123 (off-site key held elsewhere), 142 and 143 (21-day and fallback delays run with an injected clock, but holder availability is operational), 224 (three committee keys held by three people), 191 (the statement must be checked by a person).

## 4. Rehearsals and owners

| Test | What is rehearsed | Owner | Before |
|---|---|---|---|
| 181 (with 179, 180, 222, 224) | Press key swap, three cases: lost, stolen, planned, with the standby restored from the journal | D to run, S to script; O reviews the record | First real card (CP-E) |
| 245 | Stolen-key swap with real wallets reconnecting and the committee signing `recertified-list` batches | D and the second committee member (pending Q8) | First real card |
| 207 | Key list of `press_registry.md` §8.6 walked once: owner, storage, backup, rotation, loss procedure per key | D (operator) | First real card |
| 168 | Review of the recovery and committee key procedures for the ML-DSA-44 and "no hardware key claim" wording | D, O reviews | Alpha statement |
| 118, 149 (restore drill, plan 5.3) | Restore from an off-site backup older than a revocation, key change, deletion, full offer, on a separate Cloudflare account | S runs, D witnesses | CP-E |
| 224 | All three committee keys sign a no-wait swap with the holder unreachable | D plus second committee member | First real card |
| 230, 142, 143 | Independent holder availability and receipts in practice | Independent holder (unnamed, Q8) | Governance record v1 |
| 191 | Alpha statement shown to each community, listing the 36 risks of §14 | D | Each alpha community |

## 5. Coverage check

### 5.1 Wire changes W1 to W58

| W | Tests | W | Tests | W | Tests |
|---|---|---|---|---|---|
| W1 | 85, 91 (+ item 17 spike fix) | W21 | 117, 171 | W41 | 222, 245, 247 |
| W2 | 98, 131, 182, 185 | W22 | 172 to 175 | W42 | 230 |
| W3 | 88, 132, 229 | W23 | 176, 177, 225 | W43 | 225 |
| W4 | 98, 130, 176 | W24 | 178, 226 | W44 | 227, 233 |
| W5 | 136 to 138, 184 | W25 | 179 to 181 | W45 | 229 |
| W6 | 138, 152, 158, 234 | W26 | 182, 208 | W46 | 159, 229 |
| W7 | 140 to 143, 147, 188, 230, 254 | W27 | 183 | W47 | 235 |
| W8 | 117, 148, 162 | W28 | 185, 235 | W48 | 226, 234 |
| W9 | 101, 102, 150, 151 | W29 | 154, 192, 232 | W49 | 248, 254 |
| W10 | 153, 199, 220 | W30 | 188, 197 | W50 | 248 |
| W11 | 160, 164, 170 | W31 | 195, 229 | W51 | 212, 239, 240 |
| W12 | 94, 164 | W32 | 149, 194 | W52 | 236, 241, 242 |
| W13 | 112, 161, 165 | W33 | 195, 248 | W53 | 243 |
| W14 | 107, 146, 215 | W34 | 193, 196, 198, 202 | W54 | 247, 252 |
| W15 | 126, 155, 157, 167, 202 | W35 | 208, 209 | W55 | 246 |
| W16 | 105, 156 | W36 | 210 to 212, 253 | W56 | 254 |
| W17 | 85, 159, 195 | W37 | 154, 213, 214 | W57 | 248 |
| W18 | 166 | W38 | 124, 217, 218 | W58 | 245, 255 |
| W19 | 103, 145, 190 | W39 | 220, 236 | | |
| W20 | 170, 176, 195 | W40 | 184, 221 | | |

All 58 map to at least one test.

### 5.2 Risks 1 to 36 (PCF §14)

| Risk | Tests | Risk | Tests |
|---|---|---|---|
| 1 | accepted, no test (see G1) | 19 | 140 to 143, 224, 230 (+ rehearsal) |
| 2 | accepted, no test (see G1) | 20 | 186 (placeholder only; accepted, no executable test) |
| 3 | accepted, no test (118 tests restore, not availability) | 21 | 7 |
| 4 | 126 (detection), 70 | 22 | 120, 144, 178 |
| 5 | 196 (skew limit); otherwise accepted, no test | 23 | 191 (rehearsal/statement) |
| 6 | accepted, no test | 24 | 138, 183, 234 |
| 7 | 3, 7, 44 | 25 | 145, 190 |
| 8 | 111; otherwise accepted, no test | 26 | 185 |
| 9 | 2, 108 | 27 | 192, 205 |
| 10 | accepted, no test (130 covers the recovery-key case only) | 28 | 179 to 181, 222, 224 |
| 11 | 15, 125, 172, 206 | 29 | 220, 221 |
| 12 | 6, 114 | 30 | 211, 228, 239 |
| 13 | 13, 60, 171 | 31 | 212, 239, 257 |
| 14 | 104, 169 | 32 | 124, 217, 218, 254 |
| 15 | 98, 131, 182 | 33 | 221, 244 |
| 16 | 135, 133; the finality itself accepted, no test | 34 | 251, 255 |
| 17 | 102, 150, 154 | 35 | 242, 257 |
| 18 | 145, 185 | 36 | 222, 245, 246 |

## 6. Gaps found

- **G1. The alpha statement is untested.** PCF §14 requires every alpha community be told the 36 risks "in one plain statement". Only 191 (risk 23) names it. Add a wallet or e2e check that the statement exists and lists every §14 row. Risks 1, 2, 3, 6 are marked `accepted, no test` on that basis.
- **G2. No numbered tests for the multi-press voting rules** of `press_registry.md` §11 items 1, 3, 4, 5, 7, 8, 9, 10 (competing updates, two presses offline, double voting, restart mid-vote). Only 115 and 116 exist. They are beta, but plan 6.4 ("beta path proof") has no test numbers. Number them before 6.4.
- **G3. Implementation requirements without a numbered test:** §13 item 7 (padding of the content part, L6), item 6 (the mutation tests: partly 85 to 96), item 10 and item 18 beyond 156, `press_registry.md` §13 item 9 (hosting-account security, operational), item 20. Padding has no test at all.
- **G4. Phase 6.2 adapters have no tests.** The coupling table (`readCard.ts`, `offerVerification.ts`, `targetedOffer.ts`, `discovery.ts`, `room-discovery.ts`, `fetch-subcard-document.ts`, `subcard-uuid-signature.ts`, `CardVerifier.ts`) is covered only by "existing tests updated". Add adapter regression tests (app-sdk owns none of the 257).
- **G5. Plan text is stale:** 6.3 says "all 18 matrix tests pass together" and 4.2 says "18 tests"; both now mean 257. Phase 5 steps list tests only up to 18 (5.1, 5.2). Update the plan.
- **G6. Placeholders:** 61 and 186 are placeholders with no behaviour; mark as accepted until beta. 160 to 169 include 168 (a document review, not code).
- **G7. Load tests set limits but nothing sets pass/fail** (46, 48, 49, 57, 60, 68, 158, 234): the limits table needs target numbers before these can pass or fail; 60 and 48 only "record".
- **G8. Test 15 passed in Phase 1 as a spike script;** it needs porting into CI against the pinned library (125).
- **G9. Risk 10, 16, 20 and 33 (partly) are accepted with no executable test** (finality and key loss are by design).
- **G10. Owner dependency:** rehearsals 245, 224, 230 need the second committee member and the independent holder, not yet named (Q8).
| 294 | W107: after create, deregister (holder, sub-card key, app), backup and restore the press store holds no `sc/<obj>/priv` row and no sub-card key, holder or app card, purpose or key reference under `sc/`; `scc/` holds only numbers | PCF W107, W108 | both | unit | 7 | none |
| 295 | W107: a wrong document (another valid one, or a changed one), a wrong `doc` hash, another sub-card's document aimed at this object, an unknown object and a missing document are refused and nothing changes | PCF W107 | both | unit | 7 | none |
| 296 | W107: wrong party (another card's key as holder, a foreign key as sub-card, a wrong key as app, an unknown `key_ref`) is refused; a replayed order returns the same certificate; a different later order is `SUBCARD_TERMINAL`; a stale `ordered_at` is refused | PCF W107 | both | unit | 7 | none |
| 297 | W109: a device sub-card is deregistered by the holder or its own key, never by the app; the active count falls on deregistration; `subcard_epoch` still invalidates older documents for registration while an old document can still be deregistered | PCF W109, W107 | both | unit | 7 | none |
| 298 | W122 (K2): a primary revoked under a press clock 20 days ahead is not excused by the relying party's own receipt (`ACCEPTED_ON_OWN_RECEIPT` only for a date that is not in the future); the statement is `revoked`, `CARD_REVOKED` | PCF W122 | both | integration | 7 | CLK |
| 299 | W122 (K2): a sub-card deregistered under a press clock 20 days ahead is `SUBCARD_DEREGISTERED` on a receipt from after the real event | PCF W122 | both | integration | 7 | CLK |
| 300 | W122 (K2): `was_valid_at` is false for every statement while the revocation date lies in the future (also for a statement 4 days after the real revocation and for one before it); after the date-setting party's daily key moves the date to now, a statement before it is good again and one after it is not | PCF W122, W110 | both | integration | 7 | CLK |
| 301 | W123 (K3): press clock 10 minutes behind with a 5-minute-old card, and 20 days behind with a 5-day-old card: the true time is refused with the press time, the later of the press time and the last certified time, and a revocation dated by that time is accepted; a holder cannot date earlier than it (`BACKDATE_NOT_ALLOWED`) | PR §10.0, W123 | both | integration | 7 | CLK |
| 302 | W123 (K3): a revocation dated by a clock in doubt returns `revocation_clock_in_doubt`, puts a notice `revocation_clock_in_doubt` in the mailbox of the card and of its issuer, and raises the alarm `revocation_dated_clock_in_doubt` | PR §10.0, W123 | both | integration | 7 | CLK |
| 303 | W123 (K3): unchanged: an `OPEN` press with the right clock refuses a date before version 0; a `DEGRADED` press with the clock ahead uses the press time | PR §10.0, W96, W123 | both | integration | 7 | CLK |
