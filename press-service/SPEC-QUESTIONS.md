# Spec questions found while building press-service (step 5.2)

Specs were 0.9 when this was written; round 0.10 resolved the items marked RESOLVED below (`plans/private-card-format/security-fix-log.md`, table "Phase 5 findings"). Each item names the unclear point, the reading the code uses (the most conservative one) and where it lives, so a change is a small edit. Questions of press-core are in `../press-core/SPEC-QUESTIONS.md`.

**Q-prev-key. RESOLVED in PCF 0.10 (W63). How a reader opens the previous version.** PR 6.1 item 1 says the readers "fetch the current version", but a press keeps no content key and the new version may use a new key (PCF 7.2). The update request therefore carries `prev_sealed_key` (the head's key sealed to the press) when it differs from the new key. Without it a key-changing update gets `PREV_KEY_REQUIRED`. `src/press.ts` (`submitUpdate`).

**Q-sealed-key. RESOLVED in PCF 0.10 (W63). Form of the key sealed to the readers.** Not defined: `sealed_keys` and `ancestor_keys` appear in PCF 7.2 only as `{press, sealed}`. Reading: an X-Wing envelope in the random form, context `H("mcp/blob/v1/env", net, card id, version, rkh)` with the nonce of the proof blob header of the version it opens (the same function as the blob envelopes). The press opens it with its sealing key. `src/press.ts` (`openSealed`).

**Q-policy-source. RESOLVED in PCF 0.10 (W60): the production provider now reads the policy from the ancestor list (`src/policy.ts`); an injected provider still overrides it in tests. Where a reader gets the policy.** The policy lives in a policy card's encrypted content; a reader opens it with the ancestor keys of the proof part, and no schema for the policy content (only `parties`, 4.8) or for `deletion_permissions` exists. The service takes a `PolicyProvider` (`PolicyView`: parties, auditors, deletion rule). The production default fails closed (`POLICY_UNKNOWN`); tests inject policies. A real provider needs the policy content schema and the ancestor reader. `src/types.ts`, `adapters/*.ts`.

**Q-authorised. What "allowed to act" means before the generic `REFUSED` ends (PCF 7.2 item 12).** Reading: a requester is authorised once its signature is valid under its current key and it is the card's holder, the card's issuer, a named updater, or (for a revocation) a party the policy lets revoke. For a freeze it is the issuer or a party in both `key_recipients` and `parties.revokers`. For a deletion it is the holder, the issuer or a named party. Everything before that point, including a wrong clock-independent reason, returns `REFUSED`; `CLOCK_SKEW` is the one exception because it reveals nothing about the card. Fetch proofs return `FETCH_SIGNATURE_INVALID` for an unknown card and for a bad signature alike. `Ctx.fail` in `src/core.ts`.

**Q-contexts. RESOLVED in PCF 0.10 (W62). Signature contexts and hash labels not in the 4.0 tables.** Used: `mcp/vote/v1/commit` and `mcp/vote/v1/reader_approval` (named in PR 5.7), `mcp/deletion/v1/order` (named in PCF 6.1), `mcp/deletion/v1/envelope` (named in 4.3), and ours: `mcp/deletion/v1/receipt` (deletion receipt), `mcp/deletion/v1/agreement` (the issuer's agreement over an envelope-deletion order id: 4.3 says "a signature over the order id" and names no context), `mcp/revocation/v1/order-hash` (private hash of a freeze order), `mcp/log/v1/node` and `mcp/log/v1/empty` (interior node and empty tree; PR 3.2 names only the leaf label). `src/verify.ts`, `src/orders.ts`, `src/merkle.ts`.

**Q-deletion-entry. RESOLVED in PCF 0.10 (W64). Fields of the public deletion entry.** `{kind, net, obj, order_hash, prev}` has no version, blob or DID log value, so it is not a 4.1 registry entry. `prev` is 32 zero bytes (a deletion object has one entry); the certificate's `version` is 0. The `reason` code list is "a fixed list" with no list: any `[a-z0-9_]{1,64}` is accepted. `expires_at` of a deletion order has no stated limit: it must be in the future, no cap. A deletion order carries `sealed_key` (the head's key, to read the policy) and `version_keys` (each named version's key, to check authorship for a holder's order); the issuer's and a named party's orders do not need `version_keys`.

**Q-envelope-deletion-issuer. Who is "the issuer" of an envelope deletion order.** Reading: the issuer named in version 0 of the card (an issuer never changes, 7.2 item 2); the press stores the issuer's card id when it certifies the card. A holder's order without the agreement gets `ISSUER_AGREEMENT_REQUIRED`.

**Q-cooldown. What starts the 30-day freeze cooldown.** PCF 7.2 item 7 says "after any freeze ends without a revoked version". Reading: expiry and a cancel both start it, counted from the end; for the issuer it is per signer, for anyone else per card. `src/core.ts` (`endFreeze`).

**Q-freeze-renewal. Renewal by the same signer.** A second order by the same signer while frozen renews once: the end becomes `frozen_since` plus 14 days (never earlier than before). A second order by another signer gets `CARD_FROZEN` (it cannot replace the freeze). The open-freeze count of a signer is the number of cards it holds frozen.

**Q-clock-clamp. Certificate time under a bad clock.** PR 10: trust-reducing writes "clamp to the last certified time and raise an alarm". Reading: the certificate time is the last certified time (never later), alarm `clock_skew_clamped`. Ordinary writes get `CLOCK_SKEW` with the press time. Freezes, cancels and deletion orders are trust-reducing; `signed_at` more than 2 minutes ahead is `CLOCK_SKEW` for them too.

**Q-key-ref. What `key_ref` names.** A did:webvh `versionId` whose document holds the key; the press accepts it only if that key equals the **current** `#sig` key of the card's latest certified log (a retired key signs nothing, PCF 13 item 16). Recovery-signed requests (`signer: "recovery"`) are refused with `RECOVERY_UPDATE_NOT_SUPPORTED` in this step.

**Q-one-entry. DID log growth per update.** At most one new DID log entry per update (a key change is one version); a first version carries exactly one entry. The spec speaks of entries and limits per card, not per update.

**Q-journal. Shape of the journal.** Each state-changing transaction writes one row `{seq, time, ops}` with the full write set (blobs included), in order, in the same transaction. A deleted content blob is replaced by a tombstone op in every earlier row that wrote it (an index `jb/<key>` finds them) and a tombstone replays as a no-op (PR 10.1). Encryption and shipping off-site, the committed_not_backed_up result and the comparison with the published checkpoint are step 5.3.

**Q-status-public. What a head lookup shows without a fetch proof.** Entry, certificate and head attestation are public (PR 7); the pending answer is `"unavailable"` without a valid proof. An unknown card returns `head: null`, so existence of a card id is visible to anyone who holds the id, as in the registry itself.

**Q-notices. Notices.** The `card_frozen` notice is stored in a per-card queue and read with `getNotices`, unauthenticated: a stub. The mailbox (design document 1.11: encryption once under a notice key, wraps per device, queue limits) is step 5.4.

## Step 5.3 questions (governance, recovery, limits, backup, takeover)

**Q-record-hash. What a record hash covers.** Reading: the hash of the record without its signatures (so committee members sign the same bytes and `prev_record` does not depend on who signed). The same for lists.

**Q-list-age. When an app or login-site list is too old.** Reading: a list's `expires_at` may not be later than the holder's `seen_at` plus `max_age_days`; a list older than that is not used.

**Q-effective-merge. Which record counts while a trust-adding change waits.** Reading: the latest record whose trust-adding part has served its delay counts for trust-adding items; trust-reducing parts of later records apply at once.

**Q-hold-id. Size of a hold's `order_id`.** The schema says 32 bytes (hex32); the prose examples use 16. Reading: 32.

**Q-recovery-capacity. DID log room.** Reading: ordinary entries may fill `cap - reserve` plus 16 per recovery entry; recovery entries may fill `cap` plus 16 per recovery entry, at most 5 a day. A recovery entry needs `rotation_kind` other than routine and an epoch step of one.

**Q-allowances. Amounts left open.** The date-correction allowance is 10 per card; the first successor link has its own single allowance outside the version cap. A compromised or recovery rotation ends older freezes without starting a cooldown. The effective `new_cards_per_issuer` is the larger of the limit and the policy's `new_cards_per_day`.

**Q-recovery-key-ref. What a recovery-signed header names.** Reading: `key_ref` names the latest certified DID `versionId`; the recovery public key must hash to position 0 of the commitment in that entry. DID keys are fixed after a revocation (a recovery entry is refused).

**Q-recovery-envelope. Envelopes to the recovery receiving key.** Reading: every version carries an envelope for the card's own recovery receiving key (if it has one) and for the issuer's. The press now refuses a version without them.

**Q-issued-index. Issued-card index item.** `{v, kind, net, seq, sealed}`, where `sealed` is `tag || sealed` of an X-Wing envelope of the new card id to the issuer's recovery receiving key, with a nonce derived from the issuer card and `seq`. It is collected with a challenge signed by the issuer's current key; only an `issued-ack` signed by the recovery key removes items.

**Q-date-correction. Who corrects a revoked date.** Reading: the issuer of a revoked card signs the header with `signer: recovery` (the card above's recovery key), up to the allowance; the holder's recovery key does not.

**Q-pending-update. Updates while an entry waits.** Reading: after a takeover, an update on a card with an entry in `RECERTIFICATION_PENDING` is refused except a revocation.

**Q-recertify. How much the standby re-checks.** The standby opens the stored version with the resent key and runs the proof checks (blob hash, signatures, DID keys, issuance). The rest of PR 6.1 (policy and content checks) needs the policy source (Q-policy-source) and is not re-run. Permission is holding a key that opens the stored version; until then only the generic `REFUSED`.

**Q-storage-key-takeover. The storage key.** The standby decrypts the old press's allowed-recipient lists, so it needs the same storage key. Reading: the storage key is shared with the standby under the operator's custody; the backup key is separate and kept with the off-site credentials. Proposal: say so in PR 8.6.

**Q-backup-shape. Manifest and segments.** Segments of 200 journal rows, encrypted with the backup key (AAD: net, press, from, to, generation), listed in a manifest signed by the press certificate key; a segment holding a scrubbed row is shipped again under the same name. Restore checks the signature, hashes, contiguity from row 1 and decryption, then compares the tree size and root with the latest checkpoint.

**Q-gap-lost-leaves. Rebuilding the log after a gap.** The gap record carries card ids only; the press needs the lost leaf hashes to continue the log from the checkpointed root. Reading: the operator takes them from the holder's full copy, and the press checks that they rebuild the checkpoint root exactly.

**Q-closed. What a closed press answers.** `PRESS_CLOSED` with the press time, to every request except the gap procedure; reads are closed too.

**Q-trust-reducing. What `committed_not_backed_up` covers.** Reading: a revocation, a freeze, a deletion, or a key-change notice, when the shipper's last attempt failed. Other writes carry no flag.

## Step 5.4 (sub-cards, open offers, sealing keys)

**Q-regex-engine. Which regex engine "linear time" means.** `limitations` regexes run on the verifier's engine. Reading: a pattern is accepted when it is at most 256 characters, compiles, has no back-reference, look-around or named group, and no quantified group whose body holds a quantifier or an alternation (the shapes behind exponential blow-up on a backtracking engine). Stricter than RE2 on purpose.

**Q-epoch-e4. When a bump needs a key rotation.** Reading: E4 applies when `subcard_epoch` rises with `rotation_kind` other than `routine` (a bump for compromise); the DID log must have grown since the last bump. A routine holder bump needs none. E2 (only the holder changes the epoch) is enforced for every other signer.

**Q-sealing-seq-hint. How the press says "your sealing key is stale".** The sealed-key envelope may carry the optional `seq` of the sealing-key set it was sealed to. A request that opens under no live key and names an older set than the newest gets `SEALING_KEY_STALE` with the press time, so the client refetches. Without the hint the answer is `SEALED_KEY_INVALID`.

**Q-sealing-expired. An expired key.** Reading: a key past `valid_until` still opens requests until the next tick destroys it, but only when a newer key is published; then ordinary requests get `SEALING_KEY_STALE` and trust-reducing ones (a revocation, a recovery rotation) pass. Sealing secrets are not journaled and not shipped off-site (they live under `ss/`): a restored or standby press publishes a fresh set (the takeover forces one); a restored press re-creates seq 1 from its seed.

**Q-attest-proof. RESOLVED in PCF 0.10 (W66): alpha is T1 only. T2 attestation proof format.** Not defined by the platforms in scope. Reading: the press calls an injected verifier (`PressConfig.attestVerify`) with the document and fails closed when none is set; T1 is accepted only when the policy says `accept_t1`.

**Q-dns-admin. RESOLVED in PCF 0.10 (W66): policy flag. How a DNS-admin primary is recognised.** The domain format is not private yet. Reading: the policy view carries `dns_admin: true` for the card's policy; registration is then refused `DNS_ADMIN_PRIMARY_REFUSED`.

**Q-subcard-private. RESOLVED in PCF 0.17 (W107, owner request 2026-12-31). What the press keeps per sub-card: nothing private.** The registry entry is hash-only, but checking a sub-card key's own deregistration needs its public key. Reading: the press keeps a private record `sc/<obj>/priv` with the sub-card key, the holder card and the app card, never served and never in a certificate. Resolved the second way: the order carries the signed document and the press compares its hash with the entry. Cost: the deregistering party must hold the document. Left: a bare count per primary (`scc/`), and (until round 7) the holder's own notices named the object. **Round 7 (J5, W113, provisional):** the notices name neither the object nor the purpose; the journal row of an event still holds `sc/<obj>` and `n/<holder card>` side by side (stated in the spec). **[OWNER]:** accept that link for the alpha, or have the press write the holder's notice in a separate step or keep the count under a keyed hash.

**Q-offer-fields. RESOLVED in PCF 0.10 (W61). Where an offer's proposed fields live.** Reading: in the encrypted package `details.proposed_fields` (hashed in `details_hash`). The claimant copies them; the press does not compare them with the card's content (it cannot read it).

**Q-offer-contexts. RESOLVED in PCF 0.10 (W62). Signing contexts the spec does not name.** Publishing an offer is signed by the issuer's current key under `mcp/offer/v1/publish`; package deletion under `mcp/offer/v1/delete`; a `policy_holder` role revoking an offer is checked against the policy's revoke permission of the named `signer` card (the order has only a `key_ref`).

**Q-offer-key-stale. KEY_STALE for an offer (row 45).** The press holds neither k nor the issuer's content key, so it cannot see that the issuer's content key changed since the bundle was built. Reading: left to the claim's own proof checks (the bundle's ancestor key must open the stored issuer version) and to the issuer's `rotate`. Row 45 is not claimed.

**Q-offer-restore. Unfreezing after a restore.** Reading: a restore freezes every counted offer (`OFFER_FROZEN`, reason `restore`) when the gap record is applied; the issuer's `confirm` unfreezes it. The press cannot know how many claims the lost rows held, so the issuer, who has the issued-card index, should rotate or revoke when its count says the offer is full.

**Q-claim-notice. What the issuer is told of a claim.** Reading: the issued-card index item (`card_issued`, sealed to the issuer's recovery receiving key) is the only per-claim record the issuer gets; there is no registry entry, log leaf or counter in public. Receipts carry `claim_no`.

**Q-notice-sealing. Notices.** Sub-card notices (`subcard_registered`, `subcard_deregistered`, `subcard_deregistered_by_app`) are stored plain in the holder's security queue like every other notice of 5.3; sealing them to the holder's receiving key and the mailbox recipient list (rows 155, 127) belong to the wallet-service step.

**Q-app-list. App keyring entries.** `AppEntry` is `{scid, key, branch?, parent?}` with `key` the 32-byte content key of the app card; `branch` is `wallet`, `app` or `login` (default `app`). A key change on the same scid is refused (`APP_KEY_CHANGE_FORBIDDEN`); the press stores an adopted list under `gov/applist`.

**Q-policy-members. RESOLVED in PCF 0.10 (W60). Policy fields the press reads.** `subcard_capabilities`, `subcard_max_validity_days`, `max_active_subcards`, `accept_t1`, `allow_open_offers`, `open_offer_limits` come through the `PolicyView` the provider returns (Q-policy-source). `requester_predicate` is not evaluated.

## Round 6 (security-review-code-6): conservative defaults, PROVISIONAL and UNCONFIRMED by the owner

**Q-degraded-dating. How are events dated while the press is `DEGRADED`? (review 6, section 6, question 1; G4, W101).** Default taken: a certificate is dated by the **press clock** in every state, so a deregistration or a recovery is never dated by an older certified time. Only an `OPEN` press moves the stored last certified time forward, and a certificate is never dated below it; a wrong press clock therefore cannot push later certificates into the future, but a certificate made while `DEGRADED` with a clock that is ahead carries that time (a deregistration then takes effect later than it should, never earlier). The review's other option (keep the last certified time and mark the certificate so verifiers do not reject statements received before the press was `OPEN` again) was not built. **Owner to confirm.**

**Q-gap-lost-freeze. May the committee reopen a press when private rows, such as a freeze, are lost? (review 6, section 6, question 2; G1, W106).** Default taken: a lost freeze **never reopens the press silently**. Reopening a `CLOSED` press after a gap needs (1) the operator's signed `gap` command (the `init` and `restore` envelope), (2) a gap record signed by the committee of the press's **own** governance chain, (3) for a restore that ended before the holder's signed head, a `lost_private` part in the signed record naming the lost journal rows and the cards whose freeze may be lost, and (4) notices: `freeze_lost` to each named card's issuer (security queue) and `journal_rows_lost` to every issuer, so that each repeats her orders. The committee may name no card (`freezes: []`) when none is known; the rows are still named and every issuer is still told. An empty range is refused. **Round 7 (J4, W112):** `freezes: []` now needs the committee to sign `none_lost: true`; the press alarms (`freeze_lost_unknown`) and each issuer's notice says so. **Still open, [OWNER]:** whether every card should be marked unconfirmed until its issuer answers (the review's recommendation, work for every issuer), whether parties who may freeze but do not issue (moderators) are told, and how the notices are delivered (no HTTP route serves them). **Owner to confirm**, in particular whether `freezes: []` should be allowed at all.

**Q-expiry-new-key. A revocation with a new content key (G7, W104).** Default taken: the press refuses it (`VALID_UNTIL_REQUIRED`, with the date) when the card had a `valid_until` and the revoked version names none or a later one; with the same key the revocation is never refused and the verifier reads the earlier version (R3). This costs one retry for a holder who changes the key while revoking. The wallet-side retry is not built.

**Q-backup-store-deletion. Deleting segments (G8).** The press removes a segment only after a manifest that no longer needs it is recorded, but the store's token can delete any segment. The store must delay or refuse deletion of a segment that the newest manifest names; the HTTP backup store is not in this repository. The same holds for the holder service (it would also let `init` check the holder's head, which it cannot yet read).

**Q-expiry-none (round 7, J6, W111; provisional).** A revocation with a new content key must say "no expiry" in signed data. Taken: the date `9999-12-31T23:59:59Z` (`NO_EXPIRY`) in `valid_until`, no schema change. **[OWNER]:** or an explicit field in the proof part (a format change).

**Q-epoch-after-loss (round 7, coordinator's question; answered, W115).** After a lost device the holder cuts off its sub-cards without any old document by raising `subcard_epoch`: a recovery with the recovery key does it by rule (+1 required), and a routine bump with the daily key does it too; only the holder bumps and it never goes down. Gaps found and fixed: the stale sub-cards kept using up `max_active_subcards`. **Not fixed, [OWNER]:** (1) a holder with **no recovery key** who starts over with a **new DID** (a new card) cannot cut off the old card's sub-cards: the old card stays valid for whoever holds its daily key until her **issuer revokes it** (the verifier then refuses its sub-cards, V6); (2) a thief who holds the daily key and the content key can bump the epoch himself to lock the holder's own sub-cards out (the holder then recovers and re-registers); (3) the epoch bump invalidates all of the holder's sub-cards and their past signatures, the legitimate ones too.

**Q-manifest-size (round 7, J1, W116).** At 4 MB per segment the manifest lists about 600 segments (about 2.4 GB of journal) before the 128 KiB value limit of the Durable Object; past that a list of segment lists is needed. **[OWNER]/later.**
