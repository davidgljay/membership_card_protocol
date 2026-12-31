# press-service

Steps **5.2 and 5.3** of `plans/private-card-format/implementation-plan.md` (5.3 on branch `claude/press-governance-5-3`: governance, recovery requests, limits, backup and restore, takeover): the alpha press (`n = 1`, `f = 0`, `q = 1`; `specs/press_registry.md` 0.9 section 1.3) as one Cloudflare Durable Object, plus a Node adapter that shares every line of logic. It uses `../press-core` (step 5.1) for all formats and checks. Specs were not edited; unclear points are in `SPEC-QUESTIONS.md`.

```
npm install        # .npmrc sets legacy-peer-deps
npm test           # both projects: node and do (real workerd via @cloudflare/vitest-pool-workers 0.23)
npm run test:node
npm run test:do
npm run typecheck
```
Node 22.24 was used here (press-core targets Node 24; nothing in this package needs it). No network, no deploy.

## Layout

| Path | Content |
|---|---|
| `src/press.ts` | `PressService`: update (also revocation), freeze order, cancel, deletion and envelope-deletion orders, status, blob and header serving, checkpoints, journal export, `applyJournal` |
| `src/core.ts` | request context, refusal rules, DID key lookup, certificate and attestation building, counters, card state |
| `src/storage.ts` | the `Storage` / `Tx` interface and the write buffer (`Overlay`): a refused request writes nothing except counters and alarms |
| `src/merkle.ts` | append-only Merkle log (RFC 6962 shape), receipts |
| `src/orders.ts`, `src/verify.ts` | signing and checking of orders; what a verifier checks on certificates, attestations, pending answers and served DID logs |
| `src/config.ts`, `src/types.ts` | keys from seeds, hooks (injectable clock and outside time), limits |
| `src/govstate.ts`, `src/govverify.ts`, `src/holder.ts` | the adopted governance chain, expiry gate and alerts (30, 14, 3 days; holder silent 1 h and 24 h); the certificate-chain check a verifier runs (retired presses need inclusion proofs, recertified lists, reader-set time); the independent holder stub (full log copy, counter-signing, misconduct proof, record witness, `gapCards`) |
| `src/backup.ts` | `Backup` (encrypted, contiguous journal segments, signed manifest, shipped outside the transaction, scrubbed segments shipped again), `OffsiteStore` and `MemoryOffsite`, `restoreFromOffsite` |
| `adapters/do.ts` | `PressDO` (production class: no test hooks) and `DOStorage` over `storage.transaction()` |
| `adapters/node.ts` | `NodePress` (production) and `TestNodePress` (hooks), SQLite with a promise-chain mutex and `BEGIN IMMEDIATE` |
| `test/suite.ts` | the one behavioural suite; `test/node.test.ts` and `test/do.test.ts` run it on each adapter. `test/worker.ts` is the test Durable Object with the hooks |
| `test/gov-suite.ts`, `recovery-suite.ts`, `limits-suite.ts`, `issued-suite.ts`, `backup-suite.ts`, `takeover-suite.ts`, `unit/gov-cert.test.ts` | 5.3 suites, each run on both adapters (the unit file on node only) |
| `test/world.ts` | people with real did:webvh logs, a wallet that builds updates, orders, fetch proofs and challenges |

## Design (carried from the do-press spike, see `spikes/private-card-format/do-press`)

- **One transaction per request, awaiting only storage.** Every handler runs inside one `storage.transaction`, with no outbound call inside it (a `fetch` would open the DO input gate). Votes and heads never go to KV (eventually consistent). The core returns `{ok:false, code}` results; it does not throw across RPC.
- **Everything is JSON** (bytes are base64url), so the same requests work over DO RPC, in Node and later over HTTP.
- **Time is injected** (`Hooks.now`, `Hooks.outside`); the test classes set it. Test hooks (`setClock`, `setOutside`, `setPolicy`, `setLimits`, `raw*`, `wipe`, `rawJournalReplay`) exist only on `TestPressDO` / `TestNodePress`; the DO test checks that `PressDO.prototype` has none of them (test 125, half).
- **Refusals before the permission check are all `REFUSED`** (PCF 7.2 item 12). A refused request writes nothing, except sticky rate counters and alarms.
- **The press keeps no content key.** It opens a key sealed to its sealing key, checks, and drops it. Update requests carry the new key and, when it changed, the previous one (`prev_sealed_key`).
- **One certificate signature**: a commit and a reader approval by the one press key (PR 5.7), a receipt from the Merkle log, a head attestation and the pending answer from a separate attestation key.
- **Journal**: every transaction's write set is a row `j/<seq>` written in the same transaction; deleted content is tombstoned in the earlier rows. `applyJournal` replays it. Shipping, encryption, restore, the gap procedure and the drill are in `src/backup.ts` (5.3). Backup bookkeeping (`meta/backup*`, `meta/closed`) is not journaled.

## What a request goes through (`submitUpdate`)

1. The header must be signed by the updater's current key (a first version uses the DID log it carries). 2. The sealed key opens the proof part; the proof's signatures, issuance block, inner version and prev are checked (press-core `verifyProofPart`). 3. Permission by policy (holder, issuer, named updater, or a permitted revoker for a revocation). 4. Position in the history, clock rule, DID log valid, extends the certified one by at most one entry, recomputes the entry's `did_log`. 5. press-core `pressCheckUpdate` (hashes, padding, fetch key and allowed-list hashes). 6. Reader checks: content part, fetch key derives from the key, recovery fields, issuer's recovery values, issuance block equal to the previous version's, epoch step, key change authority, revoked-card rules, revocation permission and date, freeze, required envelopes, allowed-recipient list, ancestors. 7. Commit: entry, certificate, blobs, DID log, keys, state, log leaf, journal.

## Matrix rows

Package `DO` or `node`, phase 5. Both adapters pass the whole suite (150 tests across the two projects and the node-only certificate unit file; run `npm test`).

**Done in 5.2:** 4, 6, 8, 16, 17, 18, 94, 101, 102, 151, 152, 154, 160, 161, 165, 196, 198, 203, 219; row 13 at the service level.

**Done in 5.3:**
- Governance: 119 (press side), 120, 144, 217, 222 (alarms, 24 h rule); verifier side in press-core and `test/unit/gov-cert.test.ts`: 115, 116, 148, 246.
- Recovery requests, holds, notices: 99, 134, 150 (compromised rotation ends freezes), 171, 175, 187, 208, 231, 237.
- Limits and links: 133 (successor link), 138, 158, 174, 178, 193, 226, 234, 249, 177 (issued-card index and `issued-ack`).
- Backup and restore: 118, 121 (`committed_not_backed_up`, alarm, shipping resumes), 123 (encrypted segments, key not with the store), 149, 194 (gap record, exact card ids from the holder copy, cards `chain_unconfirmed`), 201 (restored store equals the original row for row, holds, freezes and deletions still bind).
- Takeover: 179, 180, 224, 247 (press side: swap adopted, final checkpoint must match the restored log, `committee-3` needs all three keys), 222 and 266 analog (entries after the checkpoint `chain_unconfirmed` / `RECERTIFICATION_PENDING`, freezes stay, recertification, thief entry stays unconfirmed, committee `recertified-list`).

**Partly done:** 200 (revoked holder deletes older content; sub-card half is 5.4), 227 (one request counted once; the known-site allowance is not wired to the login-site list), 162 and 232 (no head cache: every head is read from the store), 112 and 117 (receipts, cadence and holder counter-signature exist; deadlines and the full mixed-order cases are not tested), 133 and 187 as above.

**Deferred, and why:**
- 5.4 (sub-cards, open offers): 19, 24, 27, 29 to 35, 41 to 60, 64 to 72, 75, 81, 84, 126, 157, 256, the load rows 46, 48, 49, 57, 60, 68, and the sub-card parts of 31, 70, 84 and 123 (claim detail is dropped by `dropClaimDetail`, which has nothing to drop until offers exist).
- 124, 218, 254 (sealing-key publication and `SEALING_KEY_STALE`): not built; the sealing key is a seed in this step.
- 181, 207, 245 are human rehearsals; the code paths they exercise are the takeover and backup tests above.

## Not built

- A real policy source (`SPEC-QUESTIONS.md` Q-policy-source): the production default fails closed; tests inject policies.
- The off-site bucket wiring: `PressDO` calls `backup.ship` from `alarm()` only when a deployment sets `backup`; there is no credential, bucket or schedule in this repository (nothing is deployed). The backup key must be kept apart from the storage key.
- Sealing-key rotation and publication (124, 218, 254), the head cache, HTTP routing (only `/v1/press` returns the public keys).
- Recertification re-runs the stored-version checks (blob hash, DID keys, signatures, issuance); the policy checks of PR 6.1 are not re-run (Q-recertify).
- Everything in 5.4: sub-cards and open offers.
