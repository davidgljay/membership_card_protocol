# press-service

Step **5.2** of `plans/private-card-format/implementation-plan.md`: the alpha press (`n = 1`, `f = 0`, `q = 1`; `specs/press_registry.md` 0.9 section 1.3) as one Cloudflare Durable Object, plus a Node adapter that shares every line of logic. It uses `../press-core` (step 5.1) for all formats and checks. Specs were not edited; unclear points are in `SPEC-QUESTIONS.md`.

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
| `adapters/do.ts` | `PressDO` (production class: no test hooks) and `DOStorage` over `storage.transaction()` |
| `adapters/node.ts` | `NodePress` (production) and `TestNodePress` (hooks), SQLite with a promise-chain mutex and `BEGIN IMMEDIATE` |
| `test/suite.ts` | the one behavioural suite; `test/node.test.ts` and `test/do.test.ts` run it on each adapter. `test/worker.ts` is the test Durable Object with the hooks |
| `test/world.ts` | people with real did:webvh logs, a wallet that builds updates, orders, fetch proofs and challenges |

## Design (carried from the do-press spike, see `spikes/private-card-format/do-press`)

- **One transaction per request, awaiting only storage.** Every handler runs inside one `storage.transaction`, with no outbound call inside it (a `fetch` would open the DO input gate). Votes and heads never go to KV (eventually consistent). The core returns `{ok:false, code}` results; it does not throw across RPC.
- **Everything is JSON** (bytes are base64url), so the same requests work over DO RPC, in Node and later over HTTP.
- **Time is injected** (`Hooks.now`, `Hooks.outside`); the test classes set it. Test hooks (`setClock`, `setOutside`, `setPolicy`, `setLimits`, `raw*`, `wipe`, `rawJournalReplay`) exist only on `TestPressDO` / `TestNodePress`; the DO test checks that `PressDO.prototype` has none of them (test 125, half).
- **Refusals before the permission check are all `REFUSED`** (PCF 7.2 item 12). A refused request writes nothing, except sticky rate counters and alarms.
- **The press keeps no content key.** It opens a key sealed to its sealing key, checks, and drops it. Update requests carry the new key and, when it changed, the previous one (`prev_sealed_key`).
- **One certificate signature**: a commit and a reader approval by the one press key (PR 5.7), a receipt from the Merkle log, a head attestation and the pending answer from a separate attestation key.
- **Journal**: every transaction's write set is a row `j/<seq>` written in the same transaction; deleted content is tombstoned in the earlier rows. `applyJournal` replays it. Shipping, encryption and the restore drill are 5.3.

## What a request goes through (`submitUpdate`)

1. The header must be signed by the updater's current key (a first version uses the DID log it carries). 2. The sealed key opens the proof part; the proof's signatures, issuance block, inner version and prev are checked (press-core `verifyProofPart`). 3. Permission by policy (holder, issuer, named updater, or a permitted revoker for a revocation). 4. Position in the history, clock rule, DID log valid, extends the certified one by at most one entry, recomputes the entry's `did_log`. 5. press-core `pressCheckUpdate` (hashes, padding, fetch key and allowed-list hashes). 6. Reader checks: content part, fetch key derives from the key, recovery fields, issuer's recovery values, issuance block equal to the previous version's, epoch step, key change authority, revoked-card rules, revocation permission and date, freeze, required envelopes, allowed-recipient list, ancestors. 7. Commit: entry, certificate, blobs, DID log, keys, state, log leaf, journal.

## Matrix rows

Package `DO` or `node`, phase 5. Both adapters pass the whole suite (65 tests with the DO-only test).

**Done (the row's service-level behaviour is tested):** 4, 6, 8, 16, 17, 18 (the plan's done-when), 94, 101, 102, 150 (cooldown, cancel, expiry; not the compromised-rotation part), 151, 152, 154, 160, 161, 165, 170, 171 (revocation and freeze; not recovery), 196, 198, 203, 219. Row 13 at the service level (entry, certificate, header kind, blob sizes, checkpoint timing).

**Partly done:** 133 (update, freeze order, cancel, deletion order, envelope deletion order; the successor link does not exist yet), 187 (cooldown per card and the revoked version from the freeze signer; not the recovery entry), 200 (revoked holder deletes older content; not the sub-card half), 227 (one status request counted once, nonces apart; the known-site allowance is governance), 237 (order ids remembered 30 minutes; not the recovery hold), 162 and 232 (attestation fields and a fresh pending answer; there is no head cache yet, so the cache rules are not exercised), 201 (the journal replays the whole store; the individual lists are not asserted), 12 (service level: altered ancestors refused).

**Deferred to 5.3 (governance, backup):** 112 (receipts exist; deadlines and backups do not), 117, 118, 120, 121, 123, 124, 144, 149, 179, 180, 181, 194, 217, 218, 222, 224, 254, 31, 70; the certificate rows 115, 116, 148, 246 (an n=1 certificate, log receipts and checkpoints exist, but there is no governance record, so gov_version is a constant and the chain is not tested).

**Deferred to 5.4 (sub-cards, open offers):** 19, 24, 27, 29 to 35, 41 to 60, 64 to 72, 75, 81, 84, 126, 157, 256 and the load rows 46, 48, 49, 57, 60, 68.

**Deferred, no row yet in 5.2 scope (need recovery-key requests, holds, successor links or limits tables):** 99, 134, 138, 158, 174, 175, 177, 178, 183 (press side), 193, 208, 226, 231, 234, 249.

## Not built

- A real policy source (`SPEC-QUESTIONS.md` Q-policy-source): the production default fails closed; tests inject policies.
- Recovery-key signed requests (`signer: "recovery"`), recovery holds, rotation kinds other than routine, successor links, the issued-card index.
- The limits table beyond the freeze, order, header and status allowances (versions, sizes, daily counts, storage budget, reserves).
- Head cache outside the DO, the HTTP routing (only `/v1/press` returns the public keys), the holder counter-signature and the independent holder, the governance record.
- Cadence scheduling: `tick()` is the checkpoint logic; the DO has an `alarm()` handler and `startCadence()`, but no deployment wiring calls it yet.
