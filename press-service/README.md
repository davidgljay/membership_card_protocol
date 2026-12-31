# press-service

Steps **5.2, 5.3 and 5.4** of `plans/private-card-format/implementation-plan.md` (5.3 on branch `claude/press-governance-5-3`: governance, recovery requests, limits, backup and restore, takeover; 5.4 on `claude/press-subcards-5-4`: sub-card registry entries, open offers with private counters, the app keyring, sealing-key publication): the alpha press (`n = 1`, `f = 0`, `q = 1`; `specs/press_registry.md` 0.9 section 1.3) as one Cloudflare Durable Object, plus a Node adapter that shares every line of logic. It uses `../press-core` (step 5.1) for all formats and checks. Specs were not edited; unclear points are in `SPEC-QUESTIONS.md`.

```
npm install        # .npmrc sets legacy-peer-deps
npm test           # both projects: node and do (real workerd via @cloudflare/vitest-pool-workers 0.23)
npm run test:node
npm run test:do
npm run typecheck
```
Node 22.24 was used here (press-core targets Node 24; nothing in this package needs it). No network, no deploy.

## HTTP layer (step 6.3)

`src/routes.ts` is the one route table; `src/http.ts` (`handleHttp(press, request, options)`) maps a standard `Request` to a `PressService` method and the result to a `Response`, so the Worker (`adapters/do.ts`, through the Durable Object RPC stub) and the Node server (`adapters/node-http.ts`, `servePress(press)`) share every line. The handler holds no state and makes no check of its own; the press checks every request. Errors have one shape, `{ ok: false, code }`: a refusal is 422 (429 `RATE_LIMITED`, 404 for a missing object), a malformed message 400 `BAD_REQUEST`, a body over 8 MiB 413, an unknown route 404 `NO_ROUTE`, a thrown error 500 `INTERNAL` with no detail. In production the program does not start without governance, the operator key, three outside time sources, the off-site backup, the holder link and key and the timer (`MISSING_SETTINGS`), and it refuses repeated-byte test seeds (C7, C8). The press has one stored state, `CLOSED`, `DEGRADED` or `OPEN` (`src/state.ts`, press registry §10.0): an empty store is `CLOSED` until the operator's signed `init` or `restore`; a health test (sources agree with the press clock and a shipment with the holder succeeded within 5 minutes) moves it between `OPEN` and `DEGRADED`; ordinary writes need `OPEN`, protective operations and reads need only not `CLOSED`; `wrangler.jsonc` carries no keys, the test seeds are in `wrangler.test.jsonc`. Operator actions (tick, takeover, backup, gap record, journal export, alarms) and every test hook have no route.

| Route | Method on the press |
|---|---|
| `GET /v1/press`, `GET /v1/press/sealing-keys` | `publicKeys`, `getSealingKeys` |
| `GET /v1/card/{card id}/status` (the proofs of the card and every card above it in the header `x-fetch-proofs`, a base64url JSON list; never in the URL) | `getStatus` |
| `GET /v1/card/{id}/entry/{version}`; `POST /v1/card/{id}/did` (the DID, or a fetch proof, in the body; M1) | `getEntry`, `getDidLog` (there is no notices route, C4) |
| `GET /v1/obj/{id}/entries?from=n` (cards, sub-cards and offers), `GET /v1/obj/{id}/head` (sub-card or offer head with a signed attestation) | `getObjEntries`, `getSubHead` |
| `GET /v1/app-list`, `/v1/log`, `/v1/governance`, `/v1/checkpoints`, `/v1/recertified-lists`, `/v1/issuer/{card}/offers` | `getAppList`, `getPublicLog`, `getGovernance`, `getCheckpoints`, `getRecertifiedLists`, `listOffers` |
| `POST /v1/card/{id}/blob`, `/deletion-order`, `/header`, `/key-notices`, `/issued-index`, `POST /v1/offer/{obj}/fetch`, `/header` (a proof or a signed challenge in the body) | `getBlob`, `getDeletionOrder`, `getHeader`, `getKeyNotices`, `getIssuedIndex`, `getOffer`, `getOfferHeader` |
| `POST /v1/update`, `/revocation`, `/freeze/cancel`, `/recovery/hold`, `/deletion`, `/envelope-deletion`, `/issued-ack`, `/subcard/register`, `/subcard/deregister`, `/offer/publish`, `/offer/update`, `/offer/claim`, `/offer/delete-packages`, `/recertify` | the write methods of the same names |
| `POST /v1/governance/record`, `/governance/witness`, `/app-list`, `/recertified-lists` | `adoptRecord`, `acceptWitness`, `adoptAppList`, `acceptRecertifiedList` (committee- or holder-signed, checked by the press) |
| `POST /v1/reports/non-compliance` | `receiveReport` (shape checked, kept in a ring of 1,000 for the Press Registry Body, counted per address) |

The address a request is counted against is the transport's (`cf-connecting-ip` on the Worker, the socket on Node); a caller's `client` field is dropped. `getBlob` is given the request URL so a proof in the URL is refused (`PROOF_IN_URL`). New reads for the 6.1 verifier: `getSubHead` (sub-card or offer head with a signed head attestation), `getObjEntries(obj, from)` for cards as well as sub-cards and offers, `getAppList`. `test/http-suite.ts` runs on the node handler, on a real `node:http` server and on the Durable Object through the Worker in workerd; `test/http-press.ts` turns method calls into requests by the route table, so any suite can run over HTTP.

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
| `src/subcards.ts`, `src/offers.ts`, `src/sealing.ts` | 5.4: sub-card registration and deregistration, open offers (publish, rotate, revoke, confirm, fetch, claim, package deletion, freezes), the press's own sealing keys and their rotation |
| `test/subcard-suite.ts`, `offer-suite.ts`, `sealing-suite.ts` | 5.4 suites, each run on both adapters (the DO project runs the concurrent claims in workerd) |
| `test/world.ts` | people with real did:webvh logs, a wallet that builds updates, orders, fetch proofs and challenges |

## Design (carried from the do-press spike, see `spikes/private-card-format/do-press`)

- **One transaction per request, awaiting only storage.** Every handler runs inside one `storage.transaction`, with no outbound call inside it (a `fetch` would open the DO input gate). Votes and heads never go to KV (eventually consistent). The core returns `{ok:false, code}` results; it does not throw across RPC.
- **Everything is JSON** (bytes are base64url), so the same requests work over DO RPC, in Node and later over HTTP.
- **Time is injected** (`Hooks.now`, `Hooks.outside`); the test classes set it. Test hooks (`setClock`, `setOutside`, `setPolicy`, `setLimits`, `raw*`, `wipe`, `rawJournalReplay`) exist only on `TestPressDO` / `TestNodePress`; the DO test checks that `PressDO.prototype` has none of them (test 125, half).
- **Refusals before the permission check are all `REFUSED`** (PCF 7.2 item 12). A refused request writes nothing, except sticky rate counters and alarms.
- **The press keeps no content key.** It opens a key sealed to its sealing key, checks, and drops it. Update requests carry the new key and, when it changed, the previous one (`prev_sealed_key`).
- **One certificate signature**: a commit and a reader approval by the one press key (PR 5.7), a receipt from the Merkle log, a head attestation and the pending answer from a separate attestation key.
- **Journal**: every transaction's write set is a row `j/<seq>` written in the same transaction; deleted content is tombstoned in the earlier rows. `applyJournal` replays it. Shipping, encryption, restore, the gap procedure and the drill are in `src/backup.ts` (5.3). Backup bookkeeping (`meta/backup*`, `meta/closed`, `meta/state`, `meta/restore`, `meta/ship_ok_at`) is not journaled. The backup is append-only (numbered manifests, create-only names; `OffsiteStore.put` refuses a name that exists); a restore is an operator ceremony on an empty store (`restoreFromOffsite`, the signed `restore` command, the holder's signed head and the checkpoint as files).

## What a request goes through (`submitUpdate`)

1. The header must be signed by the updater's current key (a first version uses the DID log it carries). 2. The sealed key opens the proof part; the proof's signatures, issuance block, inner version and prev are checked (press-core `verifyProofPart`). 3. Permission by policy (holder, issuer, named updater, or a permitted revoker for a revocation). 4. Position in the history, clock rule, DID log valid, extends the certified one by at most one entry, recomputes the entry's `did_log`. 5. press-core `pressCheckUpdate` (hashes, padding, fetch key and allowed-list hashes). 6. Reader checks: content part, fetch key derives from the key, recovery fields, issuer's recovery values, issuance block equal to the previous version's, epoch step, key change authority, revoked-card rules, revocation permission and date, freeze, required envelopes, allowed-recipient list, ancestors. 7. Commit: entry, certificate, blobs, DID log, keys, state, log leaf, journal.

## Matrix rows

Package `DO` or `node`, phase 5. Both adapters pass the whole suite (256 tests across the two projects and the node-only certificate unit file; run `npm test`).

**Done in 5.2:** 4, 6, 8, 16, 17, 18, 94, 101, 102, 151, 152, 154, 160, 161, 165, 196, 198, 203, 219; row 13 at the service level.

**Done in 5.3:**
- Governance: 119 (press side), 120, 144, 217, 222 (alarms, 24 h rule); verifier side in press-core and `test/unit/gov-cert.test.ts`: 115, 116, 148, 246.
- Recovery requests, holds, notices: 99, 134, 150 (compromised rotation ends freezes), 171, 175, 187, 208, 231, 237.
- Limits and links: 133 (successor link), 138, 158, 174, 178, 193, 226, 234, 249, 177 (issued-card index and `issued-ack`).
- Backup and restore: 118, 121 (`committed_not_backed_up`, alarm, shipping resumes), 123 (encrypted segments, key not with the store), 149, 194 (gap record, exact card ids from the holder copy, cards `chain_unconfirmed`), 201 (restored store equals the original row for row, holds, freezes and deletions still bind).
- Takeover: 179, 180, 224, 247 (press side: swap adopted, final checkpoint must match the restored log, `committee-3` needs all three keys), 222 and 266 analog (entries after the checkpoint `chain_unconfirmed` / `RECERTIFICATION_PENDING`, freezes stay, recertification, thief entry stays unconfirmed, committee `recertified-list`).

**Done in 5.4:**
- Sub-cards (`src/subcards.ts`): 19 (hash-only entry, no DID, card id, app id or key in the public object), 24 and 64 (a rotated-out key is refused for new registrations), 27 (epoch equality, bump, E2 holder-only and E4 rotation-required in `submitUpdate`), 29 (permanent deregistration, idempotent repeat, `SUBCARD_TERMINAL`), 30 (`DELETION_TARGET_INVALID`), 32 and 75 (holder, sub-card key and app roles; device sub-cards need the wallet branch), 33 (two registrations at once), 34, 35, 79 (service half), 81, 200 (sub-card half: a revoked primary still deregisters).
- Open offers (`src/offers.ts`): 41, 42, 44, 46 (1,000 garbage claims), 47, 48 (25 concurrent claims, exactly N, in workerd), 49 (100 concurrent uncounted claims in workerd), 50, 51, 52, 53, 55, 56, 57 (recorded, not a pass or fail), 58 (revoked and frozen issuer), 59, 65, 66, 68, 69, 70 (restore freezes counted offers; the counter is in the journal), 71 (race harness), 72, 126, 157, 256.
- Sealing keys (`src/sealing.ts`): 124, 218, 254 (publication, 31-day keys, publication 7 days ahead, expired key refused for ordinary requests only, destruction of the old secret, `SEALING_KEY_STALE`; the takeover forces a fresh set).
- App keyring: `adoptAppList` stores a list that `verifyAppList` and `checkAppListUpdate` accept; registration resolves the app branch from it (R9, R10).

**Partly done:** 200 (revoked holder deletes older content; sub-card half is 5.4), 227 (one request counted once; the known-site allowance is not wired to the login-site list), 162 and 232 (no head cache: every head is read from the store), 112 and 117 (receipts, cadence and holder counter-signature exist; deadlines and the full mixed-order cases are not tested), 133 and 187 as above.

**Deferred, and why:**
- 5.4, not done: 45 (`KEY_STALE` after the issuer's content key changed: the press holds no content key to compare, Q-offer-key-stale), 60 (claim timing correlation: no measurement harness), 61 (beta voting, phase 6), 31 and 84 (re-seeding with a deregistration certificate: the sub-card entry exists, the re-seed rule is not wired), 155 (mailbox recipient list), 127 to 129 (wallet id, wallet-service), the wallet, verifier and e2e rows 20 to 23, 25, 26, 28, 36 to 38, 43, 62, 63, 67, 73, 77, 78, 80, 82, 83 (packages `ver`, `wsvc`, `wsdk`, `e2e`, phase 6).
- 181, 207, 245 are human rehearsals; the code paths they exercise are the takeover and backup tests above.

## Not built

- The policy source is real since round 0.10 (`src/policy.ts`, PCF §10.1): a press reads the policy from the ancestor list of the proof part that names it and fails closed (`POLICY_UNKNOWN`) when it cannot; tests may still inject policies, which override the reader.
- The off-site bucket wiring: `PressDO` calls `backup.ship` from `alarm()` only when a deployment sets `backup`; there is no credential, bucket or schedule in this repository (nothing is deployed). The backup key must be kept apart from the storage key.
- The head cache. HTTP routing exists since 6.3 (above); there is no TLS, OHTTP gateway or Tor wiring in this repository, and the Worker front door is not deployed.
- Recertification re-runs the stored-version checks (blob hash, DID keys, signatures, issuance); the policy checks of PR 6.1 are not re-run (Q-recertify).
- Everything in 5.4: sub-cards and open offers.
