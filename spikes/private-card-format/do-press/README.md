# do-press spike: one press core, two runtimes

Feasibility spike (not real crypto, not for commit). Proves a runtime-neutral press core runs as
**one Cloudflare Durable Object** (alpha n=1, f=0, q=1; `press_registry.md §1.3`) and in **plain Node**,
with the same core code and the same behavioural test suite (`tests/suite.ts`).

## Run
```
npm install --legacy-peer-deps   # plain `npm install` hit an npm arborist bug here; this flag works
npm test              # both projects
npm run test:node     # core + better-sqlite3 adapter, in Node
npm run test:do       # core + DurableObject adapter, in real workerd via @cloudflare/vitest-pool-workers 0.23
npm run typecheck
```
No deploy, no network calls (workerd runs locally via miniflare inside the pool). Note: the pool package prints a rename
notice (`@cloudflare/vitest-plugin`); it works fine at 0.23.0 with vitest 4.1 (vitest 5 is NOT supported by it).

## Layout
```
core/storage.ts   Storage/Tx interface: get/put/delete/list + transaction() + compareAndSet()
core/crypto.ts    SHA3-256, canonical JSON, Ed25519 (@noble) stand-in signer
core/press.ts     PressCore: hash-chained log, update/revocation-order/deletion-order handlers, verify, export/import
core/types.ts     Entry {card,version,blob,did_log,prev}, Certificate {entry,time,press,sig}, PressApi
adapters/do.ts    DOStorage (storage.transaction) + PressDO (DurableObject, RPC) + 10-line Worker front door
adapters/node.ts  SqliteStorage (better-sqlite3, promise-chain mutex + BEGIN IMMEDIATE) + NodePress
tests/suite.ts    shared suite; tests/node.test.ts, tests/do.test.ts instantiate it per adapter
```
The core imports nothing from Node or Cloudflare. Adapters are ~60 lines each.

## Results (all pass)
| Test | Node (sqlite) | DO (workerd) |
|---|---|---|
| genesis + sequential updates, certified press time | pass | pass |
| (a) 2 concurrent same-version updates: exactly one wins, other `tie-lost` | pass | pass |
| (a) 25 concurrent same-version updates: 1 winner, 24 `tie-lost` | pass | pass |
| version gap / wrong prev / press clock regression rejected | pass | pass |
| (b) hash chain + signatures + global log chain; 4 kinds of tampering detected | pass | pass |
| (c) held revocation order beats later update; one-shot; expiry by press clock; update-vs-execute race | pass | pass |
| (d) latest version not deletable (also atomic for mixed orders); older version: blob gone, entry/cert/DID log/hash kept | pass | pass |
| (e) restore drill: export, wipe, import stale backup, replay deletion journal, verify, keep serving | pass | pass |
| (f) 15 KB blob + 19 KB DID log single-key; 300 KB blob chunked and round-trips | pass | pass |
| control: non-atomic KV-style storage lets both same-version updates win (fork) | pass (demonstrates failure) | n/a |
| DO persistence across stubs; confirms real workerd; value-size probe | n/a | pass |

Totals: Node 11/11, DO 12/12.
Test double used: NONE for the DO side. It is real workerd (local miniflare) through vitest-pool-workers, not a fake.

## Storage layout (keys)
```
c/<card>/head              latest {entry, cert}            (card = SHA3-256 of DID id, hex)
c/<card>/e/<v:10>          every certified entry {entry, cert}  (append-only; zero-padded so list() is ordered)
c/<card>/del/<v:10>        deletion marker {order, time}   (content gone; entry+hash remain)
c/<card>/order             pending revocation order {id, expires}   (one-shot; absent = none)
b/<blobhash>/<chunk:5>     encrypted card blob, content-addressed, chunked at 100 KiB
d/<didloghash>/<chunk:5>   DID log by hash, same chunking, never deleted
log/<seq:10>               global hash-chained log {seq, card, version, entry, time, prev_log}
meta/log_head              {seq, hash}      meta/last_time  monotonic check
journal/<orderid>          deletion orders (replayed after restore; ship these off-site on every order)
```
Everything the head update touches (entry, head, blob, did log, log, log_head, last_time, order) is written in one
`storage.transaction`. Single-card reads need no transaction. Deletion removes only `b/` chunks; it keeps the entry, cert,
DID log and hash. The code skips blob deletion if another live version of the same card shares the hash.

## Findings
**Atomicity.** Yes. A DO is single-threaded per object with input/output gates, and `storage.transaction()` gives an
explicit atomic read-check-write. 25 concurrent same-version updates gave exactly 1 winner in workerd. The core never
awaits anything but storage inside a transaction (no `fetch`, no timers), which is what keeps input gates closed;
a `fetch()` inside would open the gate and allow interleaving between steps, so any outbound call (IPFS, notary, second
reader later) must happen before or after the transaction, never inside. `blockConcurrencyWhile` is used only for
cold-start init (constructor); it is not needed per request.
**KV is not safe for votes/CAS: confirmed.** Workers KV is eventually consistent (up to ~60 s propagation across
locations, last-write-wins, no CAS/transaction API). The control test shows that read-then-write without isolation forks
the log. The existing `press/` uses `PRESS_KV` for log heads/offers; that is only acceptable for non-consensus data.
(KV semantics are from Cloudflare docs knowledge; docs were not reachable here.)
**Awkward bits.**
- Errors across DO RPC lose custom classes, so the core returns `{ok:false, code}` results instead of throwing.
- Nitro's Cloudflare preset does not export DO classes by default; `PressDO` must be exported from the Worker entry
  (Nitro `cloudflare-module` supports this via a custom entry / `cloudflare.exports`-style hook, not tried here). Handlers
  currently use `ctx.registry`/`ctx.ipfs`; a thin `ctx.registry` implementation that calls the DO stub would let routes stay.
- Single DO = single location and single thread: no horizontal scale, one hot object. Fine for n=1 alpha.
- `wipe()` (`deleteAll`) is a test hook only; keep it out of prod.
- DO `transaction()` closure should avoid writes before rejection checks (they roll back on throw, but I return results,
  so writes happen only on the accept path).
- Backups: DO storage has no built-in export, so `exportAll()` (list all) is paginated work for a large store. Use
  the PITR/`getBookmarkForTime` for SQLite-backed DOs (not exercised) plus the `journal/` replay.
- Deleted content survives in old backups; replay of the journal after import is mandatory (tested) and PITR bookmarks
  would also resurrect it.
**Limits (UNVERIFIED against Cloudflare docs: developers.cloudflare.com was blocked in this sandbox).**
From memory: KV-backed DO storage = 128 KiB max value per key; SQLite-backed DO = 2 MB max row/value, 10 GB per object
(KV-backed 10 GB too at the time); batch `get/put/delete` of up to 128 keys; per-object soft throughput limit of about
1,000 requests/second (more if requests are cheap; excess returns overloaded errors); WebSocket/CPU limit 30 s CPU per
request. Empirically in local workerd (SQLite-backed class): 15, 19, 127, 128, 129, 1024, 2000, 2048 KiB values accepted,
4096 KiB rejected with `SQLITE_TOOBIG` (see `tests/do.test.ts` probe). The 128 KiB KV-backed limit was not probed
(the spike's migration uses `new_sqlite_classes`). Local workerd may not mirror production limits exactly.
- 15 KB card blob and ~19 KB DID log are each far below 128 KiB: single key each, no chunking.
- Larger values: chunk at 100 KiB under `b/<hash>/<n>` (implemented and tested with 300 KB); a transaction touching
  many chunks should stay within the 128-key batch limit (about 12 MiB per update at 100 KiB chunks).
- Request rate that matters: one press = one DO = about 1k req/s soft cap per object. Each update does ~8 writes inside one
  transaction; the DO's write coalescing makes this one durable commit, so ~hundreds of updates/s realistic. Alpha
  communities are far below that. Reads (head, blob) hit the same single object unless cached in front (e.g. KV or Cache API
  for certified, immutable entries, which are safe to cache since certificates are self-verifying).

## What is stand-in / not covered
Signatures are Ed25519 from a seed in `PRESS_SEED` (vars; use a secret in real life). Revocation/deletion orders are not
authenticated (issuer signature, policy check, and content-key decryption to build the revoked version are the
caller's job here: `executeRevocationOrder` takes the revoked blob). Revoked cards still accept later updates in the
spike (spec: undecided). Clock regression is rejected, not clamped. `did_log` hash stands in for "latest version ID".
