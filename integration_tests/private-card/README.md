# private-card end-to-end suite (plan steps 6.3 and 6.4)

The private card format end to end, over HTTP. It does not need Docker, a chain or IPFS (the older suites in `../suites` do). The press is reached only through its HTTP routes (`press-service/src/routes.ts`): the Node adapter behind a real `node:http` server, and the Durable Object adapter in workerd behind the Worker's `fetch`. The wallet side (the press-service test world) writes through the routes; the verifier and the SDK clients read through `HttpPress`. Every HTTP message is recorded, so a test can scan all of it.

```
ln -s ../../press-service/node_modules node_modules   # once; the packages share the press-service install
npm test            # both projects
npm run test:node   # real server on a local port
npm run test:do     # workerd (needs the @cloudflare/vitest-pool-workers install of press-service)
npm run typecheck
```
Test hooks (the clock, the app list) are direct calls on the press object or the Durable Object stub; everything else crosses HTTP.

## What runs (both adapters unless noted)
| Test | Matrix rows |
|---|---|
| create a card, show it through a logging relay, no content key in the relay log or in any HTTP message; a presentation forwarded to another verifier is refused | 3 |
| update; the old version shown afterwards is `not_latest`; the registry scan shows no DID | 4 |
| freeze then revoke by the issuer: `revocation_pending`, then `revoked` | 8 (the freeze path only, not the concurrent-update race), 14 (issuer side) |
| DID key rotation followed by `CardKeyResolver`; content key change: past viewer `unreadable`, the issuer reads the new key from the header and still revokes | 7, 14 |
| deletion order: no press serves the content, the current version still checks, the latest version cannot be deleted | 6 |
| open offer published, fetched with the link secret and verified as a link holder (`verifyOfferPackage`), claimed, the claimed card checks `valid`, a claim past the limit is refused | 43 (the claim limit is press-service 47 to 49) |
| sub-card registered, statement verified from the attested head, deregistered | 20, 29 (path through the real routes) |
| issuer with only the DID and the paper keys: recovery header, recovery entry, issued index, header of each issued card with the new key, freeze, revoke, update | 130, 209 |
| beta path (6.4): a record adds a second press; the card, its DID log, certificate, blobs and the verifier object are unchanged and the card checks before, during the 7-day wait and after | 267 |
| issue a card through the SDKs: issuer app-sdk signs a targeted offer, holder wallet-sdk reviews, drafts, countersigns and submits to `/v1/update`; a device sub-card on `/v1/subcard/register`; the card checks `valid`; an approval signed by the wrong key, a wrong countersignature, a replayed offer (issuer ledger), an expired offer and a forged offer signature are refused | `test/issue-suite.ts` (node and workerd) |
| node only: the app-sdk client, the wallet-service readers built from `PRESS_URL` (with the verifier ports set at startup) and the wallet-sdk `readCard` read the same press | 6.2 call sites |

## 6.4 beta path: what ran and what is not built
Ran (single press code): record 2 lists a second press (`n = 2`, `f = 0`, so `q = 2`), signed by the committee and seen by the independent holder; the press adopts it; the verifier is one object whose press list, per-record quorum, roots, DID hosts, expiry and witness state follow the record chain at its own clock (`card-verifier/src/governance.ts`). A certificate names the record it was made under, so the alpha certificate (record 1, one commit) keeps checking after record 2 is active. The same test shows what is missing: the press still stamps record 2 on a new certificate with one commit, which the verifier refuses (`CERT_TOO_FEW_COMMITS`). `card-verifier/test/governance.test.ts` shows the verifier accepts a hand-built two-commit certificate for record 2 with no change.

Not built, needs multi-press voting (matrix 260 to 266, `press_registry.md` 5 and 6): the two-pass vote and the second reader between presses; a second press store that copies every certificate and card before it votes (8.2); writes that continue while one of two presses is down (and the `n = 2` availability trade); double-vote detection; a press restarting mid-vote; the standby takeover beyond the single-press swap of 5.3; certificates of a retired press counting only with a final-checkpoint proof (the verifier fails closed); the unwitnessed-record wait is tested at the verifier, not against a second press process.

## Rows not covered here
- 259 (alpha statement shown before the first issued card or policy, recorded by the wallet) and 258 (the statement itself): no wallet code exists for the statement; the text and its approval are the owner's.
- 168, 181, 207, 245: human rehearsals and document review.
- 139, 216, 271: see `card-verifier/README.md`.
