# Review 3: code coupling survey

Step 0.3 of `implementation-plan.md`. Read-only survey of `/tmp/mcp` at `6a6005f` (branch `press-registry-spec`). Line numbers are for that checkout. Nothing was edited except this file.

Sizes: S = under a day, M = a few days, L = a week or more, XL = a rewrite of the module. Counts are from grep over non-vendored `.ts/.tsx/.rs/.sol/.py/.sh/.mjs`; they are indicators, not exact.

## 0. Summary

**The old format is not hidden behind one seam.** Four assumptions are baked in separately in many places:

| Assumption | Where it lives | Replaced by |
|---|---|---|
| A. Card key = `HKDF-SHA3-256(pubkey, "card-content-v1")` | verifier (TS and Py), notary Rust twin, notary host `policies.ts`, press `crypto.ts`, `contracts/scripts/encrypt_card.rs`, e2e/test worlds | Random content key, sealed to the reader, fetched per call |
| B. Card id = `keccak256(pubkey)` (the "address") | Everywhere: wallet-sdk 55 calls in 24 files, verifier 37 in 14, press 34 in 10, wallet-service 12 plus `card_hash` used 459 times, app-sdk 13 | Hash of the DID identifier |
| C. Registry = `CardEntry{log_head_cid, policy_address, last_press, forward_to}` plus event log; blobs on IPFS by CID | `RpcProvider`/`IpfsProvider` in verifier, press `chain/registry.ts` and `ipfs/*`, notary host chain snapshot, wallet-service `chain/subcard-registry.ts`, governance scripts, dev-tests/integration_tests fixtures, contracts | Press client (blobs, certificates) and verifier registry read |
| D. Ancestry = `ancestry_pubkeys[]` of public keys, read by decrypting each ancestor with its pubkey-derived key | verifier stage2/stage3, notary `stages.rs`, press issuance, wallet-sdk offer verification, app-sdk offers | Ancestor list of content keys inside the encrypted card |

**Answer to decision 3 ("wallet and SDKs only touch this through the verifier and presses?").** Mostly yes for A, C and D, with four exceptions that must be listed in the design:

1. **Card id (B) is not behind the verifier.** wallet-sdk, app-sdk and wallet-service compute `keccak256(pubkey)` themselves as card id, `card_hash`, keyring id, login `pointer`, sub-card hash, Matrix account id, and compare it with ids that arrive from the other side. A change to B ripples into the wallet service's database keys and wire formats (see §6, §7).
2. **Offers carry `ancestry_pubkeys` on the wire** (app-sdk builds them, wallet-sdk verifies them, press checks them, `ancestryPubkeys` is a public option of the app-sdk).
3. **Policy documents are fetched straight from an IPFS gateway** in `wallet-sdk/src/matrix/discovery.ts:101-111` and `wallet-service/src/matrix/room-discovery.ts:172-182`, bypassing the verifier.
4. **wallet-service reads sub-card documents from IPFS and the chain directly** (`src/ipfs/fetch-subcard-document.ts`, `src/chain/subcard-registry.ts`, `src/auth/subcard-uuid-signature.ts:117-126`).

Also, press responses return CIDs to the wallet and app SDKs (`card_cid`, `log_entry_cid`, `new_log_head_cid`, `sub_card_doc_cid`, `tx_hash`), so the SDK result types change.

**Not found:** `deadline_block` / `deadlineBlock` appears nowhere in TypeScript, Rust or Solidity source (grep). "Deadline" in press is only about OHTTP and offers. The block-time dependence is: block timestamps as authoritative effective dates (verifier stage 4, `CardChainEvent.timestamp`, notary snapshots `at_block`, EAS anchor timestamps), and `press/server/tasks/reconcile-cids.ts` which scans blocks. See §11.

## 1. press (`/tmp/mcp/press`, Nitro, `cloudflare-module` preset, KV binding)

Deployment note: it is Nitro on Workers with a KV namespace (`wrangler.toml`), not a Durable Object. The plan's Durable Object single press is a new runtime target; handlers use `ctx.registry`, `ctx.ipfs`, `ctx.gas`, `ctx.kv` from `src/context.ts` so they can be re-pointed.

| Area | Files and lines | What it assumes | Change | Size |
|---|---|---|---|---|
| Chain client | `src/chain/registry.ts` (905 lines): ABI 58-93; `next_sequence` 128, 348-377; `submitWithRetry` with E-07 and E-08 retry 389-460; `forward_to` 119, 471-478; events 570-594; `registerCard` 599, `updateCardHead` 626, exported 866-867; `gasAccount` 263-306, 841-850 | Writes go to the Stylus contract signed with a secp256r1 payload; sequence is fetched per press per policy | Delete; replace with a certificate-log store (DO or Node adapter). The `RegistryClient` type (`:190-191`) is the interface the handlers use, so it is the natural seam to replace | L |
| Gas | `src/chain/gas.ts` (245 lines) used in `handlers/issue.ts:156`, `sub-card.ts:144-147, 270-276`, `open-offer.ts:216`; `server/api/app-gas/[address].get.ts`, `server/api/admin/app-gas-credit.post.ts`; `kv.ts:90` | Per-app gas accounts, ETH transfer polling (`gas.ts:192-211`) | Remove module, two admin routes, `ctx.gas`, KV keys | S |
| IPFS | `src/ipfs/{provider,mock,filebase,kubo,index}.ts`; `context.ts:12,25,133,155-177`; `config.ts:82,225` | `pinToIPFS(bytes) -> cid`, `fetchFromIPFS(cid)`, content-addressed; P-10 re-fetch check | Replace with a blob store: `put(hash, bytes)` and `get(hash)` keyed by SHA3-256 of the encrypted blob; mock store stays for tests | M |
| CID reconcile task | `server/tasks/reconcile-cids.ts` (167 lines), cron in `nitro.config.ts:30`, `kv.ts:91` | Scans `CardRegistered`/`CardHeadUpdated` events by block range and re-pins in Filebase | Delete | S |
| Card key | `src/functions/crypto.ts:90` `deriveContentKey(pubkey)`, `:111,:130` AES-GCM; used `log.ts:94,128,170`, `issuance.ts:261-268`, `handlers/update.ts:238` | Press derives the key itself from the card pubkey and re-encrypts every update | Press never derives a key; it receives a sealed content key and decrypts only when it is a policy reader. Encryption moves to the updater's device. Key-committing AEAD (spec §4.2) | L |
| Log and head | `src/functions/log.ts` (272 lines): `readCurrentHead` 89-100, `appendLogEntry` 119-190 (`updateCardHead` at 174), `log_head_cid` 44-45 | A card is a genesis document plus a chain of encrypted log entries, head pointed to by CID; `prev_log_cid` is the concurrency check | Replace with "version N+1 blob plus update header (§4.3)" validated against the prior certificate. Log-entry format (`test/unit/log-entry-format.test.ts`) goes away or becomes the inside of the encrypted card | L |
| Issuance | `src/functions/issuance.ts` (385 lines): `fetchPolicyCard` 42-47, `ancestry_pubkeys` 164-176, 216, 340-357, `publishCard` 255-268, `registerCard` flow comment line 5 | Press builds and signs the card, encrypts it with the holder key, pins it, registers it | Holder device builds and encrypts; press validates (if a reader) and certifies. Ancestor key list replaces `ancestry_pubkeys`. Issuer binding check at 350-357 changes with the DID | L |
| Handlers | `handlers/issue.ts` 43, 126-166, 177 (SCIP built from `cardCid`), 186 returns `card_cid`; `handlers/open-offer.ts` 62, 70, 98 (`offerCid = pinToIPFS(offer)`), 129-145, 196-240; `handlers/sub-card.ts` 51-65, 155 (sub-card doc pinned), 179-204, 248; `handlers/update.ts` 69 (allow-list contains `ancestry_pubkeys`), 161, 184, 231-253 | CIDs are returned to clients and used as ids; offers are stored on IPFS by CID | All four handlers rewritten; response shapes change (see §5, §6) | L |
| Policy reads | `fetchPolicyCard(ipfs, policy_cid)` in `issue.ts:126`, `open-offer.ts:62,129`, `sub-card.ts:179,204`, `update.ts:161`, `log.ts:196-206` | Policies are plaintext on IPFS, fetched by CID | Policy cards are private like any card (spec §1.1, §10): press needs the policy content key (carried with the request) | M |
| SCIP | `issueScip(ctx.config, cardCid, ...)`: `issue.ts:177`, `open-offer.ts:234` | Press signs a SCIP naming the card CID | Re-key on card id and blob hash | S |
| Login | `src/functions/login.ts:59-87` builds `{rpc, ipfs}` adapters for `readCardFields` | Uses the verifier with the on-chain adapter | Re-point to the new verifier read | S |
| Notifications | `src/functions/notifications.ts:153-170` computes `keccak256(pubkey)` and uses the log entry CID | Address derivation | Re-key | S |
| Types | `src/types.ts:57-63` (`ancestry_pubkeys` on `IssuerOffer`), `121` | Offer shape | Offer shape | S |
| Scripts | `scripts/pin-dev-policy.mjs` (12 hits) | Pins a policy on Filebase | Rewrite or delete | S |

**Tests that change (`press/test/unit`, 20 files).** Rewrite: `errors.test.ts` (58 hits; E-07/E-08 codes), `issuance.test.ts`, `log-entry-format.test.ts`, `log-entry-helpers.ts`, `registry-payload-binding.test.ts`, `update-active-subcards.test.ts`, `subcard-scope.test.ts`, `subcard-scope-helpers.ts`, `open-offer-hosting.test.ts`, `login.test.ts`, `notifications.test.ts`, `crypto.test.ts` (key derivation cases). Delete: `filebase.test.ts`, `kubo.test.ts`, `ipfs-factory.test.ts`, `mock-ipfs.test.ts`, `gas.test.ts`. Likely unchanged: `config.test.ts` (small edits), `ohttp-gateway.test.ts`, `ohttp-router.test.ts`, `predicates.test.ts`, `serialization.test.ts`.

**Overall: XL** (about 60 percent of press source is replaced).

## 2. membership_card_verifier (`/tmp/mcp/membership_card_verifier`)

This is the real seam, and the most important package. Packages: `verifier` (TS), `verifier-py` (Python twin), `verifier-rpc-provider` (ethers), `verifier-ipfs-provider` (Filebase).

**Existing interface** (`packages/verifier/src/types.ts`):
- `RpcProvider` lines 6-55: `getCardEntry`, `isPolicyAuthorizer`, `getPressAuthorization`, `getSubCardEntry`, `getCardEventLog` (CID list with block timestamps), `getEasAnnotations`, `getDomainRegistration?`, `getOpenOfferUseCount?`, `getGovernanceKeyset?`, `getNotaryLogAnchors?`.
- `IpfsProvider` 76-78: `fetch(cid): Promise<Uint8Array>`.
- Entry types 81-125: `CardEntry{log_head_cid, policy_address, last_press_address, forward_to, exists}`, `CardChainEvent{cid, timestamp, press_address}`.
- `VerifierConfig` 186-199 holds `rpc` and `ipfs`.

**Call sites that hard-code assumptions A, B, D** (all in `packages/verifier/src` unless noted):

| File:lines | Assumes | Change | Size |
|---|---|---|---|
| `crypto.ts:10` (`keccak256`), `:67` (`hkdfSha3256`), `:95` (`aes256gcmDecrypt`) | Primitives | Add key-committing AEAD and sealed-key open; keep the others only where still used (signatures, hashes) | M |
| `head.ts:24,30` | Reads the head: decrypt `ipfs.fetch(cid)` with the pubkey-derived key, then the genesis cid in `history[0]`, overlaying `card_state` | Replace with "fetch blob by hash, decrypt with content key"; no genesis chain unless the new card keeps `history` | M |
| `CardVerifier.ts:207,221-251,325,360,397-404` | `getCardEntry(keccak256(pubkey))`, then `hkdfSha3256(pubkey, "card-content-v1")` at `:251`, then `ipfs.fetch(log_head_cid)` at `:404` | Verification entry point takes DID (or id) plus sealed content key, resolves public key through DID, checks registry entry and hash, decrypts | L |
| `stages/stage2.ts:49-135, 283-365` | Signer card from `keccak256(pubkey)` (`:49,93,104,158,333`), four separate key derivations (`:67,133,283,340,365`), sub-card doc from `ipfs.fetch` (`:72`), `ancestry_pubkeys[0]` walk (`:326-355`), policy from `ipfs.fetch(policy_id)` (`:214`) | Rewrite the walk to use the ancestor content keys carried in the card and the key the wallet adds when a community key changed (spec §10.2); sub-card handling depends on the open sub-card design | L |
| `stages/stage3.ts:65-195` | Walk `ancestry_pubkeys[0]` to a trusted root, decrypting each ancestor with `hkdfSha3256` (`:71,127,159`), G1 cross-check of the full list (`:175-195`) | Walk ancestor content keys; the cross-check changes meaning (keys, not pubkeys) | L |
| `stages/stage4.ts:38-137` | Provenance: compare the decrypted log history with `rpc.getCardEventLog` CIDs, and take effective dates from the block timestamp of the head event (`:108-119`) | Registry entries (version, `prev`, blob hash) replace the CID event log; effective date from a press certificate time. Spec says revocation and its date are inside the card, not public | L |
| `stages/stage5.ts:52,79` | `ipfs.fetch(policy_id)`, `rpc.getPressAuthorization(policy, press)` | Policy via content key; press authority from the governance record, not per policy | M |
| `stages/stage6.ts:66-125` | EAS annotations, `ipfs.fetch(attest.cid)` | Depends on whether EAS annotations survive; see open question O3 | M |
| `stages/stage1.ts`, `cardSignatures.ts` | Signature checks | Probably small | S |
| `login/chain.ts:35-99, 145` | `keccak256(pubkey)` -> `getCardEntry` -> `decryptCardHead(..., hkdfSha3256(pubkey,...))` (`:39,61`), `ancestry_pubkeys` policy walk (`:96-99`) | Same as stages; plus how a login `pointer` resolves | M |
| `notary/policy.ts:53,95,141,155`, `notary/cardVerifierAdapter.ts:52-56` | The notary's own twin reading policy heads, deriving keys | Rewrite with the above | M |
| `notary/notarization.ts` (34 hits), `notary/types.ts` | `policy_state_cid`, anchor `record_cid`, `timestamp` in ms from block time | Depends on notary design (see §3) | M |
| `policy-match.ts`, `holderDetails.ts`, `index.ts` exports (`readCardFields`, `ChainContext`) | `readCardFields(pubkeyB64, ctx)` is used by wallet-sdk | Signature change: id plus keys, not pubkey | M |
| `verifier-py/src/membership_card_verifier/` (`card_verifier.py`, `stages/stage2.py`, `stage3.py`, `stage4`, `login/chain.py`, `head.py`, `crypto.py`) | Python mirror of everything above, with shared JSON vectors (`verifier-py/vectors/*.json`: `policy_match_chain_vectors.json` 135 hits, `hkdf_vectors.json`) | Same rewrite, plus new vectors. Decide whether the Python twin is kept for alpha | L |
| `verifier-rpc-provider/src/index.ts:103-190`, `chunkedEventLog.ts`, `notaryAnchors.ts` | ethers v6 provider against the Stylus ABI | Replace with a press/registry reader; keep EAS/notary and DNS readers only if those stay on chain | L |
| `verifier-ipfs-provider/src/index.ts` | `FilebaseIpfsProvider` | Replace with a press blob reader | S |

**Tests that change.** Nearly all of the 62 test files, driven by fixtures: `test/fixtures.ts`, `test/login/world.ts`; `test/stages/stage2.test.ts` (78 hits), `stage3`, `stage4`, `stage5` (22-26 each), `stage2-phase2-fields.test.ts`; `test/integration/chain-and-policy-match.test.ts` (75), `full-pipeline.test.ts` (40), `skip-propagation.test.ts`; `test/notary/exposure.test.ts`; `test/crypto.test.ts` (HKDF vectors); `verifier-rpc-provider/test/*` (delete or replace); Python `tests/fixtures.py`, `tests/test_crypto.py`. Generated vectors to regenerate: `scripts/gen-policy-match-chain-vectors.mjs`, `gen-notary-conformance.ts`, `gen-interop-vectors.mjs`.

**Overall: XL.** It is also where the new abstraction goes (§9).

## 3. notary (`/tmp/mcp/notary`; Rust enclave runtime plus TS host)

The notary re-implements card reading in Rust (`notary-cards`, "twin of" the TS verifier) inside an enclave that has no network, and gets chain data through the host as snapshots and per-card fetches. It also stores its own records (job logs, attestations, program ids) by IPFS CID and anchors them on EAS. The private-card change hits both.

| Area | Files and lines | What it assumes | Change | Size |
|---|---|---|---|---|
| Rust card world | `runtime/crates/notary-cards/src/world.rs:9-81`: `Event{cid, timestamp}`, `CardEntry{log_head_cid, events}`, `SubCardEntry{sub_card_doc_cid}`, `CardSource::fetch(cid)`, JSON loader with `formats::cid_of_bytes` check (`:63-66`) | Same shape as the TS `RpcProvider` plus `IpfsProvider` | New `CardSource` over registry entries and blobs | M |
| Rust key and decrypt | `notary-cards/src/support.rs:5` (`keccak256` address), `:33-36` (HKDF `card-content-v1`), `:41-47` `aes_gcm_decrypt`, `:128-146` `decrypt_card_head` (history[0] genesis overlay) | ADR-006 | Content keys come from the job; AEAD with key commitment | M |
| Rust stages | `notary-cards/src/stages.rs:27-179` `ancestry_first`, stage 2/3 walks via `content_key(&next_pk)` (`:66,98,123,179`), stage 4 events (`:204-219`) | Twin of verifier stages 2-4 | Re-port after the TS verifier is settled. Keep byte-identical vector tests | L |
| Rust policy | `notary-cards/src/policy.rs` (25 hits): `read_policy` 83-99 (`policy_state_cid` must be in the event list), `read_head` 40-50, press certified keys 132-240, D9 `AuthorizePress` check 272 | Notary reads policy as a card head at a given CID; certified presses come from policy plus on-chain `AuthorizePress` | Rework: `policy_state` becomes (version, blob hash); press list from the governance record | L |
| Broker | `notary-broker/src/cards_oracle.rs` (35 hits), `derive.rs` (22), `handoff.rs`, `jobs.rs`, `propagation.rs` (derived-card revocation propagation), `replication.rs`, `inputs.rs`, `host_proto.rs` (`card_head:` / `subcard:` / `ipfs:` fetch keys, `cards_oracle.rs:7,156,172`) | Snapshots of "every card under each policy" from registry events, with `at_block` | Heaviest design issue: the notary reads whole-policy snapshots from chain events. A private, hash-only registry cannot list "all cards under policy P" (spec §1: entries listed by hash of DID). The notary then needs the policy's card list some other way, or its content keys | L |
| Host chain | `host/src/chain/rpc.ts` (ABI 29-39, `getCardEntry` 69, `getLogs` 78-84, 126-138, `getBlock` 118, `getBlockNumber` 136), `snapshots.ts` (all of it; `at_block`, `block`, `timestamp`), `policies.ts:15-26` (`policyReader`: plaintext policy fetch, HKDF at `:24`) | viem against Stylus events | Replace with a press-registry reader | L |
| Host IPFS | `host/src/ipfs/{index,kubo}.ts`; `host/src/handlers/replication.ts:24,42-100,161-201` (`pinExact`, `cidOfBytes`, `objectFromPeers`) | Notary's own records and state blobs stored by IPFS CID | Not part of the card format. Decide whether notary records keep IPFS (see O3) | S if unchanged |
| Notary attestation lib | `attestation-ts/` (`notarization.test.ts` 29 hits), `runtime/crates/notary-types/src/{formats,objects}.rs` | `policy_state_cid`, `program_cid`, `cardPointer`, block-based times | Mostly stable unless `policy_state_cid` changes | M |
| Fixtures | `vectors/cards/cases.json` (468), `vectors/cards/policy_cases.json` (139), `vectors/lists/cases.json` (70), `vectors/derived/revoked.json`; `vectors-tools/src/gen.ts`; `e2e/src/world.ts:44` `contentKey`, `driver*.ts`, `sim-chain.ts` (42), `reads.ts` | Chain-and-IPFS world | Regenerate; the sim chain becomes a sim registry | L |

**Tests that change:** `runtime/crates/notary-broker/tests/{derive,cards_oracle,broker,support/mod}.rs`; `notary-cards/tests/press_certified.rs`; `e2e/test/{derived,derived-revoked}.test.ts`; `e2e/hostile/hostile.test.ts`; `attestation-ts/test/notarization.test.ts`; and the conformance JSON shared with the verifier. About 26 test files plus the JSON.

**Overall: XL.** Recommendation: for alpha, mark the notary integration out of scope (the press spec already lists "notary integration" under left out, `press_registry.md:45`) and keep it compiling against the old types in a frozen state, or park it on a branch. Say so at CP-A.

## 4. app-sdk (`/tmp/mcp/app-sdk/packages/app-sdk`)

| File:lines | Assumes | Change | Size |
|---|---|---|---|
| `src/verification/CardVerifier.ts:1-49` | `createCardVerifier` takes an `RpcProvider`, defaults `ipfs` to `FilebaseIpfsProvider` | New config (press list/URLs and governance record; no RPC, no IPFS) | S-M, depends on the verifier |
| `src/offers/targetedOffer.ts:50` (`ancestryPubkeys: Uint8Array[]` option), `:64-75` (`ancestry_pubkeys` signed field list), `:105` | Offer carries the issuer's ancestor pubkeys | Offer carries ancestor content keys (sealed to the press readers) or a reference; changes a public option and signed field list | M |
| `src/offers/targetedOfferAcceptance.ts:43-98` (`/issue/finalize`, returns `card_cid`, `scip`) | Press returns CID | Result carries card id and blob hash | S |
| `src/offers/scip.ts:11` (`card_cid`), `openOffer.ts:99` (offer id = `keccak256(canonical)`) | SCIP names a CID; offer id is a keccak hash | Key on new ids; hash choice (keccak vs SHA3-256) to be decided in the spec | S |
| `src/subcards/pressSubmission.ts:27-76` (`/api/sub-card/register`, returns `sub_card_doc_cid`, `tx_hash`) | Chain tx hash returned | Drop `tx_hash`; sub-card doc reference changes | S (after sub-card design) |
| `src/messaging/envelope.ts:45,73-94` (`attachments[].cid`, `offer_cid`, `card_cid`, `log_entry_cid`) | CIDs in message payloads | Rename or retype fields; wire-format change | M |
| `src/messaging/{fanout,uuidRegistration,uuidDeregistration}.ts`, `matrix/account-id.ts:61-70`, `login/request.ts:27,61` | `keccak256(pubkey)` as sub-card hash, Matrix account id, login pointer | Depends on whether sub-cards and login pointers move to DIDs | M |
| `src/matrix/discovery.ts:37` (`ref_type: 'cid' | 'pointer'`) | Room predicate refs by CID | Hash ref | S |
| `src/crypto/hashes.ts:14,21-25` | `keccak256`, `hkdfSha3256`, doc comment on ADR-006 content key; the `hkdfSha3256` use for messaging (`messaging/decrypt.ts:42`, `fanout.ts:68`) is unrelated and stays | Update comments, add new hashes | S |

**Tests that change:** `test/offers/{targetedOffer,targetedOfferAcceptance,openOffer}.test.ts`, `test/verification/CardVerifier.test.ts`, `test/messaging/{envelope,uuidRegistration,uuidDeregistration,inbound,fanout,phase5Milestone,holderDetailsReceive}.test.ts`, `test/crypto/hashes.test.ts`, `test/subcards/{requestSubCard,pressSubmission}.test.ts`, `test/matrix/discovery.test.ts`. About 15 of 30 files.

**Overall: M.** It holds no UX decisions today (structured returns and codes), which should stay that way (§10).

## 5. wallet-sdk (`/tmp/mcp/wallet-sdk/packages/wallet-sdk`)

| File:lines | Assumes | Change | Size |
|---|---|---|---|
| `src/cards/readCard.ts:29-50` | `readCardFields(pubkey, ctx)` (verifier); policy via `ctx.ipfs.fetch(policy_id)` (`:38`); `ancestry_pubkeys[0]` as issuer key (`:45-46`) | New face reader: needs the content key; issuer key from the ancestor list; returns "unreadable" as a structured result | M |
| `src/offers/offerVerification.ts:43-47,162-181,217-219` | `offer.ancestry_pubkeys[0]` must hash to `issuer_card`; issuer pubkey rebuilt from it | Issuer identity from DID plus ancestor key list | M |
| `src/offers/countersign.ts:166,328`, `openOfferSlots.ts:5-30` (`getOpenOfferUseCount`, offer id), `fetchOpenOffer.ts`, `openOfferClaim.ts:11-54` (`card_cid`), `existingWalletOpenOfferAcceptance.ts:67-103` (`cardCid`), `newWalletOpenOfferAcceptance.ts` | Open offers counted on chain; press returns `card_cid` | Open-offer counter moves to press objects; result shape changes | M (after the open-offer design) |
| `src/updates/postCardUpdate.ts:3-64` | POST `/api/update`; response `log_entry_cid`, `new_log_head_cid` | Build and encrypt the update on device (spec §2); new request and result | L |
| `src/wallet/devices.ts:223,375,485,529` (`logEntryCid` in revocation results), `deviceSubCard.ts`, `deviceSession.ts:241`, `subCardDeregistration.ts:48,118`, `subcards/handleSubCardRequest.ts` (4 keccak), `messaging/resolveActiveSubCardTargets.ts:55` | Sub-cards identified by `keccak256(pubkey)`; revocation returns a CID | Depends on sub-card design | M |
| `src/wallet/{setupWallet,recovery,recoveryIds,transfer,pendingKeyring,keyring,keyringSync,paperRecovery,kdf}.ts` | `cardHash = keccak256(primaryPublicKey)` is the wallet's account and keyring id, checked on setup, recovery, transfer (`setupWallet.ts:258`, `recovery.ts:853`, `transfer.ts:1057`, `pendingKeyring.ts:376`, `keyringSync.ts:89`, `keyring.ts:72`); `recovery.ts:629-631` says keyring holds keys only; "each card's CID" must be re-found | **The keyring must now also store each card's content key and DID.** Backup and recovery formats change: a lost content key means an unreadable card (spec §5 says holder and issuer both back it up). Card hash derivation may change | L |
| `src/matrix/discovery.ts:26,80-111,178-197` | Policy predicate document fetched from an IPFS gateway by CID, no verifier | Fetch via the press client with the policy content key | M |
| `src/matrix/{attestation,signed-room-events}.ts`, `login/{setup,request,response}.ts` | `keccak256(pubkey)` as card pointer | Pointer format | M |
| `src/notary/{verifyJob,job,config,derived,submit,consent}.ts` | Notary jobs use CIDs of their own objects (`cidOfBytes`, `policy_state_cid`, `program_cid`); `verifyJob.ts:43-54` reads via a `reads` interface that wraps `CardVerifier` | Mostly stable; `policyAtState` and `headCid` change | M |
| `src/details/backup.ts` | `keccak256` | Check | S |

**Tests that change:** about 20 of 50 files: `test/offers/{offerVerification (55 hits),countersign,newWalletOpenOfferAcceptance,existingWalletOpenOfferAcceptance,targetedOfferAcceptance}.test.ts`, `test/matrix/discovery.test.ts` (33), `test/subcards/*`, `test/wallet/{recovery,setupWallet}.test.ts`, `test/multiDevice/*`, `test/cards/readCard.test.ts`, `test/login/login.test.ts`, `test/notary/verifyJob.test.ts`, `test/scenarios/subCardAuthorization.web.test.ts`.

**Overall: L**, driven by the keyring, recovery and card id, not by card encryption.

## 6. wallet-service (`/tmp/mcp/wallet-service`, Nitro)

| File:lines | Assumes | Change | Size |
|---|---|---|---|
| `src/ipfs/fetch-subcard-document.ts:25-42` | Fetches `SubCardDocument` from an IPFS gateway (`config.ts:100-105,262`); needs `recipient_pubkey` | Sub-card doc via press client | M |
| `src/chain/subcard-registry.ts:24-75` | viem call to `GetSubCardEntry` on the Stylus contract | Replace with the registry read | M |
| `src/auth/subcard-uuid-signature.ts:42,117-165` (also `subcard-deregistration-signature.ts:74`, routes `subcard-uuid-registration.ts:135`, `subcard-deregistration.ts:137`) | `entry.sub_card_doc_cid` -> IPFS doc -> `recipient_pubkey`; `keccak256(pubkey) == subcard_hash` | Same, with DID and blob | M |
| `src/matrix/room-discovery.ts:120-234` | Policy predicate document by gateway fetch (`:172-182`) | Press client | M |
| `src/matrix/card-chain-verifier.ts:40-70` | Stub throws `CardChainVerifierNotConfiguredError`: **no production verifier wired yet** | Nothing to migrate; wire the new verifier here | S |
| `src/matrix/account-id.ts:24`, `src/federation/binding.ts:96`, `src/auth/peer-wallet-signature.ts:6`, keyring routes, recovery tables | `card_hash = keccak256(primary pubkey)` is the account key in the database and in URLs (459 uses of `cardHash`/`card_hash`); signatures are checked against it | If card id changes meaning, the account key, federation bindings and Matrix ids change. Existing data can be discarded (decision 2), so this is only code | M-L |
| `src/config.ts:100-105,262` | `IPFS_GATEWAY_URL`, Arbitrum RPC | Remove, add press URLs | S |

**Tests that change:** `test/matrix-discover-rooms.test.ts` (37 hits), `test/subcard-uuid-signature.test.ts` (19), `subcard-uuid-registration`, `subcard-deregistration`, `holder-details`, `mailbox-keyring-spec-change`, `keyring-supersede`, `review4-spec-change`, `integration/matrix-room-lifecycle`, `workerd-crypto-portability`. About 12 of 72.

**Overall: M.**

## 7. login-router, relay, sdk-providers-web, sdk-providers-rn

- **login-router** (`src/core.ts`, `src/pages.ts`): matches on "verifier" and "card" words only; no IPFS, CID, ancestry, key derivation or chain call found. Calls the app-sdk's login response verification indirectly. **Size: none or S** (rebuild against the new app-sdk).
- **relay** (`src/utils/ohttp_guard.ts`): only an OHTTP guard match. No coupling to card format. **None.** (Relay forwards OHTTP to the press, so new press endpoints may need allow-listing; check `ohttp_guard.ts`.)
- **sdk-providers-web / sdk-providers-rn**: only tests use `ancestryPubkeys` (`test/scenarios/offerConstruction.test.ts:49,139` in both), plus `sdk-providers-rn/jest.config.js` (2 hits, module mapping). Providers are key storage and transport, not card format. **Size: S** (tests only).

## 8. dev-tests and integration_tests

Both pin policies to Filebase, mint cards through press, and read the contract directly.

**dev-tests** (`/tmp/mcp/dev-tests`):
- `support/mintCard.ts:25-106` (issuer = synthetic root with `ancestryPubkeys: [issuerPubkey]`), `support/liveCard.ts:38,125` (`IPFS_GATEWAY_URL`, address = keccak), `support/pinPolicy.ts:6-108` (Filebase pin, `policyAddress = keccak256(recipient_pubkey)`), `support/registryContract.ts:12-44` (own ABI and `getCardEntry` adapter), `support/devVerifier.ts:10-22` (`FilebaseIpfsProvider`), `support/governance.ts`.
- Suites: `core/card_offering_and_acceptance` (46), `conformance/ipfs_card` (33; tests ADR-006 directly), `conformance/card_verifier` (29), `extended/log_auditing` (28), `core/card_validation` (25), `extended/wallet_backup_and_recovery`, `oblivious_transport`, `core/open_offer_creation`, `subcard_creation_policy`, `card_updates`, `matrix-relay/*`, `extended/card_migration`, `dns_governance_verifier`.

**integration_tests** (`/tmp/mcp/integration_tests`): same suites plus `core/registry_write_gate.spec.ts` (78 hits; sequence numbers, write gate), `core/governance_payload_binding.spec.ts` (30), `notary/rpc_chain.spec.ts` (24), `extended/policy_creation.spec.ts` (33), `suites/support/registryContract.ts`, `fixtures/src/{mintCard,childCard,policy,ipfs,governanceBootstrap}.ts`, `harnesses/{web,rn}/src/{prepare,scenario,registryContract}.ts` (about 12-19 hits each, duplicated for web and RN).

| Change | Size |
|---|---|
| Replace `ipfs.ts`, `pinPolicy.ts`, `registryContract.ts`, `mintCard.ts` fixtures with press-backed helpers (they are the only place tests touch IPFS and the contract directly) | M |
| Delete: `registry_write_gate.spec.ts` (sequence and gas), `governance_payload_binding.spec.ts` and `rpc_chain.spec.ts` unless those stay on chain, parts of `log_auditing.spec.ts` | S |
| Rewrite: `conformance/ipfs_card.spec.ts` (becomes the new card-format conformance suite), `card_verifier.spec.ts`, `card_validation`, `card_offering_and_acceptance`, `card_updates`, `open_offer_*`, `subcard_creation_policy`, `wallet_backup_and_recovery` | L |
| Stack: `integration_tests/docker-compose.yml`, `env/`, `run.sh` currently bring up a chain and IPFS; replace with a local press (Node adapter) | M |

**Overall: L** each; the two trees duplicate fixtures, so fix one and copy.

## 9. contracts (`/tmp/mcp/contracts`)

Stylus: `storage-contract/src/lib.rs`, `logic-contract/src/*.rs`, `protocol-types/`, `verifier-module/`, Solidity tests `tests/src/*.t.sol`, shell scripts.

| Item | Lines | Fate |
|---|---|---|
| `CardEntries{log_head_cid, policy_address, last_press, forward_to, exists}` | `storage-contract/src/lib.rs:101-102`; invariant 2 at `:17` | Remove |
| `register_card`, `update_card_head` (with `prev_log_cid` check E-08), `claim_open_offer`, `register_address_forward` (E-27) | `logic-contract/src/card_ops.rs:53, 131, 219, 350` | Remove |
| Sub-card ops (`subcard_ops.rs`, `StorageSubCardEntry` with `sub_card_doc_cid` `lib.rs:134-141`), `open_offer_use_counts` (`:251, 505`) | | Move to press objects (spec §5 table) |
| Press write gate, `next_sequence` | `logic-contract/src/write_gate.rs:16-17,96-180`; `lib.rs:111-123,458,478`; `protocol-types/src/lib.rs` (49 hits), `tests/press_write_binding.rs` | Remove |
| Governance, DNS, upgrades, key schemes | `governance_ops.rs`, `dns_ops.rs`, `upgrade_ops.rs`, `key_scheme_ops.rs` | Out of scope for this change: `press_registry.md:47` says DNS must be added back before the registry contract can be replaced; governance moves to signed records (spec §8). **Decision needed:** keep the contract deployed for DNS and governance in alpha |
| Scripts | `scripts/encrypt_card.rs` (ADR-006 HKDF at `:4,42,105`), `gen_mldsa_keypair.rs:6`, `ipfs_helpers.sh` (24), `test_03_create_card.sh` (23), `test_04_sign_message.sh`, `publish_cards.sh`, `register_dev_policy.sh`, `authorize_dev_press.sh` | Delete or rewrite |

**Tests:** `CardOps.t.sol`, `Integration.t.sol`, `StorageInvariants.t.sol`, `SubCardOps.t.sol`, `MockLogic.sol` (67 hits), `MockStorage.sol` (26), `SepoliaIntegration.t.sol`, `ProtocolVersion.t.sol`, `Verifier.t.sol` change if card code is removed; `DnsOps.t.sol` (106), `GovernanceOps.t.sol`, `UpgradeOps.t.sol` unaffected if those modules stay.

**Overall: M** to delete card code and keep the rest; **L** if the contract is retired.

## 10. governance (`/tmp/mcp/governance/scripts`)

`registry.ts` (21 hits: viem contract client), `admin-deactivation.ts` (10; `ipfs.fetchFromIPFS(bytesToCidString(requesterEntry.logHeadCid))` at `:86`, `forward_to` chain walk at `:157-184` with an IPFS `successor` fallback at `:181-184`), `policy-address-verifier.ts` (9), `config.ts:17,74-75,132,141` (IPFS reader), `ipfs.ts` (4), `txt-verification.ts:130`, `notary-eas.ts`. Assumes admin cards are readable by anyone with the pubkey; the DNS flow reads the domain admin's card. **Change:** admin-deactivation's predecessor check uses address forwards, which are dropped; replace with the new key-rotation record (DID log). Everything that reads the card document needs the content key. **Size: M.** No tests directory found for these scripts.

## 11. scripts

`scripts/deploy-all.sh:3` only (3 grep hits; references to deploy of contracts/press). **S**: add the DO deploy, drop the contract deploy.

## 12. Blocks, time, sequence numbers

- `deadline_block` / `deadlineBlock`: **no occurrences** in source.
- Sequence numbers: `press/src/chain/registry.ts:128, 348-460`, `contracts/.../write_gate.rs`, `storage-contract/src/lib.rs:111-123`, `integration_tests/suites/core/registry_write_gate.spec.ts`, `press/test/unit/errors.test.ts` (E-07), `registry-payload-binding.test.ts`. All go.
- Block timestamps used as authoritative time: verifier `types.ts:109-115`, `stages/stage4.ts:108-137`, `verifier-rpc-provider/src/{index,chunkedEventLog,notaryAnchors}.ts` (`blockTimestamp` `:78`), notary `host/src/chain/{rpc,snapshots}.ts`, `runtime/crates/notary-broker/src/{close,peer,inputs}.rs`, notary attestation `notarization.ts`, `wallet-sdk/src/notary/types.ts`, `press/src/chain/gas.ts:192`. With no chain, time comes from press certificates; the spec needs a defined clock and tolerance (edge-case hunt 0.4).
- Forwards: `forward_to` in `press/src/context.ts:68`, `chain/registry.ts:119,471-478`, verifier `CardEntry.forward_to` (`types.ts:86`), `governance/scripts/admin-deactivation.ts:157-184`, dev-tests `registryContract.ts:38-44`, contracts `register_address_forward`.

## 13. The narrowest boundary for a "press client" and a "verifier"

**Where the seam already is.** `VerifierConfig{rpc: RpcProvider, ipfs: IpfsProvider}` (`verifier/src/types.ts:186-199`) is injected into every verifier stage and into `readCardFields`/`ChainContext`. wallet-sdk, app-sdk, press (via `createRpcProvider`/`createIpfsProviderAdapter`, `context.ts:55-177`) and the notary (via `CardSource`) all go through it for reads. For writes the seam is HTTP to the press through the OHTTP transport (`postCardUpdate`, `submitOpenOfferClaim`, `submitSubCardRegistration`, `/issue/finalize`).

**Proposed boundary (three small interfaces, in the verifier package so nothing else imports a chain or IPFS client):**

1. `RegistryReader` (replaces `RpcProvider`): `getEntry(hashedId) -> {version, blobHash, didLogHead, prev, certificate} | null`, `getGovernanceRecord()`, `getPressList()`. Wire-level: ask `k` presses, apply the read rule (`press_registry.md §7`). The `n=1` alpha implementation is one HTTP call.
2. `BlobReader` (replaces `IpfsProvider`): `get(blobHash) -> bytes`, `getDidLog(id) -> bytes`. Same press pool.
3. `ContentKeySource`: `keyFor(cardId) -> key | null`. This is what the old code did inline with `hkdfSha3256(pubkey,...)` at about 15 sites. It lets the verifier take keys from the presented bundle (sealed key opened by the caller's encryption key plus the ancestor keys) and return structured `CARD_UNREADABLE` rather than throwing.

A `PressClient` for writes (`submitCreate`, `submitUpdate`, `submitSubCard`, `claimOpenOffer`, `getObject`) sits next to the existing OHTTP transport and returns structured results: `{ok: true, cardId, version, blobHash, certificate}` or `{ok: false, code}`. The wallet-sdk and app-sdk wrappers (`postCardUpdate.ts`, `openOfferClaim.ts`, `targetedOfferAcceptance.ts`, `pressSubmission.ts`) become thin shells over it.

**Call sites that would still bypass it (list in the design, fix in Phase 6):**

| Bypass | Where |
|---|---|
| Hard-coded key derivation, card id and ancestry walk inside the stages | `verifier/src/stages/stage2.ts`, `stage3.ts`, `login/chain.ts`, `notary/{policy,cardVerifierAdapter}.ts`; verifier-py twin; notary Rust twin (`notary-cards/src/{support,stages,policy}.rs`); `notary/host/src/chain/policies.ts:24` |
| Gateway fetches of policy documents | `wallet-sdk/src/matrix/discovery.ts:101-111`, `wallet-service/src/matrix/room-discovery.ts:172-182` |
| wallet-service reading sub-cards from chain plus IPFS | `wallet-service/src/{ipfs/fetch-subcard-document,chain/subcard-registry,auth/subcard-uuid-signature}.ts` |
| Card id derived locally | wallet-sdk (24 files), app-sdk (7), wallet-service (8): `keccak256(pubkey)` |
| Offer wire format with `ancestry_pubkeys` | `app-sdk/src/offers/targetedOffer.ts:50-105`, `wallet-sdk/src/offers/offerVerification.ts:169-181`, `press/src/functions/issuance.ts:164-216,340-357` |
| Notary's own chain snapshots and IPFS | `notary/host/src/chain/{rpc,snapshots}.ts`, `notary/host/src/ipfs/*` |
| Governance scripts, dev-tests and integration_tests fixtures | each has its own IPFS reader and contract ABI |
| Wallet keyring contents | `wallet-sdk/src/wallet/{keyring,recovery,setupWallet}.ts` must store content keys; not a read path at all |

**SDKs hold no front-end UX decisions.** Today the SDKs return structured results (for example `PressSubmission`, `OfferVerificationResult` rejections with a code, `CardVerifier` `code` on errors: `errors.ts:2-7`, 12 uses of `DECRYPTION_FAILED`). Keep that. New states from the spec must also come back as codes and fields, not text or prompts: `CARD_UNREADABLE` (latest version will not open; spec §7.1), `KEY_STALE` (ancestor key changed; wallet must add current key, §10.2), `CERT_STALE`, `QUORUM_NOT_REACHED`, `DID_LOG_MISMATCH`, `REVOKED`, and, for deletion orders, a code plus the data (who ordered, which version), never a warning dialog. `readCard` already says it is "not a verification (G11)"; it must return a status, not null, for the unreadable case so the wallet decides what to show.

## 14. Order of work implied by this survey

1. Spec decisions that unblock everything: card id derivation (hash of DID identifier; hash function), what stays on chain (DNS, governance, EAS notary anchors), sub-card and open-offer objects, notary scope for alpha.
2. Verifier interfaces (`RegistryReader`, `BlobReader`, `ContentKeySource`) with an in-memory implementation and new fixtures. This unblocks the TS tests everywhere.
3. Single press (DO plus Node adapter) implementing the write API and the readers.
4. Wallet-sdk keyring and recovery (content keys, DID) and the offer wire format.
5. app-sdk, wallet-service, governance scripts, dev-tests, integration_tests.
6. Verifier-py, notary Rust twin and contracts last (or frozen).

## 15. Open points for CP-A

- **O1.** Does the card id keep being a 32-byte hash that the wallet service can key a database on, and does it equal the registry's hashed DID identifier? (Registry entries are listed by hash of the identifier; `card` in `private_card_format.md §4.1`.) If not equal, wallet-sdk needs both.
- **O2.** Sub-cards and device keys use `keccak256(pubkey)` as `subcard_hash` in the wallet service, login pointer, Matrix account id and message fan-out. Do sub-cards get DIDs? (Already an open item in the specs; blocks the sub-card paths in all four of wallet-sdk, app-sdk, wallet-service, press.)
- **O3.** What stays on chain? DNS domains, governance keysets, EAS notary anchors and annotations (verifier stage 6) have no replacement in the new spec. Same for the notary's own IPFS records.
- **O4.** Notary for alpha: freeze, park, or port? It needs whole-policy snapshots, which a hash-only registry cannot supply.
- **O5.** The Python verifier and its shared vectors: keep for alpha?
- **O6.** The press today is Nitro on Workers with KV; a Durable Object needs a new adapter. Core logic should sit in a runtime-neutral package so the same code runs under Node (integration tests) and a DO.
