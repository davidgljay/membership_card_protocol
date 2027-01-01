# Phase 4.1 changelog: older specs revised to the private card format

**Date:** 2026-12-31. **Branch:** `press-registry-spec` working tree (not committed). **Frozen and not edited:** `specs/private_card_format.md` 0.8, `specs/press_registry.md` 0.8, `specs/process_specs/card_validation.md` 0.4.

## Method

Each edited spec got a version bump (minor), "(amended 2026-12-31)" on its date line, and a `Revised 2026-12-31 (Phase 4.1 ...)` line under the status block, which is its changelog line. Wherever a doc was superseded in part the text was replaced by a short pointer to the new spec section (ADR-006, `ipfs_card.md` §2-§3, `key_rotation.md` §2.3, `subcards.md` request flow and deregistration, `subcard_creation_policy.md` Mechanism 3, `press.md` §5.2 and §5.4, the three open-offer specs' Steps, `message_routing.md` address section, `messaging_protocol.md` address model, `card_protocol_spec.md` address and content-key text, `registry_contract.md` as a whole). Elsewhere a `Changed 2026-12-31` note was inserted under the affected heading and statements of the old model (public key derives the address or decrypts; `keccak256(pubkey)` ids; `card-content-v1`; `ancestry_pubkeys`) are preceded by a `Legacy (superseded 2026-12-31)` label (one label per cluster, not per line). The old text was not deleted except where stated above.

Rules applied from the frozen decisions: public key only verifies; content key plus fetch token; two-part blob; `did:webvh` DIDs; hash-only registry entries; no chain in alpha (single press as a Durable Object; beta press network); sub-cards (hash-only entry, three signatures, `subcard_epoch`, no `active_subcards`); open offers (encrypted package, link key, private counters, no claim code); revocation and freeze rules (7 days, one renewal; earliest date; only the card above may backdate; revoked never reactivates; revoked card updatable by permitted parties; several issuers and revokers; issuer-signed links only; 72-hour wait dropped); no role cards; cards non-transferable and without personal details; wallet account id `wallet_id` separate from any card.

## Docs edited

| Doc | Version | Change |
|---|---|---|
| `specs/ARCHITECTURE.md` | 1.3 to 1.4 | ADR-006 is replaced by a pointer to `private_card_format.md`: the public key only verifies signatures; the card id comes from the DID; the content key is separate and sealed. Chain (Arbitrum One), IPFS and on-chain press authorization are marked superseded: alpha is one press as a Durable Object, be |
| `specs/Send Tokens.md` | no version header | Pointer note added at top |
| `specs/card_protocol_spec.md` | 0.4 to 0.5 | Address model and content encryption replaced by a pointer (public key only verifies; card id from the DID; two-part blob; hash-only registry; no chain in alpha). Revocation verification rule updated. Sections 2, 4, 5, 6, 7, 9 carry pointers to `private_card_format.md` and the sub-card and open-offe |
| `specs/dns_resolution.md` | 0.1 to 0.2 | Not in alpha: login domains use a committee-signed login-site list in the governance record; the DNS registry port and `keccak256(pubkey)` card address in TXT records are legacy. |
| `specs/holder_details.md` | 0.1 to 0.2 | Holder details stay off every card, the press and the registry; the places they must not be written are now the two-part blob, the registry entry and the DID log. Cards hold no personal details. |
| `specs/key_rotation.md` | 0.2 to 0.3 | Primary key rotation is now a DID key change (pre-rotation), recovery keeps the same DID when an offline recovery key was committed, and only an issuer-signed successor link moves an identity (the 72-hour wait is dropped). §2.3 (address transitions, `past_keys`, `forward_to`) is replaced by a pointe |
| `specs/messaging_protocol.md` | 0.1 to 0.2 | Address model rewritten (card id from the DID identifier; public key only verifies). Offer message and sub-card sibling messages (§5, §9-§11) point to the notice mailbox, delivery manifest and encrypted offer package. |
| `specs/object_specs/app_sdk.md` | 0.1 to 0.2 | Notes added for the private card format: verifier integration via the new reader interfaces, sub-card request per the design, offer construction as a signed core plus details, message fan-out from the delivery manifest. |
| `specs/object_specs/card_verifier.md` | 0.1 to 0.2 | Provider interfaces replaced by `RegistryReader`, `BlobReader`, `ContentKeySource` and `PressClient`; Stage 2 (sub-card), Stage 3 (chain walk) and Stage 4 (revocation) point to `private_card_format.md` and the sub-card design; EAS stage not in alpha; result names follow `private_card_format.md §7.1` |
| `specs/object_specs/client_sdk.md` | 0.1 to 0.2 | Notes added for the private card format (same points as `wallet_sdk.md` and `app_sdk.md`). The unified `client_sdk.md` is the older combined description. |
| `specs/object_specs/ipfs_card.md` | 0.1 to 0.2 | Content encryption (§3) and address derivation (§2) are replaced by pointers to `private_card_format.md`: the public key only verifies, the content key is separate and sealed in the blob header, the card is a two-part blob hosted by presses. IPFS pinning and the on-chain anchor (§4-§6) are marked le |
| `specs/object_specs/matrix_encryption.md` | 0.1 to 0.2 | Signer card hash is no longer `keccak256(signatures[].public_key)`: the sender's card is resolved from the sub-card document and the primary card (design A4). |
| `specs/object_specs/matrix_room.md` | 0.1 to 0.2 | Card ids follow the DID model (no `keccak256(pubkey)`); membership re-check per the changed join attestation. |
| `specs/object_specs/matrix_synapse_module.md` | 0.2 to 0.3 | Same change as the join-attestation spec (design A6): no key-derived `card_hash`, no head-update event watching; status lookups and re-check within `max_age`. |
| `specs/object_specs/notary_host.md` | 0.1 to 0.2 | Notaries marked not in alpha; chain and IPFS parts legacy. |
| `specs/object_specs/notary_runtime.md` | 0.1 to 0.2 | Notaries marked not in alpha; chain and IPFS parts legacy. |
| `specs/object_specs/press.md` | 0.3 to 0.4 | §5.2 (open offers) and §5.4 (sub-cards) rewritten as pointers (no gas, no CID, no chain). Storage is a Durable Object in alpha, IPFS pinning and CID reconciliation removed, issuance/update/key-rotation sections point to `private_card_format.md` and `press_registry.md`; the press never keeps a conten |
| `specs/object_specs/registry_contract.md` | 0.7 to 0.8 | Marked superseded in full: there is no chain in alpha (one press as a Durable Object) or beta (a press network); the registry is a hash-only log (`press_registry.md`). Not carried forward. |
| `specs/object_specs/wallet.md` | 0.1 to 0.2 | Wallet account id is a random `wallet_id`, separate from any card; sub-card, keyring and open-offer sections point to the new design; card hash is the hash of the DID identifier. |
| `specs/object_specs/wallet_sdk.md` | 0.1 to 0.2 | Notes added for the private card format: card ids from DIDs, keyring holds content keys, sub-card registration and deregistration per the design, `active_subcards` directory maintenance removed, offer verification and claim per the open-offer design, `wallet_id` account. |
| `specs/off_chain_registry_migration.md` | 0.1 to 0.2 | Marked superseded by `press_registry.md` and `private_card_format.md`: random per-entry body keys and hash-only entries are now the base design, not a migration; no `keccak256(recipient_pubkey)` content key. |
| `specs/process_specs/card_login.md` | 0.1 to 0.2 | Login uses a presentation bound to the site origin or card and a nonce, with `max_age` 5 minutes for device sub-cards (design A7); requester binding uses the card id from the DID; login sites come from the committee-signed list in the governance record for alpha. |
| `specs/process_specs/card_migration.md` | 0.1 to 0.2 | Migration binds a card id (hash of the DID identifier) and a wallet service id; the primary card key is checked against the DID log, not `keccak256`. |
| `specs/process_specs/card_offering_and_acceptance.md` | 0.2 to 0.3 | Offer assembly and registration phases updated: `AncestorRef` bundle instead of `ancestry_pubkeys`; hash-only certified entry; `card_issued` notice with sealed envelope instead of `PressIssuanceRecord`. |
| `specs/process_specs/card_signing.md` | 0.2 to 0.3 | Signatures carry the sub-card document or hash inside the encrypted part; `senders` lists the primary card ids (design A4, A5). |
| `specs/process_specs/card_updates.md` | 0.1 to 0.2 | Revocation semantics updated to `private_card_format.md §7`: no un-revocation, earliest date applies only to cards certified on or after it, backdating limited to the card above, revoked cards stay updatable by permitted parties, freeze. |
| `specs/process_specs/derived_card_revocation_propagation.md` | 0.1 to 0.2 | Notaries are not in alpha; chain and IPFS reads and `keccak256(D_pub)` address watching are legacy. Derived cards will need the DID model when revived. |
| `specs/process_specs/dns_governance_verifier.md` | 0.2 to 0.3 | Not in alpha: login-site list in the governance record replaces DNS-verified domain binding; card address derivation by `keccak256` is legacy. |
| `specs/process_specs/log_auditing.md` | 0.2 to 0.3 | `PressIssuanceRecord` replaced by header envelopes and a `card_issued` notice; auditors are listed in the governance record and an independent holder keeps the press log (`press_registry.md §8.1`). |
| `specs/process_specs/matrix_join_attestation_and_revocation.md` | 0.2 to 0.3 | Module no longer derives `card_hash` from a key or watches public head-update events (design A6): attestations need V1-V10, a sealed primary key and re-check within `max_age`. |
| `specs/process_specs/matrix_room_membership.md` | 0.2 to 0.3 | Membership checks follow the changed join attestation: re-check within `max_age`, no key-derived card hash, no head-update events. |
| `specs/process_specs/message_routing.md` | 0.5 to 0.6 | Address is the card id from the DID identifier (not `keccak256(pubkey)`); fan-out uses a signed delivery manifest, not `active_subcards`; wallet account id separate from card id. |
| `specs/process_specs/notary_lifecycle.md` | 0.1 to 0.2 | Notaries marked not in alpha; `keccak256` card binding checks and chain/IPFS reads legacy. |
| `specs/process_specs/notary_replication_and_recovery.md` | 0.1 to 0.2 | Notaries marked not in alpha. |
| `specs/process_specs/notification_relay.md` | 0.10 to 0.11 | `subcard_hash` becomes `route_id` and the registration proof no longer uses `keccak256(subcard_pubkey)` or an on-chain registration (design A2). |
| `specs/process_specs/open_offer_acceptance_existing_wallet.md` | 0.2 to 0.3 | Steps replaced by the claim flow of the open-offer design (link, fetch token, checks A1-A8, atomic claim writing only the new card entry). Old key-derivation text labelled legacy. |
| `specs/process_specs/open_offer_acceptance_new_wallet.md` | 0.2 to 0.3 | Steps replaced by the claim flow of the open-offer design; `wallet_id` is separate from any card; first device sub-card created on first use. |
| `specs/process_specs/open_offer_creation.md` | 0.1 to 0.2 | Steps replaced by a summary pointing to the open-offer design: signed core plus details inside an encrypted package opened by a link key, one public hash-only entry, private counters, no on-chain counter, no `PressAuthorizations`, no IPFS pin, no claim code. |
| `specs/process_specs/policy_creation.md` | 0.2 to 0.3 | Policy fields and press registration updated: lists of issuers, revokers and updaters (several), `open_offer_limits`, no `approved_presses`, registration is a hash-only certified entry; cards non-transferable with no personal details. |
| `specs/process_specs/room_discovery.md` | 0.1 to 0.2 | Room discovery no longer walks `ancestry_pubkeys` or reads an IPFS gateway and chain RPC directly; it uses the verifier's reader interfaces and fetch proofs. |
| `specs/process_specs/subcard_creation_policy.md` | 0.2 to 0.3 | Mechanism 3 rewritten around registry entries: three deregistration roles with limits, no contract call or gas, epoch bump after recovery. Legacy chain text labelled. |
| `specs/process_specs/wallet_backup_and_recovery.md` | 0.5 to 0.6 | Account approvals and recovery now apply to the account key and `wallet_id`, separate from card keys (design §1.8); keyring backup holds each card's content key and DID; offline recovery key for policy, root and issuing cards (`private_card_format.md §3.5`). |
| `specs/protocol-objects.md` | 0.2 to 0.3 | Objects revised to the private card format. §1 (CardDocument), §1.1 (`active_subcards` out, `subcard_epoch` in), §2 (policy lists issuers, revokers, updaters; new open-offer and sub-card limits), §3, §6, §7, §10, §11, §14, §15, §16 and §17 each carry a pointer to `private_card_format.md` or the sub- |
| `specs/protocol-versioning.md` | no version header | Pointer note added at top |
| `specs/subcards.md` | 0.2 to 0.3 | Request flow (Steps 1-5c) and deregistration authorization replaced by pointers to the sub-card design: hash-only registry entry (`active`, then `deregistered`, permanent), three signatures, `subcard_epoch`, no `active_subcards`, no chain keys, no gas, app list in the governance record. Pre-format k |
| `specs/update_codes.md` | 0.1 to 0.2 | Codes 102/103 (72-hour recovery window) and 510-512 (`active_subcards`) superseded; 520 replaced by the login-site list for alpha; historical-signature semantics point to `private_card_format.md §7.1`. |

`specs/Send Tokens.md` and `specs/protocol-versioning.md` have no version header; a note was added at the top (and one legacy tag in versioning).

Not edited because no conflict was found: `login_router.md`, `relay.md`, `relay_data_model.md`, `oblivious_transport.md`, `mutual_aid_mvp.md` (only an open IPFS question), `product_prd.md` (stub), `login-conformance.json`, `serialization-conformance.json`, `versioning-test-vectors.json` (conformance vectors; see needs owner 9).

## Needs owner

1. **`card_validation.md` Stages 1 to 3 (frozen 0.4).** Only Stage 4 was updated in 0.4. Stages 1-3 (lines about 55-80 and error rows about 229-237) still derive the address as `keccak256(public_key)`, decrypt with `HKDF-SHA3-256(public_key, "card-content-v1")`, and walk `ancestry_pubkeys` and `active_subcards`. This breaks the acceptance grep and cannot be fixed under the freeze. It needs a 0.5 that replaces Stages 1-3 with the design's V1-V10 and V3b and `private_card_format.md §2.3`. `card_verifier.md` §7 now points to it, so the two must be changed together.
2. **Wallet-service wire names.** Routes and fields named `card_hash` (for example `/accounts/{card_hash}`, `keyring_id` indexed by `card_hash`) conflict with `wallet_id` (account is not a card). I added notes but did not rename anything. Decide: rename routes to `wallet_id` for account-scoped calls now, or in Phase 6.2.
3. **Codes 100/101 vs 102/103.** I marked 102 and 103 (issuer recovery, 72-hour window, cancellation) superseded and kept 100/101 as holder-claimed links that move nothing. Confirm that numbering, or whether the codes should be renumbered for issuer-signed links.
4. **Notaries.** I marked notary specs, `derived_card_revocation_propagation.md` and the notary objects in `protocol-objects.md` §20-§34 as not in alpha and needing a rewrite on the DID model. Confirm they are frozen (Phase 0 decision 1) and not to be rewritten now.
5. **DNS and login domains.** I marked `dns_resolution.md` and `dns_governance_verifier.md` deferred in favour of the committee-signed `login_sites` list. Confirm whether either stays for beta or is dropped.
6. **SDK specs (`wallet_sdk.md`, `app_sdk.md`, `client_sdk.md`, `wallet.md`).** They describe code as built. I added format-change notes only; the full rewrite is Phase 6.2 or earlier if you want specs ahead of code.
7. **`press.md` §5.1, §5.3, §5.5 and the `P-xx` error table.** Notes only; the step lists and error codes are not mapped to `press_registry.md` codes. Needs a mapping pass.
8. **`holder_details.md`.** It keeps a holder profile off-card in the wallet. Frozen text says cards never hold personal details. I read these as consistent and only retargeted the "must not be written" list; confirm the off-card profile is still wanted.
9. **Conformance JSON files** (`login-conformance.json`, `serialization-conformance.json`, `versioning-test-vectors.json`) may contain old address or key vectors. Not checked or edited; Phase 4.2 / Phase 5.1 should regenerate them.
10. **Frozen text mismatch.** `private_card_format.md §9` still says ADR-006 and the older docs are "still to change". Fix at the next version of that spec.
11. **`wallet_backup_and_recovery.md`.** I did not change its wallet-recovery 72-hour window (a different mechanism from the issuer link wait). Confirm it stays.

## Acceptance grep

Command: `grep -rnE "keccak256\([^)]*pub|card-content-v1" specs --include=*.md`, plus searches for "public key ... decrypt" and "derive ... from public key". Every hit outside the two frozen new specs sits inside a block preceded (within 30 lines) by a `Legacy (superseded 2026-12-31)`, `Replaced`, `Superseded`, `Changed 2026-12-31` or `Not in alpha` label, or inside a doc whose top banner marks it legacy (`registry_contract.md`, `off_chain_registry_migration.md`, notary and derived-card docs, DNS docs). Exceptions: `card_validation.md` Stages 1-3 (frozen; needs owner 1), and a few self-quoting lines in the new notes themselves.

Remaining hit counts per file (`keccak256(...pub...)` or `card-content-v1`):

```
  specs/card_protocol_spec.md:15
  specs/key_rotation.md:3
  specs/dns_resolution.md:4
  specs/ARCHITECTURE.md:2
  specs/process_specs/card_login.md:6
  specs/process_specs/derived_card_revocation_propagation.md:5
  specs/process_specs/log_auditing.md:8
  specs/process_specs/notification_relay.md:11
  specs/protocol-objects.md:27
  specs/process_specs/dns_governance_verifier.md:10
  specs/object_specs/press.md:6
  specs/process_specs/wallet_backup_and_recovery.md:2
  specs/process_specs/card_migration.md:7
  specs/object_specs/matrix_encryption.md:8
  specs/process_specs/matrix_join_attestation_and_revocation.md:3
  specs/process_specs/notary_lifecycle.md:9
  specs/object_specs/registry_contract.md:7
  specs/object_specs/matrix_room.md:1
  specs/process_specs/subcard_creation_policy.md:2
  specs/messaging_protocol.md:8
  specs/object_specs/wallet.md:10
  specs/process_specs/card_validation.md:13
  specs/process_specs/card_offering_and_acceptance.md:2
  specs/process_specs/message_routing.md:10
  specs/object_specs/wallet_sdk.md:8
  specs/object_specs/client_sdk.md:6
  specs/object_specs/card_verifier.md:21
  specs/object_specs/ipfs_card.md:2
  specs/off_chain_registry_migration.md:4
  specs/object_specs/app_sdk.md:2
```

Other remaining old-model terms, not changed because they are labelled or out of scope: "registry address" and "mutable pointer" wording (about 84 lines in SDK, wallet and process docs), `ancestry_pubkeys` in `protocol-objects.md` §1 and `card_protocol_spec.md` field tables (labelled legacy), IPFS and Arbitrum wording in notary, DNS and SDK docs.

## Step 6.2: adapters at call sites

- wallet-sdk, app-sdk and wallet-service call `RegistryReader`, `BlobReader`, `ContentKeySource` and `PressClient` (structural copies of the card-verifier interfaces) instead of the gateway, chain and `keccak256(pubkey)` paths.
- Wallet routes named `{card_hash}` are renamed `{wallet_id}` (`/accounts/{wallet_id}`, `/details/{wallet_id}`, `/cards/{wallet_id}`). Owner delegate decision: rename now. DB columns, `card_hash` body fields and URL prefixes are unchanged.
- Sub-card registration and deregistration payloads gain `subcard_document`; the service checks its route id and doc hash against the registry sub-card head.
- Two ports were added that the plan did not name: `CardKeyResolver` (signing key from the DID log) and `CardOpener` (open card fields). card-verifier must supply them at 6.3.
- No press HTTP transport exists, so production wiring answers `PRESS_NOT_CONFIGURED` (503 on routes) until wired.
- wallet-service config no longer reads `ARBITRUM_RPC_URL`, `REGISTRY_CONTRACT_ADDRESS` or `IPFS_GATEWAY_URL`; `docker-compose.yml` and `scripts/deploy.sh` still set them.
- Deferred call sites (wallet-sdk wallet/* since done, see "wallet-sdk: wallet slot and card ids" below): wallet-sdk login/*, subcards/*, notary/*, matrix attestation and signed room events; app-sdk login, messaging, pressSubmission, scip; wallet-service `card-chain-verifier.ts`, `peer-wallet-signature`, `matrix/account-id`.

## Step 6.3: integration

- The press has an HTTP layer: `press-service/src/routes.ts` (one route table), `src/http.ts` (`handleHttp`), `adapters/node-http.ts` (`servePress`) and the Worker front door in `adapters/do.ts`. New press reads: sub-card or offer head with a signed attestation (`GET /v1/obj/{id}/head`), entries list for cards, sub-cards and offers (`GET /v1/obj/{id}/entries?from=n`), app list, and `POST /v1/reports/non-compliance`.
- `PressClient` over HTTP (`HttpPress`) is in card-verifier, app-sdk and wallet-service. wallet-service reads `PRESS_URL`; with it set the readers exist and `PRESS_NOT_CONFIGURED` is answered only for the routes that need `CardOpener` or `CardKeyResolver` until the deployment sets them with `setPressPorts`.
- card-verifier supplies `CardKeyResolver` and `CardOpener` (the two ports 6.2 added), `verifyOfferPackage` (row 43), `governanceView` / `configFromGovernance` (rows 142, 188, 230; per-record `q` and press list) and `usableLoginSites`. A verifier bug found by the offer flow over HTTP: the issuer key of an offer-form card was dated from the wrong registry object; fixed.
- `integration_tests/private-card`: the end-to-end suite and the beta path proof (6.4). See its README for rows done and not done.

## wallet-sdk: wallet slot and card ids (branch `claude/wallet-sdk-card-format`)

Built test first against mocks written from `wallet.md` 0.3 (the service still uses `card_hash`; `wallet-service/` and `wallet.md` untouched).

- **Account.** `setupWallet` makes a random 32-byte `wallet_id` (64 lowercase hex, `newWalletId`) and a separate ML-DSA-44 account key (wire field `primary_pubkey`, unchanged). The keyring holds the account key as the entry named by the `wallet_id` (`accountKeyOf`); cards are the other entries. No primary card, no device sub-card at setup, recovery or device add. All account calls are `/accounts/{wallet_id}/...` and use `wallet_id` in bodies and signed-action payloads (`keyringSync`, `devices`, `transfer`, `recovery`, `details`, paper proof). `keyringEntryIsConsistent` now checks form only: neither a card id (hash of a DID identifier) nor a `wallet_id` (random) can be checked against a key.
- **Device sub-card.** `ensureDeviceSubCard` (one device key per card in the `SecureKeyProvider`, registered once through `createPressSubCardRegistrar`, retried with the same key after a refusal) takes no `wallet_id`, transport or session. `deregisterDeviceSubCards` (used when a device retires itself) sends one `DELETE /cards/{card}/subcards/{route}` per card with no Authorization header. Sub-card revocation on device removal and deregistration after recovery are signed by the named card's key from the keyring, never the account key.
- **Card ids.** `resolveActiveSubCardTargets` names sub-cards by `routeIdFromPubkey`. Card ids are `cardIdFromScid` (app-sdk `press/ids.ts`).
- **Still `keccak256(pubkey)` (need design input, not swapped):** `login/request.ts`, `login/response.ts`, `login/setup.ts` and app-sdk `login/request.ts` (requester binding and server-card pointer: the request carries no DID identifier to hash); `subcards/handleSubCardRequest.ts` and `wallet/subCardDeregistration.ts` (legacy press routes and `sub_card_address`; the private format registers and deregisters through press-core requests); `offers/countersign.ts` and its open-offer flows (legacy card creation, superseded by `offers/cardCreation.ts`); `matrix/attestation.ts`, `matrix/signed-room-events.ts` and app-sdk `matrix/account-id.ts` (Matrix off in alpha); `notary/*` (not in alpha). `wallet/deviceSubCard.ts` `registerDeviceSubCard` is legacy and deprecated.
- **Needs press-core:** `buildSubcardRegistration` takes the sub-card's raw secret key; a hardware-held device key needs a callback form (the SDK passes `signAsSub` to a host-supplied builder meanwhile). The keyring has no entry shape for a DID card's several keys yet (an entry is one key under the card id).
- **Needs the service thread:** account routes and body fields renamed to `wallet_id` (paper proof, `DeviceRemoval`, `TransferWindow`, `DeviceAddAuthorization`, recovery approval, `backup-removal` payload carry `wallet_id`); per-card UUID calls still carry `card_hash` and `subcard_hash` (the SDK sends the card id and the route id in those fields).


## wallet-sdk: open offers on the new format (branch `claude/open-offers-new-format`)

Built test first. The wallet-service side of offers belongs to another thread; the tests use a stub of the wallet service (`wallet.md`) and either a stub press or a real in-process press with the real card-verifier (`test/offers/openOfferEndToEnd.test.ts`).

- **Entry points, same names.** `reviewOpenOffer(fetched, { verifier, governancePresses? })`, `acceptOpenOfferForNewWallet(options)` and `acceptOpenOfferForExistingWallet(options)` (both take `offer`, `verification`, `kit`, `sealingPublicKey`, `host`, optional `path`, `now`, `deviceSubCard`), and `submitOpenOfferClaim(transport, { baseUrl }, claim)`. New: `fetchOpenOffer`, `parseOfferLink`, `claimOpenOffer`, `keyringOfferCardStore`.
- **Link and fetch.** The link is `#o=<obj>&k=<key>&p=<press>&w=&h=`; the fetch token is `H("mcp/offer/v1/fetch", k, obj, press_id)`; the press id comes from the caller's governance list (no `/v1/press` call).
- **Review.** Press in the governance list (id and origin), offer not frozen, card-verifier `verifyOfferPackage` (issuer chain, signature, policy allows open offers, expiry, revocation), then `openOfferClaimRecipients` (issuer, policy key recipients, issuer recovery receiving key). New rejection codes: `offer_expired`, `offer_revoked`, `offer_unreadable`, `offer_malformed`, `offer_frozen`, `claim_recipients_unavailable`.
- **Card.** Card id is `cardIdFromScid(DID identifier)`; the DID path is `['c', <random hex>]`. press-core builds the card (`draftOfferCard`, `buildOfferClaim`, `openOfferHolderKit`); the wallet SDK has no press-core dependency and takes the kit from the host.
- **Custody.** The card's secrets (all keys, content key, recovery keys) are one keyring entry whose new optional `secrets` field holds them (`privateKey` is the card signing key). The keyring is stored with the wallet service (confirmed) before the claim is signed. A retry for the same offer reuses the stored card.
- **Claim.** `POST /v1/offer/claim`, valid 5 minutes. Idempotent at the press per claim digest: a rebuilt claim for a card the press already has is answered `SCID_IN_USE`.
- **New wallet.** `setupWallet` (random `wallet_id`, account key, no primary card, no device sub-card), then the card; the device sub-card for the card is made by `ensureDeviceSubCard` when `deviceSubCard` options are given.
- **Removed.** `acceptOpenOfferAndCountersign` and its types, `openOfferSlots` (counters are private; there is no status route), the old open-offer review.
- **Known limits.** Recovery keys are in the keyring (the spec says paper); app-sdk `assembleAndSignOpenOffer` (issuer side) is still the old format; the targeted-offer flows (`reviewTargetedOffer`, `acceptTargetedOfferAndCountersign`) are still legacy.
