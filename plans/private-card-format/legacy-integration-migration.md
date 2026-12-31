# Legacy integration suites and the private card format

Status of every file in `integration_tests/suites/` after step 6.2 changed `assembleAndSignTargetedOffer` (it takes `bundle`, not `ancestryPubkeys`).

## What was done, and what was not

- Done: the fixtures (`mintCard.ts`, `childCard.ts`), four spec files (`card_offering_and_acceptance`, `log_auditing`, `oblivious_transport`, `policy_creation`) and both harness `prepare.ts` files build offers with `bundle` (empty chains: the fixture issuer is a trusted root) plus a signed `ancestry_pubkeys` field. `legacyOffer()` in `fixtures/src/legacyOffer.ts` does this. The old press (`press/`) still verifies the issuer signature against `ancestry_pubkeys[0]` (`press/src/functions/issuance.ts`, `verifyIssuerSignature`), so it needs no change. This removes the compile error that stopped `fixtures: npm run build` and the `canonicalize: unsupported type undefined` failure in all 16 suites. These suites still run against the OLD press, registry contract and IPFS. They are not migrated to the new press.
- Done: `run.sh` now runs `press-service` (Node and workerd), `card-verifier` and `integration_tests/private-card` in the integration job. None of the three ran in CI before.
- Done: `press-service` runs in the integration stack (`press-service` compose service, `env/press-service/`, Node adapter with the stack-only `/test/trust` and `/test/mint` routes) and `wallet-service` is wired to it: `src/press/wiring.ts` builds the card key resolver from `PRESS_URL` and the pinned press keys (`PRESS_NET`, `PRESS_ID`, `PRESS_CERT_KEY`, `PRESS_ATTEST_KEY`) at startup and fails closed, with a startup log, without them. Before this nothing outside tests set the resolver, so the real service refused every `card_migration`. The `mintPrivateCard` fixture (`fixtures/src/mintPrivateCard.ts`) registers cards on that press.
- Not done: moving each suite's assertions onto press-service. That is a rewrite, not a field rename: the legacy suites assert on-chain `CardEntry` rows, IPFS CIDs and `POST /api/issue`, none of which exist in the new press (`press-service` has DID logs, certificates and the HTTP routes in `src/routes.ts`). The new behaviour is covered by `integration_tests/private-card` (rows in its README), listed below. Nothing was skipped, disabled or removed. The stack still builds the old press.
- Not verifiable here: no Docker daemon in the authoring sandbox, so no suite in `suites/` was run. Local checks: fixtures build, `tsc` on suites and both harnesses shows no `ancestryPubkeys` errors (the remaining errors are unbuilt `wallet-sdk`, `sdk-providers-*`, `viem`, which CI builds), `press-service` 484 tests, `card-verifier` 95 tests and `private-card` 19 tests pass.

## Table

"Legacy stack" = old press + registry contract on the nitro devnode + Kubo IPFS. "Fixed, runs in CI" means the type error is gone and the suite goes back to the legacy stack; the CI result decides.

| Suite | What it covered | Status |
|---|---|---|
| core/card_offering_and_acceptance | targeted offer, countersign, `POST /issue` and finalize, press registration | Fixed (legacy stack). Needs David: replace with new-press issuance once an in-stack `mintPrivateCard` exists. Partly superseded by private-card "create a card" (matrix 3) |
| core/card_signing | client-side signing of a card message, verified without network | Fixed (it only needed a minted card). New format signing: card-verifier tests |
| core/card_updates | update intent, `POST /update`, log entry, on-chain head | Fixed (legacy stack). Superseded for behaviour by private-card "update; old version is `not_latest`" (matrix 4) |
| core/card_validation | full verifier stages 1 to 6 on the live chain | Fixed (legacy stack). Superseded for behaviour by card-verifier tests and private-card (3, 4, 6, 8, 14). Chain-of-trust stage is the legacy one |
| core/card_login | card login against live chain and IPFS | Fixed (legacy stack). Needs David: no new-format login test yet |
| core/open_offer_creation | open offer assembly, claim link | Fixed (legacy stack). Superseded by private-card open offer (43) |
| core/open_offer_acceptance_new_wallet | claim by a new wallet | Fixed (legacy stack). Superseded in part by private-card open offer (43); wallet side needs David |
| core/open_offer_acceptance_existing_wallet | claim by an existing wallet | Same as above |
| core/governance_payload_binding | registry contract payload binding, W4/W6 limits (E-49) | Registry contract: not in the alpha. Kept, runs against the devnode. Needs David: decide whether the contract stays in CI |
| core/initializer_gate | contract `initialize` is the deployer's, once (D1) | Registry contract. Kept. Needs David (same decision) |
| core/registry_write_gate | registry write gate step 8 (E-49) | Registry contract. Kept. Needs David (same decision) |
| conformance/card_verifier | verifier object-spec on the live stack | Unaffected by the offer change in the passing run. Needs David: legacy on-chain stages |
| conformance/ipfs_card | card as stored on IPFS: content encryption, address, on-chain anchor table | IPFS and on-chain anchor. Fixed (legacy stack). Superseded by the press-service card format tests (`press-service/test`) for the new encoding; needs David to retire the IPFS one |
| conformance/matrix_encryption | pure crypto of the Matrix envelope | Unchanged, passing |
| conformance/relay_data_model | relay config schemas | Unchanged, passing |
| extended/card_migration | migration announcement, dual signing, routing table | Runs on the new format against the live stack: the stack runs press-service (Node adapter) and wallet-service is started with `PRESS_URL` and the pinned press keys, so a migration of a card from the `mintPrivateCard` fixture is accepted (200, nonce replay 409, conflict resolution both ways, 410 after migration) and a wrong key, wrong scid or unknown card is refused (401). Without `PRESS_URL` or the pins the service refuses every migration (unit test `wallet-service/test/press-wiring.test.ts`). Needs David: routing and DID rotation in the new format is private-card "DID key rotation" (7, 14) only in part |
| extended/dns_governance_verifier | DNS governance scripts (domains) | Domains are paused. Kept, fixed. Needs David |
| extended/log_auditing | auditor notification on issuance, on-chain check | Fixed (legacy stack). Needs David: auditors and on-chain check have no new equivalent |
| extended/oblivious_transport | OHTTP through the relay, press `/issue` as the destination | Fixed (legacy stack). Needs David: point it at press-service routes (the relay forwards to a URL, no chain involved) |
| extended/policy_creation | policy card, `RegisterPolicy` governance, approved presses | On-chain press authorization and `RegisterPolicy`. Fixed (legacy stack). Needs David. Policy in the new format: card-verifier policy tests |
| extended/subcard_creation_policy | RegisterSubCard app certification, deregistration | Fixed (legacy stack). Superseded by private-card sub-card (20, 29) for the new path |
| extended/wallet_backup_and_recovery | wallet bootstrap, passkey backup, recovery | Wallet service, unaffected by the offer shape. Recovery with the DID and paper keys is private-card (130, 209) |
| matrix-relay/matrix_join_attestation_and_revocation | Matrix join attestation | Unchanged |
| matrix-relay/matrix_room_membership | room membership | Unchanged |
| matrix-relay/message_routing | binding announcements, routing | Fixed (legacy stack: it mints cards). Needs David |
| matrix-relay/notification_relay | relay delivery, SSE, catch-up | Unchanged |
| matrix-relay/room_discovery | room index and discovery | Unchanged |
| notary/aws_nitro | AWS Nitro (deferred by design) | Unchanged, skipped on purpose already |
| notary/eas_anchor | EAS anchoring on the devnode (`--with-notary`) | Gas, chain. Unchanged |
| notary/rpc_chain | notary host chain clients on the devnode | Chain and gas. Unchanged |

Harnesses: `harnesses/web` and `harnesses/rn` now issue the card on the new press: `/test/mint` supplies the root issuer and bundle entries, the issuer signs a targeted offer, the wallet-sdk reviews it (`reviewTargetedCardOffer`, keys from a press-based resolver), drafts and countersigns, the press certifies it, the device sub-card goes through `/v1/subcard/register`, and the card-verifier must return `valid`. Not run locally (needs the docker stack and Playwright or jest deps). Limits: press-service has no OHTTP gateway, so that leg is direct; the wallet keyring has no entry for a DID card's several secrets, so the harness keeps them in memory; `setupWallet` and its own device sub-card still use the legacy stack, legacy verifier and a legacy registrar kept in the harness.

## For David

1. Decide when the legacy stack (press, registry contract, IPFS, devnode) leaves CI. Until then the "Fixed" rows are the only coverage of those flows over a real chain.
2. For the rows marked "Needs David", the replacement can use the `mintPrivateCard` fixture and the `press-service` compose service (built for `extended/card_migration`). The fixture registers a member card under a policy card; it does not yet issue other shapes (sub-cards, offers, policy cards), which the other rows will need.
3. Rows not mapped to a new test (login, auditors, oblivious transport against press-service) have no new-format test at all.
