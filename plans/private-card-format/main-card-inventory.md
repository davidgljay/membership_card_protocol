# Main card / primary card inventory

Status after the wallet-sdk "no special card" pass (branch `claude/wallet-sdk-card-format`).

Two meanings of "primary card" exist:

1. **Wallet-level main card** (the card whose key signed wallet actions, was the keyring's first entry, and anchored the device sub-card). This is the meaning being removed. The replacement terms are "account key" (the wallet's signing key; wire field `primary_pubkey` is unchanged) and "card".
2. **Parent card of a sub-card** (`holder_primary_card`, `active_subcards`, sub-card scope policy, countersigning, deregistration). This is protocol vocabulary in press, verifier, contracts and the sub-card specs. It stays.

## Changed in this pass

- wallet-sdk source comments, docs and tests (`wallet/deviceSession.ts`, `devices.ts`, `recovery.ts`, `setupWallet.ts`, `keyring.ts`, `keyringSync.ts`, `pendingKeyring.ts`, `backupKeyring.ts`, `backupRegistration.ts`, `signingGuards.ts`, `transfer.ts`, `offers/*`, `details/backup.ts`, `wallet/deviceSubCard.ts` legacy note), now say "account key" or "card".
- wallet-sdk README (custody invariants retitled "Account Key Custody"; setup example uses `walletId`).
- Test identifiers: local `primary` keypairs became `account`, `primaryKey()` became `accountKey()`, `primaryEntry` became `accountEntry`, `nonPrimaryTransport` became `replicaTransport`, and the setup test's absent-export probe is now `getAccountPrivateKey`.
- app-sdk comments and README ("account key" for the wallet key).
- `specs/object_specs/wallet_sdk.md`: wallet-level lines reworded, plus a terminology note in section 1. Historical changelog entries are left as written.
- Task A: no edit was needed. `wallet/paperRecovery.ts` already signs the RFC 8785 message `{backup_id, challenge, purpose, wallet_id, webauthn_credential_id}`, and `test/wallet/paperRecovery.test.ts` already pins `84D9oOEw77RxI8v1oClXp8CQO0lX4EvIvuW9UZKrTGOPDWXzaPPMT68PY9k6bRA62dpIZbuJ4Hl7miXPFFhgAg`. It passes, and the proof verifies against the test's verifier key with node:crypto (independent of noble).

## Left in wallet-sdk / app-sdk on purpose (parent-card meaning)

`holderPrimaryCard`/`holderPrimaryCardPubkey` (app-sdk `requestSubCard`, wire `holder_primary_card*`), `activeSubcardsUpdate.ts` (`primaryCardPointer`, `primaryPublicKey`: code 510/511 updates are signed by the sub-card's parent card), `subcards/countersign.ts`, `subCardDeregistration.ts`, `messaging/resolveActiveSubCardTargets.ts`, `deviceSubCard.ts` legacy `registerDeviceSubCard`, and their tests. Parameter names `primarySecretKey` in these refer to the parent card's key. They take a key the caller supplies, so no wallet-level card is assumed. Follow-up: when a wallet holds several cards, the caller must pick the parent card per sub-card; `deregisterSubCardsAfterRecovery(transport, primarySecretKey, ...)` takes one key and would need a per-card key lookup.

## Not changed: remaining wallet-level mentions, by area

All counts are case-insensitive matches of "main card", "primary card", `primary_card`, `primaryCard` (rough, includes parent-card uses).

| Area | Count | Wallet-level use | What depends on it |
| --- | --- | --- | --- |
| `wallet-service/` (other thread) | 86 | Comments and identifiers call the account key "primary card key": `src/auth/primary-card-signature.ts` (`verifyPrimaryCardSignature`), `signed-action.ts` error text "Invalid primary card key signature.", `recovery/cancellation-policy.ts` (`kind: 'primary_card_key'`), `routes/devices.ts`, `create-backup.ts`, `transfer.ts`, `keyring-put.ts`, `accounts-create.ts`, `federation/binding.ts` (migration binding verifies a cardholder signature with the same function) | Wire values that wallet-sdk and tests read: `cancelled_by: 'primary_card_key'` in the cancel response, 403 reason `backup_removal_needs_primary_key`, request field `primary_signature`, body field `primary_pubkey`, db column `primary_pubkey`. Renaming any of these changes the wire; keep until wallet.md and the SDK change together. |
| `specs/object_specs/wallet.md` (other thread) | 8 | Section 7 endpoints say "Primary card key signs a keyring challenge" (transfer-window, transfer, devices); changelogs | wallet-sdk transfer and device-add code signs with the account key under these names. Wording only. |
| `specs/process_specs/wallet_backup_and_recovery.md` (other thread) | 76 | Process 1 steps 1 to 11 still describe a "primary card keypair", a device sub-card "binding the device sub-card to the primary card", and "routine operations use the device sub-card key"; recovery, cancellation and theft text says "primary card key" | Line 3 already says the account is keyed by `wallet_id`, so steps 1 to 11 contradict it. The SDK now follows line 3: no card or device sub-card is made at setup. |
| `specs/process_specs/card_migration.md` (other thread) | 5 | "primary card key" proves possession of the migrating card's key, checked against the DID log | This is a real card key (the card being migrated), not the account key. Meaning 2 or a third meaning ("the card being migrated"); likely needs a neutral word such as "the card's key". No wallet-sdk code yet (client-side initiation not started). |
| `press/` | 74 | None. `sub-card.ts`, `chain/registry.ts`, `types.ts`: parent card of a sub-card, its policy and DNS-admin check | Sub-card registration reads the parent card's policy. Keep. |
| `membership_card_verifier/` (+ `verifier-py`, vectors) | 131 | None. Stage 2 policy match on the parent/primary card; vectors pin the name | Vector files and both language ports must change together; keep. |
| `card-verifier/` | 2 | None (parent meaning) | Keep. |
| `contracts/` | 36 | None. `subcard_ops.rs`, `protocol-types`, `SubCardOps.t.sol`: sub-card parent | On-chain storage and ops; keep. |
| `notary/` | 84 | None. Mostly `vectors/cards/cases.json` and chain oracle code | Keep; it names the parent card of sub-cards. |
| `integration_tests/` | 59 | `suites/extended/wallet_backup_and_recovery.spec.ts` (9): comments and titles "primary card key"; lines ~378 and ~947 assert `subCardDocument.holder_primary_card === sharedSetup.cardHash` | These assertions depend on `setupWallet` returning a `cardHash` and a device sub-card. The SDK's first slice removed both, so this suite needs an update with the service thread. The other files (subcard_creation_policy, registry_write_gate, card_validation, card_verifier) use the parent-card meaning. |
| `dev-tests/` | 33 | Same as integration_tests: `wallet_backup_and_recovery.spec.ts` (6), lines ~296 and ~702 | Same dependency. |
| `plans/`, `raw_notes/`, `design_briefs/` | not counted | Historical plans and notes | Not edited. |
| Separate wallet app repo | unknown | Cannot be read from this environment. It may use `setupResult.primaryCardHash`/`cardHash`, `primaryPublicKey`, `primarySecretKey`, or show a "main card" in its UI | Unverified. Anything calling `setupWallet`, `recoverWallet`, `cancelRecovery` or `countersignSubCardRequest` should be searched for those names and for a "main card" screen. |

## What truly cannot work without a wallet-level main card

Nothing found that needs a special card. Points that looked like dependencies:

- The keyring's account-key entry is addressed by `wallet_id`, not a card address (`accountKeyringEntry`); cards are separate entries. Recovery and keyring sync already treat them that way.
- Signed actions, recovery approval, transfers and backup cancel use the account key. The service verifies them with `primary_pubkey` on the account row. No card is involved.
- Sub-card delegation always has a parent card, but it can be any card the wallet holds, picked per request (`holderPrimaryCard` is a parameter). The one remaining single-key assumption is `deregisterSubCardsAfterRecovery`'s single `primarySecretKey` (see above).
- Login-service server cards (`wallet_sdk.md` section on server cards) use `holder_primary_card == app_card`, a card the wallet holds. That is a card, not a main card.
- Card migration after theft (`card_migration.md`) moves a specific card. The account key is not migrated; it is replaced (recovery never changes it, so the app prompts migration of the affected cards).
