# Spec change summary: rename `master` to `primary` (D22)

**Status:** approved by David and applied 2026-12-09. The contract diff it leads to gets its own approval at Checkpoint C. While applying: `wallet_sdk.md`'s deregistration note said the press reads `masterSignature`/`master_signature`, but `press.md` §5.4 names the field `signature` (any of three signers can produce it, so it isn't always the primary key's). The spec now says `signature`, and step 1.1a brings the press and wallet-sdk code, which still send `master_signature`, in line. The step number is 1.1a (before the verifier and SDK steps), not 1.5a.

## Decision
David decided on 2026-12-07 that the `master` → `primary` rename rides the fresh mainnet deploy (D16), bundled with the write-integrity fix (G5). The specs already say "primary card" in prose (terminology note, 2026-11-20). This change renames the identifiers and fields that still say `master`.

## What actually changes on the wire
Most `master` names are code-only. Only these are part of a format that something else reads or signs.

| Name today | New name | Where it lives | Effect of renaming |
|---|---|---|---|
| `master_card_address` | `primary_card_address` | **Signed JSON payloads:** `RegisterSubCardPayload` (press-signed) and `AdminAuthorizeSubCardPayload` (DNS admin, secp256r1). The contract checks the key by name (`protocol-types` `b64_field`). | **Breaking.** A payload with the old key fails the contract's payload↔calldata check. The press, governance scripts and contract must change together. Nothing on mainnet uses it (D16), and Sepolia state is abandoned anyway (plan step 1.7). |
| `master_card_address` | `primary_card_address` | `SubCardEntry` storage field, the `RegisterSubCard` argument, `getSubCardEntry`'s return names | Name only. The storage layout, function selectors and return types are unchanged, because selectors hash types, not argument names. The ABI JSON shows the new names. |
| `master_address` | `primary_address` | Parameters of the `SubCardRegistered` and `SubCardDeregistered` events | Name only. The event topic hashes types, so log filters keep working. Indexers that decode by parameter name (governance `registry.ts`, the notary cards oracle) update the name. |
| `master_card` | `primary_card` | The `subcard_sibling_*` notification bodies (`messaging_protocol.md` §§ around lines 237–277) and the notary host's `SubCardRegistrations` export (`notary_host.md`) | **Breaking** for anything that parses these. The readers are the press (writer), wallet-sdk and the notary, all ours and all unreleased. |
| `master_pubkey` | `primary_pubkey` | wallet-service: `POST /accounts` request body and the `accounts` column | **Breaking** for the service API. It is a migration: rename the column. Only dev data exists. |
| `INVALID_MASTER_SIGNATURE` (E-22) | `INVALID_PRIMARY_SIGNATURE` | Error-code name (press-side) | The code stays **E-22**. Only the symbolic name changes. |

`master_sig_payload` and `master_signature` were already removed from `RegisterSubCard` on 2026-07-21, so the only remaining mention is the historical amends note in `registry_contract.md`, which stays as written.

## Code identifiers (no format change)
These are the `plans/TODO.md` item, done in the same pass: `masterSecretKey`, `masterCard`, `masterCardAddress`, `verifyMasterCardSignature`, `src/auth/master-card-signature.ts` (→ `primary-card-signature.ts`), and comments that mean the primary card. That's about 95 files across wallet-sdk, wallet-service, press, notary, governance, both verifiers, contracts, client-sdk-old, and the tests and fixtures.

**Left alone** because they don't mean the primary card: `paymaster`, `WEBCRYPTO_MASTER_KEY` (the wallet service's secrets-backend key), the master deployment script, `keymaster`, and third-party code (`forge-std`). Generated output (`dist/`, `.output/`, `tests/out/`) is rebuilt, not edited.

## No compatibility shim
There's nothing to stay compatible with: there are no mainnet cards (D16), the dev chain is redeployed, and no SDK has been published. So the old names are not accepted alongside the new ones. A shim would also leave two spellings in signed payloads, which the payload check would then have to allow.

## Spec files touched
1. **`card_protocol_spec.md`:** the terminology note (line 742) now says the identifiers were renamed on 2026-12-07 (D22), instead of saying they keep their `master` names.
2. **`object_specs/registry_contract.md`:**
   - `SubCardEntry` (§2);
   - `RegisterSubCard` (§4.3): the argument, the payload JSON example, the checks and the acceptance criteria;
   - the `DnsAdminCardKeys` read note (§3) and `SetPolicyAddress`'s E-45 binding check;
   - the event definitions;
   - the write-integrity payload field list;
   - the E-22 row;
   - a changelog entry.
3. **`protocol-objects.md`:** the five `master_card_address` mentions (`SubCardEntry` and `AdminAuthorizeSubCardPayload`).
4. **`subcards.md`, `dns_resolution.md`, `process_specs/dns_governance_verifier.md`, `object_specs/card_verifier.md`:** the field name where they cite it.
5. **`object_specs/press.md`:** `registerSubCardOnChain(…, primaryCardAddress, …)` and the payload fields.
6. **`messaging_protocol.md`:** `primary_card` in the three sibling notification bodies.
7. **`object_specs/notary_host.md`:** `primary_card` in the `SubCardRegistrations` export.
8. **`object_specs/wallet.md`:** the `primary_pubkey` column and request field, and their mentions in the auth section.
9. **`object_specs/wallet_sdk.md`, `client_sdk.md`:** `masterSecretKey` and similar names in signatures, where they appear.

Each file gets a one-line changelog entry: "2026-12-07 (D22): `master` identifiers renamed to `primary`."

## Plan impact
- **New step 1.1a, right after the spec change and before the verifier and SDK work (1.2–1.5):** doing it first saves those steps from merging around it. It is a mechanical rename across every package, using the table above, with all test suites passing. **S→O:** the wallet-builder does it and Opus reviews the diff for anything renamed that shouldn't be (`paymaster`, the secrets key) and anything missed. A grep check goes in the step's acceptance: no `master` outside the leave-alone list.
- **The contract step (1.7)** then does the payload↔calldata binding on the renamed fields, and redeploys to Sepolia. The rename makes no extra Checkpoint C diff beyond 1.6's own, but the reviewer sees both together (★).
- **`plans/TODO.md`:** the rename item moves to the plan and is struck from TODO once 1.1a lands.
- **Risk:** low. A missed rename in the payload key fails loudly (E-49 at the contract), and the dev-tests cover sub-card registration end to end.
