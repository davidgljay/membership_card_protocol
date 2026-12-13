# Sepolia redeploy for step 1.7 (write integrity, §6.0 binding)

**Who:** David runs every step that uses a key. Claude updates the records and runs the checks afterwards.
**Approved:** the contract diff (Checkpoint C, PR 43) and abandoning the current Sepolia dev state. David chose this on 2026-12-12.
**Why a full redeploy:** the deployed Sepolia logic contract predates calldata binding (6.4a/6.4b), the zero-signature quorum fix (H1) and the chain and registry binding (§6.0). A logic upgrade would keep the old storage, but it has a 7-day timelock. Dev state is disposable, so this follows the 2026-08-08 precedent and redeploys all three contracts.

Every signed payload now names the chain and the storage contract. Old Sepolia signatures can't replay on the new deployment, even if a key is reused. Fresh keys are still the better habit, and step 2 makes them optional.

## 0. Before you start

- PR 43 is merged, and your checkout is on the latest `main`.
- Tools: `rustup` with the pinned toolchain (`contracts/rust-toolchain.toml`), `cargo install cargo-stylus`, and Foundry (`cast`).
- `contracts/.env` exists (it is gitignored) and contains:
  ```bash
  export ARBITRUM_SEPOLIA_RPC=https://sepolia-rollup.arbitrum.io/rpc   # or your provider
  export KEYSTORE_PATH=~/.foundry/keystores/sepolia-deployer          # preferred; or PRIVATE_KEY=0x...
  export PRIVATE_KEY=0x...            # setup_dev.sh / setup_dns.sh still read this for gas
  export DEPLOYER_SECP256R1_PUBKEY=0x<128 hex: x||y>   # bootstrap governance key for bodies 0, 1, 2
  export SECP256R1_PRIVKEY=0x<64 hex>                  # its private scalar, used by setup_dev.sh
  ```
- The deployer address has some Sepolia ETH (the 2026-08-08 deploy used well under 0.05 ETH).

Initialize authorisation (audit D1): `deploy.sh` compiles the signing account's address into the storage and logic contracts (`PROTOCOL_INITIALIZER`), and only that account can call `initialize`. Run `deploy.sh` with the same key or keystore that will send the two initialize transactions, and don't build the contracts separately and deploy them by hand.

## 0b. Pre-flight: confirm Sepolia will accept the contracts (no gas spent)

The logic contract is about 60 KB once brotli-compressed, against Stylus's old 24 KB code limit. It deploys only because ArbOS 61 (Elara) raised the Stylus limit to 96 KB, and the integration devnode deploys under that same ArbOS version. These checks confirm that Sepolia and your tools agree, before anything is spent.

```bash
source contracts/.env
cast chain-id --rpc-url $ARBITRUM_SEPOLIA_RPC                       # 421614
cast call 0x0000000000000000000000000000000000000064 "arbOSVersion()(uint256)" --rpc-url $ARBITRUM_SEPOLIA_RPC
#   ArbSys reports ArbOS version + 55, so expect 116 or more (ArbOS 61+)
cast balance <deployer address> --ether --rpc-url $ARBITRUM_SEPOLIA_RPC   # some Sepolia ETH
cargo stylus --version                                                # update first: cargo install cargo-stylus --locked --force
for c in verifier-module storage-contract logic-contract; do
  (cd contracts/$c && cargo stylus check --endpoint $ARBITRUM_SEPOLIA_RPC) || echo "CHECK FAILED: $c"
done
```

`cargo stylus check` builds each contract the way `deploy` will, and asks the chain whether it would activate. It spends nothing.
- If all three pass, step 3 should go through.
- If any check fails, or the ArbOS version is below 116, stop and paste the output in the thread.

Earlier Sepolia deploys hit two problems:
- a transient gas-price failure. Just re-run that step.
- a logic contract whose ABI was out of date. The 2026-08-08 notes in `deployments/sepolia-*-superseded.json` cover it. Today's contracts are the ones CI deploys and tests on the devnode on every PR, so it shouldn't recur.

## 1. Keep the old record

```bash
cd contracts
cp deployments/sepolia.json deployments/sepolia-2026-08-08-superseded.json
```

## 2. (Recommended) a fresh bootstrap governance key

```bash
cargo run --quiet --manifest-path scripts/Cargo.toml --bin gen_keypair
```

Put the printed public key in `DEPLOYER_SECP256R1_PUBKEY` and the private scalar in `SECP256R1_PRIVKEY` in `contracts/.env`. Keep the private scalar off the repo and out of any chat.

## 3. Deploy and wire

```bash
source .env
./scripts/deploy.sh sepolia
```

This deploys the verifier module, the storage contract and the logic contract, then calls `storage.initialize(logic, DEPLOYER_SECP256R1_PUBKEY)` and `logic.initialize(storage, verifier)`. It writes `deployments/sepolia.json`.

Check the wiring:

```bash
S=$(jq -r .contracts.storage_contract deployments/sepolia.json)
L=$(jq -r .contracts.logic_contract deployments/sepolia.json)
cast call $S "getLogicContract()(address)" --rpc-url $ARBITRUM_SEPOLIA_RPC     # = $L
cast call $L "getStorageContract()(address)" --rpc-url $ARBITRUM_SEPOLIA_RPC   # = $S
cast chain-id --rpc-url $ARBITRUM_SEPOLIA_RPC                                  # 421614
```

Also confirm nobody initialised the contracts before `deploy.sh` did (security audit F1: both `initialize` calls are open to anyone until first use). Each value below must be what you expect, and `deploy.sh` must not have printed a revert for either init transaction:

```bash
V=$(jq -r .contracts.verifier_module deployments/sepolia.json)
cast call $L "getVerifierModule()(address)" --rpc-url $ARBITRUM_SEPOLIA_RPC    # = $V
cast call $S "getGovernanceKeyset(uint8)" 0 --rpc-url $ARBITRUM_SEPOLIA_RPC    # key = DEPLOYER_SECP256R1_PUBKEY, count 1, quorum 1, version 0
```

If any value is wrong, abandon this deployment and redeploy.

## 4. Re-bootstrap dev state

```bash
./scripts/setup_dev.sh                      # dev policy and dev press; reads the new addresses from sepolia.json
LOGIC_ADDRESS=$L ./scripts/setup_dns.sh     # DNS governance policy
```

Both scripts prompt before each transaction, and both sign the new `chain_id` and `registry` fields themselves. If you want the dev-tests governance keys rotated in (bodies 0 and 2), follow `dev-governance-rotation-runbook.md` §2 onward, with the new `LOGIC_ADDRESS`.

## 5. Point the dev services at the new contracts

In GitHub, open **Settings → Secrets and variables → Actions → Variables** and set:
- `REGISTRY_CONTRACT_ADDRESS_STORAGE` to the new storage address;
- `REGISTRY_CONTRACT_ADDRESS_LOGIC` to the new logic address.

Then re-run the **Deploy Pipeline** workflow on `main` (Actions → Deploy Pipeline → Run workflow), so the dev press restarts with the new addresses. It signs with `EXPECTED_CHAIN_ID` = 421614 and `STORAGE_CONTRACT_ADDRESS`, and both must match the new deployment. If the dev press's press key changed, re-run `authorize_dev_press.sh`.

In your local `dev-tests/.env`, set `DEV_REGISTRY_CONTRACT_ADDRESS` (storage) and `DEV_LOGIC_CONTRACT_ADDRESS`.

## 6. Tell Claude

Post "Sepolia redeployed" in the thread. Claude will then:
- add a `notes` entry to `deployments/sepolia.json` (what changed and why, the superseded file, what was re-bootstrapped);
- fix the runbook's stale `LOGIC_ADDRESS` (review Info item);
- run the read-only checks (`run_sepolia_tests.sh`) and then `dev-tests`. dev-tests need your `dev-tests/.env`, so if they can't run in Claude's environment, you run `cd dev-tests && ./run.sh` and paste the summary.

## If something fails

- **`deploy.sh` stops part-way:** nothing points at the half-deployed contracts yet. Restore the old record with `cp deployments/sepolia-2026-08-08-superseded.json deployments/sepolia.json` and re-run step 3.
- **E-49 on a setup transaction:** the signer's `chain_id` or `registry` doesn't match. `registry` must be the **storage** address, not the logic one. `setup_dev.sh` reads both from `sepolia.json`.

## Dev data migration (G7)

Press commit 549b0c2 changed a policy's on-chain address from `keccak256(utf8(policy CID))` to `keccak256(base64url-decode(policy.recipient_pubkey))` (the policy card's 1312-byte ML-DSA-44 key). A policy snapshot without a `recipient_pubkey` is now rejected by the press with P-01.

- Existing dev/Sepolia policies registered at `keccak256(CID)` are not found by the press any more. Re-register each one at the key-derived address: re-pin the policy document with a `recipient_pubkey`, then run `registerPolicy` and `authorizePress` under the new address (e.g. `press/scripts/pin-dev-policy.mjs`, `contracts/scripts/register_dev_policy.sh <new address>`, `contracts/scripts/authorize_dev_press.sh <new address> ...`), and update `DEV_TESTS_POLICY_ID` / `DEV_TESTS_POLICY_ADDRESS` in dev-tests.
- Cards issued before the change keep their old `policy_address` on-chain; it is not rewritten. They stay valid against the old registration but are not covered by the new address.
- After the migration, editing a policy (new CID, same `recipient_pubkey`) keeps the same address and the same press authorization.
