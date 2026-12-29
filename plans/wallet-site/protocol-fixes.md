# Protocol fixes for My Cards v1 (step 0.2 gap audit)

**Status:** audit done 2026-12-06 against `wallet-wireframes` HEAD. A Sonnet Explore agent located the code; Opus judged each item and spot-checked the two most serious (G-SIG and G-MAINNET) by hand.

Each section gives the code location, its status, the fix, any spec impact, and the test that proves the fix. **Status values:**
- **OPEN:** not fixed in code.
- **PARTIAL:** some of it is fixed.
- **FIXED:** fixed in code (it may still need deploying).
- **NOT-A-BUG:** the audit item turned out not to be a defect.

Spec changes wait for David's approval of a change summary (Checkpoint B). Contract changes need his approval of the diff (Checkpoint C).

## Status at step 1.9 (2026-12-14, main at 88c27dd)

Checked against the code on main, not against earlier notes. "Proving test" names the test that fails if the fix is undone. Commit hashes in the older sections below (for example `d071d78a`, `e9b88d0b`) come from the packages' own histories before they joined this repo, and don't resolve here.

CI on 88c27dd: `integration_tests/run.sh` passed inside the Deploy Pipeline's `test / integration` job (run 49243880931), and Wallet SDK CI, Wallet Service CI and Notary CI passed. `run.sh` does **not** run the Python verifier's tests (`verifier-py` has no `package.json`, so `pnpm -r test` skips it). I ran them by hand on 88c27dd: 305 passed (`PYTHONPATH=src pytest`).

| Gap | Status | Evidence | Proving test |
|---|---|---|---|
| G-MAINNET | Decided, not done | D16: redeploy fresh in Phase 4 (step 4.3) | None yet |
| G-SIG | FIXED, both ports | PR 36 (11b0617 TS, e1981d7 Python) | `verifier/test/cardSignatures.test.ts`; `verifier-py/tests/test_card_signatures.py`; vectors PMC-07, PMC-08 |
| G1 | FIXED, both ports | PR 36 (56dfbd7, 658a4b2); PR 39 (D25, b2ff962) | `stages/stage3.test.ts` and `test_stage3.py` (`ANCESTRY_MISMATCH`); `card_validation.spec.ts:294` and `:312` (live chain); PMC-11 (scope) |
| G2 | FIXED; follow-up OPEN | Event-log replay and Stage 4 history check (before this plan) | The C3 history reader doesn't exist yet (no match for a history reader in the verifier or wallet SDK) |
| G3 | FIXED, both ports | PR 36 (4714801, b68978a) | `stage2-phase2-fields.test.ts`; `test_stage2_phase2_fields.py`; PMC-10 |
| G4 | FIXED (D33) | PR 40 (6a23333) | `app-sdk/test/messaging/inbound.test.ts:226` ("every signer, and trust (G4)") |
| G5 | FIXED in source; not deployed anywhere | 6.4a/6.4b; PR 43 (H1, §6.0 chain and registry binding); PR 44 (parser hardening); PR 45 (audit D1 to D4) | `contracts/protocol-types/tests/press_write_binding.rs`, `deployment_binding.rs`, `governance_binding.rs`, `audit_poc.rs`; devnode `registry_write_gate.spec.ts`, `governance_payload_binding.spec.ts`. Still open: `rotate_on_chain_key_scheme` is unbound (audit F12, review L3) and has no guard test; audit D1 and D3 have no devnode test |
| G6 | FIXED | PR 41 (4583933) | `wallet-sdk/test/wallet/setupWallet.test.ts` (`invocationCallOrder`) |
| G7 (F13) | FIXED | PR 46 (549b0c2, 4b318fc) | `press/test/unit/issuance.test.ts` (`policyAddressOf`); `policy_creation.spec.ts:462` (a policy edit keeps its address). The planned live `include_children: true` login test was not found; `card_login.spec.ts` only uses `false` |
| G8 (F10) | OPEN | `wallet-sdk/.../wallet/deviceSubCard.ts` still sets no `kem_pubkey` | None |
| G9 | Code FIXED; device check OPEN | PR 42 | `sdk-providers-rn` device-independent tests; real devices wait on 0.1 |
| G10 | FIXED | PR 36 (56dfbd7, b68978a) | `verifier-py/tests/stages/test_stage4.py`; PMC-09 |
| G11 | NOT-A-BUG | `readCard` documented as not a verification (PR 41) | Usage rule for SdkCore |
| G12 | OPEN | Opt-outs still in `verifier/src/notary/contributor.ts:87,106` and `notary/policy.ts:77` | None |
| G13 | OPEN | `contracts/scripts/setup_dns.sh:92` still sets an all-zero `MLDSA_HASH` | None |
| G14 | TO CHECK | Not reproduced | None |
| G15 | FIXED, both ports | PR 36 (658a4b2) | `stages/stage2.test.ts`, `stage2-login-service.test.ts`, `test_stage2.py` (`APP_CARD_CHAIN_NOT_TRUSTED`) |

Missing SDK functions (M1 to M14), spot-checked by grep on 2026-12-14. "Not checked" means I didn't look, not that it's missing.

| # | Status | Evidence |
|---|---|---|
| M1 | FIXED (D18) | PR 41: `fetchOpenOffer`, `parseOfferLink`; press `GET /api/open-offer/:id` (`press/test/unit/open-offer-hosting.test.ts`) |
| M2 | NOT-A-BUG | G11 |
| M3 | FIXED | PR 41: `openOfferSlots`, `getOpenOfferUseCount` |
| M4 | Not checked in full | `deriveDecryptionKey` is no longer exported from `wallet-sdk/src/index.ts` |
| M5 | FIXED by 1.10 | `cancelRecoveryFromDevice` and `cancelRecoveryWithBackupFactor` (`wallet/devices.ts:751,771`) |
| M6 | FIXED (D19) | `recoveryUserHandle` in setup and device add; `recoveryIdsFromUserHandle` (`wallet/recoveryIds.ts`) |
| M7 | OPEN | No recovered-card list found in `recoverWallet`'s result |
| M8 | FIXED (D14) | `notification_channels` is optional in `wallet-service/src/routes/create-backup.ts` |
| M9 | OPEN | No `listBackups` or `listPendingRecoveries` found |
| M10 | FIXED | `PUT .../backups/:id/notification-channels` (`wallet-service/src/ohttp-router.ts:353`) |
| M11 | FIXED (D20) | Paper backup in wallet-service and wallet-sdk (`paper_verifier`; `recovery.test.ts`, `backupRegistration.test.ts`) |
| M12, M13, M14 | Not checked | |

## Read first: two findings that change the plan

**G-MAINNET: Arbitrum One contracts already exist.**
- `contracts/deployments/mainnet.json` records a deployment on 2026-08-20: verifier module, storage contract and logic contract, initialised, for about 0.0012 ETH.
- The strategic plan says "Mainnet contracts are not deployed". Its rationale 5 assumes "a fresh mainnet deploy … no state to migrate".
- That deployment predates E-49 / 6.4b, so it has the write-integrity gap (G5).
- **Decided (D16, 2026-12-06): redeploy fresh.** The August deployment is abandoned; Phase 4 step 4.3 archives its record and deploys new contracts. The options were:
  - (a) abandon it and deploy fresh in Phase 4. `storage_contract` is meant to be "never redeployed", so abandoning means a new protocol identifier.
  - (b) keep its storage contract and apply the W8 logic upgrade, plus governance bootstrap, onto it.
- Either way, the strategic plan's "where things stand" and rationale 5 need correcting.

**G-SIG: the verifier never checks the signatures on card documents.** *Status 2026-12-11: FIXED in TypeScript (`src/cardSignatures.ts`, Stage 3 on the start card, each ancestor and a registered root), after the spec change D24 (`spec-change-card-signatures.md`: `press_pubkey` in the document, §1.0a/§1.0b of protocol-objects.md). The press now writes `press_pubkey` and spec-shaped open-offer cards. Python port done (`card_signatures.py`). Shared TS→Python vectors PMC-07 (forged ancestor) and PMC-08 (unregistered press key) in `verifier-py/vectors/policy_match_chain_vectors.json`. Notary-side reads are out of scope for now (G12); Stage 2's certification chains are G15.*
- **What it does check:** Stage 1 (envelope) and Stage 2 (sub-card holder and app signatures) verify ML-DSA-44 signatures.
- **What it doesn't check:**
  - the card document's `issuer_signature` or `press_signature`;
  - a LogEntry's `press_signature`;
  - any ancestor's signatures.
  `issuer_signature` and `press_signature` appear only in `verifier/src/types.ts`. Confirmed by grep, 2026-12-06.
- **Why it matters:** the content key is `HKDF(pubkey, "card-content-v1")`, derived from a public key. So "it decrypts" proves nothing about who wrote it. Trust currently rests entirely on the contract's write gate: only a registered press can move a head.
- **Spec:** `card_verifier.md` §7.3 step 3d (ancestors) and the start-card checks require these signatures.
- **Severity:** a "Verified" mark today means "the head pointer was moved by a party the contract accepted, and the walk reached a root". It does not mean "the documents along the chain are signed by their issuers and press". The strategic plan's Goal 2 says "Verified means the full chain was checked". **This is the top verifier fix, and it is in both ports.**

## Known gaps (strategic plan §Where things stand, plus F13)

### G1: the verifier chain walk (the "ancestry-chain gap"): FIXED 2026-12-11
- **Summary:** every item below is now done: per-hop signatures (D24), the root's revocation, the ancestry comparison, scope attenuation (D25), live chain tests, and shared vectors PMC-07 to PMC-11. The history follows.
- **Update 2026-12-11:** the root's revocation and the ancestry-array comparison are FIXED in both ports (`ANCESTRY_MISMATCH`; a truncated start array is allowed). Per-hop signatures are G-SIG. Step 3e (attenuation) and the shared vectors are still open.
- **Update 2026-12-11 (later):** `card_validation.spec.ts`'s Stage 3 `todo` is now two live tests: a member → branch → trusted root chain of real cards reaches the root, and a chain under an untrusted card doesn't. **Step 3e can't be built as written:** no spec defines a card's or sub-card's "scope", so "the sub-card's registered scope does not exceed the primary card's scope" has nothing to compare. It also sits in the card chain walk, where there's no sub-card. Needs a spec decision (see the open question in the thread).
- **Update 2026-12-11 (D25):** step 3e is DONE as a sub-card check. Scope means capabilities: a policy may set `subcard_capabilities`, and a sub-card's `capabilities` must be a subset of its primary card's policy's list. Both verifiers check it at Stage 2 step 13a (`SUBCARD_SCOPE_EXCEEDED`, fail closed with `POLICY_FETCH_FAILED`), the press refuses registration with `P-32`, and the wallet SDK refuses to countersign. Shared vector PMC-11. Step 3e is removed from Stage 3.
- **Code:**
  - TS: `membership_card_verifier/packages/verifier/src/stages/stage3.ts:61-118`.
  - Python: `verifier-py/src/membership_card_verifier/stages/stage3.py:61-118`.
- **Fixed already:** head decryption follows the current LogEntry (57f84aeb TS, 4ae0d2ce Python).
- **Still open:**
  - step 3d, signatures per hop (that is G-SIG);
  - step 3e, scope attenuation;
  - the start card's `ancestry_pubkeys[1..]` are never compared with the ancestors actually resolved;
  - **the root card's revocation is never checked.** It goes into `chain_card_addresses` but not into the `chain` that Stage 4 reads.
  - The "ancestry-chain gap" in the July test reports is also a **fixture** gap: test cards name issuers that were never registered.
- **Fix:**
  - per-hop ML-DSA checks of the issuer and press signatures, on the start card too;
  - the step 3e attenuation;
  - compare the start card's full ancestry array with the resolved hops;
  - include the root in Stage 4's revocation set;
  - a `mintChainedLiveCard` fixture: register the issuer, then mint under it.
- **Spec impact:** none. The spec (§7.3) is already right.
- **Proving test:**
  - turn `integration_tests/suites/core/card_validation.spec.ts:293` from a `todo` into a real test;
  - new unit tests in both ports for a forged ancestor (wrong signature → reject), a revoked root → reject, and an ancestry-array mismatch → reject;
  - conformance vectors shared by TS and Python.

### G2: the verifier's `getLogEntries`: FIXED (one small follow-up)
- **Code:**
  - `getLogEntries` has been replaced by `getCardEventLog` (e9b88d0b) and a chunked `eth_getLogs` replay (00cbd7bb, `verifier-rpc-provider/src/chunkedEventLog.ts`).
  - Stage 4 cross-checks `history` against that replay in both ports.
  - The press writes spec LogEntries (`press/src/functions/log.ts:113-178`, 376346a1).
- **Follow-up for C3 History:** add a public history reader that walks `history` and returns the decrypted, signature-checked entries. It depends on G-SIG for the LogEntry `press_signature`. There is no concrete RPC provider for Python, which is fine for the wallet.
- **Proving test:** a unit test of the history reader in TS, plus a vector.

### G3: Phase 2 policy fields: FIXED 2026-12-11
- **Update 2026-12-11:** both ports now enforce, in the general pipeline, step 7 (`CAPABILITY_NOT_GRANTED`; the type is `payload.type`, or `payload.message` on a generic signed document, a spec wording fix), step 8 (`SUBCARD_EXPIRED`), step 14 (`acceptedAttestationLevels`, default `["T2"]`) and Stage 7 (`verifierCardAddress`, per-call override). The login and notary paths keep their own capability checks. **Integrators:** a verifier that accepts wallet-signed messages must set `acceptedAttestationLevels: ["T1", "T2"]` (D17); the live login world does. Tests in `stage2-phase2-fields.test.ts` and `test_stage2_phase2_fields.py`.
- **Code:** `verifier/src/stages/stage2.ts`. Python: `stages/stage2.py`.
- **Fixed already:**
  - `chain_card_addresses` is exposed;
  - all three fields are enforced on the login path (`login/verify.ts:87-94`) and the notary contributor path;
  - S1 is handled for login services.
- **Still open in the general pipeline:**
  - capabilities, step 7 (`CAPABILITY_NOT_GRANTED`);
  - `valid_until`, step 8 (`SUBCARD_EXPIRED`);
  - `acceptedAttestationLevels`, step 14;
  - Stage 7, the recipient-set check. `addressed_to_verifier` is hard-coded `false`.
- **Coupling, which needs a decision:** wallet device sub-cards request `attestationLevel: 'T1'` (`wallet-sdk/.../wallet/deviceSubCard.ts:108-115`). The spec default accepts only `T2`, so enforcing step 14 rejects the wallet's own sub-cards. **Propose:** web device sub-cards are honestly T1, because web keys are software keys. The native app's Keychain/Keystore-wrapped key can claim T2. Verifiers that accept web-wallet messages list `["T1","T2"]`. **Decided (D17, 2026-12-06):** wallet sub-cards carry T1, and verifiers that accept wallet messages list `["T1","T2"]`.
- **Correction to the proposal (resolved 2026-12-06: option (a) applied, see `spec-change-T1.md`):** `subcards.md` §Attestation Tiers defines T1 as a key generated inside Secure Enclave or StrongBox that can't be extracted. ML-DSA-44 can't run in either, so no wallet sub-card key meets that, web or native. At best, native wraps a software key with a hardware key. The proposal's "native can claim T2" is also wrong, because T2 means App Attest or Play Integrity. Two ways to make the label honest: (a) redefine T1 as "held by the platform keystore or wrapped by a key that is; app binary not checked", or (b) add a software level below T1 for web and keep T1 for hardware-wrapped native keys.
- **Proving test:** both ports reject a missing capability, an expired sub-card and T1 under the default, and accept T1 when it's listed. Stage 7 gets positive and negative tests.

### G4: the app-sdk inbound message check: FIXED 2026-12-11 (D33)
- **Update 2026-12-11:** the spec did not already require this: `app_sdk.md` §9.2 accepted on any one signature by design. David chose D33: every signature must verify, and `trusted` plus per-signer problems report chain, scope, revocation, validity and policy. Only Messages (v1.1) calls this path; login and offers verify through `CardVerifier` directly.
- **Code:** `app-sdk/packages/app-sdk/src/messaging/inbound.ts:112-129`, unchanged since 2026-07-07. It accepts a message if **any** signature is valid. It ignores the chain, revocation, validity and policy results.
- **Fix:** accept only if **every** signer passes signature, chain-to-trusted-root, not revoked, currently valid and policy-compliant checks. Return a precise reject code for each.
- **Spec impact:** none. `app_sdk.md` §9.2 and §11 already require it.
- **Proving test:** reject cases for a revoked sender, a broken chain, a policy failure, and one valid plus one invalid co-signer.
- **Note:** v1 has no Messages (v1.1), but login and offers use the same path. Fix it in Phase 1 anyway, because the security review will read it.

### G5: the contract doesn't bind the signed payload to the calldata: FIXED in source, OPEN where deployed
- **Update 2026-12-14 (1.9):** step 1.7 added the H1 quorum fix and §6.0 chain and registry binding (PR 43), the audit's parser fixes (PR 44) and audit decisions D1 to D4 (PR 45). Nothing is deployed: the Sepolia redeploy is blocked (see the Phase 1 summary). `rotate_on_chain_key_scheme` is still unbound, with no guard test.
- **Code:**
  - 93a16a90 (6.4a, E-49) and 996d9b9f (6.4b) bind the payload on every card, sub-card, DNS, governance and upgrade write (the full list is in the audit transcript).
  - Unit tests: `protocol-types` (17). Devnode tests: `registry_write_gate.spec.ts` and `governance_payload_binding.spec.ts`.
- **Still open:**
  - Sepolia and the existing mainnet deployment (G-MAINNET) run the pre-E-49 logic until the W8 upgrade.
  - `rotate_on_chain_key_scheme` (`key_scheme_ops.rs:61-160`) is not bound, has no sequence or replay guard, and its ML-DSA check is a TODO. It's unreachable while `key_scheme_phase` is 0.
- **Fix:**
  - the W8 logic upgrade on Sepolia, and either the fresh mainnet deploy or W8 on mainnet (G-MAINNET);
  - bind `rotate_on_chain_key_scheme` and give it a sequence before any phase change, or explicitly defer it with a guard test proving it stays unreachable.
- **Proving test:** `registry_write_gate.spec.ts` against Sepolia after the upgrade (read-only probes where possible), plus a unit test that `rotate_on_chain_key_scheme` reverts while the phase is below 1.

### G6: `setupWallet` order: FIXED (order test added 2026-12-11)
- **Update 2026-12-14 (1.9):** the follow-up below is done. `setupWallet.test.ts` asserts the order with `invocationCallOrder` (PR 41).
- **Code:** `wallet-sdk/.../wallet/setupWallet.ts` registers the device sub-card (:361) before the backups (:412, :432). Fixed in d071d78a.
- **Follow-up:** `setupWallet.test.ts` doesn't assert the order. Add an `invocationCallOrder` assertion so it can't regress.

### G7 (F13): policy addressing: FIXED 2026-12-13 (PR 46)
- **Update 2026-12-14 (1.9):** the press derives the policy address as `keccak256(policy.recipient_pubkey)` (`policyAddressOf`), fixtures and scripts follow, and `policy_creation.spec.ts:462` proves a policy edit keeps its address. The runbook has the dev-data migration note. Not found: a live `include_children: true` login test.
- **Code:**
  - The press derives `policy_address = keccak256(policy CID)` (`press/src/handlers/issue.ts:153`, `open-offer.ts:132`).
  - The contracts accept any `bytes32`.
  - The verifier's login `include_children` walk mixes the two schemes (`verifier/src/login/chain.ts:131-158`).
- **Consequence:** editing a policy (a new CID) gives newly issued cards a different policy address.
- **Fix:** adopt the spec's scheme, where a policy is a card and its address is `keccak256(recipient_pubkey)`. Changes:
  - in the press, both handlers;
  - in governance `register_policy` payloads;
  - in the verifier's ancestor builder;
  - plus a migration note for dev data.

  It's best done before mainnet issuance, alongside G-MAINNET. This is the existing plan step 1.8.
- **Spec impact:** none, though the §8.1 F13 note gets removed.
- **Proving test:** a live-stack `include_children` login test; a policy edit keeps the address.

### G8 (F10): no KEM key on sub-cards: PARTIAL (deferred to v1.1)
- **Update 2026-12-14 (1.9):** still open. `deviceSubCard.ts` sets no `kem_pubkey`, so the v1 part of the fix below is not done.
- **Already done:**
  - The spec is closed: an optional `kem_pubkey` on SubCardDocument (28c3c158).
  - app-sdk emits it, and the notary reads it.
- **Still open:**
  - wallet device sub-cards don't set it (`deviceSubCard.ts:108-115`);
  - the verifier types lack it;
  - recipient lookup is injected.
- **Fix:** v1 sets `kem_pubkey` on device sub-cards now, which is cheap and avoids re-registering every v1 device in v1.1. Cross-device login and Messages stay v1.1.
- **Proving test:** `setupWallet` produces a sub-card with `kem_pubkey`, and the verifier parses it.

## Other gaps the audit found

### G9: React Native passkeys return no PRF output: CODE FIXED 2026-12-12, device check open
- **Status 12-12 (step 1.6):** `ReactNativePasskeyProvider` now requests PRF with the web salt on create and get (`react-native-passkey` 3.7.1) and returns `prfOutput`. If create reports `prf.enabled` with no output, it runs one follow-up assertion to get it. Where PRF is missing it returns no `prfOutput` and Wallet SDK's flows stop with their existing error; there is no non-PRF fallback (that would be a spec change). Still open: proving it on real iOS 18+ and Android devices in the 0.1 spike.
- **Code:** `sdk-providers-rn/.../PasskeyProvider.ts:40-44, 60-65` never returns `prfOutput`. `setupWallet` throws without it (`setupWallet.ts:246`). So **setup and recovery can't complete in the native apps.**
- **Fix:**
  - `react-native-passkey` PRF support, or a native module;
  - an extension check on iOS 18+ and Android (Credential Manager PRF);
  - a defined fallback where PRF is missing.
- **Spec impact:** `wallet_sdk.md` §5.3's note that the "web provider lacks PRF" is stale (web now reads PRF). Native's fallback may need a spec change (Checkpoint B).
- **Proving test:** the 0.1 runtime spike, per target. **Feed this into the 0.1 spike brief: it is the most likely Checkpoint A failure.**

### G10: the Python verifier lacks the card `expires_at` check: FIXED 2026-12-11
- Python Stage 4 now lapses on `expires_at` with `reason: "expired"` (`tests/stages/test_stage4.py`). Shared vector PMC-09 (expired primary card) added 2026-12-11, with PMC-10 (a T1 sub-card under the default levels, G3).
- **Detail:** TS Stage 4 rejects lapsed cards (`stage4.ts:142-152`, 2026-11-11). Python Stage 4 has no `expires_at` check, so the two ports disagree.
- **Fix:** port the check to Python.
- **Proving test:** a shared conformance vector with an expired card.

### G11: `readCardFields` does no verification: NOT-A-BUG, but a usage rule
- **Detail:** it decrypts the head only (`verifier/src/login/chain.ts:30-43`, exported).
- **Rule for SdkCore:** a card is shown as Verified only from a full `verifyCard` result, never from `readCardFields`. `readCardFields` may fill in the face while the status is `checking`.

### G12: the notary-side chain read doesn't check card signatures: OPEN
- **Detail:** the notary adapters (`verifier/src/notary/policy.ts`, `contributor.ts`) and the enclave's own read (`notary/runtime/crates/notary-cards`) work over a `CardWorld` that carries no PressAuthorizations, and the shared vectors in `notary/vectors/cards/` are unsigned. The TS adapters pass `checkCardSignatures: false` to Stage 3 so they stay in step with the Rust enclave.
- **Fix:** add press authorizations to `CardWorld`, sign the generated vectors (`gen-notary-conformance.ts`), and port the D24 checks to `notary-cards`. Then drop the opt-out.
- **Spec impact:** notary_lifecycle.md Appendix A.7 should name the signature checks.
- **D25 too (2026-12-11):** the contributor adapter also opts out of Stage 2 step 13a (`checkScopeAttenuation: false`), because the generated worlds carry no policy snapshots at real CIDs. Fix alongside the signatures: put each primary card's policy in the world at its CID, regenerate, port the check to `notary-cards`, then drop this opt-out too.

### G13: the DNS press is bootstrapped with an all-zero ML-DSA hash: OPEN
- **Update 2026-12-14 (1.9):** still open (`setup_dns.sh:92`). It must be fixed before the Sepolia redeploy's DNS setup, or DNS-press cards fail the D24 press-key check.
- **Detail:** `contracts/scripts/setup_dns.sh` authorizes the DNS press with `MLDSA_HASH` of zeros. Under D24 every card that press writes fails the press-key check.
- **Fix:** derive the hash from the DNS press's real ML-DSA key in the script, and re-run it on Sepolia (step 1.7).

### G14: key rotation may leave `past_keys` outside the holder's signature: TO CHECK
- **Detail:** in the press's targeted finalize path, the holder signs before `past_keys` is set, so a rotated card's `holder_signature` may not cover it, or may fail once it's added. Not reproduced yet.
- **Fix:** check against protocol-objects.md §1.0a; either sign after `past_keys` is set or list it as excluded.

### G15: Stage 2's app-certification chain isn't signature-checked: FIXED 2026-12-11
- Both ports now run the D24 checks on the app card, each ancestor and a registered root during the Stage 2 walk. A failure reports `INVALID_CARD_SIGNATURE` and `APP_CARD_CHAIN_NOT_TRUSTED` (so login maps it to `LOGIN_SERVICE_NOT_CERTIFIED`). The TS notary contributor adapter opts out, as with Stage 3 (G12).
- **Detail:** D24's checks run in Stage 3. The app card and login-service chains that Stage 2 walks only check sub-card and app signatures, not the card documents of the certification chain.
- **Fix:** run `checkCardSignatures` on each card Stage 2 resolves.

## Missing SDK functions (from step 0.3)

Each entry gives what exists today, followed by what's needed. Ordered by which wallet methods they block.

| # | Need | Exists today | Fix (package) | Spec | Blocks |
|---|---|---|---|---|---|
| M1 | Fetch an open offer from a claim link | Nothing; the press only has `POST /api/open-offer/claim`. OQ-WALLET-6 is still open. | Decide where offers are hosted (the press `GET /api/open-offer/:id`, or IPFS plus a link format), then add `fetchOpenOffer` (wallet-sdk) | **Yes**: close OQ-WALLET-6 (Checkpoint B) | `reviewInvite` (J1), so the whole hero flow |
| M2 | Read a card's display fields | `readCardFields` exists and is exported, in both ports | Use it for the face only (G11) | None | — (resolved) |
| M3 | Open-offer use count | `getOpenOfferCount` on chain; the only client is in the press (`press/src/chain/registry.ts:458`) | `getOpenOfferUseCount` in `verifier-rpc-provider` | None | J1 slots left, J3 "full" |
| M4 | A scoped unlock (derive the decryption key inside the call) | `acceptOpenOfferForExistingWallet` takes `decryptionKey`; callers derive it via the exported `deriveDecryptionKey` | Wallet-sdk functions that take the providers, derive, use and zero the key internally; stop exporting the raw derivation path to apps | Maybe (`wallet_sdk.md` §10 invariant 1 already implies it) | `acceptInvite` (existing wallet), `addSecurityKeyBackup` |
| M5 | A scoped `cancelRecovery` | `cancelRecovery(transport, recoveryId, masterSecretKey)` | `cancelRecoveryWithPasskey(providers, recoveryId)`, which re-derives the primary key internally. Bind a freshness value into the signed challenge too. | Small, `wallet_sdk.md` §5.6 | S2A |
| M6 | Account discovery on a fresh device | `initiateRecovery(transport, cardHash, backupId)` needs both. `PasskeyProvider.assert` returns no user handle (all three implementations), and the user handle is random at registration. | Set the passkey user handle to an account locator (not secret, not linkable across services), return `userHandle` from `assert` (app-sdk interface, web, RN), and add a wallet-service lookup | **Yes** (`wallet_backup_and_recovery.md`, `wallet.md`) | S2X "Use my passkey" |
| M7 | `recoverWallet` returns the recovered cards | Returns account and sub-card data only | Add the recovered cards' public addresses | Small | S2X result |
| M8 | Setup with no alert channel (D14) | `create-backup.ts:77-91` and `setupWallet.ts:131` both require one | Make the channel optional in the service and the SDK. Add an `updateNotificationChannels` route (M10). | **Yes**: `wallet.md` line 296 and `wallet_backup_and_recovery.md` preconditions (lines 144, 208) | J4 (the hero flow) |
| M9 | List backups and pending recoveries | Only get-by-id (session); pending recoveries are admin-only | Holder routes `GET accounts/:card_hash/backups` and `GET accounts/:card_hash/recoveries` (session), plus SDK wrappers | Small, `wallet.md` §7.4 | S2, S2A |
| M10 | Update alert contacts | No route | `PATCH accounts/:card_hash/backups/:id/notification-channels` (session), plus an SDK wrapper | Small | S2 |
| M11 | Paper backup | Nothing in spec or code (`BackupType` is `synced_passkey` / `yubikey`) | Design first: the format, how it wraps, the recovery path | **Yes**: a new spec section | S2 "paper", S2X "paper" |
| M12 | Resume a claim after restart | Not checked in this audit | Check whether `submitOpenOfferClaim` is idempotent by offer and holder; if so, store a resumable claim record | Maybe | J4S "we'll finish in the background" |
| M13 | Passkey-gated sub-card signing for login | Sub-card signing isn't tied to an assertion | SdkCore asserts, then signs, for v1. A combined SDK function later. | None | L1 (the second prompt) |
| M14 | Router registration with no invite `redirect` | Spec gap (card_login.md "Router Registration" needs a `next`) | Let `next` default to the wallet's own My Cards URL | **Yes**: card_login.md | The router learning a new wallet |

## Suggested order (feeds Phase 1)

1. **Decide** (David):
   - ~~G-MAINNET~~: decided, redeploy fresh (D16);
   - ~~G3's attestation default~~: decided, T1 (D17); T1 redefined as device-bound in the specs (`spec-change-T1.md`);
   - ~~M1, where offers are hosted~~: decided, the press (D18; `spec-change-offer-hosting.md`);
   - ~~M6, account discovery~~: decided and applied to the specs, an account locator in the passkey (D19; `spec-change-account-locator.md`);
   - ~~M11, whether paper backup is in v1~~: decided and applied to the specs, in v1 (D20; `spec-change-paper-backup.md`);
   - ~~M14, router registration with no redirect~~: decided and applied, the wallet's own page (D21).
2. **Verifier trust fixes, both ports, with shared vectors:** G-SIG and G1 together, then G3, then G10. These are what make "Verified" honest (Goal 2).
3. **Hero-flow unblockers:** M1, M8 (D14), M3, and M4 (it also removes a custody smell).
4. **Recovery:** M5, M6, M7, M9, M10; M11 if it's in v1.
5. **Contracts:**
   - G7 (policy addressing) and G5's `rotate_on_chain_key_scheme` guard, bundled with the `master → primary` field rename (strategic plan Open Question 2);
   - one contract diff for Checkpoint C, then a Sepolia redeploy or upgrade, and the fresh mainnet deploy in Phase 4 (D16).
6. **Hardening:** G4 (inbound every-signer check), the G6 order test, and G8 (`kem_pubkey` on device sub-cards).
7. **Native custody:** G9 (RN PRF) via the 0.1 spike. If PRF isn't available on a target, Checkpoint A applies.

Everything above maps to the Phase 1 steps in the implementation plan. Phase 1's step list should be re-cut against this order when it starts.

## Published versions (1.9)

**No Phase 1 code is published to npm.** The newest versions on npm are from 2026-08-10, before this plan started.

**Why.** The Deploy Pipeline (`.github/workflows/deploy-pipeline.yml`) fails on every push to main. All 77 of its runs on main have failed; none has succeeded. The `test / integration` job passes, then `Deploy (dev)` fails in `scripts/deploy-all.sh dev`. The run for 3ad4c3c (2026-08-10) still published all seven packages before failing later in that job. Every run since has failed at the first step, "publish verifier", so nothing after it runs.

- Latest run: 49243880931, on 88c27dd (2026-12-14). Four more runs checked, on f2fa4c8, faa69f8, a4a2020 and 1e0a09f, fail the same way. Logs for runs from August to October have expired, so I couldn't read their failing step.
- npm answers the `PUT` for `@membership-card-protocol/verifier` with `E404 Not Found`, after "Publishing ... with tag next and public access".
- The log has no provenance line. With npm Trusted Publishing (OIDC) working, npm prints one. So the OIDC token is most likely not being accepted. The likeliest cause is that the package's Trusted Publisher settings on npmjs.com don't match the workflow: they need GitHub Actions, repository `davidgljay/membership_card_protocol`, workflow `deploy-pipeline.yml`, environment `dev`. **David has to check and fix this on npmjs.com.** It is an inference from the log, not confirmed.

**Last published dist-tags** (`npm view @membership-card-protocol/<pkg> dist-tags versions --json`, 2026-12-14). Every package in `scripts/deploy-all.sh` is at the same two commits.

| Package | `latest` (01ed96d4, 2026-08-02) | `next` (3ad4c3c, 2026-08-10) |
|---|---|---|
| `verifier` | `0.1.0-dev.01ed96d4.1785635396` | `0.1.0-dev.3ad4c3c.1786378770` |
| `verifier-ipfs-provider` | `0.1.0-dev.01ed96d4.1785635759` | `0.1.0-dev.3ad4c3c.1786378791` |
| `verifier-rpc-provider` | `0.1.0-dev.01ed96d4.1785635793` | `0.1.0-dev.3ad4c3c.1786378800` |
| `app-sdk` | `0.0.1-dev.01ed96d4.1785636007` | `0.0.1-dev.3ad4c3c.1786378810` |
| `sdk-providers-web` | `0.0.1-dev.01ed96d4.1785636567` | `0.0.1-dev.3ad4c3c.1786378826` |
| `sdk-providers-rn` | `0.0.1-dev.01ed96d4.1785636605` | `0.0.1-dev.3ad4c3c.1786378843` |
| `wallet-sdk` | `0.0.1-dev.01ed96d4.1785636619` | `0.0.1-dev.3ad4c3c.1786378862` |

The dev pipeline publishes under the `next` tag. The plan's 1.9 text says `dev`; there is no `dev` dist-tag on npm.

**Pinned versions:** none yet. Once the publisher settings are fixed and the pipeline is green, the Phase 1 versions get pinned here, `dev-tests` runs, and 1.9 is done.
