# Implementation plan: single-press alpha on the private card format

Strategic plan: [strategic-plan.md](strategic-plan.md). Specs: `specs/private_card_format.md`, `specs/press_registry.md`, `plans/chain-risk-decision.md` ("H in detail"). Branch base: `press-registry-spec`.

**Executors.** S = Sonnet (`wallet-builder` for code, a general Sonnet agent for reading and writing). O = Opus (`wallet-reviewer`, fresh context, for ★ steps). D = David.

## Coupling check (answers decision 3)

The wallet and SDKs do **not** touch card encryption only through the verifier and presses. On `press-registry-spec` they also have their own assumptions about the old format:

| Where | What it assumes |
|---|---|
| `wallet-sdk/src/cards/readCard.ts` | Decrypts a card head with a public key; reads `ancestry_pubkeys[0]`; fetches policy from IPFS |
| `wallet-sdk/src/offers/offerVerification.ts`, `app-sdk/src/offers/targetedOffer.ts` | Offers carry `ancestry_pubkeys`; issuer key resolved as keccak256 of a pubkey equal to `issuer_card` |
| `wallet-sdk/src/matrix/discovery.ts`, `wallet-service/src/matrix/room-discovery.ts` | Fetch policy documents from an IPFS gateway; "can't decrypt a card's document" logic |
| `wallet-service/src/ipfs/fetch-subcard-document.ts`, `auth/subcard-uuid-signature.ts` | Resolve sub-cards from chain plus IPFS |
| `app-sdk/src/verification/CardVerifier.ts` | Uses IPFS provider for the verifier |
| `notary`, `press` | Heaviest users of card keys and IPFS |

So the plan includes a bounded adapter step (Phase 6): change these call sites to go through a new verifier/press client interface, and keep everything else unchanged. Any wallet change beyond that is out of scope and gets flagged.

## Clarification checkpoints (pause and ask David)

- **CP-A, after Phase 0:** present the conflicts list; decisions needed before any design.
- **CP-B, after Phase 2:** present sub-card and open-offer design questions.
- **CP-C, end of Phase 3:** batched security review questions. Stop immediately (not batched) if a finding would change a decided item in spec §1.1.
- **CP-D, before Phase 4 merges:** the revised spec set for approval.
- **CP-E:** before any deploy to a Cloudflare account, any change to a shared dev environment, or deleting existing dev data or branches.
- **CP-F:** if a phase uses more than about 3 hours of agent time, or tests fail after 5 runs of the same command.
- Never push to a branch other than the session branch, and never merge, without David's say.

## Phase 0: Full spec review (no code)

**0.1 Read and inventory** (S). Read both new specs and every spec in private_card_format §9 (`ARCHITECTURE.md` ADR-006, `object_specs/ipfs_card.md`, `protocol-objects.md` §1-5, `key_rotation.md`, messaging, login, `card_login.md`, `subcards.md`, open-offer specs, `registry_contract.md`, `press.md`). For each, list statements that the new format breaks. Context: those files, `plans/TODO.md`. Done when: `plans/private-card-format/review-1-inventory.md` lists each conflict with file and section.

**0.2 Consistency between the two new specs** (S). Compare `press_registry.md` and `private_card_format.md`: entry formats, who reads, `n=1,f=0` path, governance record, revocation priority, time. Done when: `review-2-internal.md` lists contradictions and undefined terms.

**0.3 Code coupling survey** (S). Extend the table above to every package (press, notary, verifier, SDKs, wallet-service, dev-tests, integration_tests) with file-level call sites. Done when: `review-3-code-coupling.md` exists with counts and a proposed adapter boundary.

**0.4 Edge-case hunt** (S). Walk the spec's tests (§12) and §2 flows looking for unforeseen problems: lost ties, ancestor key staleness, sub-cards, open offers, alpha one-press behaviours (what "two readers" means with n=1), key change while revoking, re-certification of single-signature certs, time and deadlines without chain time. Done when: `review-4-edge-cases.md` exists.

**Phase 0 Milestone Review** (S, then D at CP-A). Context: the four review files, strategic plan. Done when: one merged conflict list with proposed resolutions, duplicates removed, and a summary at `milestones/private-card-0-summary.md`.

## Phase 1: Risk spikes (code, throwaway)

**1.1 did:webvh with ML-DSA-44** (S ★ review O). Spec test 15: create a DID using only ML-DSA-44, change keys with a next-key commitment, move host, resolve. Investigate the earlier error with `@interop/did-method-webvh`. If it can't be solved within a day, adopt decision 4: ML-DSA plus an extra Ed25519 key per card. Context: spec §3, library docs, `spikes/`. Done when: a passing script or a written conclusion with the fallback demonstrated.

**1.2 Key-committing encryption** (S, ★ review O). Choose a scheme (spec §4.2 requires commitment), implement a prototype, and show test 5 (a blob opening as two cards is rejected). Context: spec §4.2, `@noble/ciphers` usage already in the repo. Done when: scheme chosen with a one-page rationale and test passing.

**1.3 Durable Object feasibility** (S). One DO as the single press: append-only certificate log, blob store, atomic version check. Core logic in a runtime-neutral package with a DO adapter and a Node adapter. Done when: a demo that rejects two concurrent updates to the same version.

**Phase 1 Milestone Review** (S). Outputs consistent (key sizes, hash functions, encodings). Done when: summary in `milestones/private-card-1-summary.md`, and the DID and encryption choices are recorded.

## Phase 2: Design for sub-cards and open offers

**2.1 Draft the design** (S, ★ review O). Give sub-cards and open offers DIDs and content keys in the new format; cover sharing, revocation by the parent, deregistration that cannot be erased, offers that must be readable by an unknown acceptor. Context: `subcards.md`, open-offer specs, private_card_format §2, §5, §10, review files. Done when: a draft spec section plus a list of questions.

**CP-B** (D). Answer the questions.

**2.2 Finalize** (S). Fold answers into the draft. Done when: draft marked ready for security review.

## Phase 3: Security review

**3.1 Threat model** (O). Cover each party in spec §8, plus sub-cards and open offers: malicious press, holder, issuer, verifier, relay, DID host, former viewer, community that rotates keys. Context: both specs, review files, phase 1 and 2 outputs, `plans/security-audit` style used for 1.7. Done when: `security-review.md` with findings rated high/medium/low.

**3.2 Targeted checks** (O). Fetch-token derivation, registry-hash linkability, revocation indistinguishability (test 13), ancestor-list tampering (test 12), issuer key backup (test 14), replay across card versions, DID host enumeration, Durable Object single-press trust and backup exposure, an alpha press that reads every card. Done when: each has a verdict.

**3.3 Batched questions** (D at CP-C). Stop earlier only on findings that touch §1.1 decisions.

**3.4 Spec fixes** (S). Apply accepted fixes. Done when: every high and medium finding is resolved or accepted by David in writing in `security-review.md`.

**Phase 3 Milestone Review** (O). Outputs consistent with phase 0 conflicts and phase 2 design. Done when: security sign-off paragraph.

## Phase 4: Spec revisions

**4.1 Update affected specs** (S). Apply the resolved conflict list to ADR-006, `ipfs_card.md`, `protocol-objects.md`, `key_rotation.md`, messaging, login, subcards, offers, `press.md`, registry docs. Done when: no remaining statement in `specs/` says the public key decrypts a card (grep check), and a changelog is written.

**4.2 Test specification** (S). Turn spec §12's tests (18 when this step was written; the spec now lists tests 1 to 257 with the phase 2 and 3 additions) into a numbered test matrix with the package each belongs in. Done when: `plans/private-card-format/test-matrix.md` exists.

**CP-D** (D approves the revised specs).

**Phase 4 Milestone Review** (S). Cross-check spec set against test matrix. Done when: summary written.

## Phase 5: Press (single-press alpha)

Each step is test-first, one PR into `press-registry-spec`.

**5.1 Core library** (S). Blob and proof formats, registry entry, update header, content-key sealing, DID resolution with the phase 1 choices, policy check, revocation order priority. Done when: unit tests for tests 1, 2, 5, 9, 12, 13, 14 pass.

**5.2 Press service on Durable Objects** (S ★ review O). `n=1,f=0`: one certificate signature, the press as both readers, append-only log, serve DID log and blob (fetch token if adopted), deletion orders (tests 6, 17, 18), revocation priority (test 8). Node adapter for local runs. Done when: tests 4, 6, 8, 16, 17, 18 pass against the DO adapter in miniflare and the Node adapter.

**5.3 Governance record and backup** (S ★ review O). Governance record format with press list (one press), root policies, committee keys; scheduled off-site backup of the press store and a tested restore. Done when: restore drill passes. **CP-E** before anything is deployed.

**5.4 Sub-cards and open offers on the press** (S). Per phase 2 design. Done when: their tests pass.

**Phase 5 Milestone Review** (S). Check formats against spec and test matrix. Done when: summary written.

## Phase 6: Verifier, SDKs, wallet-service

**6.1 Verifier** (S ★ review O). Implement spec §2.3 (including "can't open the latest version: don't rely", test 7, and ancestor keys, tests 10, 11). Done when: verifier tests pass.

**6.2 Adapters at call sites** (S). Change only the call sites in the coupling table to use a new press and verifier client interface. Do not add UX decisions to SDKs (your 2026-12-16 rule): return structured results and codes. Done when: SDK and wallet-service existing tests are updated and green, and a diff shows no unrelated changes.

**6.3 Integration** (S). Full end-to-end in `integration_tests`: create, show through a logging relay (test 3), update, revoke, key change, delete. Done when: all matrix tests pass together (rows 1 to 257, plus the rows 258 onward added in Phase 4). Re-run only failing tests while fixing.

**6.4 Beta path proof** (S). Test environment where the governance record adds a second press; no card, DID or verifier change needed. Done when: that run passes.

**Phase 6 Milestone Review** (O). Done when: one-page alpha readiness note: what alpha gives up (spec's alpha list), what is tested, what is left.

## Notes

- Token plan: Phases 0, 1.3, 4, 5.1, 5.4, 6.2, 6.3 are Sonnet-only; Opus is used for 1.1/1.2 review, 2.1 review, all of Phase 3, 5.2/5.3 and 6.1 review, and the final milestone.
- Open questions (strategic plan) are carried here: fetch token, draft did:webvh, DID host owner, update-timing visibility, revoked-card revival. They are settled in Phase 0 and Phase 3; until then use the spec's proposals.
