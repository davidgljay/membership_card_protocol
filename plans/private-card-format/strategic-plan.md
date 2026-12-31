# Strategic plan: single-press alpha on the private card format (option H)

Companion: [implementation-plan.md](implementation-plan.md) (written after the open questions below are answered).
Sources: `specs/private_card_format.md` v0.3, `specs/press_registry.md` v0.2, and "H in detail" in `plans/chain-risk-decision.md`, all on branch `press-registry-spec` (spec-only today: 4 files, no code).

## Goals

1. **A reviewed, internally consistent spec set.** The private card format and press registry have no unresolved contradictions with each other or with the specs they would replace.
2. **A format that has survived a real security review.** Content keys, the two-reader check, revocation, deletion and the chain of trust are examined for attacks before anything is built.
3. **A working single-press alpha (n=1, f=0)** that a few trusted communities can use: create, show, check, update, revoke, delete.
4. **A path to the six-press beta without redoing cards, DIDs, keys or verifiers.**

## Rationale

1. The branch changes ADR-006, `ipfs_card.md`, `protocol-objects.md`, `key_rotation.md`, messaging and login (spec §9). Fixing contradictions on paper is far cheaper than after code exists.
2. This format puts the card's secrecy in one content key that many parties hold. Mistakes here (key commitment, revocation leaks, press access build-up) can't be patched by upgrading a contract later, and cards already issued keep their keys.
3. Alpha removes the chain problem (Stylus activation pause) without a Solidity port, and needs no five or six operators. It also lets the highest-risk unknowns, did:webvh with ML-DSA and the encryption scheme, be tested early.
4. Alpha-to-beta is only cheap if the alpha already uses the final formats. Anything alpha-only (single signature certificates aside) becomes migration debt.

## Key objectives

**Goal 1**
- Every document in spec §9 plus `press_registry.md` is read, and a written list of conflicts, gaps and undefined behaviours exists, each with a resolution or an owner decision.
- Open questions §11.1-11.6 each have a decision or a stated alpha default.

**Goal 2**
- A security review document covers each trust boundary in the spec's §8 table and each of the 18 tests in §12, with findings rated and each either fixed in spec or accepted by David in writing.
- Specific checks done: key-committing encryption choice, fetch-token derivation, registry-entry linkability, ancestor-list handling, revocation priority inside the press.

**Goal 3**
- All 18 tests in spec §12 exist as automated tests and pass (tests 15 and 16 first).
- An alpha press runs with an off-site backup, and a restore from backup is demonstrated.

**Goal 4**
- A governance record adds a second press in a test environment without changing any card, DID or verifier code.

## Decisions (David, 2026-12-30)

1. Sub-cards and open offers are in scope: design them for the new format, asking questions as they come up.
2. Existing cards and dev data can be discarded. Alpha starts empty.
3. Wallet and SDKs should touch this change only through the verifier and presses. **Checked: they do not.** See implementation plan, "Coupling check".
4. If ML-DSA does not work in did:webvh, add an extra (Ed25519) key. This is a good pattern for cards anyway.
5. Security-review questions are batched.
6. The press runs as a Cloudflare Durable Object, with the core code runnable elsewhere.
7. Plans live in the repo `plans/` directory.

## Assumptions (flagged, not asked)

- Work is done on branches off `press-registry-spec`, with PRs back into it. Pushes go to the session's `claude/` branch until you say otherwise.
- Phases run on Sonnet (`wallet-builder`); the security review and security-critical steps get an Opus reviewer (`wallet-reviewer`).
- Domains (DNS) stay out of scope. Notary read-gating and the earlier per-version deletion proposal stay out; the §6 deletion order is in.

## Open questions

The seven intake questions are answered above. Still open from the spec itself (spec §11) and to be settled during the review: fetch-token requirement, dependence on a draft did:webvh, who owns the DID host address, visibility of update timing to anyone who knows a DID, whether a revoked card can be revived, and the sub-card and open-offer design (now in scope).
