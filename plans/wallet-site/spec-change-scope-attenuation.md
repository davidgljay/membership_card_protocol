# Spec change summary: scope attenuation means capabilities (G1 step 3e)

**Status:** approved by David and applied to the specs, 2026-12-11 (D25): `protocol-objects.md` §2, §16; `card_verifier.md` §7.2 step 13a, §7.3, §9; `card_validation.md` step 15e; `card_protocol_spec.md`; `subcards.md`; `press.md` §5.4 (`P-32`); `wallet_sdk.md` §6.3.

## The problem

`card_verifier.md` §7.3 step 3e (and `card_validation.md` step 15e, `card_protocol_spec.md` step e) says:

> Confirm scope attenuation: the sub-card's registered scope does not exceed the primary card's scope at registration time (using `registration_log_head` from the on-chain `SubCardEntry`).

No spec defines a card's or a sub-card's "scope", so there is nothing to compare. The step also sits in Stage 3's card chain walk, where there's no sub-card. Neither verifier implements it.

## Proposed change

1. **Scope is a sub-card's `capabilities`.** A sub-card's scope is the set of message types in its `capabilities` (`protocol-objects.md` §16). Its `limitations` only narrow that further, so they aren't part of the check.
2. **A policy says what its cards' sub-cards may be granted.** `PolicyCardDocument` (`protocol-objects.md` §2) gains an optional field:

   | Field | Type | Required | Description |
   |---|---|---|---|
   | `subcard_capabilities` | `array of text` | No | The message types that a sub-card of a card under this policy may carry in `capabilities`. Absent means no limit. An empty array means its cards can't authorize sub-cards that sign anything. |

3. **The check.** The primary card's scope is its policy's `subcard_capabilities`, read from the policy snapshot at the primary card's `policy_id`. That snapshot is immutable and is the one that governed the card when the sub-card was registered. Every entry in the sub-card's `capabilities` must be in it. On failure, the verifier hard-rejects with the new code **`SUBCARD_SCOPE_EXCEEDED`** and records `scope_clean: false`.
4. **Where it runs.** The step moves from Stage 3 to Stage 2, as **step 13a** (after the on-chain active check), because it's about the sub-card and Stage 2 already has both documents. Step 3e is removed from Stage 3, `card_validation.md` step 15e becomes a pointer to Stage 2, and `card_protocol_spec.md`'s step e does the same.
5. **Early gates.** The wallet refuses to countersign a `SubCardDocument` whose `capabilities` exceed the primary card's policy (`subcards.md` Step 3, `wallet_sdk.md`). The press refuses to register one (`press.md` §5.4, new check `P-32`). The runtime verifier check stays the authority, as with the app-certification walk.
6. **`registration_log_head`'s role.** It stays on chain as the audit snapshot. The check doesn't need to read it, because a card's `policy_id` can't change after issuance.

## What it costs

- **Verifier, both ports:** one policy snapshot fetch per sub-card signature. Stage 5 fetches the same snapshot for the primary card, so a caching IPFS provider pays once.
- **Press and wallet-sdk:** the same subset check before registering or countersigning.
- **Policies:** none must change. Without the field, nothing is limited, so existing policies, wallet device sub-cards and server cards keep working. A community that wants to limit what apps can sign for its members adds the field to a new policy version.
- **No contract change.**

## Not changed

- `limitations` stay as they are, and the verifier still doesn't enforce them (a separate TODO in `stage2.ts`).
- The login service scope rule (step 16f) is unchanged; it's about which card may be `app_card`, not capabilities.

## Spec edits on approval

- `protocol-objects.md` §2 (the field) and §16 (verifier chain walk list: new step after (10)).
- `card_verifier.md` §7.2 (step 13a), §7.3 (remove 3e), §9 (`SUBCARD_SCOPE_EXCEEDED`).
- `card_validation.md` step 15e, `card_protocol_spec.md` step e.
- `subcards.md` (Step 3 wallet check, Step 5 press check, acceptance criteria), `press.md` §5.4 (`P-32`), `wallet_sdk.md` (countersign check).
