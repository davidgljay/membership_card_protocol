# Beta spikes (not alpha work)

**Date:** 2026-12-31. None of these is built or planned for the alpha. Each is a question to answer before it becomes a design.

## 1. Notary checks the card for the press

**Idea.** A press outsources card checking to a notary. The notary confirms that the card matches the policy, signs a confirmation, and deletes the content keys it used. The press then never accumulates content keys.

**Analysis**
- It moves key accumulation from the press to the notary. It does not remove it: the notary still sees the card and every ancestor card for the moment of the check.
- Deletion is a promise unless the notary runs in attested hardware (AWS Nitro Enclaves or similar) with a published image and attestation the press checks.
- It adds a dependency to every write: a notary outage, delay or refusal blocks updates.
- Chain checks involve the whole chain, so the notary needs the keys of every ancestor, not only the card's.
- Notaries already exist to delete things (`specs/object_specs/notary_host.md`), so the shape fits.

**Questions for the spike**
1. What exactly does the confirmation sign (card id, version, policy hash, chain hash, time), and how long is it valid?
2. Can the press verify the notary's attestation, and who runs the notary?
3. What happens on a notary outage: refuse writes, or fall back to the press's own check?
4. Is the confirmation enough for the verifier, or only for the press?
5. Latency and cost per write, including long chains.
6. Does the notary learn more than the press would (it sees every press's checks)?

## 2. Signed time relay (time source option C)

A relay that serves signed time (Roughtime or NTS) as a third time source for the press, beside its own clock and the outside sources. Questions: who runs it, how the press pins its key, and whether it changes the OPEN/DEGRADED rule in `press_registry.md §10`.

## 3. Multi-press voting

Several presses agree on each update (beta architecture, rows 260 to 266 of the implementation plan). Questions: how many readers hold a content key, how a lone press is outvoted, and which privacy claims change (`private_card_format.md §8`).

## 4. Per-card wallet accounts

Each card has its own backup and message channel, with no account that groups cards. The question is what a per-card backup holds and how a holder recovers many cards without any service learning that they belong together.

## 5. Notary-issued cards

A card issued through a notary rather than by a press or issuer directly. Questions: who signs, what the notary deletes, and how a verifier tells such a card.
