# Update Codes — Canonical Registry

**Version:** 0.2 (draft)
**Date:** 2026-06-14 (amended 2026-12-31)
**Status:** Canonical  
**Amended 2026-11-11 (notaries):** added codes 820 and 920 (propagated revocations of notary-derived cards).  
**Amended 2026-11-08 (card login):** added code 302 (preferred services update) and code 520 (login service card domain binding).

> **Revised 2026-12-31 (Phase 4.1, version 0.2; was 0.1).** Codes 102/103 (72-hour recovery window) and 510-512 (`active_subcards`) superseded; 520 replaced by the login-site list for alpha; historical-signature semantics point to `private_card_format.md §7.1`.

This is the authoritative registry of update codes for the Card Protocol. All other documents that reference specific codes cross-reference this registry. Before using any new code in a specification, add it here first.

---

## Code Ranges

| Range | Semantics | Entry type | Card status after |
|---|---|---|---|
| 1xx | Positive update — the holder has earned additional standing, often by linking to a new card (e.g. a promotion). | `field_update` | Active |
| 2xx | Positive context — an annotation indicating the holder is deserving of additional trust; no field changes implied. | `field_update` | Active |
| 3xx | Neutral update — a field change with no trust implication (e.g. a `valid_until` refresh). | `field_update` | Active |
| 4xx | Neutral context — pertinent information added for verifiers that carries no positive or negative trust signal. | `field_update` | Active |
| 5xx | Programmatic update — an automated field change triggered by protocol or policy logic, not relevant yo the trustworthiness of the card. | `field_update` | Active |
| 6xx | Negative context — an annotation suggesting reduced trustworthiness that does not yet warrant revocation. | `field_update` | Active |
| 7xx | Negative update — a field change that reduces the holder's privileges (e.g. removing admin rights). Within the 7xx range, lower subcodes indicate the reduction is honorable (retiring with distinction); higher subcodes indicate it is less so. | `field_update` | Active |
| 8xx | Quiet revocation — the card is revoked; the holder is not considered an active risk to other communities. The holder's standing in other contexts is unaffected by this revocation alone. | `revocation` | Revoked |
| 9xx | Loud revocation — the card is revoked and the holder may pose risks to other communities. Verifiers operating multi-card communities may wish to notify issuers of other cards they have seen this holder use. | `revocation` | Revoked |

Entries with codes 1xx–7xx use `field_updates` and do not carry an `effective_date`; the update takes effect at the time it is posted. Entries with codes 8xx–9xx are revocations and carry an `effective_date` that may be earlier than the posting date — the updater is asserting when the relevant condition began.

---

## Defined Codes

### 1xx — Positive Updates

> **Changed 2026-12-31:** code 102 (issuer-initiated recovery with a 72-hour pending window) and 103 (holder cancellation) are superseded: an issuer-signed link moves an identity at once, limited by a per-issuer daily limit (`private_card_format.md §7.3`; `key_rotation.md §2.6`). Codes 100 and 101 set a holder-claimed link, which moves nothing unless the issuer signs.

| Code | Meaning | Authority |
|---|---|---|
| 100 | Linked successor — planned key rotation or advancement (holder-initiated); sets the `successor` field with a mutable pointer to the new card | `{ "is_holder": true }` |
| 101 | Linked successor — emergency rotation (holder-initiated; prior key potentially compromised); sets the `successor` field | `{ "is_holder": true }` |
| 102 | Linked successor — issuer-initiated card recovery; sets the `successor` field with a 72-hour pending window | `{ "is_issuer": true }` |
| 103 | Issuer-initiated recovery rotation cancelled by holder; references the pending code-102 entry by log CID | `{ "is_holder": true }` |

**Notes on 1xx:**
- Codes 100 and 101 are holder-initiated; code 102 is issuer-initiated; code 103 is holder cancellation of a pending issuer-initiated rotation.
- A code-102 entry carries a `pending_until` field and is not effective until that timestamp elapses without a code-103 cancellation.
- Codes 100 and 101 are used for primary card key rotation; see `key_rotation.md §2.3` and `§2.4`. Codes 102 and 103 are used for the issuer-recovery flow; see `key_rotation.md §2.6`.

### 2xx — Positive Context

| Code | Meaning |
|---|---|
| 200 | Positive annotation — general commendation or trust endorsement |

### 3xx — Neutral Updates

| Code | Meaning |
|---|---|
| 300 | Neutral field update — general |
| 301 | Valid-until refresh |
| 302 | Preferred services update — sets a policy card's `preferred_services` (`protocol-objects.md §2`). Authority per the policy's `update_policy` for the field (default `{ "is_holder": true }`). Wallets refresh cached service lists on seeing it. Added 2026-11-08. |

### 4xx — Neutral Context

| Code | Meaning |
|---|---|
| 400 | Neutral annotation — informational note for verifiers |

### 5xx — Programmatic Updates

> **Changed 2026-12-31:** 510, 511 and 512 are retired for sub-cards: there is no `active_subcards` field. Sub-cards use hash-only registry entries and deregistration (design `plans/private-card-format/design-subcards-open-offers.md §1.7`). Code 520 (domain binding) is replaced for alpha by the committee-signed login-site list (`press_registry.md §8.1`).

| Code | Meaning | Authority |
|---|---|---|
| 500 | Programmatic field update | Per governing policy's `update_policy` |
| 510 | Subcard addition — adds one pubkey to the holder's own `active_subcards` | `{ "is_holder": true }`, hardcoded |
| 511 | Subcard removal — deletes one pubkey from the holder's own `active_subcards` | `{ "is_holder": true }`, hardcoded |
| 512 | Subcard key rotation — atomically replaces one pubkey in `active_subcards` with a new one | `{ "is_holder": true }`, hardcoded |
| 520 | Domain binding — sets a login service card's `domain_binding` to a `DomainBindingAttestation` signed by the domain's full-domain DNS admin card. Once only. Added 2026-11-08. | `{ "is_holder": true }`, hardcoded, plus a valid attestation (`protocol-objects.md §1.1, §17`) |

**Notes on 510/511/512:**
- These three codes are **hardcoded to holder-only authorization** — `{ "is_holder": true }` — and are **not policy-configurable**. No policy's `update_policy` may loosen, tighten, or reassign authority over these codes; this is a hard protocol limit for this version of the protocol (see `subcard-registry-strategic-plan.md`'s resolved open questions for rationale). This distinguishes 510/511/512 from code 500, whose authority is policy-defined.
- These codes apply **only to entries on the primary card's own log** — they record changes the holder makes to their own `active_subcards` directory (`protocol-objects.md §1.1`). They are never posted to a **sub-card's** own log: 5xx updates targeting a sub-card's log remain prohibited per `process_specs/subcard_creation_policy.md §Update Card Content`. A press or verifier encountering a 510/511/512 entry on a sub-card's log rejects it as malformed; encountering one on the primary card's log not signed by that card's own holder key rejects it as unauthorized.
- Code 512 is a single atomic entry (one old pubkey out, one new pubkey in), not a 511+510 pair — this preserves rotation as one logical operation with one log entry rather than a brief window where the directory reflects neither the old nor the intended final state.
- **Code 520** follows the same hardcoded holder-only pattern, applies only to cards under the login service branch, and may be posted at most once per card (`press.md §5.3` step 4a, error `P-28`). It is how a login service card gets bound to a domain for card login (`process_specs/card_login.md` Phase 0).
- See `protocol-objects.md §1.1` for the `active_subcards` field definition and `subcards.md` for the sub-card lifecycle these codes support.

### 6xx — Negative Context

| Code | Meaning |
|---|---|
| 600 | Negative annotation — concern noted; revocation not yet warranted |

### 7xx — Negative Updates

Within the 7xx range, lower subcodes indicate more honorable circumstances; higher subcodes indicate less so. A 700 is a dignified retirement; a 760 is rights removed following misconduct.

| Code | Meaning |
|---|---|
| 700 | Privilege reduction, honorable — retiring from a role after exemplary service |
| 750 | Privilege reduction, procedural — termed out of a responsibility; no negative implication |
| 760 | Privilege reduction, unfavorable — rights removed following misconduct, short of revocation |

### 8xx — Quiet Revocations

| Code | Meaning |
|---|---|
| 800 | Quiet revocation — role ended; departed in good standing |
| 801 | Quiet revocation — voluntary surrender by holder |
| 810 | Quiet revocation — this card's signing key compromised |
| 811 | Quiet revocation — sub-card lost or stolen (this card only) |
| 820 | Quiet revocation — propagated: the source credential behind this derived card ended. Posted by a notary under `sealed_link` (`process_specs/derived_card_revocation_propagation.md`) when the source card received an 8xx. Added 2026-11-11. |

**Notes on 8xx:**
- Code 811 applies to a specific sub-card (device-bound, app-specific credential). It does not revoke the holder's primary card or other sub-cards. See `key_rotation.md §1.3`.
- Code 810 applies when the primary card signing key of a card is believed compromised. See `key_rotation.md §2.5`.
- Code 801 is holder-initiated voluntary surrender, e.g. when performing a planned key rotation (the old card is surrendered after the successor is established).

### 9xx — Loud Revocations

| Code | Meaning |
|---|---|
| 900 | Loud revocation — credential obtained under false pretenses |
| 901 | Loud revocation — policy violation identified post-issuance |
| 910 | Loud revocation — full wallet compromise suspected |
| 911 | Loud revocation — bad actor or harmful conduct |
| 920 | Loud revocation — propagated: the source credential behind this derived card was revoked loudly. Posted by a notary under `sealed_link` when the source card received a 9xx. The source subcode is deliberately not copied. Added 2026-11-11. |

**Notes on 820 and 920:** These are posted only on notary-derived cards (`protocol-objects.md §2.2`), by the issuing notary card, as permitted by the template policy's `revocation_permissions`. They keep whether the source revocation was quiet or loud, but never the reason, which a reduced card is meant to withhold. A template policy may instead fix one code for all propagated revocations (`revocation_propagation.derived_code`). Historical semantics follow the range: 820 like 8xx, 920 like 9xx.

**Notes on 9xx:**
- Code 910 signals that both the primary card key and one or more sub-card keys may be compromised. See `key_rotation.md §5`.
- 9xx revocations are a signal, not an automatic action, against other cards held by the same identity. Propagation is a social protocol, not cryptographic enforcement.
- The default `revocation_permissions` allows issuers to issue any 9xx code; holders may only issue 910 (self-compromise) if the policy explicitly permits it. See `card_protocol_spec.md §1`.

---

## Historical Signature Semantics

> **Changed 2026-12-31:** for the effect of an ancestor's revocation on the cards it issued, use the table of `private_card_format.md §7.1` and `process_specs/card_validation.md` Stage 4: a card whose version 0 was certified before the ancestor's effective date stays valid; a revocation carries only an effective date; the earliest effective date governs, and only the card above (or, if it is revoked, the next card up that is not revoked) may backdate.

| Range | Historical signatures |
|---|---|
| 1xx–7xx | Fully trusted; the card was not revoked at any point. |
| 8xx | Trusted before effective date. The revocation signals a change of state, not a claim that prior actions were invalid. |
| 9xx | Trusted before effective date; suspect or invalid on or after it. Verifiers should apply judgment based on the subcode and context. |

---

## Adding New Codes

To define a new code:
1. Choose a code in the appropriate range (1xx–9xx).
2. Add it to the relevant table in this document with a clear, unambiguous meaning.
3. Update any specification documents that use the new code to reference this document.
4. Within each hundred, use lower numbers for more favorable outcomes and higher numbers for less favorable ones (consistent with the 7xx convention).

---

## Cross-References

- `card_protocol_spec.md §Background Concepts — The Update & Revocation Code System` — range descriptions, verification semantics, and historical signature semantics
- `key_rotation.md §8.2` — 1xx codes (100–103) for key rotation
- `key_rotation.md §1.3` — code 811 for sub-card emergency rotation
- `key_rotation.md §2.5` — code 810 for primary card key compromise
- `key_rotation.md §5` — code 910 for full wallet compromise
- `process_specs/derived_card_revocation_propagation.md §6` — codes 820 and 920 for propagated revocations
