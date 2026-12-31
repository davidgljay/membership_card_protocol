# Phase 3 decisions (David, 2026-12-30), from plans/private-card-format/security-review.md

Final:
- **Q1** Recovery may keep the same DID when an offline recovery key was committed in advance. Required for issuer, policy and root cards; optional for members. Recovery key off the wallet (YubiKey or paper).
- **Q3** The app list and login-site list are signed by separate limited keys (not the press key, not the committee root). They cannot change presses, roots or the committee. Lists carry a version and an expiry.
- **Q4** Only an **issuer-signed** link moves an identity to a new card; the 72-hour wait is NOT required. A holder-only link is "claimed by the holder" and moves nothing. The new card must verify fully by itself, same issuer and policy, naming the old card. Sub-cards, issuer rights and offers never follow a link.
- **Q5** Accept that a community key change does not reliably cut people off from community cards; say so clearly and avoid such changes in alpha.
- **Q7** NO redacted-latest-version power on a revoked card (it could be abused). Consequence recorded as an accepted risk: harmful content in the latest version of a revoked card, or of a card whose hostile holder won't update, cannot be removed.
- **Q8** Alpha uses ML-DSA only for DIDs, with the Ed25519 update-key fallback available if the draft breaks.
- **Q9** An independent holder of the hourly press log checkpoints and governance records is required (a second trusted person or a community) and acts as press auditor.
- **Q10** Governance records last 90 days; trust-reducing actions remain allowed after expiry.

Pending owner answer (apply as "[pending owner]" and do not finalize): **Q2** committee 2-of-3 keys; **Q6** length of the revocation freeze (reviewer proposed 7 days, renewable).

Also: David asked for a SECOND full security review after these changes are applied (Phase 3.5), and a final one after the build.

## Follow-ups (David, 2026-12-30 evening)
- **Q2** committee 2-of-3: accepted ("Good"). A second key holder must be named (open).
- **Q3** accepted.
- **Q7 follow-up:** a revoked card stays updatable by the parties its policy allows (not the holder), always remaining revoked; harmful content is removed by a clean update followed by deletion of older versions. Applied to private_card_format §7.1, §6, §14 risk 14, tests 103-104.
- **Q6** freeze length: explained (the freeze closes a race between the issuer reading the current key and the revoked version arriving); length pending.
- **Q6** freeze length: 7 days, renewable (David: 'sounds good').

## Second security review answers (David, 2026-12-30 late)
Source: plans/private-card-format/security-review-2.md §10.
1. Issuer-signed links: no extra co-signature for a single link; the issuer's recovery key is required above a per-issuer daily link limit (fixes 1-4 of H3 adopted).
2. Policy and root cards are revocable by the card above them (their issuer) by default; NOT by their own daily key (the recovery key may also do it). Members keep self-revocation. "Issuer cards" are not a special type: the recovery-key requirement applies by function (policy cards, root cards, and any card used to issue others).
3. Freeze: 7 days, one renewal, recovery key can still change keys during it. 4. People the policy allows to revoke may freeze (named by card id), same limits. 5. Anyone who can open a frozen card is told a revocation is pending (signed `revocation_pending`, only with a valid fetch proof). 6. Independent holder's time stamp required before a trust-adding governance record takes effect (longer unwitnessed delay as fallback). 7. Recovery-key rotations allowed after governance expiry.
8. Names of the second committee member and the independent holder: pending, David is talking to candidates. Two different people, neither running the press.
