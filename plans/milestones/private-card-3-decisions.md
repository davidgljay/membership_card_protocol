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

## Third security review answers (David, 2026-12-30 late), source plans/private-card-format/security-review-3.md §9
1. Standby press key, listed in advance, may replace a lost/stolen press key without the 7-day wait once the independent holder has seen the record. YES.
2. When an issuer's card is revoked (e.g. staff change), cards it issued stay valid **so long as the issuer card was valid when it issued** (certified before the issuer's revocation effective date). This matches the existing spec (card_updates.md §Revocation Semantics: 8xx quiet = historical trusted before effective_date; 9xx loud = on/after effective_date suspect, earlier trusted; earliest effective_date governs, so a 'compromised since' date can be backdated; card_protocol_spec.md refuses issuing under a revoked ancestor). The new-format text in PCF §7.1 ("destroys every member's chain") contradicted this and must be fixed. Each policy should name another party who can revoke members.
3. On a revoked card, updates by permitted parties follow the SAME update rules as for any card (no removal-only restriction). Integrity fields (revoked flag, issuance block, replaces, recovery receiving key, ancestor list) stay frozen.
4. Two committee keys held by one person in alpha: not blocked; ideal is separate people; communities are told (accepted risk). Names still pending (Q8).
5. Changing an existing successor link does NOT need the issuer's recovery key (overkill).
6. Independent holder keeps a full copy of the public log (hashes only). YES.
Not answered; applying my suggestion unless David objects: header-only fetch stays; stapled certificates are cut from alpha (deferred).

## Fourth security review answers (David, 2026-12-30 late), source plans/private-card-format/security-review-4.md §10
1. Backdating the revocation of a card that has issued others: only the card above it may backdate, and it may correct a mistake with its recovery key. YES.
2. After an issuer is revoked, another party named in the policy can revoke her members, move them to new cards, and stop her receiving new versions. Refinement from David: policies list MULTIPLE issuers and revokers (or the rule 'all cards under this policy can revoke'), not individual cards, so there are always several people who can revoke; policies are updatable to add new people with revocation rights, to avoid lockout. Existing revocation_permissions are card-holding rules, consistent with this.
3. If the press key is lost while the independent holder is unreachable, all three committee keys may activate the standby press without the 21-day wait. YES.
4. Press key stolen: committee may choose an earlier checkpoint as last trusted; the standby re-certifies honest entries after it. YES.
5. While an issuer's card is frozen, existing members still show valid; only cards issued after the freeze began show 'revocation pending'. YES.

## Fifth targeted check answers (David, 2026-12-30 late), source plans/private-card-format/security-review-5.md §5
1. If the card above is revoked, the next card up may correct the dates it set. YES. Also: a policy may define a RANGE of cards that can update it, so it is not limited to one admin by default.
2. NO limit imposed by the protocol on "all cards under this policy can revoke": issuers, revokers and updaters can all be defined arbitrarily by the policy author. In future these may be expressed as notary actions (e.g. at least x of a type of cardholder must revoke). Spec guidance: warn policy authors of the risk; being allowed to revoke does not by itself grant issuing or successor-link signing (those are separate policy-defined powers).
3. Shutting out a revoked issuer's key access is an OPTIONAL step (new content key, re-showing cards) used when necessary; revoking an issuer does not require rotating keys.
4. After a stolen press key, recent cards may show "cannot be confirmed" until their owners' wallets reconnect. YES (prepare for it).
