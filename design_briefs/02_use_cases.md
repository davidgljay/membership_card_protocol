# Design Brief 02 — Wallet Use Cases

**Status:** Reviewed, clustered and prioritized by David (D4, D5), 2026-11-28. Working copy: the Sheet "Wallet Use Cases (D4–D5)" (https://claude.ai/artifact/AP7rndcmYH1mHpzvdux1z1).
**Source:** Brief 01 (reviewed), `specs/messaging_protocol.md`, decisions in Brief 01 §4. Coverage check: `02_use_cases_build.py`.

### How to read this

- **Cluster** is where David places the use case in the app; clusters feed the navigation and screen list (D8).
- **Priority** sets design depth: Hero = every state plus user tests; P0 = full wireframes; P1 = one representative screen or a placeholder; Later = listed only; Out of scope = not this app.
- **Rung** follows the role ladder decided in D6 (Brief 03 §Roles): Member, Inviter, Steward, Card-type manager.

| Priority | Count |
|---|---|
| Hero | 5 |
| P0 | 25 |
| P1 | 29 |
| Later | 6 |
| Out of scope | 3 |

## Hero

| ID | Use case | Area | Cluster detail | User story | Personas | Rung | Spec | From | Notes |
|---|---|---|---|---|---|---|---|---|---|
| UC01 | Review an invite | Join flow | Join flow | As someone who opened an invite link, I want to see on one screen who is offering the card, what it is, and what it unlocks, so that I can decide in seconds. | P2 P4 P8 | Member | §4 open offer receipt | A1 | Shows issuer chain in plain words, slots left, expiry. |
| UC03 | Create a wallet and accept a first card in one step | Join flow | Join flow | As a first-time recipient, I want setting up my wallet and accepting my first card to feel like one step, so that getting a card isn't a project. | P2 P4 P8 | Member | §3, open_offer_acceptance_new_wallet.md | A3 G1 | Passkey framed as "save to your phone"; named progress states. |
| UC11 | See what a card unlocks | Card detail | Card Detail | As a cardholder, I want to see the services and links my card gives me, right after claiming and any time later, so that the card feels useful. | P2 P4 P8 | Member | §1 preferred_services | B2 H1 H2 | Links with images (T5); plain links depend on SG-1. |
| UC17 | Log in to a site with my card | Card detail | Card detail | As a member, I want to log in to a site that accepts my card, starting from the site or a shared link, so that I don't need another account. | P2 P4 P8 | Member | §8, process_specs/card_login.md | C1 H3 J2 | Hero flow. Show what the card reveals (J2). Messages: `auth_request`, `auth_response`, `auth_confirmation`. |
| UC18 | Open a site from my card | Card detail | Card detail | As a cardholder, I want to open any of my card's recommended sites in one tap, so that the card stays useful. | P2 P4 P8 | Member | §8 wallet-initiated login, protocol-objects §18 | C2 H2 | Hero flow. |

## P0

| ID | Use case | Area | Cluster detail | User story | Personas | Rung | Spec | From | Notes |
|---|---|---|---|---|---|---|---|---|---|
| UC02 | See that an invite couldn't be verified | Join flow | Join flow | As a recipient, I want a clear screen when an invite can't be verified, so that I don't fall for a scam. | P2 P4 | Member | §4 | A2 | Unverified offers are never shown. Copy can say it isn't crypto (no tokens, decided 2026-11-25). |
| UC04 | Accept another card with an existing wallet | Join flow | Join flow | As someone who already holds cards, I want to accept a new card without repeating setup, so that joining a second community takes seconds. | P2 P4 | Member | open_offer_acceptance_existing_wallet.md | A4 |  |
| UC05 | Accept a card offered to one of my cards | Messages | Messages | As a cardholder, I want to review a card offered to one of my existing cards and accept it, so that people who know me can add me directly. | P2 P4 P8 | Member | §4 existing-recipient flow | A5 | Arrives in the inbox. Messages: `card_offer`, `card_offer_accepted`. |
| UC06 | Decline an offer | Join flow | Join flow | As a recipient, I want to decline an offer, so that I'm not left with a pending item. | P2 P4 | Member | §4 | A6 | Offerer is not notified (decided 2026-11-28); say so. Messages: `card_offer_declined`. |
| UC08 | Preview where I'm being sent | Join flow | Join flow | As a recipient who just claimed a card, I want to see where I'm being sent before I'm redirected, so that I'm not phished. | P2 P4 | Member | §4 redirect_url | A8 |  |
| UC10 | Browse my cards | My Cards | My Cards | As a member, I want to see all the cards I hold in one wallet, so that I have one home for my communities. | P2 P4 P8 | Member | — | B1 | Cards live "in a wallet" (decided 2026-11-25). |
| UC20 | See who is asking for my card | Card login flow | Card Login Flow | As a member, I want to know who is asking before I share my card, so that I don't present it to an impostor. | P2 P4 P8 | Member | §8 | C3 | Requester identity weighs more than its domain. |
| UC21 | Choose which card to present | Card login flow | Card Login Flow | As a member with more than one qualifying card, I want to choose which one to present, so that I control what I reveal. | P4 P8 | Member | §8 P1 wallet chooser | C4 |  |
| UC22 | Learn I don't have the right card | Card login flow | Card Login Flow | As a member without a qualifying card, I want a clear message, so that I know why I can't continue. | P2 | Member | §8 | C5 | Show "You don't have the card required", not the request (decided 2026-11-28). Messages: `error`. |
| UC25 | Read messages from my community | Messages | Messages | As a member, I want to read messages and see at a glance that they really come from my community, so that I can trust them. | P2 P4 P8 | Member | §7 | D2 | Unknown roots are rejected (decided 2026-11-28). Messages: `text`. |
| UC26 | Receive announcements | Messages | Messages | As a member, I want to receive announcements from my community's organizers, so that I stay informed. | P2 P4 | Member | messaging #18 | D1 | Messages: `announcement`. |
| UC30 | Reply, react, edit, retract or forward | Messages | Messages | As a sender, I want the usual message actions, so that messaging feels normal. | P2 P4 | Member | §6, messaging #2–4 | D4 | Edit history visible. Messages: `reply`, `reaction`, `edit`. |
| UC34 | Create an invite link | Card detail | Card detail - "Invite others" section (when card can do so) | As an organizer, I want to create an invite link with limits, so that people can claim cards without me online. | P1 P3 P5 P7 | Inviter | §2 open offer creation | E1 | Unlimited links need explicit acknowledgment. |
| UC35 | Share an invite safely | Card detail | Card detail - "Invite others" section (when card can do so) | As an organizer, I want to share a link in a group chat or send a single-use link privately, and be coached on which fits, so that the right people get in. | P1 P3 P5 P7 | Inviter | §2 step 3 | E1 J1 T9 | Every first card comes by link; this is about training granters (T9). |
| UC38 | Watch an invite link | Card detail | Card detail - "Invite others" section (when card can do so) | As an organizer, I want to see claims so far and slots left on a link, so that I notice if it leaks. | P1 P3 P5 | Inviter | §2 | E4 |  |
| UC39 | Disable an invite link | Card detail | Card detail - "Invite others" section (when card can do so) | As an organizer, I want to shut a leaked link down early, so that a forwarded link doesn't flood the community. | P1 P3 P5 | Inviter | — | E4 T8 | Depends on SG-2. |
| UC40 | See my members | Card detail | Card detail - "Invite others" section (when card can do so)/contacts | As an organizer, I want to see the cards I've granted, filtered by card type, inviter, link and status, so that I know my membership. | P1 P3 P5 P7 | Inviter | protocol-objects §11 | E3 | Removed cards stay, greyed out (T6). Design for 15 to 600 members. |
| UC41 | Message one member | Messages | Messages | As an organizer, I want to message any member I've brought in, so that I can reach them directly. | P1 P3 P5 | Inviter | messaging #1 | E3a | Messages: `text`. |
| UC42 | Send an announcement | Card detail | Card detail | As an organizer, I want to send an announcement to all my members or a segment, so that everyone hears from me. | P1 P3 P5 P7 | Inviter | messaging #18 | D1 E3a | Show the recipient count. Messages: `announcement`. |
| UC46 | Revoke a member's card | Contacts | Contacts - details (if I have the rights) | As an organizer, I want to remove a member through a short dialogue that fits what happened, so that consequences are fair. | P1 P3 P5 P7 | Steward | §5 8xx 9xx | E5 J5 T10 | Dialogue per T10; lapsed eligibility is quiet (J5). Messages: `card_update_notification`. |
| UC51 | Manage recommended sites and links | Card detail | Card details -> click on a card type -> settings (above invite link buttons) | As a card type's manager, I want to add, reorder or remove the sites and links holders see, so that the card points to what the community uses. | P1 P3 P7 | Card-type manager | §1 preferred_services, code 302 | I1 I2 T5 | Plain links depend on SG-1. |
| UC59 | Add a backup key and recovery alerts | Settings | Settings | As a security-conscious user, I want to add a YubiKey backup and choose where recovery alerts go, so that only I can recover my wallet. | P3 P4 | Member | §3, wallet_backup_and_recovery.md | G2 |  |
| UC60 | Recover my wallet after losing my phone | Settings | Settings | As a holder who lost my phone, I want to recover my cards and understand the 72-hour wait, so that I don't think it's broken. | P2 P4 | Member | §3 | G3 | Reached on a new phone from "I already have a wallet" on C0 and J4 (D8). Merging two wallets is out of scope (SG-4). |
| UC61 | Stop a recovery I didn't start | Messages | Messages | As a holder, I want to be alerted and able to cancel if someone else starts recovering my wallet, so that a stolen backup can't take over. | P4 | Member | §3 | G4 |  |
| UC67 | Add another backup method | Settings | Settings | As a holder, I want to be prompted to add another backup, such as a paper passkey, so that I don't lose everything. | P2 P4 | Member | §3 | T11 | P0 (changed from later, 2026-11-28; see T11). |

## P1

| ID | Use case | Area | Cluster detail | User story | Personas | Rung | Spec | From | Notes |
|---|---|---|---|---|---|---|---|---|---|
| UC07 | Understand an expired or full link | Join flow | Join flow | As a recipient whose link expired or filled up, I want a clear reason and a next step, so that I'm not stuck. | P2 | Member | E-12, E-13 | A7 | Next step: ask the card granter for a new link. |
| UC09 | Turn on notifications | Settings | Settings | As a new cardholder who has seen what my card unlocks, I want to turn on notifications, so that I hear from my community. | P2 | Member | notification_relay.md | P2 attention model | Ask only after the value is visible. |
| UC12 | View a card's status and history | Card detail | Card Detail - Info link | As a holder, I want to see my card's status and history, so that I know where I stand. | P2 P4 | Member | §5 log 1xx–7xx | B3 |  |
| UC13 | Get told when my card changes | Messages | Messages | As a holder, I want to be told when someone updates my card, with their message, so that changes don't surprise me. | P2 P4 | Member | §5 | B4 | History still shows changes when notification is suppressed. Messages: `card_update_notification`. |
| UC14 | Post my side of a note or removal | Messages | Messages | As a holder who disagrees with an annotation or revocation, I want to post my side, so that others see both. | P4 | Member | §5 P2 update dispute | B5 |  |
| UC15 | Remove a card/Leave a community | Card detail | Card detail | As a member leaving, I want to give up my card voluntarily, so that I leave in good standing. | P2 P4 | Member | §5 code 801 | B6 |  |
| UC16 | Renew a card before it expires | Card detail | Card detail/Messages | As a holder, I want an early warning before my card expires and an easy renewal, so that I don't lose access. | P8 | Member | valid_until | J4 |  |
| UC19 | Join a members-only room | Card detail | Card detail | As a member, I want to join a room my card unlocks, so that I can take part in discussions. | P2 P4 P8 | Member | matrix_room_membership.md | C2 J3 |  |
| UC23 | Sign or co-sign a statement | Messages | Messages | As a member, I want to sign a statement with my card, alone or with others, so that it carries my membership's weight. | P3 P4 | Member | §6 | C6 |  |
| UC24 | Suggest a resource | Card detail | Card detail | As a cardholder, I want to suggest a new resource for my community, so that the card can unlock things members build. | P2 P4 | Member | — | H4 | P1 (changed from Later, 2026-11-28). |
| UC27 | Message another cardholder | Messages | Messages | As a member, I want to message another member through their card, so that we can talk without swapping numbers. | P2 P4 P8 | Member | messaging #1 | D3 | Lower priority (T7). Messages: `text`. |
| UC28 | Add a contact | Contacts | Contacts (arranged by cards I've used to message that contact, one contact may appear under multiple cards) | As a member, I want to add a contact by QR code in person or by a link sent another way, so that I can reach them later. | P2 P4 | Member | — | D3 T7 | No directory by default (T7). |
| UC29 | Introduce two contacts | Messages | Messages - message creation | As a member or organizer, I want to introduce two people I know, so that they can reach each other. | P1 P2 P3 P5 | Member | messaging #17 | D3 T7 | Messages: `introduction`. |
| UC31 | Report a harmful message | Messages | Messages | As a member, I want to report a harmful message, so that the community can act. | P2 P4 | Member | messaging #21 | D5 | Reports aren't anonymous; say so first. Messages: `flag`. |
| UC32 | Delete messages and manage read receipts | Messages | Messages | As a member, I want to remove messages and control read receipts, so that I control my metadata. | P4 | Member | messaging #19–20 | D6 | Read receipts on for now (decided 2026-11-28). Messages: `delete`, `read_receipt`. |
| UC33 | Understand a message from a later-removed card | Messages | Messages | As a reader, I want to know whether a message was trustworthy when sent, even if the sender was removed later, so that I can judge it. | P4 | Member | §7 historical semantics | D7 |  |
| UC36 | Issue a card after checking credentials | Messages | Messages | As a professional network organizer, I want to send a single-use link only after checking someone's license, so that the card means "verified physician". | P7 | Inviter | §2 | J1 |  |
| UC37 | Offer a card to an existing cardholder | Card detail | Card detail - "Invite others" section (when card can do so) | As an organizer, I want to offer a card to someone who already holds a card, so that only that person can claim it. | P1 P3 P5 | Inviter | §2, §4 targeted | E2 | Messages: `card_offer`. |
| UC43 | See who invited whom | Contacts | Contacts - details | As an organizer, I want to see the invite chain for any member, so that I know who vouched for whom. | P3 P1 | Steward | chain walk | E10 |  |
| UC44 | Endorse or note something on a card | Contacts | Contacts - details (if I have the rights) | As an organizer, I want to endorse, annotate, or flag a concern on a member's card, so that the record reflects reality without removal. | P1 P3 | Steward | §5 2xx 4xx 6xx 7xx | E7 |  |
| UC45 | Update a member's details | Contacts | Contacts - details (if I have the rights) | As an organizer, I want to update a member's details, such as making them a steward, so that cards stay accurate. | P1 P3 | Steward | §5 1xx–5xx | E8 |  |
| UC47 | Restore a card revoked by mistake | Contacts | Contacts - details (if I have the rights) | As an organizer, I want to restore someone I removed in error, so that a mistake doesn't follow them. | P1 P3 | Steward | successor card, supersedes | E6 |  |
| UC49 | Get a card type set up | Card detail | Card details, "+" in invite others lets you fill out a default card template if your card is allowed to, within policy constraints. | As a new organizer, I want hands-on help setting up my card type, so that I don't have to define rules myself. | P1 P3 P7 | Card-type manager | §1 | F1 F2 T1 T2 | Recommended direction (2026-11-28, T2): a "+" in a card's Invite others section fills out a default card-type template, within the policy's creation limits. Until it exists, the protocol team sets card types up. |
| UC50 | Let stewards invite or remove people | Card detail | Card details -> set up new card type | As an organizer, I want to let trusted members invite and maybe remove people, so that the work is shared. | P1 P3 P5 | Card-type manager | requester_predicate, revocation_permissions | E9 | v1 setup via the protocol team (T2). |
| UC52 | Review suggested resources | Card detail | Card details -> click on a card type -> settings (above invite link buttons) | As a card type's manager, I want to review resources holders suggest, so that good ideas can become recommended. | P1 P3 | Card-type manager | — | I3 | P1, alongside UC24 (2026-11-28). |
| UC62 | Approve a new device or app | Messages | Messages | As a holder, I want to approve a new device or app before it acts for my card, and see what it may do. | P4 P8 | Member | subcards.md | G5 | Sub-cards stay invisible or are "app cards" (T4). Messages: `subcard_sibling_added`. |
| UC63 | Remove a lost device | Settings | Settings - Devices | As a holder, I want to remove a lost device, so that it can't sign as me. | P4 | Member | subcards.md, code 811 | G6 | Messages: `subcard_sibling_removed`. |
| UC64 | Respond when something's wrong | Messages | Messages | As a holder who thinks my card is compromised, I want one "something's wrong" action that guides me, so that I take the right step. | P4 P3 | Member | key_rotation.md (101, 810, 910) | G7 | Messages: `subcard_sibling_rotated`. |
| UC68 | Try it out with a demo card | My Cards | My Cards - empty first screen | As someone who opens the wallet without an invite, I want to try it out with a demo card, so that I can see what cards do before a community invites me. | P2 P4 P8 | Member | §2 open offer | D8 decision | Demo card via an open offer from the membership card protocol team, linking to a few resources David will choose (2026-11-28). |

## Later

| ID | Use case | Area | Cluster detail | User story | Personas | Rung | Spec | From | Notes |
|---|---|---|---|---|---|---|---|---|---|
| UC53 | Create a members-only room | — | — | As an organizer, I want to create a room that accepts one or more card types, so that the card unlocks something real. | P1 P3 P7 | Card-type manager | POST /matrix/rooms | F6 |  |
| UC54 | Limit a room by card details | — | — | As an organizer, I want to limit a room to holders with certain details, such as specialty, so that focused discussions stay focused. | P7 | Card-type manager | room predicate field match | J3 |  |
| UC55 | Change a card type | — | — | As an organizer, I want to change a card type later and understand the effect on existing cards. | P1 P3 | Card-type manager | §1, §5 | F3 | No policy editing UX in v1 (T2). |
| UC56 | Let chapters create their own card types | — | — | As a network organizer, I want chapters to create card types within limits I set, so that the network stays coherent. | P3 | Card-type manager | policy_creation constraints | F4 | No policy editing UX in v1 (T2). |
| UC57 | Retire a card type | — | — | As an organizer, I want to stop new cards being issued under a card type. | P1 P3 | Card-type manager | valid_until | F7 |  |
| UC58 | Manage who can update a card type | — | — | As an organizer, I want to choose who else can update my card type, so that it never has to change hands. | P1 P3 | Card-type manager | — | T6 | Depends on SG-3. |

## Out of scope

| ID | Use case | Area | Cluster detail | User story | Personas | Rung | Spec | From | Notes |
|---|---|---|---|---|---|---|---|---|---|
| UC48 | Help a member regain access | — | — | As an organizer, I want to help a member who lost access get their card back, and as that member, to stop it if I didn't ask. | P1 P3 P2 | Steward | key_rotation.md §2.6 | G8 |  |
| UC65 | Move to another wallet provider | — | — | As a holder, I want to move my wallet to another provider, so that I'm not locked in. | P4 | Member | card_migration.md | G9 |  |
| UC66 | Choose trusted organizations | — | — | As a holder, I want to choose which organizations I trust as roots, so that "verified" means something to me. | P4 | Member | §7 | G10 | v1 rejects unknown roots, so no setting yet (decided 2026-11-28). |

## Also out of scope (from the start)

Auditor review of issuance records (F5); API and agent messaging (`api.*`, `mcp.*`); notary outputs; press, root and governance administration.
