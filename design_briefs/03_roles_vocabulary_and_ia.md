# Design Brief 03 — Roles, Vocabulary, and Information Architecture

**Status:** §Roles decided by David (D6), 2026-11-28. §Vocabulary (D7) and §IA (D8) to follow.
**Inputs:** Brief 01 (P1, P3, P5, P7; stories E and F; T2, T4, T6), Brief 02 (clusters, areas, priorities), `specs/card_protocol_spec.md` §1–§2, §5.

## Roles

### Recommendation in one line

There are no roles in the interface. Each **card** shows the tools that card is allowed to use, so the app grows as a card gains permissions. "Leader" and "steward" become shorthand for combinations of permissions, never labels on screen.

### Why per card, not per person

- The protocol grants power to cards, not people. Who may issue is the policy's `requester_predicate`; who may remove is `revocation_permissions`; who may change a detail is each field's `update_policy`; who manages the card type is whoever holds its policy card (and, once SG-3 lands, whoever is on its update list).
- One person can be a plain member of the farm and the manager of their land project. Tools belong on the card they come from, not on the person.
- Partners' structures differ (a 15-person land project, a 600-person congregation, a two-level FIRST network). Per-card permissions fit all of them without inventing a role model for each.

### The ladder

Each rung adds to the one below. A card can sit on any rung for a given card type.

| Rung (working name) | A card is here when… | What appears | Where (from Brief 02 areas) | Use cases |
|---|---|---|---|---|
| **Member** | it's any card | Join, browse cards, see what a card unlocks, log in, messages, contacts, settings | Join flow, My Cards, Card detail, Card login flow, Messages, Contacts, Settings | UC01–UC33, UC59–UC67 |
| **Inviter** | it satisfies some card type's `requester_predicate` | An **Invite others** section on the card: create, share, watch and disable links; offer to an existing cardholder; see and message the people *this card* invited; announce to them | Card detail → Invite others; Messages | UC34–UC42, UC36 |
| **Steward** | it also has `revocation_permissions` or field `update_policy` rights over cards it can see | Actions on a member's **contact details**: endorse or note, update details, revoke card (the T10 dialogue), restore | Contacts → details | UC43–UC47 |
| **Card-type manager** | it holds the card type's policy card (or is on its update list, SG-3) | **Card-type settings** above the invite buttons: recommended sites and links, suggested resources; the full member list for the card type, including cards stewards issued (T6); announcements to everyone; later, the "+" card-type template (UC49) where `policy_creation` allows | Card detail → card type → settings | UC49–UC52, plus UC40 and UC42 at full scope |

How the partners map, as a check: Deborah (land project) and Marco-like leaders are card-type managers; Victoria's volunteer leads and Cohchmat Halev's stewards are inviters, and some are stewards; FIRST mentors are inviters for their team's card type, while regional organizers manage the parent card type; Remalya's network likely keeps removal with a few stewards; P7 physicians' verifiers are inviters who check credentials first.

### Moments when the app grows

The first time a card gains a rung, the card shows one short, dismissible note, then the tools stay put:

- **Becoming an inviter:** "You can now invite people to [card type]. Links are only as private as where you share them." (T9 coaching starts here.)
- **Becoming a steward:** "You can now update and remove cards for people in [card type]." It links to how removal works (T10).
- **Becoming a card-type manager:** "You manage [card type]. You can choose what holders see and who can invite." Until the template exists, setting up a card type is done with the protocol team (T2).

### What a lower rung never sees

- No disabled or greyed-out organizer buttons on member cards: tools are absent, not locked. (P5's "make clear what a steward *can't* do" is handled by the T10 dialogue and by press errors explained in plain words, not by showing locked controls.)
- No auditor, press or governance screens at any rung (out of scope, decided 2026-11-25).

### Decisions (David, 2026-11-28): all five accepted as recommended

1. **Per card, no role labels on screen?** Recommended: yes.
2. **Four rungs, with inviter and steward kept separate?** Recommended: yes. Several partners give invite rights widely but removal rights narrowly (Cohchmat Halev, Victoria's farm, Remalya's network).
3. **Working names** (Member, Inviter, Steward, Card-type manager) are for design docs only. Keep them, or rename?
4. **Communities' own titles.** Should a card be able to *display* a title the community chooses, such as "Volunteer lead" or "Mentor", as an ordinary card field? Recommended: yes, as a field, with no effect on permissions.
5. **Growth notes:** a one-time note per rung, as above? Recommended: yes.

## Vocabulary

**Status:** approved by David (D7), 2026-11-28. Every wireframe uses only these words.

### Words people see

| Spec term | Word on screen | What it means to the person | Avoid | Status |
|---|---|---|---|---|
| card | **card** | Proof you belong to a community, kept in My Cards on your phone | credential, badge, token | Decided (T4) |
| wallet | **My Cards** (the app's home); "your cards" in sentences | Where your cards live | wallet (reads as crypto; see the visual guide §7b) | Decided (2026-12-04; replaces "wallet", 2026-11-25) |
| policy | **card type** | A kind of card a community gives out, such as "Member" or "Volunteer lead" | policy, template, schema | Decided (T4) |
| open offer | **invite link** / "share by link" | A link anyone who has it can use to claim a card | open offer | Decided (T4) |
| targeted offer (`card_offer`) | **offer** / "offer to a cardholder" | A card sent to someone who already has cards | targeted offer, secure offer | Decided (T4) |
| revocation 8xx, 9xx | **Revoke card** (button) / **revoked** (record) | The card no longer works; the reason is shown to whoever checks. Revoking a card is not the same as removing someone from the community socially, so the copy never says "remove" or "kick out" | remove, kick, ban, delete, burn | Decided (T4, D7) |
| sub-card | (hidden) or **app card** | An app you've let act for your card | sub-card, delegate key | Decided (T4) |
| issuer | **Offered by** / **Invited by** | Who gave you the card | issuer, signer | Approved (D7) |
| issuer chain / verification | **Verified** mark, plus "Offered by [name] · [community]" | We checked this really comes from that community | chain, signature, root, attestation | Approved (D7) |
| press | (hidden) | — | press, notary | Proposed (T1: default press, no special trust) |
| trust root | (hidden) | — | root, anchor | Proposed (unknown roots rejected) |
| `preferred_services` | **What this card unlocks** (heading); **sites and links** (in settings) | Places you can go with this card | services, origins, relying parties | Approved (D7) |
| card login (§8) | **Log in with your card** | Use your card instead of a password on a site | authenticate, present, CHAPI | Approved (D7) |
| passkey | "**Save to your phone**" at setup; **passkey** in Settings | How your cards stay yours, using your phone's lock | private key, seed, keypair | Approved (D7) |
| YubiKey | **security key** | A small physical backup for your cards | hardware token | Approved (D7) |
| recovery | **get your cards back** | Getting your cards back on a new phone, after a 72-hour safety wait | key rotation, re-key | Approved (D7) |
| card log (1xx–7xx) | **History** | What's changed on your card, and when | log, entries, codes | Approved (D7) |
| endorsement (2xx) | **endorsement** | Someone vouching for this card | attestation | Approved (D7) |
| note (4xx) | **note** | Context added to a card | annotation | Approved (D7) |
| concern (6xx) | **concern** | A flagged worry that isn't a removal | — | Approved (D7) |
| privilege reduction (7xx) | **limited** | Some of what this card could do has been taken away | privilege reduction | Approved (D7) |
| `flag` message | **Report** | Tell the community something is harmful; not anonymous | flag | Approved (D7) |
| `announcement` | **announcement** | A message from organizers to many members at once | broadcast | Approved (D7) |
| `introduction` | **introduction** | Connecting two of your contacts | — | Approved (D7) |
| invite chain | **Invited by** (on a contact) | Who brought this person in | chain, lineage | Approved (D7) |
| issuer / card-type manager (in generic copy) | **card granter** | Whoever gives out this card, as in "Ask the card granter for a new link" | organizer (may mean something else in a community), admin, authorizer, policy holder | Decided (D7) |
| community title field | as the community names it | e.g. "Volunteer lead", "Mentor"; doesn't change what a card can do | role | Decided (D6) |

### Words never on screen

Membership Card Protocol (in member-facing screens; decided 2026-11-29), blockchain, chain, token, crypto, mint, key (except "security key" and "passkey"), signature, hash, IPFS, press, root, policy, predicate, sub-card, CID, on-chain. If a sentence needs one of these, rewrite the sentence.

**Also never on screen, because they read as crypto** (added 2026-12-04; background in the [visual guide §7b](./visual_guide/guide.md)): wallet, connect wallet, seed, recovery phrase, sign or signing, gas, network (meaning a blockchain), protocol, decentralized, self-sovereign, trustless, Web3, NFT, airdrop, rewards, points, balance, receive (next to a QR code), address (meaning a key or account string).

**Use with care:** "claim" is fine inside a sentence about an invite link, but buttons and headlines say **Accept card** or **Get your card**, because "Claim" on a button reads as an airdrop. Screen names C6 and J5 still use "claims" and "just claimed" and should follow this when their copy is written.

### Decisions (David, 2026-11-28)

1. The button says **Revoke card**, and the record says **revoked**: revoking a card may be different from removing someone from the community socially.
2. Generic copy says **card granter**, not "organizer", since "organizer" may mean something else in a community.
3. All proposed rows approved.

## Information architecture

**Status:** approved by David (D8), 2026-11-28, built on his navigation direction of the same day.

### Navigation

- **Home is My Cards.** With no cards yet, it shows the empty first screen (C0): **Try it out** and **I already have cards**.
- The one main path is **My Cards → Card detail**. Everything a card can do lives on its card.
- **Two small icons in the corner:** **Messages** (with **Contacts** inside it) and **Settings**.
- **Two flows outside the navigation**, opened only from outside: the **Join flow** (from an invite link) and the **Card login flow** (from a site that asks for a card, or from a site tile on a card).
- Issuer tools appear on a card only when that card has them (Brief 03 §Roles): the **Invite others** section for inviters, steward actions on a contact, and **card-type settings** for card-type managers.

### Sitemap

```mermaid
flowchart LR
  link([Invite link]) --> J1
  site([Site asks for a card]) --> L1
  subgraph Join flow
    J1[J1 Invite review] --> J4[J4 Save to your phone] --> J5[J5 What this card unlocks]
    J1 -.-> J2[J2 Couldn't verify]
    J1 -.-> J3[J3 Link expired or full]
    J5 --> J6[J6 Leaving for a site]
  end
  subgraph App
    C1[C1 My Cards] --> C2[C2 Card detail]
    C2 --> C3[C3 Card info and history]
    C2 --> C11[C11 Someone else's card]
    C2 --> INV[C4 Invite others · inviter]
    INV --> C5[C5 New invite link]
    INV --> C6[C6 Invite link detail]
    INV --> C7[C7 Offer to a cardholder]
    INV --> C8[C8 People this card invited]
    C2 --> C9[C9 New announcement · inviter]
    C2 --> C10[C10 Card-type settings · manager]
    M1[M1 Messages] --> M2[M2 Conversation]
    M1 --> M3[M3 New message]
    M1 --> M4[M4 Contacts] --> M5[M5 Contact detail] --> M6[M6 Revoke card · steward]
    S1[S1 Settings] --> S2[S2 Backup and recovery]
    S1 --> S3[S3 Devices and apps]
    S1 --> S4[S4 Report a bug]
    C0[C0 No cards yet] -.-> C1
    C0 -.-> S2
  end
  J5 --> C2
  C2 -- tap a site --> L1
  subgraph Card login flow
    L1[L1 Log in with your card] --> L4[L4 Back to the site]
    L1 -.-> L2[L2 Choose a card]
    L1 -.-> L3[L3 No matching card]
  end
```

### Screens

The highest priority among a screen's use cases sets how deeply it's wireframed (Hero: every state plus user tests; P0: full; P1: one representative screen or a placeholder).

| ID | Screen | Area | Reached from | Use cases | Top priority | Shown to |
|---|---|---|---|---|---|---|
| J1 | Invite review | Join flow | Invite link; an offer in Messages | UC01, UC05, UC06 | Hero | Anyone |
| J2 | Couldn't verify this invite | Join flow | J1 | UC02 | P0 | Anyone |
| J3 | Link expired or full | Join flow | J1 | UC07 | P1 | Anyone |
| J4 | Save to your phone / Creating your card | Join flow | J1 | UC03, UC04 (someone who already has cards skips setup) | Hero | Anyone |
| J5 | What this card unlocks (just claimed) | Join flow | J4 | UC11, UC09 (notification ask after value) | Hero | Member |
| J6 | Leaving for [site] | Join flow | J5 | UC08 | P0 | Member |
| J5N | Hear from [community]? (notification ask) | Join flow | Continue on J5 | UC09 | P1 | Member |
| L1 | Log in with your card: who's asking, what's shared | Card login flow | A site; a site tile on C2 | UC17, UC18, UC20 | Hero | Member |
| L2 | Choose a card | Card login flow | L1 | UC21 | P0 | Member |
| L3 | You don't have the card required | Card login flow | A site | UC22 | P0 | Anyone |
| L4 | Back to [site] | Card login flow | L1 | UC17 | Hero | Member |
| C0 | No cards yet: Try it out, I already have cards | My Cards | App open with no cards | UC68, UC60 entry | P1 (P0 for the recovery link) | Anyone |
| C1 | My Cards (home): search bar, then all cards in one stack; tap a card to open it | My Cards | App open | UC10 | P0 | Member |
| C2 | Card detail: what this card unlocks | Card detail | C1, J5 | UC11, UC18, UC19, UC24 | Hero | Member |
| C3 | Card info and history, including "How we know this card is real" (the verification chain as linked steps) | Card detail | C2 (Verified, Info & history on the card) | UC12, UC15, UC16 | P1 | Member |
| C4 | Invite others (section on C2) | Card detail | C2 | UC34–UC40 entry | P0 | Inviter |
| C5 | New invite link, with sharing advice | Card detail | C4 | UC34, UC35 | P0 | Inviter |
| C6 | Invite link detail: claims, slots, disable | Card detail | C4 | UC38, UC39 | P0 | Inviter |
| C7 | Offer to a cardholder | Card detail | C4 | UC37 | P1 | Inviter |
| C8 | People this card invited (all members, for a manager) | Card detail | C4 | UC40 | P0 | Inviter, manager |
| C9 | New announcement | Card detail | C2 | UC42 | P0 | Inviter, manager |
| C10 | Card-type settings: sites and links, suggestions, new card type, stewards | Card detail | C2 | UC51, UC52, UC49, UC50 | P0 | Card-type manager |
| C3N | Your name on this card | Card detail | C3 | SG-5 (D17) | P0 | Member |
| C11 | Someone else's card: what it shares, who gave it, how we know it's real | Card detail | "Offered by" on J1; "From" on a card; steps in C3 | UC01, UC20 (added 2026-11-28) | P0 | Anyone |
| C12 | Add a resource: share a link or build one (the manager decides) | Card detail | J5; C2 | UC24, UC52 | P1 | Member |
| M1 | Messages: announcements on top, then one expandable group per card; unknown senders as one link | Messages | Corner icon; notifications | UC25, UC26, UC13, UC05, UC61, UC62 | P0 | Member |
| MU | Messages from cards you don't know | Messages | M1 | UC25 | P1 | Member |
| M2 | Conversation | Messages | M1 | UC30, UC31, UC32, UC33, UC14, UC23 | P0 | Member |
| M3 | New message (incl. introductions, single-use links, and "To everyone I invited with [card]", which opens C9) | Messages | M1, M5 | UC27, UC41, UC29, UC36, UC42 | P0 | Member; inviter for UC41, UC36, UC42 |
| M4 | Contacts, grouped by card | Messages | M1 | UC28 | P1 | Member |
| M5 | Contact detail: invited by, endorse, note, update | Messages | M4, C8 | UC43, UC44, UC45, UC47 | P1 | Member; steward actions |
| M6 | Revoke card (the T10 dialogue) | Messages | M5 | UC46 | P0 | Steward |
| S1 | Settings: your names, then app settings | Settings | Corner icon | UC09, SG-5 | P0 (names) | Member |
| S2 | Backup and recovery: backed-up status, extra backups (security key, paper), recovery alerts, "My card may be compromised" | Settings | S1 | UC59, UC60, UC61, UC67 | P0 | Member |
| S2A | Backup and recovery with a recovery in progress: "This wasn't me, cancel it" | Settings | Alert, S1 | UC61 | P0 | Member |
| S2C | My card may be compromised: lost a device / card may have been used / all my cards | Settings | S2 | UC64 | P1 | Member |
| S2X | Get your cards back (new phone): passkey, security key or paper, or a 72-hour recovery | Settings | "I already have cards" on C0 and J4 | UC60 | P0 | Anyone |
| S3 | Devices and apps: approve a new device, remove a device or app | Settings | S1, S2C | UC62, UC63 | P1 | Member |
| S4 | Report a bug | Settings | S1 | — (added 2026-11-29) | P1 | Member |
| S5 | Notifications: by kind and by card | Settings | S1 | UC09 | P1 | Member |

The hero path is J1 → J4 → J5 → L1 → L4, plus C2 → L1 → L4 for coming back later.

### Checkpoint A feedback (David, 2026-11-28)

- Cards are drawn like physical cards and take no more than the top third of Card detail; "What this card unlocks" gets the rest. The Verified mark and "Info & history" live on the card.
- Messages and Settings are an inbox icon and a gear icon.
- No "this isn't crypto" line on J1: the invite comes from someone the person knows.
- "Offered by [name], [title]" opens that person's card (new screen C11). Card info and history shows the verification chain as linked steps.
- Cards have credit-card corners (slightly rounded). Details such as "holder since" and "invited by" sit on the card as one line of fine print that expands in place when tapped; the card grows to fit. On a screen dedicated to one card (such as C11), the fine print is shown in full, with no toggle. On someone else's card, the message button sits right under the card, above "How we know this card is real".
- "What this card unlocks" is a grid of app-style icons (four to a row, name underneath), not full-width rows. Sites you log in to with your card open the card login flow; plain links (SG-1) look the same as card-login sites. The grid ends with a "+ Add a resource" tile once you hold the card.

### Decisions (David, 2026-11-28)

1. **Recovery on a new phone:** an "I already have cards" link on J4 and on the empty first screen (C0) leads to recovery (S2). Merging two sets of cards that someone ended up with by accident is out of scope; logged to spec later (`spec_gaps.md` SG-4).
2. **The empty first screen (C0) also offers "Try it out":** it gives a demo card through an open offer from the membership card protocol team, linking to a few resources David will choose later (UC68).
3. **Announcements** start from Card detail (C9) and from New message (M3), both opening C9.
4. **Two member lists:** keep both. C8 is the card granter's tool for one card; Contacts (M4) is personal, across cards.
