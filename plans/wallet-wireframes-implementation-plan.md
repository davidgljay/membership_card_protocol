# Wallet Wireframes — Implementation Plan

Companion: [wallet-wireframes-strategic-plan.md](wallet-wireframes-strategic-plan.md) (goals, rationale, decisions of 2026-11-25)

**Target:** partner review packets out by **Fri 2027-01-08** at the latest. Stretch goal: **Fri 2026-12-18**, if the hero flow and P0 wireframes land early. The holidays are the main schedule risk; the dates below are targets, not commitments.

## Where outputs live

| Output | Path |
|---|---|
| Reviewed profiles brief | `design_briefs/01_user_profiles_and_stories.md` (edited in place, with a changelog section) |
| Use-case inventory (Brief 02) | `design_briefs/02_use_cases.md` + `.csv` + `02_use_cases_build.py` (coverage check). David reviews and clusters in the Sheet [Wallet Use Cases (D4–D5)](https://claude.ai/artifact/AP7rndcmYH1mHpzvdux1z1); Claude syncs results back to the repo. |
| Role ladder, vocabulary, IA (Brief 03) | `design_briefs/03_roles_vocabulary_and_ia.md` |
| Hero-flow spec | `design_briefs/04_hero_flow.md` *(replaces the planned "04 Visual direction", which is deferred)* |
| Clickable prototype | `wallet-prototype/` in the `mcard_ux` repo (github.com/davidgljay/mcard_ux) (Expo / React Native + react-native-web, exported as a static web build; moved out of this repo 2026-11-30) |
| Test notes | `design_briefs/research/hero-flow-tests.md` |
| Partner materials and feedback | `design_briefs/partner_review/` |
| Spec gaps found during design | `design_briefs/spec_gaps.md` (logged, **not** fixed in specs; see checkpoints) |
| Phase summaries | `plans/milestones/wallet-wireframes-phase-N-summary.md` |

## David's tasks

There is one task per review or decision. **The live tracker is Notion:** project [Membership Card Wallet Wireframes](https://app.notion.com/p/4274481583f781e29cbcc1abf587b47c) in David's Projects database, with tasks D1–D15 in his Tasks database. Claude checks tasks off in Notion when David completes them in conversation, and mirrors the tick here.

| # | Task | Step | Target | Done |
|---|---|---|---|---|
| D1 | Review Brief 01: confirm, change, or cut each persona, story, and *(assumption)* | 1.1 | Dec 1 | [x] 2026-11-25 |
| D2 | Map the five partners to personas and confirm contacts | 1.3 | Dec 1 | [x] 2026-11-28 (`design_briefs/partner_review/partners.md`) |
| D3 | Decide the hero-flow tensions (T1 "verified by" line, T4 scope, T12 linkability) | 1.3 | Dec 3 | [x] 2026-11-28 (resolved in Brief 01 §4) |
| D4 | Review the use-case inventory for completeness | 2.2 | Dec 5 | [x] 2026-11-28 |
| D5 | Cluster and prioritize the use cases (hero / P0 / P1 / later) | 2.3 | Dec 8 | [x] 2026-11-28 |
| D6 | Decide the role ladder (what "leader" and "steward" mean; what each rung unlocks) | 2.4 | Dec 8 | [x] 2026-11-28 |
| D7 | Approve the user-facing vocabulary | 2.5 | Dec 9 | [x] 2026-11-28 |
| D8 | Approve the IA (navigation and screen inventory) | 2.6 | Dec 10 | [x] 2026-11-28 |
| D9 | Review hero-flow wireframes v1 | 3.3 | Dec 12 | [ ] |
| D10 | Recruit 3–5 non-partner testers and send them harness links | 3.4 | Dec 16 | [ ] |
| D18–D22 | UX harness tasks (answer questions, set up, approve wording, go live, pilot) | see `ux-test-harness-implementation-plan.md` | Dec 11 | D18 [x] |
| D11 | Approve hero flow v2 after testing | 3.5 | Dec 17 | [ ] |
| D12 | Review the P0 wireframes, including the issuer layers | 4.3 | Dec 22 | [ ] |
| D13 | Choose prototype hosting and approve publishing the link | 5.1 | Dec 22 | [ ] |
| D14 | Approve the partner packet, walkthrough, and feedback questions | 5.3 | Jan 5 | [ ] |
| D15 | Send packets to partners and schedule the reviews | 5.4 | Jan 8 | [ ] |
| D16 | Choose the resources for the "Try it out" demo card (UC68) | — | before 3.2 if possible; placeholders until then | [ ] |
| D17 | Decide how card names work (SG-5) | — | Nov 29 | [x] 2026-11-29 (option B) |

Also in Notion, not a David decision: *Spec wallet merging* (SG-4), on hold until after v1.

---

## Phase 1: Foundation (Nov 26 – Dec 3)

**1.1 Review Brief 01** — *Who:* David (D1)
- *What:* Read Brief 01. Mark each *(assumption)* as confirmed, changed, or cut, and accept, edit, or drop each persona and story. Note anything missing. Inline comments in the file, or notes in chat, both work.
- *Context needed:* `design_briefs/01_user_profiles_and_stories.md`
- *Done when:* David says the review is complete and every assumption has a verdict.

**1.2 Incorporate the review** — *Who:* Claude
- *What:* Apply David's verdicts to Brief 01. Add a "Changelog — reviewed 2026-MM-DD" section listing every change. Set the status to "Reviewed by David". Carry any new stories into the inventory input list for 2.1.
- *Context needed:* Brief 01, David's notes from 1.1
- *Done when:* Brief 01 has no unresolved *(assumption)* tags, the changelog is written, and David has seen the diff.

**1.3 Hero-flow decision memo** — *Who:* Claude drafts; David decides (D2, D3)
- *What:* Write `design_briefs/04_hero_flow.md` §Decisions with options and a recommendation for each item:
  - T1: who appears as "verified by" on a card;
  - how `preferred_services` sites appear on a card, including the empty state when the issuer listed none;
  - what the "suggest a site" idea looks like as a *later* placeholder;
  - T12: one card used across several sites.
  Record the settled answers too: no tokens in the UI, so onboarding can say it isn't crypto (A2), and adult holders only. Include the partner-to-persona map as an item for D2.
- *Context needed:* Brief 01 §1 (P2, P4), §2 A1–A8, B2, C1, C3, C5, §4 T1/T3/T4/T5/T12; `plans/card-login-strategic-plan.md` §Design Decisions; `specs/card_protocol_spec.md` §1 (*The `preferred_services` Field*) and §8; `specs/process_specs/card_login.md`; decisions in the strategic plan
- *Done when:* every item has David's decision or an explicitly accepted working assumption, recorded in the memo.

**Phase 1 Milestone Review** — *Who:* Claude, then David signs off
- *Context needed:* Brief 01 (reviewed), `design_briefs/04_hero_flow.md` §Decisions, strategic plan §Decisions and §Remaining Open Questions
- *Checks:* Do the decisions contradict the reviewed personas? Does anything change the strategic plan's goals or open questions (if so, update them)? Is the partner map consistent with which personas got the most review attention?
- *Done when:* `plans/milestones/wallet-wireframes-phase-1-summary.md` is written, any contradictions are fixed in place, and David agrees to proceed.

## Phase 2: Use cases, roles, vocabulary, IA (Dec 1 – Dec 10)

**2.1 Compile the use-case inventory** — *Who:* Claude
- *What:* Write `design_briefs/02_use_cases.md`, listing **every task a user can do in the wallet**: receiving and accepting cards, browsing, using cards to log in and open resources, every message type (send, receive, reply, react, edit, retract, forward, flag, read receipts, delete, introductions, announcements), issuing and managing members, creating card types, managing `preferred_services`, the later "suggest a site", security and recovery, and devices. Each use case gets: an ID, a short name, a user story (*As a … I want … so that …*), persona(s), the rung of the role ladder it needs (provisional), spec reference or "product only", and source story IDs from Brief 01. Auditor and other governance roles are listed under "out of scope" so they're accounted for. Export the same rows to `02_use_cases.csv` with empty `cluster` and `priority` columns.
- *Context needed:* Brief 01 (reviewed) §2 and §3 coverage matrix; `specs/messaging_protocol.md` (message type list); `specs/card_protocol_spec.md` table of contents; `specs/subcards.md`, `specs/key_rotation.md` (headings only); strategic plan §Decisions
- *Done when:* every row of the Brief 01 coverage matrix and every message type maps to at least one use case, verified by a script that cross-checks IDs, and the CSV opens cleanly.

**2.2 Completeness review** — *Who:* David (D4)
- *What:* Skim the inventory for missing or wrongly merged tasks.
- *Context needed:* `02_use_cases.md`
- *Done when:* David approves, or lists additions that Claude makes.

**2.3 Cluster and prioritize** — *Who:* David (D5); Claude supports
- *What:* David groups the use cases into clusters and labels each cluster hero, P0, P1, or later in the CSV (or a Sheet copy, if he prefers). Claude does **not** pre-cluster unless asked. Afterwards Claude reads the result back, flags any orphans or clusters that mix role rungs, and writes the clusters into `02_use_cases.md`.
- *Context needed:* `02_use_cases.csv`, strategic plan §Goals (hero-flow priority)
- *Done when:* every use case has a cluster and a priority, and the hero cluster contains the receive → claim → see sites → log in path.

**2.4 Role ladder** — *Who:* Claude drafts; David decides (D6)
- *What:* In `03_roles_vocabulary_and_ia.md` §Roles, propose rungs (for example: member → inviter → steward → card-type creator). Map each rung to protocol permissions (`requester_predicate`, `revocation_permissions`, policy holder, field `update_policy`) and to the clusters that become visible at that rung, so the interface adds complexity only as a person takes on issuing. Note what stays hidden (auditor, governance).
- *Context needed:* Brief 01 P1, P3, P5 and §2 E1–E10, F1–F7; `specs/card_protocol_spec.md` §1–§2, §5 (permissions); the clusters from 2.3
- *Done when:* David has chosen the rungs and their names, and each P0 cluster is tagged with the rung where it first appears.

**2.5 Vocabulary** — *Who:* Claude drafts; David approves (D7)
- *What:* In §Vocabulary, give each protocol term a user-facing word, a one-line definition, and words to avoid. Cover at least: card, policy, open offer, targeted offer, press, issuer, revocation 8xx vs 9xx, sub-card, passkey/recovery, `preferred_services` sites, and the verified mark.
- *Context needed:* Brief 01 §1 P1 design implications and T4; `raw_notes/Naming Convention.md`; the role ladder from 2.4
- *Done when:* David approves the list. From this point every wireframe uses only approved words.

**2.6 Information architecture** — *Who:* Claude drafts; David approves (D8)
- *What:* In §IA, propose primary navigation and a screen inventory grouped by cluster and rung, and answer B1 (organized by card or by inbox). Include a simple sitemap diagram.
- *Context needed:* outputs of 2.3–2.5
- *Done when:* David approves, and each screen has an ID that Phases 3 and 4 will use.

**Phase 2 Milestone Review** — *Who:* Claude, then David signs off
- *Context needed:* `02_use_cases.md` / `.csv`, `03_roles_vocabulary_and_ia.md`, `04_hero_flow.md` §Decisions
- *Checks:* Does every P0 use case have a screen in the IA? Does every screen use approved vocabulary? Does the role ladder agree with the cluster priorities (no P0 issuer cluster stranded at an unreachable rung)? Did anything surface spec gaps (logged in `spec_gaps.md`)?
- *Done when:* `wallet-wireframes-phase-2-summary.md` is written and David agrees to proceed.

## Phase 3: Hero flow (Dec 8 – Dec 17)

**3.1 Prototype scaffold** — *Who:* Claude
- *What:* Set up `wallet-prototype/` with Expo, React Native, and react-native-web. Build a lo-fi kit of about 10 shared components (Screen, Header, Card tile, Button, List row, Sheet, Progress step, Banner, Site tile, Verified mark) in grayscale with a sketch-style font, no brand, and an obvious "DRAFT" corner mark. Use mocked data only: no network calls and no real keys or passkeys. Add a screen index page listing every screen ID and state.
- *Context needed:* `03_roles_vocabulary_and_ia.md` §IA (screen IDs); strategic plan Decision 4
- *Done when:* the static web export runs locally at phone width, and changing one component changes it everywhere. **Checkpoint A** applies.

**3.2 Hero-flow wireframes v1** — *Who:* Claude · *Done 2026-11-29: 21 screens and states; tap counts in `design_briefs/04_hero_flow.md`.*
- *What:* Build the hero path for both a new wallet (A3) and an existing wallet (A4): invite link → offer review → passkey ("save to your phone") → named progress states → "what your card unlocks", listing the issuer's 1–5 sites → notification ask → tap a site → login approval showing who is asking → back at the site, signed in. Also build every non-happy state: verification failed, link expired or full, redirect preview, decline, no sites listed, a site that fails its `.well-known` check, and slow or offline connections. Include a lo-fi "suggest a site" placeholder clearly marked *later*. Record taps and screens from opening the link to signing in.
- *Context needed:* `04_hero_flow.md`, the approved vocabulary, Brief 01 A1–A8, B2, C1, C3–C5; `specs/process_specs/card_login.md` (step order only); `specs/process_specs/open_offer_acceptance_new_wallet.md` and `_existing_wallet.md`
- *Done when:* every state is clickable from the screen index and the tap count is recorded in `04_hero_flow.md`.

**3.3 David reviews v1** — *Who:* David (D9)
- *Context needed:* the local prototype link (or a screen recording), `04_hero_flow.md`
- *Done when:* David's notes are captured in `04_hero_flow.md` §Review v1 and Claude has applied them.

**3.4 Real-user tests** — *Who:* Claude prepares; David recruits and runs (D10)
- *What:* run through the self-guided UX test harness at `ux.membershipcard.io` (see `ux-test-harness-strategic-plan.md` / `-implementation-plan.md`; target ready Dec 11). David makes per-person links for 3–5 non-partners who resemble P2/P4. Each session records optional camera and voice, a click replay, and 5 survey answers. Claude reviews the sessions.
- *Context needed:* `04_hero_flow.md`, Brief 01 §5, the harness admin pages
- *Done when:* the sessions are synthesized into ranked issues in `research/hero-flow-tests.md`.

**3.5 Hero flow v2** — *Who:* Claude revises; David approves (D11)
- *Done when:* every high-severity test issue is fixed or explicitly deferred with a reason, and David approves.

**Phase 3 Milestone Review**
- *Context needed:* the prototype, `04_hero_flow.md`, test synthesis, vocabulary
- *Checks:* Does the flow still match card-login decisions (login router, silent wallet registration, `preferred_services` inheritance)? Is the vocabulary used consistently? Did testing change any Phase 1 or 2 decision (if so, update the brief or plan)?
- *Done when:* `wallet-wireframes-phase-3-summary.md` is written and David agrees to proceed.

## Phase 4: P0 wireframes and issuer layers (Dec 15 – Dec 22)

**4.1 P0 member screens** — *Who:* Claude
- *What:* Wireframe the remaining P0 clusters on the member rung (likely the inbox and messages with the verified mark, card detail and history, and the basic security and recovery entry point, depending on David's priorities).
- *Context needed:* the P0 rows of `02_use_cases.md`, the IA screen list, the vocabulary, and the spec sections each use case references (load only those)
- *Done when:* every P0 member screen in the IA is clickable.

**4.2 Issuer layers** — *Who:* Claude
- *What:* Wireframe how the interface grows rung by rung: the first "invite someone" moment, invite links with limits, the member list, announcements, editing a card type's sites (`preferred_services`), removal with guardrails (T10: quiet by default, plain consequences). Show the transition screens where new tools appear.
- *Context needed:* `03_roles_vocabulary_and_ia.md` §Roles; P0 issuer rows; Brief 01 E1–E5, E3a, F1–F2, F6, T8, T9, T10
- *Done when:* each rung has a clickable entry point, and a "switch role" control in the prototype lets reviewers see each rung.

**4.3 P1 placeholders and David's review** — *Who:* Claude, then David (D12)
- *What:* Add a single labeled placeholder screen for each P1 cluster, then David reviews all of Phase 4.
- *Done when:* David's notes are applied.

**Phase 4 Milestone Review**
- *Context needed:* the prototype screen index, `02_use_cases.md` (P0/P1 rows), `03_…` (roles, IA), `spec_gaps.md`
- *Checks:* Does every P0 use case have a screen and every P1 cluster a placeholder? Are components and vocabulary consistent across hero, member, and issuer screens? Do any spec gaps need David's call before partners see the work?
- *Done when:* `wallet-wireframes-phase-4-summary.md` is written and David agrees to proceed.

## Phase 5: Partner readiness (Dec 18 – Jan 8)

**5.1 Hosting** — *Who:* Claude prepares; David decides (D13)
- *What:* Decided 2026-11-29: partners test through the UX harness on Cloudflare Pages (`ux.membershipcard.io`) with per-person links. The remaining step is pointing the harness at the latest prototype for partner sessions.
- *Done when:* the link opens on a phone and David has approved it going live. **Checkpoint C** applies.

**5.2 Draft the review packet** — *Who:* Claude
- *What:* In `design_briefs/partner_review/`:
  - a 1-page context brief in plain language, using the approved vocabulary;
  - a guided walkthrough (which screens, in what order, about 20 minutes);
  - a first-use-case discovery section for each partner: none has chosen what they'd put behind a card first yet, so David explores it with them (see `partner_review/partners.md`);
  - 5–8 feedback questions for each partner type, including questions for FIRST Robotics framed around adult mentors and organizers, and the security questions for the trans support network;
  - a draft outreach note for each of the five partners;
  - `feedback.md`, a single place to capture input with one section per partner.
- *Context needed:* the strategic plan, the partner-to-persona map from D2, the Phase 4 summary, and the prototype link
- *Done when:* the packet is complete and consistent with the prototype.

**5.3 Approve the packet** — *Who:* David (D14)
- *Done when:* David approves, or Claude has applied his edits.

**5.4 Send and schedule** — *Who:* David (D15)
- *What:* David makes each partner's harness link, then sends the outreach notes (with the link), or approves each one for Claude to send if email is connected, and books review sessions or deadlines.
- *Done when:* all five partners have the packet and a date.

**Final Milestone Review**
- *Context needed:* the strategic plan §Key Objectives, all phase summaries, `partner_review/`
- *Checks:* Is every Key Objective met or explicitly deferred? Is the strategic plan updated with anything learned?
- *Done when:* `wallet-wireframes-final-summary.md` is written, every task in David's table is checked off, and partners are ready to review.

---

## Clarification Checkpoints

- **Checkpoint A — after the prototype scaffold (3.1).** *Passed 2026-11-29: David approved the look after revisions (physical cards, icon grid, fine print; see Brief 03).* Show David a two-screen sample of the lo-fi kit before building the full flows. The look sets how partners react, so it's cheap to change now and expensive later.
- **Checkpoint B — design hits the protocol.** If a design needs something the specs don't support (cancelling an invite link per T8, member directories per T7, any new field), log it in `spec_gaps.md` and ask David. Never edit `specs/` as part of this initiative.
- **Checkpoint C — anything that leaves the repo.** Publishing the prototype at a public or unlisted URL, or sending any message to a partner, requires David's explicit yes on each one. Claude never contacts partners directly without that.
- **Checkpoint D — the hero flow grows past 8 taps** from opening the link to signing in. Stop and discuss before adding more; that's the sign it's no longer seamless.
- **Checkpoint E — the schedule slips.** If Phase 3 isn't approved by Dec 19, tell David the stretch date is gone and confirm the early-January plan before compressing Phase 4.
- **Checkpoint F — Brief 01 edits.** Claude edits Brief 01 only to apply David's verdicts from 1.1. Any other change gets proposed first.
