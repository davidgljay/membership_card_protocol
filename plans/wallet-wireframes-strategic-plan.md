# Wallet Wireframes — Strategic Plan

Companion: [wallet-wireframes-implementation-plan.md](wallet-wireframes-implementation-plan.md) 

Source: `design_briefs/01_user_profiles_and_stories.md` (draft, 2026-10-23, **not yet reviewed by David**). Planning discussion with David, 2026-11-25 (decisions recorded in §Decisions below).

## Starting point

Brief 01 gives us 6 personas, about 60 user stories (sections A–G), a spec coverage matrix, and 12 open tensions (T1–T12). T6 is decided; the rest are open. Brief 01 planned three follow-ups: **02 Journeys & priority flows**, **03 Vocabulary & IA**, and **04 Visual direction**. This initiative covers 02 and 03 in practice. It deliberately puts off 04: the wireframes stay rough on purpose so that partners feel free to push back on them.

Nothing in Brief 01 has been checked by David yet, and every later step builds on it. So the review comes first.

The hero flow is **receive a card, then use it to reach a resource**. It is how people enter the ecosystem, so it gets the most design attention and the most review. Everything else gets designed only to the depth that David's prioritization assigns it.

## Goals

1. **A trusted foundation.** David has checked the personas and stories and corrected them where needed. Everything downstream can rely on them.
2. **A complete, prioritized map of what the wallet does.** Every task a user can do in the wallet is listed with a user story. David has grouped the tasks and set their priority, which gives the app a clean structure rather than a list of features.
3. **A seamless, rewarding first experience.** Getting from an invite link to actually using a resource feels like one short, trustworthy, satisfying step. It has been designed for every state a real person will hit, not just the happy path.
4. **Wireframes that are easy to change.** The core features exist as rough, grayscale, clickable prototypes that partners will react to rather than polish, and that we can revise in minutes.
5. **Partners ready to review.** External partners have the materials, know what kind of feedback we want, and have a review scheduled or under way.

## Rationale

**1. Foundation.** Brief 01 is Claude's synthesis of a raw note and the specs. Many of its claims are marked *(assumption)*: the personas' context, their threat models, and which resources come first. If those are wrong, every wireframe will be wrong in the same way, and partners will spend their attention on fixing the premise instead of the design. Checking the brief takes an hour or two of David's time and is the cheapest fix in the whole project.

**2. Complete map, then prioritize.** The protocol supports far more than a first release should show: offers, logins, seven message types, revocation codes, sub-cards, recovery, key rotation, and auditing. If we design screens before seeing the whole set, the app ends up structured around whatever got designed first. A full inventory lets David decide what goes in the main navigation, what sits one level down, and what waits. The inventory also needs to be **complete** so that partners can see we've accounted for things like recovery and revocation, even if they aren't wireframed yet.

**3. Hero flow.** P2 (Lena) gets one guaranteed session; she comes back only if the first one paid off. P4 (Dev) arrives distrustful. If claiming a card feels like setting up a crypto wallet, or if a new holder can't see what the card is for, nothing else in the ecosystem gets used. The flow also crosses the hardest open questions: who appears as the verifier (T1), what the card unlocks (T5), whether the wallet is a web app or a native app (T3), and the login-router decisions in `card-login-strategic-plan.md`. So it needs the most thought regardless.

**4. Malleable fidelity.** Polished mockups make reviewers comment on color and spacing, and they make the team reluctant to throw work away. A sketchy look makes it clear the structure is still open. A clickable prototype still matters because the hero flow is about timing and sequence, which static frames can't show. Keeping the prototypes as lo-fi HTML in the repo means they sit next to the specs, can be shared as a link, and are cheap to change.

**5. Partner readiness.** The finish line is "partners are ready to review", not "wireframes exist". Partners need context, a focused question set, and a way to give feedback, or their review will be shallow or late. Partners also stand in for P1 and P3, the leader personas we can't easily test otherwise.

## Key Objectives

**Goal 1: Foundation**
- David has marked every *(assumption)* in Brief 01 as confirmed, changed, or cut, and has accepted, edited, or dropped every persona and story.
- Brief 01's status reads "Reviewed by David" with a date, and its changes are recorded in a changelog section.
- Each tension that blocks the hero flow (T1, T3, T4, T5, plus A2's "is this crypto?") has either a decision or an explicit working assumption written down.

**Goal 2: Use-case map**
- A use-case inventory covers every row in Brief 01's spec coverage matrix plus every message type in `specs/messaging_protocol.md`. Each use case has a user story, persona(s), and a spec reference, or is marked "product only".
- David has grouped the use cases into clusters and given each cluster a priority: hero, P0, P1, or later.
- From those clusters there is a first-pass information architecture (navigation and screen inventory), and David has approved it.
- David has approved a user-facing vocabulary as its own step, before the wireframes are shown to anyone else.
- David has decided a role ladder (member → … → card-type creator) that says which issuer tools appear at each rung.

**Goal 3: Hero flow**
- The flow from invite link through claim to logging in to one of the issuer's designated sites is wireframed end to end, for both a new wallet (A3) and an existing wallet (A4).
- Every non-happy state named in Brief 01 has a screen: verification failure (A2), expired or full link (A7), redirect preview (A8), slow or offline connection, and declining an offer (A6).
- The screen and tap count from opening the link to reaching the resource is written down and David has approved it as the target.
- At least 3 people who match P2 or P4 have clicked through the prototype, and we have notes on where they hesitated.

**Goal 4: Wireframes**
- Every cluster marked hero or P0 has wireframes. Every P1 cluster has at least one representative screen or a written placeholder.
- The hero flow and the P0 flows are clickable in one lo-fi HTML prototype at a stable URL.
- The prototype uses one consistent rough style (grayscale, sketch type, no brand) and is built from shared components, so a copy or layout change takes one edit.

**Goal 5: Partner readiness**
- A review packet exists: prototype link, a 1-page context brief, a guided walkthrough, and 5–8 specific feedback questions for each partner type.
- All five candidate partners have the packet and a review date or deadline. Target: December, early January at the latest.
- A single place to capture feedback is set up, so all partner input ends up in one file.

## Decisions (David, 2026-11-25)

1. **Partners and timing.** The candidate partners are Deborah's land project, Victoria's community farm, Remalya's trans support network, Brittany from Cohchmat Halev, and FIRST Robotics. Wireframes go to them for feedback in **December or early January**. *(Added 2026-11-28:)* the design group also includes a **professional network of physicians** who want physician-only resources and discussions (personas P7/P8 in Brief 01); no specific partner named yet.
2. **Scope.** The wallet is one app. Issuer tools appear in layers: **the interface adds complexity as a person becomes an issuer of cards.** What "leader" and "steward" mean still has to be worked out and becomes its own decision (see the implementation plan). Auditors and other governance roles are out of scope for now.
3. **First resource.** It's **logging in to a site the card's issuer designated**, with support for several such sites, probably 1 to 5. This maps directly onto the existing `preferred_services` field on the policy (`card_protocol_spec.md §1`, `protocol-objects.md §2`), and the wallet shows a site only if its `/.well-known/membership-login` confirms it accepts the card. **Later** (not v1): an "add a site" button where a holder suggests a resource for the community. It would ask for a URL to send to the card issuer and point the holder to tools for vibe-coding a site that accepts card logins.
4. **Surface.** A phone-sized web app that ports easily to React Native.
5. **Real-user testing** with 3–5 people who resemble P2/P4 is in scope, before partner review.
6. **Vocabulary** gets its own approval step.
7. **No tokens in the app.** Tokens are not planned to appear in the wallet UI, so onboarding can honestly say it isn't crypto (resolves A2).
8. **Adults only.** Minors won't use the app or the card protocol. At FIRST Robotics, only the adults who organize teams (mentors, coaches, coordinators) hold cards. Wireframes assume adult holders throughout.
9. **Task tracking.** One task for David per review or decision, tracked in Notion (project "Membership Card Wallet Wireframes") and mirrored in the implementation plan's task table.

## Remaining Open Questions

*Updated 2026-11-28 after Phase 1.* The partner-to-persona map (D2) and the member-list question from T6 are resolved; see `design_briefs/partner_review/partners.md` and Brief 01 §4.

1. **Where the prototype is hosted** so partners can open a stable link (GitHub Pages, Netlify, or a Claude artifact). Decided in Phase 5 (D13).
2. **Each partner's first use case.** None has chosen what they'd put behind a card first; David explores this with them, and the review packet supports it.
3. **Spec changes** in `design_briefs/spec_gaps.md`: plain links on a card (SG-1), disabling a leaked invite link (SG-2) and policy update authority (SG-3), which the wireframes assume work; and merging two wallets (SG-4), out of scope for v1.
4. **The demo card's resources** for "Try it out" (D16); placeholders until David chooses.
