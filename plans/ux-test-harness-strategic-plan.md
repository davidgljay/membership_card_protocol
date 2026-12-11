# UX Test Harness — Strategic Plan

Companion: [ux-test-harness-implementation-plan.md](ux-test-harness-implementation-plan.md) · Setup guide for David: [ux-test-harness-cloudflare-setup.md](ux-test-harness-cloudflare-setup.md)
Related: [wallet-wireframes-strategic-plan.md](wallet-wireframes-strategic-plan.md). This harness is how the real-user tests (D10) and the partner reviews (Phase 5) can run remotely.
Source: David's brief, 2026-11-29.

## What it is

A self-guided usability test at **ux.membershipcard.io**. Someone opens the link and gets the following, in order:

1. A short explanation of the test and of wireframes: "an intentionally messy, clickable prototype, used to get usability right before full design".
2. An optional request to record their front camera and voice while they narrate. They go on either way.
3. A scenario: someone at their neighborhood community farm offers them a digital membership card to help manage volunteer shifts.
4. A text message with an invite link (`offers.membershipcard.io/maplestreet/invite-2xt6y`) that opens the wallet prototype at the invite screen.
5. A task: sign up for a volunteer shift. A success screen follows, pointing them to the wallet tab to explore more. A colored **Done** button stays in the corner throughout.
6. Five survey questions, a thank-you, and an email.

Every click and pointer movement is recorded with timing, along with the optional video and audio and the survey answers. All of it uploads as it happens, for David to review later.

## Goals

1. **A test anyone can take alone, in about 10–15 minutes, on a phone or a computer.** It needs no facilitator, no install and no account.
2. **A complete, reviewable record of every session.** The flow can be rebuilt step by step, any narration lines up with it, and nothing is lost if someone quits halfway.
3. **Participants are respected.** They know what is recorded and why. Recording is truly optional and can be stopped at any time, and their data is handled as promised.
4. **David can see results without digging.** He's told when a session ends, and can open a session's replay, video and answers in one place.

## Rationale

1. **Self-guided.** The real-user tests (D10) and the partner reviews both need more sessions than David can sit in on before January. Partners are spread from Seattle to Vancouver to Berkeley. A link that just works lets them pass it to members.
2. **Complete record.** Unmoderated tests lose the "why" behind a confused pause. A replay of clicks with timing shows *where* people struggle, and narration shows *why*. Uploading in real time matters because people abandon tests, and a half-finished session is often the most informative one.
3. **Respect.** Some partner communities have real reasons to avoid being recorded; Remalya's network supports trans relocation. A test about a trust protocol that feels like surveillance would undercut itself. Clear, skippable consent also tends to get more people to agree.
4. **Easy review.** Data that's hard to look at doesn't get looked at. One place per session, plus a notice when one finishes, keeps the feedback loop short.

## Key Objectives

**Goal 1: Self-guided**
- A first-time participant on an iPhone (Safari) and on a desktop browser can go from opening the link to the thank-you screen with no help. Check: 3 pilot runs by people who haven't seen the prototype.
- The prototype fills the screen on a phone, and shows inside a phone frame on a computer.
- The invite link in the mock text message opens the prototype at the invite screen (J1). Signing up for a shift shows the success screen.

**Goal 2: Complete record**
- Every session has a replay that rebuilds what the participant saw and did (screens, taps or clicks, pointer movement, timing), scrubbable in a viewer.
- When recording is allowed, the video and audio line up with the replay to within a second.
- Data uploads in chunks during the session. Closing the tab partway loses at most the last ~5 seconds.
- Survey answers are stored with the session ID.

**Goal 3: Respect**
- The consent screen says plainly what is recorded (screen activity always; camera and voice only if allowed), who sees it, and how long it's kept. Declining leads straight into the test.
- While recording, a visible indicator and a "Stop recording" control are on screen.
- No real personal data is needed. The prototype uses mock content, and typed text stays inside the test.

**Goal 4: Easy review**
- David gets an email for each finished session (and for abandoned ones, if wanted) with a link to it.
- A private review page lists sessions and shows each one's replay, video and answers together.

## Approach (to be confirmed by the Open Questions)

- **Static site plus one small server function.** The harness pages and the exported prototype are static files. One serverless function issues short-lived upload links, so no storage keys are exposed in the browser, and sends the email.
- **Replay recording:** an open-source session recorder (rrweb) rather than a custom logger. It captures pointer movement, clicks and screen changes with timing, and replays them exactly. The prototype also reports its own screen IDs (J1, J4, L1…) so sessions can be read as flows.
- **Camera and voice:** the browser's own camera, microphone and recording features, sent in ~5-second chunks. A small self-view preview shows while recording.
- **Prototype changes, behind a test-mode flag:** start from the text-message screen; make shift sign-up on the Volunteer shifts page work and end in a success screen; add the colored **Done** button (the only color on screen); and send screen events to the harness.
- **Where it lives:** its own site on the `ux.` subdomain, deployed from the `mcard_ux` repo (github.com/davidgljay/mcard_ux), which holds the harness and the prototype side by side; the build exports the prototype in test mode and copies it in. Plans and briefs stay in this repo.

## Decisions (David, 2026-11-29)

1. **Hosting:** David controls hosting and DNS. The harness runs on **Cloudflare Pages** at `ux.membershipcard.io`, with Pages Functions as the server side, built from the separate `mcard_ux` repo (decided 2026-11-30, so the deployment isn't tied to the protocol repo). The landing site (`mcard_landing`, on GitHub Pages) is untouched.
2. **Storage:** Cloudflare: R2 for recordings and replays, D1 for participants, sessions and answers. Claude writes setup instructions.
3. **Email:** a notification to David for each finished session, and a thank-you to the participant with David cc'd. Sent through Resend (free plan: 100 emails a day, 3,000 a month; a cc counts as a separate email).
4. **Retention:** recordings are kept no more than 90 days. David deletes them when the UX work is done; an R2 lifecycle rule deletes anything older than 90 days as a backstop.
5. **Identifying participants:** each person gets a **unique link**, so David knows who took the test even without recording. David gets a private tool to make links (name, email, community, note).
6. **Scenario:** say "community farm", matching Maple Street Farm. The text message comes from Jo, the volunteer lead.
7. **Use:** this is how partners will test. Non-partners go first, to refine the harness and the prototype.
8. **Done button:** the membershipcard.io accent green, `#aed38e` with navy `#0a2337` text (hover `#9bc478`), from `mcard_landing/css/main.css`.

## Open Questions

None blocking. Working assumptions are listed in the implementation plan.
