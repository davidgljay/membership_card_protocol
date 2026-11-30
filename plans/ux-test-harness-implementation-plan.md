# UX Test Harness — Implementation Plan

Companion: [ux-test-harness-strategic-plan.md](ux-test-harness-strategic-plan.md) (goals, decisions of 2026-11-29) · Setup guide: [ux-test-harness-cloudflare-setup.md](ux-test-harness-cloudflare-setup.md)

**Target:** ready for non-partner pilots by **Fri 2026-12-11**, then used for the real-user tests (wireframes plan D10) and for partner reviews (wireframes plan Phase 5).

## Shape of the system

```
ux.membershipcard.io  (Cloudflare Pages)
├── /t/<token>          participant entry: intro → consent → scenario → text message → prototype → success → survey → thanks
├── /prototype/         the wallet prototype, built in test mode (same origin, so the replay recorder sees inside it)
├── /admin/             link maker + session list + session review   ← behind Cloudflare Access (David only)
└── /api/...            Pages Functions
     ├── session/start      check token, create session, record consent
     ├── session/:id/events  append a replay chunk to R2
     ├── session/:id/media   append a video/audio chunk to R2
     ├── session/:id/survey  save answers to D1
     ├── session/:id/finish  mark done, send both emails (Resend)
     └── admin/*            make links, list sessions, read replays and media

R2 bucket ux-sessions:  sessions/<id>/events/000001.json … · media/000001.webm|mp4 …   (lifecycle: delete after 90 days)
D1 database ux_harness: participants(token, name, email, community, note, created_at)
                        sessions(id, token, started_at, last_seen_at, finished_at, recording, device)
                        answers(session_id, q1 … q5)
```

**Working assumptions:**
- The code lives in the `mcard_ux` repo (github.com/davidgljay/mcard_ux), in `ux-harness/` next to `wallet-prototype/`, so one build step can pull in the test-mode prototype. (Moved there from card_protocol on 2026-11-30 so the Cloudflare deployment is tied only to that repo.)
- One participant link can be opened more than once. Each visit is a separate session tied to that person.
- Emails go out only when someone presses Done and submits the survey. Unfinished sessions show in the admin list as "not finished", with no email.
- Participants are adults (the wireframes plan already assumes that).

## David's tasks

Tracked in Notion under Membership Card Wallet Wireframes and mirrored here.

| # | Task | Step | Target | Done |
|---|---|---|---|---|
| D18 | Answer the harness questions | — | Nov 29 | [x] 2026-11-29 |
| D19 | Set up Cloudflare (Pages, R2, D1, Access) and Resend, following the setup guide | 1.2 | Dec 3 | [ ] |
| D20 | Approve the intro, consent and survey wording | 3.2 | Dec 5 | [ ] |
| D21 | Approve going live at ux.membershipcard.io and sending real email | 6.1 | Dec 10 | [ ] |
| D22 | Make links for 3 non-partner pilot testers and send them | 6.2 | Dec 11 | [ ] |

---

## Phase 1: Setup (Dec 1 – Dec 3)

**1.1 Write the setup guide** — *Who:* Claude · *Done 2026-11-29* (`ux-test-harness-cloudflare-setup.md`).

**1.2 Set up accounts and resources** — *Who:* David (D19)
- *Context needed:* the setup guide.
- *Done when:* the Pages project exists with R2, D1 and the secrets attached; `ux.membershipcard.io` points to it; the Resend domain is verified; `/admin` asks for David's email login.

**1.3 Scaffold `ux-harness/`** — *Who:* Claude · *Done 2026-11-29*
- *What:* a Pages project with `public/` (static pages), `functions/` (API), a `wrangler.toml` naming the R2 and D1 bindings, a D1 schema file, and a build script that exports the prototype in test mode into `public/prototype/`. No secrets in the repo.
- *Context needed:* this plan §Shape of the system.
- *Done when:* `npx wrangler pages dev` runs locally with local R2 and D1, and the placeholder pages load.

**Phase 1 Milestone Review**
- *Checks:* do the binding names in `wrangler.toml` match what David created? Is the D1 schema applied? Is nothing secret committed?
- *Done when:* `plans/milestones/ux-harness-phase-1-summary.md` is written.

## Phase 2: Prototype test mode (Dec 1 – Dec 4)

**2.1 Add a test-mode flag** — *Who:* Claude · *Done 2026-11-29*
- *What:* when the prototype is opened with `?test=1`:
  - it starts on a **text-message screen**: Jo's message with the link `offers.membershipcard.io/maplestreet/invite-2xt6y`, which opens J1;
  - it fills the screen on a phone and shows the phone frame on a computer;
  - the screen index is hidden;
  - it sends `postMessage({ type: 'screen', id })` to the harness on every screen change.
- *Context needed:* `wallet-prototype/App.tsx`, `src/kit.tsx`.
- *Done when:* the normal prototype is unchanged and test mode opens on the text message.

**2.2 Make shift sign-up work, with a success screen** — *Who:* Claude · *Done 2026-11-29* (the stand-in site now asks for a card login before showing shifts, so the test covers both joining and logging in)
- *What:* on the Volunteer shifts page each shift gets a **Sign up** button. Signing up shows a success screen: "You're signed up for Saturday's harvest. If you'd like to explore the app more, tap the Card wallet tab. Press Done when you're finished." It also sends `postMessage({ type: 'task', id: 'shift-signup' })`.
- *Done when:* the task can be completed from J1 through every path (new wallet; existing wallet through C2).

**2.3 Add the Done button** — *Who:* Claude · *Done 2026-11-29, changed:* Done lives in the harness's top bar beside the recording control, outside the prototype, so it never covers app buttons (such as the gear icon in the corner)
- *What:* a fixed button in the top corner, in the accent green `#aed38e` with navy text. It's the only color in the prototype, and it's always visible in test mode. Pressing it sends `postMessage({ type: 'done' })`.
- *Done when:* Done stays visible on every screen, phone and computer.

**Phase 2 Milestone Review**
- *Checks:* the scenario wording says "farm" everywhere; the invite comes from Jo; the screen IDs match Brief 03; no test-mode chrome leaks into the normal prototype.

## Phase 3: Participant pages (Dec 3 – Dec 6)

**3.1 Build the participant flow** — *Who:* Claude · *Done 2026-11-29 (tested locally, phone and desktop sizes)*
- *What:* one page at `/t/<token>` with these steps, each a full screen in the landing site's look (not the sketch look):
  1. **Welcome.** What this test is, about 10–15 minutes.
  2. **What you're looking at.** Wireframes explained: an intentionally messy, clickable prototype, used to get usability right before full design. Nothing is real, and nothing you type is sent anywhere except this test.
  3. **Recording (optional).** A request to record the front camera and voice so they can think out loud. "Allow" triggers the browser's own permission prompt; "No thanks" goes on. Both lead to the same test.
  4. **The scenario.** "You're part of a community farm in your neighborhood. The person who runs volunteer shifts says they're handing out digital membership cards to help manage them, and asks if you'd like to try one. You say sure. Your task: do what the volunteer lead asks, then poke around if you feel like it. There are a few questions at the end."
  5. **The test.** The prototype opens on the text message, inside the page. A small self-view and a "Recording · Stop" control show if recording is on. The Done button ends the test.
  6. **Questions.** (1) Explain in your own words what this app does. (2) Did you want to see anything that wasn't visible in the interface? (3) Was anything especially confusing or frustrating? If so, what? (4) Did anything strike you as interesting or cool? If so, what? (5) Anything else you'd like to share?
  7. **Thanks.** A short thank-you, and a note that a thank-you email is on its way.
- *Context needed:* strategic plan; `mcard_landing/css/main.css` for colors and type.
- *Done when:* the whole flow runs locally from a test token on iPhone Safari (simulator or device), Android Chrome and desktop Chrome.

**3.2 Draft the wording for approval** — *Who:* Claude drafts (*done*, `ux-harness/COPY.md`; pages and emails read from it directly); David approves (D20)
- *What:* `ux-harness/COPY.md` holds all participant-facing text in one place: welcome, wireframes explainer, consent (what's recorded, who sees it, kept no more than 90 days, how to ask for deletion), scenario, survey, thank-you page, both emails.
- *Done when:* David approves it, and the pages use it word for word.

**Phase 3 Milestone Review**
- *Checks:* is consent truly optional (declining changes nothing else)? Can someone stop recording mid-test? Does the wording match `COPY.md`?

## Phase 4: Recording and server (Dec 4 – Dec 8)

**4.1 Replay recording** — *Who:* Claude · *Built 2026-11-29; local test passed, real-device check pending*
- *What:* use rrweb in the participant page to record the page, including the same-origin prototype frame: pointer movement (sampled), clicks, taps, scrolling, typing (masked) and screen changes. Chunks go to `/api/session/:id/events` every ~5 seconds and when the page is hidden (`sendBeacon`). The prototype's `screen`, `task` and `done` messages are added as custom events.
- *Done when:* a local session replays from R2 with the right timing and labeled screens.

**4.2 Camera and voice** — *Who:* Claude · *Built 2026-11-29; local test passed, real-device check pending*
- *What:* when recording is allowed: the front camera at low resolution plus the microphone, recorded in 5-second slices (WebM, or MP4 on Safari) and uploaded to `/api/session/:id/media`. Each slice's start time is stored so playback lines up with the replay. "Stop recording" ends it cleanly.
- *Done when:* recordings from iPhone Safari and desktop Chrome play back in order and stay within a second of the replay.

**4.3 API functions** — *Who:* Claude · *Built 2026-11-29; local test passed, real-device check pending*
- *What:* the Pages Functions listed above:
  - each one checks the token or session and limits the size of what it accepts;
  - writes go to R2 and D1 through bindings;
  - `finish` sends two emails through Resend, a session notice to David (who, when, finished or not, recording yes or no, the five answers, a review link) and a thank-you to the participant with David cc'd;
  - admin routes answer only behind Cloudflare Access.
- *Done when:* each function has a local test; an invalid token gets a plain "This link isn't valid" page.

**Phase 4 Milestone Review**
- *Checks:* uploads keep working on a slow connection; closing the tab loses at most ~5 seconds; no API route works without a token or Access; emails go to the right people (with test addresses only, Checkpoint C).

## Phase 5: Admin tools (Dec 8 – Dec 10)

**5.1 Link maker** — *Who:* Claude · *Built 2026-11-29; local test passed, real-device check pending*
- *What:* `/admin/links`: a form for name, email, community and note that creates a participant with a random token and shows the link with a copy button, plus a list of everyone invited and whether they've started or finished.
- *Done when:* David can make a link and see it work.

**5.2 Session review** — *Who:* Claude · *Built 2026-11-29; local test passed, real-device check pending*
- *What:* `/admin/sessions` lists sessions (who, when, length, finished, recording). Each session page shows:
  - the rrweb replay player;
  - the camera video next to it, playing in sync;
  - a timeline of screens visited and the task moment;
  - the five answers;
  - a "Delete this session" button (with confirmation) for removing a recording early.
- *Done when:* a pilot session can be watched end to end in one page.

**Phase 5 Milestone Review**
- *Checks:* both admin pages are unreachable without Access; delete removes the R2 files and D1 rows.

## Phase 6: Pilot and launch (Dec 10 – Dec 11)

**6.1 Go live** — *Who:* Claude prepares; David approves (D21)
- *Done when:* deployed at `ux.membershipcard.io`, a test session run by Claude end to end, and David approves real email.

**6.2 Pilot with non-partners** — *Who:* David (D22)
- *What:* make links for 3 people who haven't seen the prototype, try different devices, and send the links.
- *Done when:* 3 sessions are finished. Claude summarizes what broke in the harness and in the prototype, and fixes the harness before wider use.

**Final Milestone Review**
- *Checks:* every Key Objective in the strategic plan is met or deferred; the wireframes plan's D10 and Phase 5 steps are updated to use the harness.
- *Done when:* `plans/milestones/ux-harness-final-summary.md` is written.

---

## Clarification Checkpoints

- **A — Secrets.** API keys and IDs go only into Cloudflare's settings, never into the repo. If a step seems to need a secret in a file, stop and ask.
- **B — Before anything goes live.** Deploying to `ux.membershipcard.io` needs David's yes (D21).
- **C — Before real email.** Until D21, emails go only to David's own address. The first email to a participant needs his yes.
- **D — Consent wording.** No participant sees consent text David hasn't approved (D20).
- **E — Recording edge cases.** If a browser can't record (some in-app browsers), the test continues without recording and the session is marked so. Ask David only if a common browser fails.
- **F — Scope creep.** Anything beyond this plan (more scenarios, analytics, transcripts) gets proposed, not built.
