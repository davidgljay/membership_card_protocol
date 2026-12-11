# Visual Design Guide — Strategic Plan

**Status:** Approved, open questions resolved · 2026-12-02
**Companion:** [implementation-plan.md](./implementation-plan.md)
**Builds on:** Brief 01 (personas P1–P8), Brief 03 (vocabulary and IA), Brief 04 (hero flow and the `mcard_ux` prototype), `branding/brand-guide.md`, `branding/color_palette.md`, `branding/reference-sites.md`, `branding/card_design_guide.md` (superseded, still the best statement of the physical-card metaphor)

## Where things stand

- **membershipcard.io** uses Playpen Sans (a handwriting-style display face) for headings, Inter for body text, and the green and coral palette. The site's structure follows Rhizal and its voice follows Signal.
- **The branding docs disagree with each other.** `brand-guide.md` still describes the teal and sand palette, while `color_palette.md` replaced it with green and coral. No neutrals are defined for text or borders. The card design guide is marked superseded.
- **The `mcard_ux` wallet prototype** has wireframes but no visual system.
- **Two personas were added on 2026-11-28:** P7, the professional network organizer, and P8, the physician member. Their needs pull in a more sober direction than the salsa club or the mutual aid network.

This guide is the "Visual direction" brief that Brief 01 named as its fourth follow-up. It sets the visual system for both the My Cards site and the landing page.

---

## Goals

1. **One visual system that serves both surfaces.** The product UI (My Cards, invites, log-in, issuer tools) drives the decisions, and the landing page inherits them.
2. **Every primary persona finds the system trustworthy and approachable.** Communities come first: Marco and Lena (club), Rosa and Dev (mutual aid). Dr. Okafor and Dr. Reyes (professional) must not feel excluded, and the system should be able to grow toward them later.
3. **Each key element is chosen from real alternatives.** No element inherits the current site's look by default, and the font in particular is open.
4. **Builders can apply the guide without coming back to ask.** It should be concrete enough that a person or an agent can style a new screen from it alone.
5. **The brand artifacts agree with each other.** Once the guide is adopted, one document is the source of truth for visual decisions.

## Rationale

1. **Shared system.** The landing page promises things the wallet then has to keep. If the two look unrelated, a member who arrives from WhatsApp sees a bait-and-switch. Starting from the product side is safer, because a marketing look rarely survives contact with a revocation warning, an error state, or a slow-connection screen.
2. **Trustworthy and approachable for everyone.** The personas conflict, and the conflict is the hard design problem here.
   - Marco fears jargon and homework, so the system has to feel warm and light.
   - Dev distrusts tech and fears being tracked, so it has to feel calm, plain, and not like crypto.
   - Dr. Reyes expects professional seriousness.
   - Playpen Sans helps with Marco and probably hurts with Dr. Reyes and Rosa.
   A system that pleases one persona and alienates another fails quietly, so each option is scored against every persona, not against taste.
3. **Real alternatives.** The current look was put together quickly for a pre-launch landing page. Committing it to the product without comparing alternatives makes a lasting decision by accident. Inspiration sites that David picks ground the options in references he already responds to.
4. **Usable by builders.** Most screens will be built by Claude agents in `mcard_ux` and `mcard_landing`. A mood board can't be implemented, but tokens, type scales, component rules, and worked examples can.
5. **Agreement.** The teal and green conflict already exists. A third set of decisions that doesn't retire the earlier ones would make the problem worse.

## Key Objectives

**Goal 1, shared system**
- One token set, covering color, type, spacing, radius, and elevation, drives both repos. It ships as a CSS custom-properties file with light and dark modes, and a community theme on a shared base that a later professional theme can extend.
- Three reference screens are rendered in the chosen direction: the J1 invite review, the C1 My Cards stack, and the landing-page hero.

**Goal 2, persona fit**
- Every option set includes a persona-fit matrix covering P1–P4 and P7–P8, with each cell giving one sentence of reasoning.
- The chosen direction scores "good" for P1–P4 and at least "neutral" for P7–P8. No persona is marked "alienated".
- Every text and color pairing meets WCAG 2.1 AA, and the guide includes a contrast table.
- Web fonts stay under a set budget (proposed: 100 KB at first paint), because of Dev's older phone and limited data.

**Goal 3, real alternatives**
- David picks from an inspiration longlist of 15–25 sites, spread across categories.
- Each key element has 2–4 rendered options: typography, color, card-face treatment, shape and density, iconography, and imagery or illustration style.
- At least one option for typography and one for color depart clearly from the current site.

**Goal 4, usable**
- The guide doc includes do and don't examples, component rules for cards, buttons, verified marks, status, and warnings, and voice-to-visual notes.
- A fresh-context agent styles one screen it hasn't seen (for example L1, log-in) using only the guide, and David judges the result on-brand.

**Goal 5, agreement**
- `brand-guide.md §Visual direction` and `color_palette.md` are updated or marked superseded, with pointers to the new guide.

---

## Decisions (David, 2026-12-02)

1. **Palette is open.** Green and coral is one of the options, not the default.
2. **Communities are the primary audience.** Professional personas (P7, P8) should not feel excluded, but they are secondary.
3. **Shared base, community theme first.** The guide defines a shared base and a community theme. A professional theme comes later, so the token structure must leave room for it, and the guide should sketch how it would differ. The guide does not fully specify it.
4. **Card faces.** Every card carries the granter's logo. Granters can optionally choose a background color or upload a background image. Uploaded images are scanned to make sure they contain no text. The guide defines the logo slot, the color choices offered, how images are treated so the card stays legible, and the frame around the face (verified mark, status). The text scan is a product requirement and is logged in `spec_gaps.md`.
5. **Relationality Lab needs attribution only.** "A project of Relationality Lab" is enough, and type and color don't have to match the sibling sites.
6. **Inspiration categories:**
   - civic and community tech;
   - privacy tools;
   - wallets and passes;
   - membership and co-op brands;
   - professional and medical credentialing;
   - physical ephemera.

   **Card-granting institutions (libraries above all, then transit, museums, parks, and unions) get the most weight.**
7. **Deliverables:**
   - the guide as markdown;
   - `tokens.css`;
   - a rendered, shareable design artifact for comparing the options and, later, for the final guide.
8. **Dark mode is in scope for v1.**
