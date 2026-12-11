# Visual Design Guide — Implementation Plan

**Strategic plan:** [strategic-plan.md](./strategic-plan.md) (goals, objectives, and the 2026-12-02 decisions this plan rests on)
**Working folder:** `card_protocol/design_briefs/visual_guide/`. All outputs below are relative to it unless a path says otherwise.
**Who:** `[C]` Claude · `[D]` David · `[J]` joint decision

## Outputs at a glance

| File | Made in | What it is |
|---|---|---|
| `audit.md` | 1.1 | What exists today and what the guide has to replace or keep |
| `inspiration-longlist.md` + artifact | 1.2 | 18–25 candidate sites, for David to choose from |
| `principles.md` | 2.1 | 5–7 design principles drawn from David's picks |
| `options/*.md` + options artifact | 2.2–2.7 | 2–4 rendered options per element, with persona-fit matrices |
| `tokens/` (json, css, ts) | 3.1 | One source for both the landing page and the wallet: community theme, light and dark |
| `guide.md` + `canva-handoff.md` | 3.3 | The rules-only guide, and brand-kit values for Canva |
| `milestones/phase-N-summary.md` | each review | Phase summaries |

---

## Phase 1 — Inspiration

### 1.1 Audit the current state `[C]`
List what exists and say for each item whether the guide **keeps it, reconsiders it, or retires it**. Cover:
- the live site's tokens: Playpen Sans and Inter, the green and coral palette, spacing, and radius (`mcard_landing/css/main.css`);
- the `mcard_ux` wallet prototype's current styling;
- the conflicting palette docs;
- the card metaphor in the superseded card guide.

Also pull the visual constraints from the briefs:
- the slow-connection states in Brief 04;
- "not a wallet, not crypto" from Brief 03 and the vocabulary memory;
- the verified-sender mark for Dev (P4).

- **Context:**
  - `mcard_landing/css/main.css`
  - `mcard_landing/_includes/head.html`
  - `mcard_ux/wallet-prototype/`
  - `branding/brand-guide.md §Visual direction`
  - `branding/color_palette.md`
  - `branding/card_design_guide.md`
  - `design_briefs/01_user_profiles_and_stories.md §1`
  - `design_briefs/04_hero_flow.md`
- **Done when:** `audit.md` lists every existing visual decision with a keep, reconsider, or retire label, plus a short "constraints from the briefs" list.

### 1.2 Build the inspiration longlist `[C]`
Find 18–25 sites across the six categories in strategic-plan Decision 6, weighted as follows:
- **About half from card-granting institutions.** Library systems carry the most weight, for example NYPL, Oakland Public Library, the Helsinki Oodi library, and the Library of Congress. Then transit (Clipper, TfL), museums, national park passes, and unions.
- **The rest spread across:**
  - civic and community tech;
  - privacy tools;
  - wallets and passes;
  - membership and co-op brands;
  - professional and medical credentialing (2–3 sites at most, since P7 and P8 are secondary).

For each site, record:
- the URL and a screenshot;
- the type, color, and card or object treatment, in one line each;
- what to borrow;
- which personas it speaks to;
- one risk, such as "reads institutional-cold".

Where the physical card is the reference, include the institution's actual card design and not just its website. Use WebSearch, WebFetch, and Claude in Chrome for screenshots. Don't download photos of people.
- **Context:**
  - strategic-plan.md §Decisions 2, 5, 6
  - `audit.md`
  - `branding/reference-sites.md`, to avoid repeating sites already analyzed and to note Rhizal and Signal as existing references
- **Done when:** `inspiration-longlist.md` exists and is published as a shareable artifact page, grouped by category, with a checkbox column for David.

### 1.3 Select inspiration `[D]` — **Checkpoint A**
David picks 4–8 sites and notes what he likes about each, for example "the type, not the color".
- **Context:** the longlist artifact.
- **Done when:** the selections and notes are recorded at the top of `inspiration-longlist.md`.

### 1.4 Phase 1 Milestone Review `[C]`
Check whether the selections cover what the system needs:
- type;
- color;
- card or object treatment;
- a dark-mode reference.

If the selections are all from one category or all one register, say so, and offer two or three additions to fill the gap. Check that nothing selected conflicts with "not crypto" or "not a wallet".
- **Context:**
  - `inspiration-longlist.md`
  - `audit.md`
  - strategic-plan.md §Goals 2–3
- **Done when:** `milestones/phase-1-summary.md` is written and any gaps are raised with David.

---

## Phase 2 — Element options

All option work is rendered, not described. Each option is shown on the same three test surfaces:
- J1 invite review;
- the C1 card stack;
- the landing hero.

Each option is shown in both light and dark mode. Each element gets a **persona-fit matrix** covering P1–P4 and P7–P8, rated good, neutral, or alienating, with one sentence per cell. Elements are presented so David can pick each one independently.

### 2.1 Extract design principles `[C]`, then David confirms `[D]`
Draw 5–7 principles from David's picks and notes. They should be concrete enough to settle a dispute, for example "Cards are objects, not tiles", "Institutional, never bureaucratic", or "Verified is calm, not celebratory".
- **Context:**
  - `inspiration-longlist.md` (selections and notes)
  - `audit.md`
  - `design_briefs/01` §1, personas
- **Done when:** David confirms `principles.md`. The principles become the scoring rubric for 2.2–2.6.

Once 2.1 is confirmed, steps 2.2–2.6 can run in parallel as subagents. Each one gets `principles.md`, the selections, and the test-surface wireframes from `mcard_ux`.

### 2.2 Typography `[C]`
Propose 3–4 pairings of display, text, and numeric/mono faces, all open-licensed:
- at least two must be clearly unlike Playpen Sans;
- one may be a restrained evolution of the current look.

For each pairing, record:
- the type scale;
- the weight in KB, against the 100 KB first-paint budget;
- how its numerals render, for card numbers and dates;
- language coverage, at least Latin Extended and ideally Vietnamese and Cyrillic;
- how it would shift toward the professional theme later.
- **Done when:** `options/typography.md` exists and its rendered panels are added to the options artifact.

### 2.3 Color `[C]`
Propose 3–4 palettes. One is refined green and coral, and at least one departs clearly from it. Each palette includes:
- brand colors;
- neutrals for text and borders, currently missing;
- semantic colors: verified, revoked or expired, warning, error, and stale data;
- a dark-mode mapping;
- a **granter color set** of 8–12 card-background colors that work under white or dark logo and text treatments;
- a WCAG AA contrast table.
- **Done when:** `options/color.md` exists, every listed pair passes AA, and its panels are in the artifact.

### 2.4 Card frame and card face `[C]`
Propose 3 treatments of the card as an object, covering:
- **Size and proportion:** CR80 ratio or not.
- **Placement:** where the logo, card name, and holder name sit.
- **Verified mark and status:** how and where they appear.
- **Granter backgrounds:**
  - a solid granter color;
  - an uploaded image, with a legibility treatment such as a scrim, blur band, or solid info strip;
  - the default when the granter chooses nothing.

Show each treatment with at least three fictional communities: a library-style card, a salsa club, and a mutual aid network. Include one dense, professional-style example as a check that the frame can stretch. Write the image-upload rules: aspect ratio, safe area, minimum resolution, and "no text in the image" with the reason. Add an entry to `design_briefs/spec_gaps.md` for the text-detection scan.
- **Context:**
  - strategic-plan.md §Decision 4
  - `branding/card_design_guide.md`
  - `design_briefs/03_roles_vocabulary_and_ia.md`
  - `design_briefs/04_hero_flow.md` (J1, C1, C2)
- **Done when:**
  - `options/card.md` exists;
  - the panels are in the artifact;
  - the `spec_gaps.md` entry has been added.

### 2.5 Shape, density, elevation, and motion `[C]`
Propose 2–3 options, for example "soft and roomy", "crisp and compact", and "paper-like". Each option sets:
- corner radius;
- the spacing scale;
- shadows versus borders;
- tap-target sizes;
- the motion stance: reduced-motion behavior and how the card stack animates.
- **Done when:** `options/shape-density.md` exists and its panels are in the artifact.

### 2.6 Iconography and imagery `[C]`
Propose 2–3 icon styles, choosing among open icon sets such as Lucide, Phosphor, and Tabler, plus a stroke or fill stance. Then propose 2–3 approaches to illustration and imagery:
- photography of real gatherings, per the brand guide;
- flat illustration;
- printed-ephemera texture.

Check each against "not crypto" and "not stock-diverse-hands".
- **Done when:** `options/icons-imagery.md` exists and its panels are in the artifact.

### 2.7 Assemble the options board `[C]`
Publish one options artifact. It has a section per element, side-by-side panels, the persona matrices, and a running "your picks" summary. Flag pairings that clash, for example a typeface that fights a palette.
- **Context:** all of `options/*.md` and `principles.md`.
- **Done when:** the options artifact is published and shared with David.

### 2.8 Pick per element `[D]` — **Checkpoint B**
David picks one option per element, or asks for a hybrid.
- **Done when:** the picks are recorded in `options/picks.md`.

### 2.9 Phase 2 Milestone Review `[C]`, fresh-context subagent
Combine the picks into one direction and render all three test surfaces in light and dark. Then check:
- the picks are coherent together;
- the AA table still holds with the chosen combinations;
- the font budget holds;
- P1–P4 rate "good" and P7–P8 rate at least "neutral";
- nothing reads as crypto.
- **Context:**
  - `options/picks.md`
  - `principles.md`
  - strategic-plan.md §Key Objectives
- **Done when:** `milestones/phase-2-summary.md` is written, any conflicts are resolved with David, and the assembled direction is approved. This is **Checkpoint C**.

---

## Phase 3 — The guide (rescoped 2026-12-02)

**Checkpoint C passed 2026-12-02.** The direction is recorded in [options/picks.md](./options/picks.md) and rendered in the [Assembled Direction artifact](https://claude.ai/artifact/RzGQ8t5sCAu2GniMbALtNY).

**Rescope (David, 2026-12-02).** The final visual design will be iterated in Canva. This phase therefore produces rules and values, not polished visuals. The old steps 3.2 (reference screens) and 3.4 (guide artifact) are dropped, and the Assembled Direction artifact stands as the rough reference.

### 3.1 Tokens `[C]`
A single source, `tokens/tokens.json`, feeds a generator script that writes:
- `tokens/tokens.css`, for the landing page;
- `tokens/theme.ts`, for the React Native wallet (`mcard_wallet` and `mcard_ux`).

The tokens hold:
- **Primitives:** palette, type, spacing, radius.
- **Semantic roles.**
- **The community theme**, in light and dark.
- **A professional theme skeleton.**
- **The granter colour set.**

Each generated file comes with a test page.
- **Context:**
  - `options/picks.md`
  - `options/color.md` (Park ranger)
  - `audit.md` §1, finding 1
- **Done when:**
  - both outputs regenerate from the JSON;
  - the test page shows every token in both modes;
  - every contrast pair is rechecked by script.

### 3.3 Write `guide.md` `[C]`
A rules-only guide covering:
- principles;
- type;
- colour, with its contrast table;
- card rules;
- components: buttons, verified mark, status, warnings and stale states;
- icons;
- the illustration brief;
- dark mode;
- accessibility and performance budgets;
- the professional theme sketch;
- attribution.

Every rule points to a token.
- **Done when:** `guide.md` is complete.

### 3.3b Canva handoff sheet `[C]`
`canva-handoff.md`: one page of brand-kit values (hex values, fonts, card proportions and fade, radii) plus the illustration brief, ready to load into a Canva brand kit.
- **Done when:** the sheet matches `tokens.json` exactly. This is checked by script.

### 3.5 Blind application test `[C]`, fresh-context subagent
An agent that sees only `guide.md` and the tokens styles the L1 log-in screen and the J2 invite-failed state as static HTML.
- **Done when:** David judges the result on-brand, or the gaps it exposes are fixed in the guide.

### 3.6 Reconcile the branding docs `[C]` — **Checkpoint D**
Prepare the changes, and **show David the diffs before writing**:
- `brand-guide.md §Visual direction` becomes a pointer to the guide;
- `color_palette.md` and `card_design_guide.md` are marked superseded.

Applying the tokens to `mcard_ux`, `mcard_wallet` and `mcard_landing` is a separate plan.
- **Done when:** the approved edits are written and synced to the Project.

### 3.7 Phase 3 Milestone Review `[C]`
Check the tokens, guide and handoff sheet against every Key Objective. Objectives tied to the dropped reference screens are marked as moved to the Canva work.
- **Done when:** `milestones/phase-3-summary.md` is written.

---

## Clarification checkpoints

| | When | What Claude does |
|---|---|---|
| **A** | After the longlist (1.3) | Stops and waits for David's selections. No option work starts before this. |
| **B** | After the options board (2.8) | Stops and waits for per-element picks. |
| **C** | After the assembled direction (2.9) | Waits for approval before writing tokens or the guide. |
| **D** | Before editing any existing file (3.6) | Shows the diffs for `branding/*`. Doesn't touch the `mcard_ux` or `mcard_landing` source without a yes. |
| **E** | Any time | If an element can't produce a pleasing option that is also AA-compliant and within the font budget, or if the personas can't all be served by one option, Claude raises the tradeoff and doesn't bury it in a matrix. |
| **F** | Any time | Uses only open-licensed fonts and icons. If a strong candidate is commercial, Claude flags it with its price and doesn't use it. |
| **G** | Any time | Doesn't publish or share the artifacts beyond David (they start private), and doesn't push commits without asking. |

## Assumptions carried forward

- The wireframes in `mcard_ux` are stable enough to use as test surfaces. If Brief 04 changes substantially, the test surfaces move with it.
- The text-detection scan for uploaded images is out of scope for this guide. The guide states the rule, and the build lives elsewhere.
