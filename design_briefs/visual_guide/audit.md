# Audit — Current Visual State

**Step 1.1** of [implementation-plan.md](./implementation-plan.md) · 2026-12-02
**Sources:**
- `mcard_landing/css/main.css` and `_includes/head.html` (the live site);
- `mcard_ux/wallet-prototype/src/theme.ts` and `kit.tsx` (on GitHub, main branch);
- `branding/brand-guide.md`, `branding/color_palette.md` and `branding/card_design_guide.md`;
- Briefs 01, 03 and 04;
- `plans/wallet-site-strategic-plan.md`.

Labels: **Keep** means carry it forward as is. **Reconsider** means it becomes one option among several in Phase 2. **Retire** means it is superseded and should not be used.

---

## 1. Findings that change the plan

1. **The tokens have to work in React Native as well as CSS.** The real wallet site, `mcard_wallet`, is being built on the prototype's Expo and react-native-web stack, and React Native doesn't read CSS custom properties. Step 3.1 should therefore keep a single source of truth (a JSON or TS token file) and generate two things from it:
   - `tokens.css`, for the landing page;
   - a `theme.ts`, for the wallet.

   The wallet-site plan already assumes it will "adopt the guide's tokens when they land" (its Open Question 10), so the guide is on the wallet's critical path.
2. **The live site's palette is neither of the documented palettes.** `main.css` uses navy `#0a2337` with a dark green ramp, from `#1c330f` up to `#d8ecc8`, on a warm off-white. It has no coral at all. So three palettes are in play:
   - teal and sand, in `brand-guide.md`;
   - green and coral, in `color_palette.md`;
   - navy and green, which is the one actually shipped.

   For Phase 2, "green and coral" should really be read as "the shipped navy and green, plus coral".
3. **The live site already has decent accessibility groundwork:**
   - its link green and muted grey are both noted as reaching AA (4.5:1) on white;
   - it has a visible focus ring;
   - it has a skip link;
   - it honours reduced motion.

   The guide should keep all of this whatever the new look is.
4. **"Wallet" or "My Cards".** Brief 03 lists *wallet* as a decided user-facing term (2026-11-25). The later decision, recorded with the wallet-UX work, is to avoid "wallet" in user-facing wording because of its crypto association, and to call the screen "My Cards". This is a vocabulary question rather than a visual one, but it matters visually: the guide shouldn't borrow wallet or pass visual language (Apple Wallet stacks, NFC glyphs) so heavily that it brings the crypto association back. Brief 03 §Vocabulary needs reconciling separately.

---

## 2. Inventory

### Typography

| Item | Where | Label | Note |
|---|---|---|---|
| Playpen Sans (display, 400–800) | landing h1–h3 | **Reconsider** | A friendly, handwriting-style face. Probably good for Marco and Lena, a risk for Rosa, Dev and P7–P8. It's one of the typography options in 2.2, not the default. |
| Inter (body, 400–700) | landing body, buttons | **Reconsider** | A safe, very common choice that reads as generic SaaS. Keep it as a candidate. |
| Two Google Fonts families loaded at first paint | `head.html` | **Reconsider** | Twelve weights requested in total. Measure the payload in 2.2 against the 100 KB budget. |
| Patrick Hand | prototype | **Retire** | A deliberate wireframe sketch face, never meant as the brand font. |
| Prototype type scale 15 / 18 / 24 / 30 | `theme.ts` | **Keep as a floor** | 18 px body text on mobile suits Dev's older phone. The final scale shouldn't go smaller for body text. |

### Color

| Item | Where | Label | Note |
|---|---|---|---|
| Teal 800 / 600 + sand Gray 50 | `brand-guide.md §Palette` | **Retire** | Superseded twice over. Update in 3.6. |
| Green 800 / 600 / 200 + Coral 500 / 200 | `color_palette.md` | **Reconsider** | Documented but never shipped. One option in 2.3. |
| Navy + green ramp + warm tints | `main.css` (live) | **Reconsider** | The shipped palette. The 2.3 "refined current" option starts here. |
| Warm off-white `#f7f6f0` tints | `main.css` | **Reconsider** | Matches the brand guide's "warm white, not clinical white" intent. Probably worth keeping in some form. |
| Neutrals for text and borders | `main.css` only | **Reconsider** | `--body-text`, `--muted` and `--border` exist on the live site but in no brand doc. They need formalising. |
| Semantic colors (verified, revoked, warning, error, stale) | none | **Gap** | Nothing defined anywhere. Needed by J2, J3, J4S and revocation. |
| Dark mode | none | **Gap** | Now in scope (Decision 8). |
| Focus ring `#1b6fd6` | `main.css` | **Keep** | Must stay visible on every surface in both modes. |

### Card as an object

| Item | Where | Label | Note |
|---|---|---|---|
| Physical-card metaphor: rectangle, rounded corners, library, union or guild card | card design guide, brand guide | **Keep** | The core idea. Every option in 2.4 starts here. |
| "Not badges, not hexagons, not app icons" | card design guide | **Keep** | |
| Hierarchy: logo → card name → community → status in the corner | card design guide | **Keep, refine** | Matches Decision 4 (logo always present). The prototype's `PhysicalCard` follows it, adding a holder name and a "Verified · by…" line. |
| Stacked deck, Apple Wallet style | card design guide, C1 | **Reconsider** | Useful for showing how many cards someone holds, but it's the most wallet-like element in the system (see Finding 4). Give 2.4 one non-stack option. |
| Card faces as raster photos (`card-1…5.jpg`) | landing hero | **Reconsider** | Fine for marketing, but it isn't the issuer-color/upload model in Decision 4. The real faces come from granter choices, so the landing hero should show the same frame. |
| Card faces as an issuer image field (CID) | card design guide | **Keep** | Now constrained by Decision 4: a logo is required, a color or background image is optional, and images may contain no text. |
| Prototype card: min height 214, radius 10, 2 px ink border | `kit.tsx` | **Retire** | Wireframe values only. |

### Shape, density, components

| Item | Where | Label | Note |
|---|---|---|---|
| Radius 10 px (landing), 8 px buttons | `main.css` | **Reconsider** | Part of 2.5. |
| Prototype tap targets: 62 px app icons, four per row | `kit.tsx`, Brief 03 | **Keep** | The site-icon grid is decided IA (Brief 03 §Notes). The guide styles it but doesn't change it. |
| Disabled "Coming soon" button with a floating badge | `main.css` | **Retire, eventually** | Pre-launch only. |
| Uppercase small-caps eyebrow labels | `main.css` nav | **Reconsider** | |

### Imagery and icons

| Item | Where | Label | Note |
|---|---|---|---|
| Photography of real gatherings | brand guide | **Reconsider** | Still the brand guide's position. Note that no such photos are on the live site yet. One option in 2.6. |
| Raster use-case icons (calendar, pickaxe, ballot box…) and step illustrations | landing `img/` | **Reconsider** | A mixed set, not from one family. The guide should name one icon family. |
| "One diagram, not five" | brand guide | **Keep** | |
| Heart-and-roots logo mark | favicons | **Keep** | Out of scope for this guide unless David wants it revisited. |
| "A project of Relationality Lab" above the header | landing | **Keep** | Attribution only (Decision 5). |

---

## 3. Constraints from the briefs

These are fixed inputs for every option in Phase 2.

1. **No crypto look.** No blockchain, token, mint or chain vocabulary (Brief 03 §Never say), and by extension no visuals that suggest them: no neon on black, no hexagons, no gradients that look like coins, no wallet-pass NFC iconography.
2. **The verified mark is the core value for Dev (P4).** It has to read as a calm "this is really from them", and it appears on cards, the invite review (J1), the log-in screen (L1) and every message. It needs a dedicated component and a semantic color.
3. **Slow, offline and stale states are first-class** (Brief 01 P4, Brief 04 J4S). There must be a visual language for "checking", "taking longer than usual" and "this may be out of date" that isn't alarming.
4. **Failure states shouldn't look like the user did something wrong.** "We couldn't verify this invite" (J2) and "This invite link has ended" (J3) need a calm, informative treatment, not red errors.
5. **The organization is the headline** at log-in (L1). The web address appears small beneath it, so the type scale needs a clear secondary tier for domains.
6. **The site-icon grid ("What this card unlocks")** is the main thing members get from a card (Brief 01 T5). Third-party site icons sit inside it, so the frame around them needs to stay neutral.
7. **Older phones and limited data** (P4): an 18 px minimum for body text, the 100 KB font budget, and no decorative images that are essential to understanding a screen.
8. **Warm before institutional, institutional before corporate** (brand guide §Palette). Library card and transit card, not startup and not bank.
9. **Room for professional personas later** (Decision 3): every token that carries "warmth" (display face, radius, tint, illustration) should be a semantic token that a professional theme can override.
