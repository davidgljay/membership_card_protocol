# Membership Card Visual Guide

**Version 1.1 · 2026-12-02** (1.1 fills the gaps found by the blind test) · Applies to both the card site (My Cards, the join and log-in flows, the issuer tools) and the landing page (membershipcard.io).
**Source of truth:** [`tokens/tokens.json`](./tokens/tokens.json). Run `python3 tokens/build.py` to regenerate [`tokens.css`](./tokens/tokens.css) for the web and [`theme.ts`](./tokens/theme.ts) for React Native; the script also fails if any colour pair drops below WCAG AA. Every value in this guide is a token, so if this guide and the JSON ever disagree, the JSON wins.
**Visual design** continues in Canva from [`canva-handoff.md`](./canva-handoff.md). The rough reference is the [Assembled Direction artifact](https://claude.ai/artifact/RzGQ8t5sCAu2GniMbALtNY).
**Background:** [principles](./principles.md) · [picks and card rules](./options/picks.md) · [strategic plan](./strategic-plan.md)

---

## 1. Principles

1. **The card is the community's; the frame is ours.** Granters own the card face. We own the frame, and the frame stays quiet.
2. **Plain is how we earn trust.** One text colour, underlined links, large type. Errors say what happened and what to do next.
3. **Outdoors, not online.** Parks, co-ops and libraries. No neon, no gradients on black, no navy with gold.
4. **Belonging first, benefits second.** The community and its card lead; what the card unlocks follows.
5. **Privacy stated plainly.** Say what is shared next to the action. No padlocks, no shields.
6. **Verified is calm, not celebratory.** A small, consistent mark in the same place every time.
7. **Open and light.** Open-licensed fonts and icons, a small font payload, and older phones as the baseline.

When a design question isn't answered below, settle it with these.

## 2. Type

**Faces.** Overpass for display and body text, and Overpass Mono for identifiers. All are open-licensed (SIL OFL) and cover Latin, Latin Extended, Cyrillic and Vietnamese. Overpass is derived from Highway Gothic, the lettering on US road and park signs.

| Token | Size | Line height | Face |
|---|---|---|---|
| meta | 13 px | 1.35 | Overpass 400 |
| small | 15 px | 1.45 | Overpass 400 |
| body | 18 px | 1.5 | Overpass 400 |
| lead | 21 px | 1.4 | Overpass 400 |
| h3 | 21 px | 1.2 | Overpass 700 |
| h2 | 24 px | 1.15 | Overpass 700 |
| h1 | 30 px | 1.1 | Overpass 700 |
| display | 40 px | 1.05 | Overpass 700 |

**Rules**
- **Body text** is never smaller than 18 px on mobile (`--type-body-size`). Use 15 px (`small`) and 13 px (`meta`) only for secondary text.
- **Headings** use Overpass 700, in sentence case, with no letter-spacing and no all-caps.
- **Identifiers** (card numbers, short codes) use Overpass Mono, so they read as data rather than names (principle 5).
- **Middle dots:** Overpass's middle dot sits tight. Put a space on each side (`Member · Lena Ortiz`), or break the line.
- **The web address on the log-in screen (L1)** uses `meta` in `muted` under the organisation name. The organisation is the headline.

## 3. Colour

Park ranger palette: forest on oat, with sun yellow and a little rust. Dark mode, "park at night", uses the same hues; it is not a different palette.

| Token | Light | Dark | Use |
|---|---|---|---|
| `--c-bg` | `#F4F1EA` | `#121A14` | Page ground |
| `--c-surface` | `#FFFFFF` | `#1B251D` | Panels, sheets, the Verified chip |
| `--c-ink` | `#1E2A20` | `#ECEAE2` | All body text and headings (the only text colour for prose) |
| `--c-muted` | `#536055` | `#A9B3A6` | Secondary text: metadata, captions, web addresses |
| `--c-primary` | `#2F5233` | `#9CCB8F` | The one main action on a screen |
| `--c-on-primary` | `#FFFFFF` | `#121A14` | Text on primary |
| `--c-link` | `#2E6B3A` | `#A9D69B` | Links (always underlined) |
| `--c-accent` | `#E3B23C` | `#E3B23C` | Highlights and decoration only. Never text on the page ground |
| `--c-on-accent` | `#1E2A20` | `#1E2A20` | Text on accent |
| `--c-line` | `#DAD5C8` | `#2C3A2E` | Hairline borders and dividers |
| `--c-verified` | `#2E6B3A` | `#9CCB8F` | The Verified mark and its text |
| `--c-warn-bg` | `#FAEFD3` | `#3A3014` | Background of stale, slow and "checking" notices |
| `--c-warn-ink` | `#6A4700` | `#EFD58C` | Text on warnBg |
| `--c-err` | `#A8401A` | `#F0A07F` | Errors the person can fix (form input, a failed save). Never for revoked or expired cards |
| `--c-revoked` | `#665F57` | `#A7A096` | Ended, revoked or expired states |
| `--c-stale` | `#6A4700` | `#EFD58C` | "May be out of date" text |
| `--c-focus` | `#1B6FD6` | `#7FB2F0` | Focus ring (3 px outline, 2 px offset) |
| `--c-on-card` | `#FFFFFF` | `#FFFFFF` | Text over a faded card image |

All 13 checked text pairs pass WCAG AA (4.5:1) in both modes. `build.py` re-checks them on every run.

**Rules**
- **One primary action per screen.** Everything else is a secondary button (hairline border) or a link.
- **Accent is never text on the page ground.** Use it for highlights, the illustration sun and small decoration.
- **Revoked and expired never use alarm red** (principle 2). Use `revoked` with words. Use `err` only when the person can fix something.
- **Status is never colour alone.** Every state carries words: "Verified", "Ended", "Last checked 3 days ago".

### Granter colours

When a granter picks a colour instead of uploading an image, they choose from these 12. Each one passes AA with its text colour, and they stay the same in dark mode, because the face belongs to the community.

| Name | Background | Text |
|---|---|---|
| Forest | `#2F5233` | `#FFFFFF` |
| Teal | `#1F5F66` | `#FFFFFF` |
| Lake | `#1E4E8C` | `#FFFFFF` |
| Indigo | `#3B3F8F` | `#FFFFFF` |
| Plum | `#6B2D5C` | `#FFFFFF` |
| Berry | `#8C2B45` | `#FFFFFF` |
| Brick | `#9A3412` | `#FFFFFF` |
| Olive | `#4F5D23` | `#FFFFFF` |
| Slate | `#3E4A56` | `#FFFFFF` |
| Charcoal | `#2B2B2B` | `#FFFFFF` |
| Ochre | `#D9A033` | `#1E1A12` |
| Sand | `#E6D3A8` | `#1E1A12` |

## 4. Cards

**The object.** Credit-card proportions (`--card-aspect: 1.586`), with real-card corners: the radius is 3.7% of the card width (`cardRadius(width)` in `theme.ts`), whatever the other radius tokens say. Elevation is `--elevation-card`.

**Face (the granter's)**
- **Logo:** always present. It sits in a white circle at the top-left.
- **Background, one of:**
  - a granter colour (§3);
  - an uploaded image;
  - nothing, which gives the default stock face (`#E9E4D8` with `#2A2620` text) and the logo.
- **Uploaded images:**
  - 1.586:1 ratio, at least 1012 × 638 px;
  - **no text in the image**, checked at upload (see `spec_gaps.md` SG-6);
  - keep the top 35% calm, because the card text sits there.

**Frame (ours)**
- **Top-left:** the logo, the card name (Overpass 700), and the card type and holder name in `meta`, spaced as `Member · Lena Ortiz`.
- **Geometry** scales with the card width (`--card-*` tokens):
  - logo circle diameter 10% of the width, always white (`--card-logo-badge`) in both modes, with the logo in `--card-logo-ink`;
  - text and chip inset 4% of the width;
  - chip padding `--card-chip-pad`.

  In CSS, set the width once and derive the rest:
  `.card { --w: 284px; width: var(--w); aspect-ratio: var(--card-aspect); border-radius: calc(var(--w) * var(--radius-card-ratio)); }`
- **The fade** (`--card-fade`) applies over image faces only: 75% black at 0%, 62% black at 34%, 0% black at 62%. Every pixel behind the text therefore has at least 60% black, which gives at least 5.7:1 contrast even over a white image. Solid-colour and default faces have no fade; their text uses the paired text colour.
- **The Verified chip** sits bottom-right on a `surface` pill: check icon plus "Verified", in `verified`. It shows on any single card on screen. In a stack, only the front card shows it. The chip vouches for the card itself, while a Verified line (§5) vouches for a person or site, so a screen can show both.
- **Ended and revoked cards:** the face turns greyscale, and the chip becomes "Ended" in `revoked`.
- **Stale data:** the chip reads "Checking…" while it refreshes. If a refresh fails, a `warnBg` notice appears under the card.

**The stack (My Cards).** Cards overlap from the top, and each back card shows a strip 25% of its height (`card.stackPeek`), or more where needed so the whole top text block (name and type line) shows with a small gap below it: about 62 px on a 284 px card. Every strip is at least a 44 px tap target at phone widths (decided 2026-12-06; was 16%, which clipped names). The stack fans out in `--motion-stack` (200 ms), with no animation under reduced motion.

## 5. Components

**Buttons**
- **Primary:** `primary` with `onPrimary` text.
- **Secondary:** transparent, with a hairline border and `ink` text.
- **Text links:** `link`, always underlined.
- **All buttons:** `--radius-control` (3 px), at least 44 px tall (`--target`), Overpass 700 at 15–16 px.
- **Pressed and disabled:** pressed controls drop to `state.pressedOpacity` (0.75), disabled ones to `state.disabledOpacity` (0.45). Disabled controls are exempt from the contrast rule, but say why they are disabled nearby.
- **Bottom sheets** dim the screen behind them with `scrim` (black at 0.4) in both modes, and use `--elevation-overlay`.
- **The main next step is primary on every screen**, error screens included (for example "Go to My Cards" on J2).

**Verified mark**
- **The line:** check-circle icon, then **Verified** in `verified`, then " · [relationship]" in `ink`, all at `small` size.
- **The relationship depends on the context:**
  - invites: "Offered by [name], [role]" (the role is optional);
  - sites and log-in: "Run by [organisation]";
  - messages: "From [name], [role]".
- **Never on self-chosen names.** A name someone chose for themselves never gets the Verified mark or colour. Show it in `ink`, followed by "(chosen by you)" or "Name chosen by them" in `meta` / `muted` (Brief 03).

**Notices**
- **Stale, slow and "checking":** `warnBg` / `warnInk`, with a clock icon.
- **Ended:** `surface` with a hairline border and `revoked` text.
- **Errors:** `err` text, with what to do next.
- **Failed and expired invites (J2, J3)** use the ended style, not the error style. The person didn't do anything wrong. Only the container is styled. The headline and body text stay `ink`, and `revoked` colours only the status word ("Ended", "Revoked").

**Site tiles ("What this card unlocks")**
- 52 px tiles on `surface` with a hairline border, and the label beneath.
- Third-party icons sit inside the neutral tile and are never recoloured.

**Lists in the issuer tools**
- Compact rows, not full card faces: logo, name, type, status.
- Panels use the 6 px radius (`--radius-panel`) and hairline borders.

## 5b. Screen layout

- **Margins and width:** `--page-margin` (16 px) on mobile, with content up to `--max-content` (560 px) wide and centred on larger screens.
- **Spacing:** sections are separated by `--section-gap` (24 px).
- **Titles:** the screen title is `h1`. On log-in (L1) the organisation's name is the title.
- **Actions in flows:** in the join and log-in flows (J\*, L\*) on mobile, pin the primary button to the bottom of the screen with its secondary link beneath it. Elsewhere, actions follow the content.
- **Disclosure lists** ("They'll see:"): plain rows, each an 18 px icon plus a line of text, with hairline separators. No bullets, no cards.

## 6. Icons

Phosphor Regular (MIT licence), from the real package (`@phosphor-icons/react` on the web, `phosphor-react-native` in the wallet), drawn in `currentColor`. Core names: `CheckCircle` (verified), `Clock` (stale), `Tray` (messages), `Gear` (settings), `Calendar`, `Basket`, `Wrench` (site examples), `Leaf`.
- **24 px** by default;
- **18 px** inline with text.

Use one family only. No filled variants, except to show a selected state.

## 7. Imagery

**In the card software: printed ephemera.** Decorative texture from the physical lineage of cards: date-stamp rings, ticket perforations, halftone dots.
- Inline SVG, under 5 KB in total.
- `aria-hidden`, low opacity.
- Never carries information. Status comes only from chips and text.

**Background stamps** (added 2026-12-04, from the ephemera mockups):
- Use them on four screens: **Accept card**, **My Cards**, **Card details** and **Settings**.
- One or two per screen, hand-pressed: tilted a few degrees, with a slightly broken border. When there are two, tilt them in opposite directions and set them on a diagonal for balance, letting one run off the screen edge.
- Kinds: a round member stamp (MEMBER · year · a short word) and a rectangular library date-due stamp (a generic label such as TOOL LIBRARY, DATE DUE and a date).
- Draw them at about 30% of full strength (`ephemera.visibility`, 0.3, the mockup canvas default), **in the margins and off the screen edge, never behind text** (decided 2026-12-06). At 30%, muted text over a stamp stroke falls to 3.6:1, below AA. **Phones are the exception** (decided 2026-12-06): where the side margins are too narrow to hold a stamp, stamps run off the screen edge on a diagonal and may sit behind `ink` text (6.6:1 at worst), but never behind `muted` text, captions or meta lines. Each phone screen that uses stamps is checked for this in its review.
- Draw them in the primary ink (`--c-primary`), never in a granter's colour.
- No celebratory words (APPROVED, VERIFIED) in a stamp.
- Reference: board D of the [My Cards: ephemera backgrounds](https://claude.ai/artifact/Eu4hSE628kbRKtzPhShZxw) canvas.

**Illustration, only where the software introduces itself:**
- the first visit (C0);
- empty states;
- "how this works" explainers.

**On the landing page, flat illustration tells the story.**
- Flat illustration in the palette, plus a few warm skin and wood tones.
- **No identifiable faces:** show hands, tables, doorways and gatherings.
- The current drawings are **stand-ins for a paid, credited artist**, commissioned the way libraries commission card art.
- **Landing story brief, three panels:**
  1. A friend invites you: a phone held out at a farm-stand table.
  2. You get the community's card: a card passed across a table.
  3. Doors open: an open door into a tool library.

**Not this:**
- stock photos;
- abstract network diagrams;
- crypto visuals: neon, gradients on black, hexagons, coins (the full list is §7b);
- NFC or contactless glyphs;
- shields and padlocks.

## 7b. Don't read as crypto

The big exchanges have moved to calm, light fintech (Coinbase is one blue on white; Kraken is purple on white), so avoiding neon is not enough. What gives a product away as crypto now is mostly its words and its screen structure. Researched 2026-12-04 against Coinbase, Kraken, Binance, Phantom, MetaMask, Uniswap, Rainbow and World (formerly Worldcoin).

**Words:** follow Brief 03's "Words never on screen". The worst offenders are "wallet", "connect wallet", "keys", "seed" or "recovery phrase", "sign", "mint", "claim" on a button, "token" and "on-chain". ("Cardholder" is fine; "token holder" is not.)

**Structure**
- No balance or number as the hero of a screen. My Cards leads with the cards themselves.
- No green or red ± percentages, points, streaks, rewards or live tallies ("12,481 cards issued").
- No chain or network badges.
- No shortened hex strings (`0x7a…3f2c`). Members never see key fingerprints, DIDs or hashes. Overpass Mono is for short, human codes only.
- The QR tab is labelled **Show card**, like a boarding pass, never "Receive" or "Scan to connect".

**Visuals**
- No neon, glow or glassmorphism.
- No 3D coins, orbs or spheres.
- No holographic or foil sheen on cards, and no tilt-parallax card animation: that is the NFT trading-card look. Card faces stay flat.
- No generated gradient avatars or identicons. A card without a logo shows the granter's initials in the white badge.
- No purple or periwinkle in our own frame or on the landing page (Kraken, Phantom). Indigo and plum stay available as granter colours, because the face is the community's.
- **Dark mode:** sun yellow on forest-black sits close to Binance's yellow on near-black. In dark mode the accent stays small decoration: never a button, a fill or a large area.
- No guilloche or banknote linework: it reads as currency. Library, park and post-office ephemera (§7) point the other way.

**What already keeps us clear:** flat card faces in a stack like a phone's own wallet app, library and park ephemera, initials badges, underlined links, and words like "card", "Offered by" and "card granter".

## 8. Dark mode

- **Follows the system** (`prefers-color-scheme`), and can be overridden with `data-mode="light|dark"` on the root element.
- **Same hues at night:** forest-black ground, oat text, and greens lightened for contrast.
- **Card faces and illustrations don't change.** They belong to the community or the artist.

## 9. Accessibility and performance

- **Contrast:** WCAG 2.1 AA for every text pair, enforced by `build.py`.
- **Focus:** a visible focus ring on every control (`--c-focus`, 3 px).
- **Tap targets:** at least 44 px.
- **Motion:** honour reduced-motion settings everywhere.
- **Fonts:** under 100 KB at first load. Latin subsets measure 47.7 KB (Overpass 400 and 700, Overpass Mono 400). Load Latin Extended with `unicode-range`, so it downloads only when needed.
- **Slow connections:** the join and log-in flows work without any decorative image.

## 10. Professional theme (later)

The shared base stays as it is. `[data-theme="professional"]` overrides only:
- display type, which becomes Public Sans 700;
- imagery, which becomes none;
- the card frame, which becomes the matted style, closer to an ID.

The colours stay the same. The skeleton is already in `tokens.css`.

## 11. Attribution

"A project of Relationality Lab" appears in `meta` / `muted` above the landing-page header. It is credit only; nothing else in the visual system needs to match Relationality Lab's look.

---

*Built in the visual guide planning process, 2026-12-02. Changes go through `tokens.json` first, then this guide.*
