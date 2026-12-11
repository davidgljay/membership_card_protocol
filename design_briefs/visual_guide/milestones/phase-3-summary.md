# Phase 3 Summary — The Guide

**Milestone review 3.7** · 2026-12-02 · [implementation-plan.md](../implementation-plan.md) (Phase 3 rescoped: the visual design continues in Canva)

## Outputs

| File | Status |
|---|---|
| `tokens/tokens.json` | ✅ The single source, v1.1 |
| `tokens/build.py` → `tokens.css`, `theme.ts` | ✅ Both regenerate from the JSON. The script fails the build if any colour pair drops below AA. `theme.ts` passes `tsc --strict`. |
| `tokens/test.html` | ✅ Every token rendered. Light, dark and system-dark were all checked in a browser. |
| `guide.md` | ✅ v1.1, rules only, with every rule pointing to a token |
| `canva-handoff.md` | ✅ A script confirmed every hex value in it exists in `tokens.json` |
| `tokens/blind/L1.html`, `J2.html` | ✅ Blind-test output |
| `branding-diffs.md` | ✅ Checkpoint D: approved and applied 2026-12-03 |

## Blind test (3.5)

A fresh agent given only `guide.md` and `tokens.css` built the L1 log-in and J2 invite-failed screens. Both came out recognisably on-brand: the type, palette, top-text card with its fade, squared buttons and calm failure state all followed the guide. The test exposed 12 gaps, and v1.1 closes all of them:
- **Verified mark:** the wording now varies by context (offered by, run by, from), and the guide says when a card chip and a Verified line can both appear.
- **Card geometry:** logo size, insets and chip padding are now tokens, plus a CSS radius snippet. The logo circle stays white in dark mode; the agent had drawn it dark.
- **Failed-invite text:** the headline and body stay `ink`. The agent had made the body muted.
- **Primary actions:** every screen's main next step is primary, error screens included. The agent had made J2's only button secondary.
- **New §5b, screen layout:** margins, section gaps, a pinned primary button in flows, and the style for "They'll see" lists.
- **Self-chosen names:** they are styled plainly, never with the Verified mark.
- **Phosphor:** the guide now names the package and the core icon names.

The test wasn't re-run after the fixes. It costs little to repeat if you want confirmation.

## Key Objectives check

| Objective | Status |
|---|---|
| One token set drives both repos | ✅ JSON → CSS + TS |
| Three reference screens rendered | ↪ **Moved to the Canva work.** The Assembled Direction artifact stands as the rough version. |
| Persona matrix for every option | ✅ Round 1 and the Oakland set |
| P1–P4 "good", P7–P8 at least neutral | ✅ Marco, Lena and Dev good. Rosa between neutral and good: Crisp and the illustration help, while Trail type and Phosphor stay neutral. P7 and P8 neutral. No one alienated. |
| AA for every pair | ✅ Enforced by script |
| Fonts under 100 KB | ✅ 47.7 KB measured |
| Longlist of 15–25 sites, with picks | ✅ 21 sites, 6 picked |
| 2–4 rendered options per element, with clear departures | ✅ Plus the 12-option Oakland set |
| Guide usable by a fresh agent | ✅ Blind test passed, and its gaps are fixed |
| Branding docs reconciled | ✅ `brand-guide.md` now points to the guide; `color_palette.md` and `card_design_guide.md` are marked superseded |

## Carried forward

- **Applying the tokens** to `mcard_ux`, `mcard_wallet` and `mcard_landing` needs its own plan.
- **Landing page redesign: on hold** (David, 2026-12-03). When it happens, do it on a git branch in `mcard_landing` so David can review before it merges.
- **Canva:** load `canva-handoff.md` into a brand kit and iterate there.
- **Commission an artist** for the landing story and starter card faces. The brief is in `options/picks.md`.
- **SG-6:** the upload check for text in card images.
- **Brief 03 vocabulary:** change "wallet" to "My Cards".
