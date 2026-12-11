# Phase 2 Summary — Assembled Direction

**Milestone review 2.9** · 2026-12-02 · [implementation-plan.md](../implementation-plan.md)
**Direction:** Trail sign type · Oakland teal · Park pass card · Soft and roomy · Phosphor icons · Printed ephemera ([picks](../options/picks.md))

**Method.** The review was done inline, not by a fresh-context subagent, to save cost. Each check below is measured or rendered:
- I rendered the three test screens (J1, C1 and the landing hero) in light and dark with the real Overpass font files, from npm @fontsource.
- I computed contrast with the WCAG formula.
- I took font sizes from the actual woff2 files.

## Checks

| Check | Result |
|---|---|
| **Font budget** (≤100 KB at first paint) | ✅ **47.7 KB.** Latin subsets: Overpass 400 is 17.0 KB, 700 is 17.5 KB, and Overpass Mono 400 is 13.2 KB. Latin Extended adds about 20 KB per weight, and only on pages that use those characters (unicode-range). |
| **Language coverage** | ✅ Overpass and Overpass Mono both ship Latin, Latin Extended, Cyrillic, Cyrillic Extended and Vietnamese. |
| **Contrast, palette** | ✅ All 12 teal pairs pass AA in both modes. The lowest is 5.79:1 (revoked on surface, dark). |
| **Contrast, park-pass text on images** | ⚠️ **Fails over light images as drawn.** The board's scrim fades from clear at 45% to 70% black at the bottom, so the card name sits over only 42–56% black. Over a white image, white text needs at least 53% black to reach 4.5:1. **Fix (rule):** every pixel behind card text must have at least **60% scrim**, which gives 5.7:1 even over pure white. So the scrim starts at 30% of the card height, reaches 60% by 62%, and ends at 75%. |
| **Coherence** | ✅ It reads as one register: public lands and transit. Sign lettering, park-pass faces, library teal and ticket-stub texture all come from the same physical world. Phosphor's rounded shapes sit comfortably beside Overpass. |
| **Principles 1–7** | ✅ with two notes:<br>• **#6 Verified is calm.** In the C1 stack every peeking card shows its own Verified chip, which makes three stacked chips: noisy. Rule: only the front or expanded card shows the chip; peeking cards show logo and colour only.<br>• **#3 Outdoors, not online.** Teal is the bluest of the earthy options, but warm off-white grounds and sun-yellow accents keep it outdoors. |
| **Not crypto** | ✅ No gradients on black, no neon, no hexagons. |
| **Typographic detail** | ⚠️ Overpass's middle dot sits tight ("Member ·Lena"). Rule: separate metadata with a spaced middle dot (thin space on each side) or put it on two lines. |

## Persona fit

| | Type | Colour | Card | Shape | Icons | Imagery | Overall |
|---|---|---|---|---|---|---|---|
| P1 Marco | Good | Neutral | Good | Good | Good | Good | **Good** |
| P2 Lena | Good | Good | Good | Good | Good | Good | **Good** |
| P3 Rosa | Neutral | Good | Neutral | Neutral | Neutral | Neutral | ⚠️ **Neutral**, below the "good" target |
| P4 Dev | Good | Good | Neutral | Good | Good | Neutral | **Good**, with two mitigations |
| P7 Dr. Okafor | Neutral | Good | Neutral | Neutral | Neutral | Neutral | Neutral, meets the target |
| P8 Dr. Reyes | Neutral | Good | Neutral | Neutral | Neutral | Neutral | Neutral, meets the target |

**No element alienates anyone.** The objective that misses is P1–P4 "good": **Rosa, the mutual aid leader, lands at neutral.** The picks favour the community-warm end (Marco and Lena) over the security-serious end. Her neutrals come from screens where she does serious work: revocation, delegation, recovery, and auditing member lists.

### Proposed mitigation: a "working" density for admin and security screens

This is a rule inside the same direction, not a different pick. It also previews the later professional theme. On the issuer tools (E*), the security and recovery screens (S2*) and the revocation flows:
1. Use the **Crisp and compact** shape tokens (6 px radius, hairline borders, 44 px targets) for lists and tables.
2. Show **no ephemera texture**.
3. Show cards in **compact rows**: logo, name, type, status. No full card faces.
4. Set identifiers in **Overpass Mono**.

The member-facing flows (J*, C*, L*) keep the full Park pass and Soft treatment.

**Dev's two neutrals:**
- **Card legibility.** The 60% scrim rule above fixes it, and the image uploader previews the scrim.
- **Imagery weight.** Ephemera appears only on the landing page and in empty states, as inline SVG under 5 KB in total, and never in the join, log-in or card flows.

### Professional theme (sketch, per Decision 3)

| Layer | Professional override |
|---|---|
| Type | Public Sans headings. Keep Overpass Mono for identifiers. |
| Card | Matted |
| Shape | Crisp and compact |
| Imagery | None |
| Colour | Teal stays (it was already rated "good" for P7 and P8) |

## Decision for David (Checkpoint C)

1. **Approve the assembled direction**, with the four rules above:
   - the 60% scrim;
   - Verified chips on the front card only;
   - the spaced middle dot;
   - working density on admin and security screens.
2. **Or** fix Rosa's gap by swapping the card frame to **Library card** for everyone. That moves Rosa and Dev to good on the card, but drops Marco to neutral.

Recommendation: option 1. It keeps the card faces the communities chose, and the working density gives Rosa what she needs where she needs it.

## Carried over

- Pending until the computer reconnects:
  - the `spec_gaps.md` entry for the text check on card images;
  - adding `audit.md` to the Project;
  - copying every `visual_guide/` file to the computer.
- Brief 03 vocabulary: "wallet" still needs changing to "My Cards".
