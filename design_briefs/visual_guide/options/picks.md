# Option Picks

**Step 2.8 (Checkpoint B)** of [implementation-plan.md](../implementation-plan.md) · David, 2026-12-02. Revised the same evening after the Oakland set.

| Element | Pick | ID |
|---|---|---|
| Typography | Trail sign: Overpass 400/700 + Overpass Mono 400 | `trail` |
| Colour | Park ranger: forest on oat, with sun and rust; dark mode is "park at night" | `forest` |
| Card frame | **Hybrid:** the park pass's full-bleed image and fade, with the text at the top as on the livery stripe | `passtop` |
| Shape | Crisp and compact, **with squarer buttons**: 6 px panels, 3 px controls, hairline borders, 44 px targets | `crispsq` |
| Icons | Phosphor (regular) | `phosphor` |
| Imagery | **Split by surface.** Card software: printed ephemera, with illustrations only where it introduces itself and explains what it does (such as the first-visit screen). Landing page: flat illustrations tell the story. | `print` + `flat` |

The rendered result is the [Assembled Direction artifact](https://claude.ai/artifact/RzGQ8t5sCAu2GniMbALtNY).

## Illustration rules

- **Stand-ins for paid work.** The flat illustrations are placeholders for work by a paid artist, commissioned and credited the way libraries commission card art.
- **Show communities, not individuals.** Use hands, tables, doorways and gatherings, with no identifiable faces.
- **Palette.** Draw in the palette colours plus a few warm skin and wood tones.
- **Placement.** Illustrations appear only on the landing page and on the screens where the software introduces itself, such as first visit and empty states.
- **Landing story, three panels:**
  1. A friend invites you: a phone held out at a farm-stand table.
  2. You get the community's card: a card passed across a table.
  3. Doors open: an open door into a tool library.

## Card rules that come from the hybrid

- **Fade only over images.** It runs from 75% black at the top to 62% at 34% of the height, and is clear by 62%. Every pixel behind the text therefore has at least 60% black, which gives at least 5.7:1 contrast even over a white image.
- **No fade on solid faces.** Granter-colour faces use the text colour paired with that colour in the granter set. The default stock face uses dark ink.
- **Text at the top.** In the My Cards stack each card peeks out from the top, so every card's name stays visible.
- **Real-card corners.** Cards keep a physical card's corner radius, about 3.7% of the width, whatever the shape tokens say. This answers the board's flag that full-bleed images with crisp corners read like a social feed.
- **Verified chip:** bottom-right, on the front card only.
