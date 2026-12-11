# Options — Shape and density

**Step 2.5** of [implementation-plan.md](../implementation-plan.md) · 2026-12-02 · rendered in the [Visual Guide Options artifact](https://claude.ai/artifact/EqqP6zVbeQGCkCeZT4izQs)
Scored against [principles.md](../principles.md). The table shows persona fit for P1–P4, P7 and P8.

## Soft and roomy

Large corners, generous spacing, soft shadows, 48 px controls.

- **Radius:** card 14 px, controls 12 px
- **Tap targets:** 48 px
- **Base gap:** 16 px
- **Elevation:** 0 10px 24px -14px rgba(0,0,0,.45)
- **Motion:** the card stack fans out in 200 ms; with reduced motion, no animation

| Persona | Fit | Why |
|---|---|---|
| P1 Marco | Good | Relaxed and friendly. |
| P2 Lena | Good | Easy to tap. |
| P3 Rosa | Neutral | Roomy admin lists mean more scrolling. |
| P4 Dev | Good | The biggest tap targets. |
| P7 Dr. Okafor | Neutral | Consumer-app soft. |
| P8 Dr. Reyes | Neutral | Consumer-app soft. |

## Crisp and compact

Small corners, hairline borders instead of shadows, 44 px controls (the accessibility minimum).

- **Radius:** card 6 px, controls 6 px
- **Tap targets:** 44 px
- **Base gap:** 10 px
- **Elevation:** none; hairline borders
- **Motion:** the card stack fans out in 200 ms; with reduced motion, no animation

| Persona | Fit | Why |
|---|---|---|
| P1 Marco | Neutral | Efficient but less warm. |
| P2 Lena | Neutral | Fine. |
| P3 Rosa | Good | Dense lists for managing members and cards. |
| P4 Dev | Neutral | Tighter spacing is harder on small phones. |
| P7 Dr. Okafor | Good | Feels like a tool. |
| P8 Dr. Reyes | Good | Feels like a tool. |

## Paper

Hairline edges and a short hard shadow, like printed card stock on a desk. Tactile without being playful.

- **Radius:** card 10 px, controls 8 px
- **Tap targets:** 46 px
- **Base gap:** 14 px
- **Elevation:** 3px 3px 0 rgba(0,0,0,.14)
- **Motion:** the card stack fans out in 200 ms; with reduced motion, no animation

| Persona | Fit | Why |
|---|---|---|
| P1 Marco | Good | Feels printed and tactile, like a real card. |
| P2 Lena | Good | Charming. |
| P3 Rosa | Neutral | Fine. |
| P4 Dev | Good | Clear edges on every control. |
| P7 Dr. Okafor | Neutral | A little crafty. |
| P8 Dr. Reyes | Neutral | A little crafty. |

