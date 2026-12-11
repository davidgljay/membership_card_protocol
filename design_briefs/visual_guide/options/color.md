# Options — Colour

**Step 2.3** of [implementation-plan.md](../implementation-plan.md) · 2026-12-02 · rendered in the [Visual Guide Options artifact](https://claude.ai/artifact/EqqP6zVbeQGCkCeZT4izQs)
Scored against [principles.md](../principles.md). The table shows persona fit for P1–P4, P7 and P8.

Every palette defines the same roles: `bg`, `surface`, `ink`, `muted`, `primary`/`onPrimary`, `link`, `accent`/`onAccent`, `line`, `verified`, `warnBg`/`warnInk`, `err`, `revoked`. Dark mode ("park at night") is derived from the same hues, per David's 2026-12-02 decision. Revoked and stale states use calm neutrals and warm amber, not alarm red (principle 2).

## Oakland teal

Deep library blue-teal with sun yellow. The closest to Oakland Public Library; cool and civic.

| Role | Light | Dark |
|---|---|---|
| bg | `#F7F5F0` | `#0F1A1F` |
| surface | `#FFFFFF` | `#17252C` |
| ink | `#142229` | `#E9ECE8` |
| muted | `#4E5C63` | `#A8B5B9` |
| primary | `#194257` | `#8FC3D4` |
| onPrimary | `#FFFFFF` | `#0F1A1F` |
| link | `#1C5872` | `#9ACFE0` |
| accent | `#F2C14E` | `#F2C14E` |
| onAccent | `#142229` | `#142229` |
| line | `#D9DDD8` | `#2A3B43` |
| verified | `#1F6B55` | `#7FD1B4` |
| warnBg | `#FBF0D2` | `#3A2F12` |
| warnInk | `#6B4A00` | `#F3D58A` |
| err | `#9C3A1E` | `#F09A7E` |
| revoked | `#625C57` | `#A39C95` |

**Contrast (WCAG 2.1 AA needs 4.5:1)**

| Pair | Light | Dark |
|---|---|---|
| ink on bg | 14.93 | 14.84 |
| ink on surface | 16.27 | 13.18 |
| muted on bg | 6.35 | 8.4 |
| muted on surface | 6.92 | 7.46 |
| onPrimary on primary | 10.72 | 9.2 |
| link on bg | 7.17 | 10.42 |
| link on surface | 7.81 | 9.25 |
| verified on surface | 6.38 | 8.73 |
| warnInk on warnBg | 7.1 | 9.21 |
| err on surface | 6.91 | 7.2 |
| revoked on surface | 6.59 | 5.79 |
| onAccent on accent | 9.7 | 9.7 |

| Persona | Fit | Why |
|---|---|---|
| P1 Marco | Neutral | Civic and calm; a bit cool for a dance club. |
| P2 Lena | Good | Feels like the library. |
| P3 Rosa | Good | Trustworthy and quiet. |
| P4 Dev | Good | Not techy, not loud. |
| P7 Dr. Okafor | Good | The easiest to stretch to professional. |
| P8 Dr. Reyes | Good | Credible. |

## Park ranger

Forest green on oat, with sun and a little rust. NPS and REI; the warmest of the greens.

| Role | Light | Dark |
|---|---|---|
| bg | `#F4F1EA` | `#121A14` |
| surface | `#FFFFFF` | `#1B251D` |
| ink | `#1E2A20` | `#ECEAE2` |
| muted | `#536055` | `#A9B3A6` |
| primary | `#2F5233` | `#9CCB8F` |
| onPrimary | `#FFFFFF` | `#121A14` |
| link | `#2E6B3A` | `#A9D69B` |
| accent | `#E3B23C` | `#E3B23C` |
| onAccent | `#1E2A20` | `#1E2A20` |
| line | `#DAD5C8` | `#2C3A2E` |
| verified | `#2E6B3A` | `#9CCB8F` |
| warnBg | `#FAEFD3` | `#3A3014` |
| warnInk | `#6A4700` | `#EFD58C` |
| err | `#A8401A` | `#F0A07F` |
| revoked | `#665F57` | `#A7A096` |

**Contrast (WCAG 2.1 AA needs 4.5:1)**

| Pair | Light | Dark |
|---|---|---|
| ink on bg | 13.23 | 14.73 |
| ink on surface | 14.92 | 13.12 |
| muted on bg | 5.87 | 8.18 |
| muted on surface | 6.62 | 7.29 |
| onPrimary on primary | 8.84 | 9.59 |
| link on bg | 5.68 | 10.8 |
| link on surface | 6.4 | 9.62 |
| verified on surface | 6.4 | 8.54 |
| warnInk on warnBg | 7.3 | 9.03 |
| err on surface | 6.15 | 7.55 |
| revoked on surface | 6.29 | 6.1 |
| onAccent on accent | 7.6 | 7.6 |

| Persona | Fit | Why |
|---|---|---|
| P1 Marco | Good | Warm and outdoorsy. |
| P2 Lena | Good | Inviting. |
| P3 Rosa | Good | Grounded. |
| P4 Dev | Good | Feels like a park, not an app. |
| P7 Dr. Okafor | Neutral | Green reads as community, not clinic. |
| P8 Dr. Reyes | Neutral | Fine, a little rustic. |

## Co-op olive

Olive and sun on warm paper. Earthy and a little unexpected; the least like any tech product.

| Role | Light | Dark |
|---|---|---|
| bg | `#F6F3EA` | `#16170F` |
| surface | `#FFFFFF` | `#212219` |
| ink | `#24261F` | `#EEECE1` |
| muted | `#585B4E` | `#B1B19F` |
| primary | `#4F5D23` | `#C7D38A` |
| onPrimary | `#FFFFFF` | `#16170F` |
| link | `#4F5D23` | `#CEDA95` |
| accent | `#F2B33D` | `#F2B33D` |
| onAccent | `#24261F` | `#24261F` |
| line | `#DDD8C8` | `#33352A` |
| verified | `#3F6B2A` | `#A9CF8C` |
| warnBg | `#FBEFD0` | `#3A3014` |
| warnInk | `#6A4700` | `#EFD58C` |
| err | `#A63D1C` | `#F1A07F` |
| revoked | `#655F55` | `#A8A395` |

**Contrast (WCAG 2.1 AA needs 4.5:1)**

| Pair | Light | Dark |
|---|---|---|
| ink on bg | 13.79 | 15.23 |
| ink on surface | 15.31 | 13.55 |
| muted on bg | 6.26 | 8.3 |
| muted on surface | 6.95 | 7.39 |
| onPrimary on primary | 7.19 | 11.27 |
| link on bg | 6.48 | 12.11 |
| link on surface | 7.19 | 10.77 |
| verified on surface | 6.27 | 9.17 |
| warnInk on warnBg | 7.3 | 9.03 |
| err on surface | 6.35 | 7.71 |
| revoked on surface | 6.32 | 6.38 |
| onAccent on accent | 8.23 | 8.23 |

| Persona | Fit | Why |
|---|---|---|
| P1 Marco | Good | Distinctive and warm. |
| P2 Lena | Neutral | Unusual; can look muddy on cheap screens. |
| P3 Rosa | Good | Clearly not a tech product. |
| P4 Dev | Neutral | Olive drifts on older phone screens. |
| P7 Dr. Okafor | Neutral | Unexpected for professionals. |
| P8 Dr. Reyes | **Alienating** | Olive and sun read as a craft fair, not a credential. |

## Current, refined

The live site's navy and green, plus the documented coral. The baseline to beat.

| Role | Light | Dark |
|---|---|---|
| bg | `#FFFFFF` | `#0A1622` |
| surface | `#F7F6F0` | `#12202E` |
| ink | `#0A2337` | `#E8EDF1` |
| muted | `#5C6B71` | `#9FB0BA` |
| primary | `#3F7A13` | `#8FCB63` |
| onPrimary | `#FFFFFF` | `#0A1622` |
| link | `#3F7A13` | `#9AD36F` |
| accent | `#FF6260` | `#FF8A87` |
| onAccent | `#0A2337` | `#0A2337` |
| line | `#E7E4DA` | `#22344A` |
| verified | `#3F7A13` | `#8FCB63` |
| warnBg | `#FFF1D6` | `#3A2F12` |
| warnInk | `#6A4700` | `#F3D58A` |
| err | `#B3261E` | `#FF9C95` |
| revoked | `#63696E` | `#A0A8AE` |

**Contrast (WCAG 2.1 AA needs 4.5:1)**

| Pair | Light | Dark |
|---|---|---|
| ink on bg | 16.05 | 15.48 |
| ink on surface | 14.82 | 14.01 |
| muted on bg | 5.53 | 8.16 |
| muted on surface | 5.11 | 7.39 |
| onPrimary on primary | 5.24 | 9.46 |
| link on bg | 5.24 | 10.36 |
| link on surface | 4.84 | 9.37 |
| verified on surface | 4.84 | 8.56 |
| warnInk on warnBg | 7.48 | 9.21 |
| err on surface | 6.04 | 8.21 |
| revoked on surface | 5.14 | 6.85 |
| onAccent on accent | 5.48 | 7.06 |

| Persona | Fit | Why |
|---|---|---|
| P1 Marco | Good | Already familiar from the site. |
| P2 Lena | Neutral | Fine. |
| P3 Rosa | Neutral | The coral accent is cheerful; the navy reads corporate. |
| P4 Dev | Neutral | Navy with a bright accent edges toward app or startup. |
| P7 Dr. Okafor | Good | Navy is professional. |
| P8 Dr. Reyes | Good | Navy is professional. |

## Granter colours (shared by every palette)

These are the 12 colours a granter can choose instead of uploading an image. Each is checked against the text colour used on it. They stay the same in dark mode, because the card face belongs to the community.

| Name | Colour | Text | Contrast |
|---|---|---|---|
| Forest | `#2F5233` | `#FFFFFF` | 8.84:1 |
| Teal | `#1F5F66` | `#FFFFFF` | 7.27:1 |
| Lake | `#1E4E8C` | `#FFFFFF` | 8.32:1 |
| Indigo | `#3B3F8F` | `#FFFFFF` | 9.16:1 |
| Plum | `#6B2D5C` | `#FFFFFF` | 9.74:1 |
| Berry | `#8C2B45` | `#FFFFFF` | 8.25:1 |
| Brick | `#9A3412` | `#FFFFFF` | 7.31:1 |
| Olive | `#4F5D23` | `#FFFFFF` | 7.19:1 |
| Slate | `#3E4A56` | `#FFFFFF` | 9.06:1 |
| Charcoal | `#2B2B2B` | `#FFFFFF` | 14.16:1 |
| Ochre | `#D9A033` | `#1E1A12` | 7.45:1 |
| Sand | `#E6D3A8` | `#1E1A12` | 11.76:1 |
