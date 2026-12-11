# Options — Card frame and face

**Step 2.4** of [implementation-plan.md](../implementation-plan.md) · 2026-12-02 · rendered in the [Visual Guide Options artifact](https://claude.ai/artifact/EqqP6zVbeQGCkCeZT4izQs)
Scored against [principles.md](../principles.md). The table shows persona fit for P1–P4, P7 and P8.

All options share these rules:
- **Proportion.** CR80, 1.586:1, credit-card shape.
- **Logo.** Every card carries the granter's logo (Decision 4).
- **Face.** The granter may choose one of the 12 granter colours or upload an image. With neither, the face is the logo on plain card stock.

## Image-upload rules (all options)

- **Aspect ratio:** 1.586:1. The uploader crops to this shape and shows the frame overlay for the chosen option.
- **Minimum size:** 1012 × 638 px, which is 2× the largest display size.
- **Safe area:** keep the top-left 20% clear for the logo badge. In the Park pass option, also keep the bottom 45% calm.
- **No text in the image.** Names, dates and status come from the card's own data, so text baked into an image could impersonate them, such as a fake "Verified" or a different community name. It also breaks translation and screen readers.

> **Spec gap to log in `design_briefs/spec_gaps.md`** (couldn't write it while the computer was disconnected): granter background images need a text-detection check at upload. For example, run OCR and reject an image when it finds text above a confidence threshold, then tell the granter why. Open questions:
> - Where does the check run: client, press or wallet service?
> - What happens to an image already pinned to IPFS that later fails a stricter check?

## Library card

The community's face fills the top of the card; a plain strip below (ours) holds the name, type, holder and Verified line. Text never sits on the image.

Logo badge top-left on the face. Info strip is the frame and uses the app surface colour. Any image works because nothing is printed over it.

| Persona | Fit | Why |
|---|---|---|
| P1 Marco | Neutral | The info strip takes a third of the card from his art. |
| P2 Lena | Good | Looks like a real library card. |
| P3 Rosa | Good | Verified is always in the same place. |
| P4 Dev | Good | The plainest to read. |
| P7 Dr. Okafor | Good | Reads as an ID. |
| P8 Dr. Reyes | Good | Reads as an ID. |

## Park pass

The face fills the whole card, park-pass style. Name and type sit over a dark scrim at the bottom; Verified is a small chip in the top corner.

Scrim from transparent to 70% black over the bottom 55%. Images need a calm lower third; the upload preview should show the scrim.

| Persona | Fit | Why |
|---|---|---|
| P1 Marco | Good | The community's image gets the whole card. |
| P2 Lena | Good | The most beautiful of the three. |
| P3 Rosa | Neutral | Legibility depends on each photo. |
| P4 Dev | Neutral | Text over photos is harder on old screens. |
| P7 Dr. Okafor | Neutral | Feels promotional. |
| P8 Dr. Reyes | Neutral | Feels promotional. |

## Matted

Every card is printed on our stock: the community's face sits in a window, like a photo mounted on a membership certificate. The frame makes verification unmistakable.

Card stock is the app surface colour; window inset 8 px with its own radius. Logo badge overlaps the window's lower edge.

| Persona | Fit | Why |
|---|---|---|
| P1 Marco | Neutral | Our frame competes with his brand. |
| P2 Lena | Neutral | Feels more like a ticket than a card. |
| P3 Rosa | Good | The uniform frame makes verification unmistakable. |
| P4 Dev | Good | The same frame on every card helps spot fakes. |
| P7 Dr. Okafor | Good | Uniform and official. |
| P8 Dr. Reyes | Good | Like a licence. |

