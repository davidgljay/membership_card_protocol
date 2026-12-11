# Inspiration Longlist

**Step 1.2** of [implementation-plan.md](./implementation-plan.md) · 2026-12-02 · 21 sites
**Visual version:** [Inspiration Longlist artifact](https://claude.ai/artifact/UR9LdeFPUMytrRzhEJadXV) (private). Tick sites there and press Copy picks, or reply with names.

## David's selections

Checkpoint A, passed 2026-12-02. David picked six sites without notes. What each one contributes is drawn from the longlist entries and is confirmed through `principles.md`.

| Site | What it contributes |
|---|---|
| Oakland Public Library | Public Sans; a deep blue-teal on paper white; local to the pilots |
| Brooklyn Public Library | Community art on the card face, inside a fixed institutional frame |
| America the Beautiful pass (NPS) | A public photo on the card face; government chrome; park green and black |
| GOV.UK | Plainness as trust; patterns for errors, warnings and start buttons |
| Mullvad VPN | Privacy stated plainly; a mono face for identifiers |
| REI Co-op membership | Membership framed as belonging plus benefits; a warm outdoor palette |

## How this was gathered

- **Live capture.** Most sites were opened in Chrome on 2026-12-02. A script read the computed fonts of the body text, headings and buttons, and the largest background colours. Swatches are the colours that cover the most area, not brand specs.
- **Not captured live.** TfL hit a bot check; ORCID and Doximity came after the browser disconnected; library card art is a category, not a site. Those entries rely on published guidelines or web search, and each is marked.
- **Weighting.** 10 of 21 entries are card-granting institutions, and libraries are the largest group, per Decision 6. Professional credentialing is limited to 2 entries, since P7 and P8 are secondary.
- **Excluded.** Rhizal and Signal are already analysed in `branding/reference-sites.md`, so they aren't repeated here.
- **Dropped after capture:**
  - Toronto Public Library: same catalogue chrome as Oakland.
  - Open Collective: generic SaaS.
  - MoMA membership: a browser extension blocked the page.
- **Licence column.** "Commercial" or "Proprietary" means we can borrow the idea but not the font. Phase 2 uses open-licensed faces only (Checkpoint F).

**Personas:** P1 Marco · club leader · P2 Lena · club member · P3 Rosa · mutual aid leader · P4 Dev · mutual aid member · P7 Dr. Okafor · professional organizer · P8 Dr. Reyes · physician member

## Card-granting institutions

### New York Public Library
<https://www.nypl.org/>

- **Type:** System font stack, no web font loaded. A light 36 px headline on a dark panel.
- **Colour:** `#E32B31` `#B80F15` `#54514A` `#FEE34A` `#FFFFFF`
- **Card or object:** A line-drawn lion mark in a circle. NYPL also issues limited-edition and collaboration library cards.
- **Borrow:** One confident institutional red, used only for the mark and section labels. No web font, so nothing to download.
- **Speaks to:** P2, P4, P7
- **Risk:** In product UI, a strong red reads as an error, so it would clash with revoked and warning states.
- **Font licence:** System fonts

### Oakland Public Library
<https://oaklandlibrary.org/>

- **Type:** Candal (chunky display) for page titles, Public Sans for body text, Open Sans for UI. All three are open-licensed.
- **Colour:** `#194257` `#113D53` `#A7D3DC` `#F1F1F1` `#FFFFFF`
- **Card or object:** Hand-drawn seasonal banners sit on a plain catalogue layout.
- **Borrow:** Public Sans, which has a US civic origin, as an open body face. A deep blue-teal on paper white. It's also local to the pilot communities.
- **Speaks to:** P1, P2, P4
- **Risk:** The catalogue chrome is near-identical to Toronto Public Library's: useful, but not distinctive.
- **Font licence:** Open (Google Fonts)

### Brooklyn Public Library
<https://www.bklynlibrary.org/black-american-library-card>

- **Type:** Proxima Nova throughout.
- **Colour:** `#484E80` `#FFFFFF` `#CCCCCC` `#F6F6F6`
- **Card or object:** Artist-designed limited-edition cards. The Black American Library Card was picked from more than 400 submissions, and the artist received a $2,000 stipend. A 13-card collection celebrated Jay-Z's albums.
- **Borrow:** The card face as community art inside a fixed institutional frame, which is the same model as the granter-uploaded backgrounds in Decision 4. The design contest also works as a way to involve members.
- **Speaks to:** P1, P2, P3
- **Risk:** Proxima Nova is a commercial font. The website itself is ordinary; the cards are the point.
- **Font licence:** Commercial (Adobe Fonts)

### Seattle Public Library
<https://www.spl.org/>

- **Type:** Futura PT in small bold labels, Arial for body text.
- **Colour:** `#0061AC` `#7961AA` `#000000` `#EDEDED` `#FFFFFF`
- **Card or object:** A black square wordmark block. Each common task is a colour-blocked tile with an arrow.
- **Borrow:** Colour-blocked tiles as a model for the "What this card unlocks" grid. A tight typographic wordmark.
- **Speaks to:** P1, P2, P7
- **Risk:** Several hues compete for attention. Futura PT is commercial, though open look-alikes such as Jost exist.
- **Font licence:** Commercial (Adobe Fonts)

### Oodi · Helsinki Central Library
<https://oodihelsinki.fi/en/>

- **Type:** Helsinki Grotesk, the city's own typeface: 18 px body text and 48 px bold headings.
- **Colour:** `#000000` `#FFFFFF` `#F4D9E5` `#7FEBD3` `#EBEDF1`
- **Card or object:** A large architecture photo. A wavy edge separates the photo from the content. Circle-based wordmark.
- **Borrow:** Large, plain type with 18 px body text. Two soft tints (pink and mint) for categories or states. A calm Nordic civic register.
- **Speaks to:** P2, P4, P7, P8
- **Risk:** The city typeface isn't available to us. The look can feel cool.
- **Font licence:** Custom (city of Helsinki)

### Library card art programs
<https://libraryjournal.com/story/get-em-while-theyre-hot-limited-edition-library-cards>

- **Type:** Varies by artist. The library's logo and barcode stay fixed.
- **Colour:** —
- **Card or object:** Libraries including Boston, Madison, Fargo, Menlo Park, Cuyahoga County and Hennepin County run artist commissions, collaborations or public contests for limited-edition card faces.
- **Borrow:** The split between the institution's frame and the community's face, which is the structure Decision 4 needs. Also evidence that people treasure these cards and swap them.
- **Speaks to:** P1, P2, P3
- **Risk:** Contest art often includes lettering, and our no-text rule is stricter. A uniform frame is the part we'd be designing.
- **Font licence:** n/a
- **Note:** From web search, not a single site

### Clipper · Bay Area transit card
<https://www.clippercard.com/>

- **Type:** Montserrat for UI and Utopia (a serif) for display headlines.
- **Colour:** `#006298` `#FEDA73` `#FFFFFF` `#F0F0F0` `#432B1D`
- **Card or object:** The physical card is the hero, shown at an angle among flat illustrations of Bay landmarks: a ferry, the bridge, a cable car.
- **Borrow:** The card as the hero object. Friendly, flat local illustration. Yellow as a warm second colour.
- **Speaks to:** P1, P2, P4
- **Risk:** Busy, with promotional tiles that look like ads. Utopia is commercial.
- **Font licence:** Montserrat open; Utopia commercial

### Transport for London
<https://blog.tfl.gov.uk/2022/03/02/design-language-basics/>

- **Type:** Johnston100, which TfL owns exclusively. Line height is 1.5× the type size, links are underlined, and all type is one blue-black, #03071C.
- **Colour:** `#03071C` `#113B92` `#DC241F` `#FFFFFF`
- **Card or object:** The roundel: one mark used by every transport mode, with a different colour for each mode.
- **Borrow:** Strict written rules: one text colour, underlined links, 1.5 line height. One mark that changes colour per community.
- **Speaks to:** P4, P7, P8
- **Risk:** Proprietary typeface. Can tip over into bureaucratic.
- **Font licence:** Proprietary
- **Note:** Homepage blocked by a bot check. Notes come from TfL's published design language. The roundel red is the standard TfL red.

### America the Beautiful pass · National Park Service
<https://www.nps.gov/planyourvisit/passes.htm>

- **Type:** Inter Variable for body text and headings, with small Helvetica Neue Black labels.
- **Colour:** `#000000` `#FFFFFF` `#446443` `#E7F6F8`
- **Card or object:** Since 2004 the pass usually carried a landscape chosen through a public photo contest. The 2026 resident pass replaced it with a presidential portrait, and some holders covered it with stickers.
- **Borrow:** A public photo on the card face inside government chrome. It also shows that who controls the card face matters to the people who hold it.
- **Speaks to:** P1, P2, P3, P4
- **Risk:** The website is generic Inter.
- **Font licence:** Open (Inter)

### Freelancers Union
<https://freelancersunion.org/>

- **Type:** The Apercu family: condensed bold uppercase headlines, plus regular and mono weights.
- **Colour:** `#FAF3EE` `#EF4130` `#000000` `#1A38E5` `#EEEFED`
- **Card or object:** A collage portrait illustration and a live counter of money members have recovered.
- **Borrow:** Union energy: a warm cream ground, one loud red, and condensed headlines, used only on the landing page.
- **Speaks to:** P1, P3
- **Risk:** Loud. Condensed uppercase is hard to read on small screens. Commercial type.
- **Font licence:** Commercial (Colophon)

## Civic and community tech

### GOV.UK
<https://www.gov.uk/>

- **Type:** GDS Transport, restricted to UK government services.
- **Colour:** `#1D70B8` `#0F7A52` `#F4F8FB` `#D2E2F1` `#0B0C0C`
- **Card or object:** No object as such. The value is the public design system: documented components, error and warning patterns, and accessibility research.
- **Borrow:** Its error, warning and "Start now" patterns, which fit J2/J3 and stale-data states. Plainness as a way to earn trust.
- **Speaks to:** P4, P7, P8
- **Risk:** Reads as government. Its typeface can't be used outside government.
- **Font licence:** Restricted

### Code for America
<https://codeforamerica.org/>

- **Type:** Source Serif 4 headlines and Source Sans 3 body text, a matched open superfamily.
- **Colour:** `#2B1A78` `#F4F4FB` `#E6EBF9` `#AF121D` `#FFFFFF`
- **Card or object:** Soft diagrams of forms and benefits. Serif headlines on deep indigo.
- **Borrow:** An open serif and sans pairing. A warm, serious civic register.
- **Speaks to:** P3, P4, P7
- **Risk:** Indigo and purple come close to the usual tech-nonprofit look.
- **Font licence:** Open (Adobe, OFL)

## Privacy tools

### Mullvad VPN
<https://mullvad.net/en>

- **Type:** Source Sans Pro headlines, Open Sans body text, and Martian Mono for codes.
- **Colour:** `#192E45` `#294D73` `#DDCA00` `#F5F5F5` `#1A1A1A`
- **Card or object:** An app screenshot over a map, under the line "Privacy is for the people".
- **Borrow:** Privacy stated plainly and politely. A mono face for identifiers.
- **Speaks to:** P3, P4
- **Risk:** Navy with yellow sits close to the VPN and crypto genre.
- **Font licence:** Open

### Tor Project
<https://www.torproject.org/>

- **Type:** Space Grotesk headlines and Source Sans body text.
- **Colour:** `#59316B` `#7D4698` `#ECFDC9` `#FFBF00` `#FFFFFF`
- **Card or object:** Hand-drawn, playful illustrations on a lime call-out band.
- **Borrow:** Illustration that makes a serious privacy tool feel friendly. A light tint band for announcements.
- **Speaks to:** P3, P4
- **Risk:** Tor owns this purple. Space Grotesk reads as tech.
- **Font licence:** Open

## Wallets and passes

### Apple Wallet
<https://www.apple.com/wallet/>

- **Type:** SF Pro, available on Apple platforms only.
- **Colour:** `#D9D6CC` `#1D1D1F` `#F5F5F7` `#FFFFFF`
- **Card or object:** A stacked deck of cards in a phone, each one peeking out above the next.
- **Borrow:** The stack interaction and the card proportions people already know.
- **Speaks to:** P2, P4
- **Risk:** The most wallet-like reference on this list. It pulls toward payments and fintech (audit Finding 4).
- **Font licence:** Apple only

### Luma · event passes
<https://luma.com/>

- **Type:** System font.
- **Colour:** `#151515` `#FFFFFF` `#E0457B` `#F6A04D`
- **Card or object:** Event pages and ticket cards with cover images chosen by the host.
- **Borrow:** Hosts customise a cover inside a fixed, calm frame, an analogue of Decision 4. A well-made dark mode.
- **Speaks to:** P1, P2
- **Risk:** A gradient headline on black is exactly the crypto and startup look to avoid.
- **Font licence:** System fonts
- **Note:** Gradient colours approximated from a screenshot.

## Membership and co-ops

### REI Co-op membership
<https://www.rei.com/membership>

- **Type:** Stuart (serif) and Graphik.
- **Colour:** `#F4F2ED` `#1F513F` `#FFDC52` `#C7370F` `#FFFFFF`
- **Card or object:** A diamond-shaped "Member" badge, with the member dividend presented as a collective number.
- **Borrow:** Membership framed as belonging plus benefits. A warm outdoor palette.
- **Speaks to:** P1, P2, P7
- **Risk:** Retail and lifestyle-brand feel. Both faces are commercial.
- **Font licence:** Commercial

### Co-op (UK) membership
<https://www.coop.co.uk/membership>

- **Type:** A custom Co-op Headline face with Avenir Next.
- **Colour:** `#00A1CC` `#0F8482` `#282828` `#FFD309` `#F3F3F3`
- **Card or object:** The cloverleaf mark and very large plain-language headlines, such as "Become a member. See the benefits."
- **Borrow:** Member-owned without being twee. Large, plain headline type.
- **Speaks to:** P1, P2, P4
- **Risk:** Reads as a supermarket.
- **Font licence:** Custom and commercial

### Are.na
<https://www.are.na/about>

- **Type:** Areal, a custom grotesk.
- **Colour:** `#1A1A1A` `#000000` `#E2DFE9` `#696969` `#E5E5E5`
- **Card or object:** Blocks and channels with very little chrome. Captured in dark mode.
- **Borrow:** A quiet, greyscale dark mode. Member-supported community software that doesn't try to sell.
- **Speaks to:** P3, P7
- **Risk:** Austere, with an insider-designer feel.
- **Font licence:** Custom

## Professional credentialing

### ORCID
<https://info.orcid.org/documentation/integration-guide/orcid-id-display-guidelines>

- **Type:** Not captured.
- **Colour:** `#A6CE39` `#000000` `#FFFFFF`
- **Card or object:** A researcher identifier that appears on other organisations' sites in full, compact and inline formats. The iD icon may be used in only three colourways.
- **Borrow:** Display rules for how our card and verified mark appear inside third-party sites (L1 and the site icons). Strict colourways.
- **Speaks to:** P7, P8
- **Risk:** Academic and utilitarian.
- **Font licence:** n/a
- **Note:** From ORCID's published guidelines. The browser disconnected before a live capture. The green is ORCID's published iD green.

### Doximity
<https://www.doximity.com/about>

- **Type:** Not captured.
- **Colour:** `#2C90ED` `#FFFFFF`
- **Card or object:** Describes itself as the largest verified network of US healthcare professionals.
- **Borrow:** How a verified professional network shows verification to physicians. A check for the later professional theme.
- **Speaks to:** P7, P8
- **Risk:** Generic health-tech blue. The business is ad-supported pharma marketing.
- **Font licence:** n/a
- **Note:** Not captured live. Colour from Brandfetch.

## Sources for the facts above

- BPL card contest and Book of HOV: bklynlibrary.org/media/press/brooklyn-public-library-79 · bklynlibrary.org/book-of-hov-library-card
- Library card art programs: libraryjournal.com (link above) · bpl.org (Boston) · madisonpubliclibrary.org · fargond.gov · menlopark.gov
- TfL type rules: blog.tfl.gov.uk/2022/03/02/design-language-basics · content.tfl.gov.uk/tfl-advertising-standard.pdf
- NPS pass history and the 2026 change: cpr.org/2026/01/10/national-parks-void-passes-defacing-trump · yahoo.com/news/articles/2026-national-park-passes-design-120310242.html
- ORCID colourways and display formats: info.orcid.org/documentation/integration-guide/orcid-id-display-guidelines
- Doximity: doximity.com/about · brandfetch.com/doximity.com
