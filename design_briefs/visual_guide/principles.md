# Design Principles

**Step 2.1** of [implementation-plan.md](./implementation-plan.md) · confirmed by David 2026-12-02, including #3. Dark mode is derived from the chosen palette ("the park at night").
Drawn from David's six picks: Oakland Public Library, Brooklyn Public Library, the NPS America the Beautiful pass, GOV.UK, Mullvad and REI Co-op. These principles are the scoring rubric for every Phase 2 option. Each one should be able to settle an argument.

### 1. The card is the community's; the frame is ours.
Every card is a physical-card object whose face belongs to the granter, through a logo plus an optional colour or text-free image. That's the library-card-art and park-pass model. The frame around the face is ours: it holds the verified mark, status and layout, and it stays quiet so that any face looks good in it.
*Settles:* "Should the protocol's brand colour appear on the card?" Only as a thin frame element, never on the face.
*From:* Brooklyn, NPS

### 2. Plain is how we earn trust.
GOV.UK's rules: one text colour, underlined links, generous line height, large body text, and no decoration that carries meaning. Errors and failures say what happened and what to do next, in the same calm voice as everything else.
*Settles:* "Can the J2 'couldn't verify' screen be red?" No. It's informative, not alarming.
*From:* GOV.UK, Oakland

### 3. Outdoors, not online.
The palette comes from parks, co-ops and libraries: earthy greens, warm off-white grounds, sun yellow, and rust used sparingly. No neon, no gradients on black, no navy with gold. These are the audit's "not crypto" constraint in visual form.
*Settles:* "Is this accent too techy?" If it would look wrong on a trail sign or a library card, yes.
*From:* REI, NPS, Oakland

### 4. Belonging first, benefits second.
A card says "you're one of us" before it says what it unlocks. The community name and card face lead, and the site-icon grid comes after.
*Settles:* the hierarchy order on J1, J5 and C2.
*From:* REI, Brooklyn

### 5. Privacy stated plainly.
We say what is shared and what isn't, in plain sentences next to the action ("They'll see: that you hold a Maple Street Farm card"). We don't use padlock theatre or shield icons. Identifiers, when shown at all, appear in a mono face, so they read as data rather than as names.
*Settles:* "Do we need a security icon on L1?" No, the sentence carries the meaning.
*From:* Mullvad, GOV.UK

### 6. Verified is calm, not celebratory.
The verified mark is a quiet, consistent sign, a small check with a plain "Verified · by …" line, on every card, invite, log-in and message. It isn't a badge, a seal or a confetti moment. Its trust comes from appearing in the same place every time.
*Settles:* the size and treatment of the verified mark.
*From:* GOV.UK, Mullvad

### 7. Open and light.
Fonts and icons are open-licensed. The fonts needed at first paint stay under the 100 KB budget, and body text is at least 18 px on mobile. Local libraries and slow phones are the baseline, not the edge case.
*Settles:* any commercial or heavy font.
*From:* Oakland (Public Sans), Dev's constraints in Brief 01

