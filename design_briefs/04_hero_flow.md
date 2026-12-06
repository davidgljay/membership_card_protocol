# Design Brief 04 — Hero Flow

**Status:** v1 wireframes built 2026-11-29 for David's review (D9). Prototype: `wallet-prototype/` in the `mcard_ux` repo (github.com/davidgljay/mcard_ux) (open `#index` for every screen).
**Decisions this rests on:** Brief 01 §4 (T1, T3, T4, T5, T9, T12 and the design calls), Brief 03 (roles, vocabulary, IA), `plans/card-login-strategic-plan.md` (login router, `preferred_services`).

## The flow

Receive a card, then use it to reach a resource. Screen IDs follow Brief 03.

1. **J1 Invite review.** The offered card is drawn as a physical card: community, card type, **Verified · Offered by Jo Alvarez, Volunteer lead** (tap opens Jo's card, C11). Below it, "What this card unlocks" as app icons, then slots left, expiry and "No phone number or email needed". **Accept card** / Decline ("Jo won't be told").
2. **J4 Save to your phone.** One sentence on what the phone lock does, then **Save to my phone** → the phone's own passkey prompt → named progress: Creating your wallet, Creating your card, Checking with Maple Street Farm, Done. "I already have a wallet" leads to recovery.
3. **J5 You're in.** The card now carries the holder's name; "What this card unlocks" is the hero. The notification ask comes after the value is on screen. Then **Continue to Maple Street Farm** (if the invite has a redirect) or Go to my cards.
4. **J6 Leaving for the community's site** (when the invite has a redirect): the full address and why you're going there.
5. **J5N Hear from [community]?** The notification ask, on its own after Continue. Then J6 if the invite has a redirect.
6. **L1 Log in with your card,** opened by tapping a site icon or by a site that asks. The organization is the headline, with Verified and "Run by…", and the web address small beneath it. "They'll see" lists exactly what's shared. The card being used, with "Use a different card". **Log in** → phone prompt.
7. **L4 Back to the site.** "You're logged in to Volunteer shifts", then back to the site (a stand-in page, marked as not part of the wallet).

Returning later: **C1 My Cards → C2 Card detail → tap a site icon → L1 → L4.**

## Taps from opening the link to being logged in

| Path | Taps | Breakdown |
|---|---|---|
| New wallet | 6 (plus Continue and the notification ask if they visit J5N first) | Accept · Save to my phone · phone prompt · site icon · Log in · phone prompt |
| Existing wallet | 6 | Accept · Add to my wallet (name chosen) · phone prompt · site icon · Log in · phone prompt |
| Returning member | 4 | card · site icon · Log in · phone prompt |

All are under Checkpoint D's limit of 8. **Possible cut:** skip the second phone prompt when the person confirmed with their phone lock seconds earlier (new wallet: 5 taps). That depends on how the wallet holds a session after the passkey prompt, so it needs a spec check before it's promised.

## States covered

| ID | State | Wording |
|---|---|---|
| J2 | Invite fails verification (never shown) | "We couldn't verify this invite" · ask for a new link |
| J3 | Link expired | "This invite link has ended" · "Ask the card granter for a new link." |
| J3F | Link full | "This invite link is full" · same next step |
| J4S | Slow connection | Progress stalls on "Checking with…", then "This is taking longer than usual… we'll finish in the background." |
| J4E | Existing wallet | No setup; phone prompt, then progress |
| J5E | Card type lists no sites | "Nothing to open yet… When they do, they'll show up here." |
| L2 | More than one card qualifies | Choose a card, plus "Always use this card for [site]" |
| L3 | No qualifying card | "You don't have the card required" · ask a card granter there |
| C0 | No cards yet | "Try it out" and "I already have a wallet" |

A site that fails its `.well-known` check never appears as an icon (spec), so it has no screen of its own.

## Not in v1 wireframes

- Offline: treated like the slow state for now (the claim needs the press, so it finishes when the connection returns).
- Known-phishing warning on J6 (spec §4): noted, not drawn.
- Partner-specific content: the prototype uses a made-up farm. Each partner's walkthrough swaps in their example resources (`partner_review/partners.md`).

## Review v1 (D9)

### Round 1 (David, 2026-11-29). More feedback to come.

**Answers**
1. **Two phone prompts stay.** Removing the second one through a spec change could open a vulnerability. Option that needs no spec change: the wallet stays unlocked for about two minutes after the first prompt, and the person still taps "Log in" to agree. Trade-off: in that window, anything that takes over the browser tab could use the open wallet. Not adopted; listed for later.
2. **Notification ask comes after "Continue",** on its own screen (J5N). "Continue" mostly reinforces the connection with the community; few people will need the community's site right away.

**Changes made**
- **My Cards (C1)** is a stacked wallet like a phone's: each card's top strip peeks out (community and card type), and the front card shows in full.
- **Unverified login requests fail silently;** L1X is removed. An unverifiable message is dropped like spam. J2 (an invite link that can't be verified) stays, but it's rare and needs no user testing yet.
- **"Suggest a site"** sits at the end of "What this card unlocks" on J5, opening C12: share a link (sent as a message to whoever manages the card type) or build one with a builder tool, set up so people log in with their card. (The screen says "builder" generically; David will use the wireframes to ask the Relational Builder team for permission to name and link it.)
- **Messages (M1, M2, MU)** mocked: announcements on top; then one expandable group per card; each message's sender card and its truncated text are separate taps (sender opens their card, text opens the message); messages from cards you don't share a community with collapse into one "N messages from cards you don't know" link.

### Round 2 (David, 2026-11-29)

- **Two phone prompts:** David asked whether the response's binding to the requester already prevents misuse. It stops remote attackers, but code running inside the wallet tab could start its own login through the QR path, answer it with the unlocked card and receive the one-time code. Narrower option if wanted later: skip the second prompt only for a login started from J5, on the same device, within about 60 seconds, never for the QR path. Wireframes keep both prompts.
- **My Cards (C1):** a search bar at the top ("Search your cards", filters as you type), then all cards in one stack like a phone wallet, each showing its top strip and the last in full. Tapping any card opens it. (Replaces earlier drag-down and swipe-through versions from the same round: a featured card on top had nothing to do.)
- **Messages from cards you don't know (MU):** collapsed to one line each: a small logo, "Metro Daily News – Staff journalist" with the Verified mark, the first line of the message, and the time. No name and no protocol name. Tapping a line expands it: the sender's card in full (organization, title and name, "Verified by Metro Daily News"), the whole message, then Reply, Ignore, Report and Collapse. Example: a verified staff journalist from a (made-up) newspaper asking to talk about the farm.
    - Each line also shows the verification path in small text before the message, from the top down: "via metrodailynews.com/newsroom › Staff journalist" for a card type registered at a web address (`dns_resolution.md` §4.2). The expanded card says "Verified through …" with the same path, so a card that only calls itself Metro Daily News would show a different origin. (A look-alike journalist example was tried and removed as confusing.) A fake Red Cross fundraiser was also tried and removed: domain-based checks only reproduce what email domains already offer, which isn't the novel part to show partners.
- **What this card unlocks:** no "opens elsewhere" badge on plain links, since every tile opens outside the wallet. The grid ends with a dashed circular **+ Add a resource** tile on J5 and C2 (not on J1, before joining), replacing the "Suggest a site" text link. It opens C12, now titled "Add a resource", which says the card type's manager decides what gets added.
- **Sites open in a new tab:** after logging in from a card, the site (e.g. Volunteer shifts) opens in a new browser tab, so the stand-in site page has no "Back to my wallet" link and L4 says "Opening it in a new tab…". The wallet stays where it was in its own tab. The stand-in site shows a mock browser tab bar ("Card wallet" and "Volunteer shifts"); tapping the wallet tab returns to the card, so testers can keep exploring.
- **New messages:** the Messages icon carries a small number badge ("2"). In the inbox, new messages get a dot, "New ·" before the time, and dark text; read ones are gray. Each card's group says "1 new" under its name.
- **Settings:** "Something's wrong" is replaced by **Report a bug** (S4). The guided response to a compromised card (UC64) moved to a "My card may be compromised" link in Backup and recovery (S2C), as proposed; David hasn't confirmed.
- **Settings pages mocked (2026-11-29):** Notifications (S5), Backup and recovery (S2) with a recovery-in-progress alert (S2A), My card may be compromised (S2C), Get your cards back on a new phone (S2X, now where "I already have a wallet" leads), Devices and apps with a pending approval (S3), Report a bug (S4).
- **"How we know this card is real"** no longer names Membership Card Protocol. The path ends at the community's card types ("Set up by Sam Rivera"), drawn as the trusted top. The protocol name appears nowhere in the member-facing screens.
- **The phone's own prompt** now mimics the iPhone passkey sheet: the screen dims, a sheet rises with the Face ID symbol, the question ("Save a passkey…" or "Sign in with your passkey?"), Continue and Other Options; then the Face ID scan appears briefly. It uses the system font, not the sketch font, to show it's drawn by the phone.
- **Names:** option B chosen (SG-5); details in `spec_gaps.md` SG-5. Wireframed:
    - J4 (first card): "What should people call you?", typed; the name appears on the card as you type. No extra tap.
    - J4E (existing wallet): "How do you want to be known at [community]?" with every name you've used as a choice, plus "Use a new name". Adds one tap ("Add to my wallet"), so 6 taps instead of 5.
    - C3 Card info: "Your name here" opens C3N to change it ("People who have your card will see the new name, with 'previously…' for a while").
    - S1 Settings: "Your names", each showing where it's used, plus "Add a name".
    - L1: "They'll see" lists "Your name: Lena Ortiz" with a "Choose another" link when the site asks for it; the link opens the name choices in place ("Only this site sees it").
    - C11: other people's cards say "Name chosen by them" in the fine print; names never carry the Verified mark.


### Round 3 (David, 2026-12-01)

- **Main buttons pinned to the bottom** of J1, J4, J5 and L1, so they're visible without scrolling on a phone.
- **After joining, land on My Cards**, not the community's site. J5N (notification ask) now leads to C1; the site is reached through the card (C2 → site icon → L1). J6 stays in the prototype for invites that carry a redirect.
- **Giving a card (new, for the user test's part 2).** Lena is an Organizer at the Eastside Tenants Union. Her card (C2T) shows "Give someone a card" and the cards she's given. G1 picks the card type (Member; Organizer is board-only), who it's for (a private label) and how: send a link or show a QR code. G2 shows the link with the phone's share menu, G2Q the QR code, and G3 confirms the offer as "waiting to accept", with "Turn off this offer". This maps to an open offer (one holder, an end date) claimed with ClaimOpenOffer; turning an offer off is spec gap SG-2.

## Superseded by later decisions (David, 2026-12-06)

These come from building the real wallet (wallet-site strategic plan D13 to D15). They take precedence over the rounds above.
- **J5N leaves the join flow (D13).** After J5, Continue goes straight to My Cards, so the join stays at 4 taps. The "Hear from [community]?" ask moves to card detail, or to the first time something arrives (push is v1.1).
- **Invalid or blocked login requests show a short notice (D15),** replacing "fail silently" in round 1. The notice says the request couldn't be used, shows no site name or details, and offers a way back to My Cards.
- **No recovery-alert contact is asked for during the join (D14).** Setup works without one, and Backup and recovery (S2) nudges people to add one.
