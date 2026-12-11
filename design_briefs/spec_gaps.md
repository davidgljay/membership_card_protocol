# Spec gaps found during wallet design

Logged per Checkpoint B of `plans/wallet-wireframes-implementation-plan.md`. Nothing here has been changed in `specs/`; each item waits for David's decision.

## SG-1 — Plain links on a card (from T5)

**David's ask (2026-11-28):** an editable list on the policy card of links, with IPFS-stored images, that holders see; no code change.
**What exists:** `preferred_services` (`card_protocol_spec.md §1`, `protocol-objects.md §2`) is already an editable policy list with `name`, an IPFS `icon` CID and `description`, updated with code 302 and read from the live policy head.
**Gap:** entries must be bare `https:` origins (no path) and appear only if the site's `/.well-known/membership-login` confirms it accepts card logins. A plain link (a Squarespace page, a WhatsApp group, a shared doc) can't be listed.
**Options:** (a) add a second field, e.g. `resource_links: [{ url, name, image?, description? }]`, shown as plain links without login; (b) let `preferred_services` entries carry a full URL and a `login: false` flag; (c) keep card-login sites only in v1.

## SG-2 — Disabling a leaked invite link (from T8)

**What exists:** open offers aren't pre-registered on chain. `ClaimOpenOffer` (`registry_contract.md §4.5`) lazily creates `OpenOfferUseCounts[offer_id]` on the first claim and enforces `max_acceptances` and `expires_at`.
**Options:** (a) David's proposal: a policy-card update "offer revoked: [hash of open offer]" that presses check before accepting a claim; (b) an issuer-signed contract entrypoint that marks an `offer_id` closed (e.g. sets its count to the maximum), enforced atomically by `ClaimOpenOffer`. (b) can't be bypassed by a non-checking press; (a) needs no contract change.

## SG-3 — Policy update authority without handing over the card (from T6)

**David's direction (2026-11-28):** policy cards shouldn't change hands through key rotation; a policy card should carry a list of people authorized to update it, and that list is what changes. Issuer and policy-holder member lists carry over.
**Gap:** the spec doesn't define a policy-level list of update authorizers separate from the policy card's holder. Needs a design for the field, who may change it, and how member-list delivery (`PressIssuanceRecord`) follows it.

## SG-4 — Merging two wallets (from D8)

**David's note (2026-11-28):** people may accidentally end up with two wallets (for example, claiming a card on a second device without recovering first) and need to merge them. Out of scope for v1; spec it later.
**Questions to answer:** how cards move between wallets (`card_migration.md` needs the primary card key), what happens to sub-cards and recovery settings, and how the app notices that one person holds two wallets.

## SG-5 — A name for each card (from D9 review)

**David's direction (2026-11-29):** names appear on cards and messages, but the protocol has no holder name. People should choose how they're known in each community: a plain string, changeable, per card, never stored on chain. Avoid recreating one shared identity across communities. A default from the device would help.
**What exists:** no holder name anywhere in the card or message objects. A card carries only the fields its policy's `field_definitions` declares; those are signed, kept in the card's append-only log, and shared with verifiers. The message envelope (`messaging_protocol.md` §Common Envelope) has no sender profile, and `card_offer_accepted` carries only the card, keys and signature.

**Options**

| | How it works | Changeable without a permanent record | Never on chain or IPFS | Per card | Sites can show it at login |
|---|---|---|---|---|---|
| A. Card field | Policy declares a `display_name` field the holder may update | No: every change stays in the card's log | Card content is on IPFS (encrypted) | Yes | Yes, as a card field |
| **B. Self-chosen profile, sent in messages** (recommended) | An optional `profile` object `{ display_name }` inside the E2E-encrypted, signed message payload, sent with `card_offer_accepted` and whenever the holder changes it; recipients keep the latest | Yes | Yes | Yes | Only if the login response may carry it, marked as self-chosen |
| C. Local names only | Each wallet names other people itself ("petnames") | Yes | Yes | Yes | No |

**Recommendation:** B. The name stays a self-chosen label that travels only to people and sites the card talks to, while verified facts stay in card fields. Communities that need a real, checked name (the physician network) define it as a card field instead (option A for that community).

**The default:** no easy way to read the device owner's name. Browsers expose nothing; iOS apps can't read the owner's name (the device name is generic since iOS 16, and there's no "me" contact); Android can only via contacts permission, too heavy for a first-time user; passkeys don't expose a name. So the first card asks, and chosen names become the defaults after that.

**Decision (David, 2026-11-29):** option B, a self-chosen name per card carried inside encrypted messages, never on chain or IPFS. Later, out of scope for now: optional **name verification**, for example a notary that has checked a government ID and attests that the name matches.

**D17 decisions (David, 2026-11-29), all as recommended plus:**
- **Who receives a name:** the card granter at acceptance, and anyone you message from that card. Nobody else.
- **Logins:** a site gets the name only if its request asks; the login screen shows "Your name: [name]" with a "Choose another" link (updated 2026-11-29).
- **Display:** names never carry the Verified mark. Other people's cards say "Name chosen by them" in the fine print.
- **Changes:** edit per card in Card info. People who have your card see the new name; their Contacts shows "Previously …" for a while.
- **Settings holds several names.** Setting up a new card offers every name you've used in any community, plus "Use a new name".
- **Name verification** (for example a notary that has checked an ID) is out of scope for now.

## SG-6 — No text in card background images (from the visual guide, Decision 4)

Granters can upload a background image for their card face, but card faces must contain no text. Names, dates and status come from the card's own data. Text baked into an image could fake a "Verified" mark or another community's name, and it breaks translation and screen readers. The spec needs an upload-time check: run text detection (OCR) on the image, reject it when text is found above a confidence threshold, and tell the granter why.

Open questions:
- **Where the check runs:** granter's client, press, or wallet service. A client-only check can be bypassed.
- **Images already pinned to IPFS:** what happens to one that later fails a stricter check?
- **Small incidental text:** whether lettering on a storefront or a jersey in a photo is allowed under some size threshold.

Visual rules for these images (1.586:1 ratio, minimum 1012 × 638 px, a top fade behind the card text) are in `visual_guide/options/picks.md`.
