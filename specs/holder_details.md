# Holder Details — Feature Specification

> **Changed 2026-12-31 (`private_card_format.md §1.2`):** cards never contain personal details and no policy may define a field that carries them. The prohibitions below that name IPFS, the Arbitrum One registry, `PressIssuanceRecord` and SCIP now apply to the blob (proof and content parts), the registry entry, the DID log, the press store and the `card_issued` notice. Where the profile lives (holder's devices plus the E2E-encrypted keyring backup) is unchanged.

**Version:** 0.2 (draft)
**Date:** 2026-12-10 (amended 2026-12-31)
**Status:** Draft. All open design questions (OQ-1 to OQ-10) were resolved on 2026-12-11; see [Design Decisions](#design-decisions-formerly-open-questions). The matching edits to other specs are listed under [Related Spec Changes](#related-spec-changes).

> **Revised 2026-12-31 (Phase 4.1, version 0.2; was 0.1).** Holder details stay off every card, the press and the registry; the places they must not be written are now the two-part blob, the registry entry and the DID log. Cards hold no personal details.

> **Terminology note.** This concept was first drafted as "card metadata". It was renamed to **holder details** (decided in **[OQ-1]**) because older notes in `raw_notes/` and `plans/completed/` use "card metadata" loosely to mean the card document itself. In this spec, holder details means only the holder-supplied, strippable presentation data defined below. It is never part of a `CardDocument`.

---

## Overview

A card asserts one thing: the statement its policy defines ("tenant union member", "volunteer driver"). By default it carries **no personally identifying information** — the protocol's privacy story depends on that (`branding/assurances.md`, "A card reveals why you're trustworthy and nothing else").

But people often want to share a little more. Members want to see each other's names and faces. A tenant may want neighbours to know their unit number, but only neighbours in their own building. An organizer may want a phone number on file.

**Holder details** is a small set of holder-supplied fields — name, profile photo, unit number, phone number, and so on — that travel *alongside* a card when it is used, and that can be stripped away at every point of use:

- The **card** stays PII-free. It is issued, signed, stored on IPFS, and registered on-chain exactly as today.
- The **details** are entered by the holder when they set up the card (optionally prompted by an admin's request), stored on the holder's devices as a set of per-card defaults (with an end-to-end encrypted backup alongside the keyring), and **never** written to the chain, to IPFS, to the press, or to any issuance record.
- When the holder **sends a message** or **logs in** with the card, the wallet attaches the details as a separate, detachable attachment. The holder sees which fields will be shared and can uncheck any of them for that particular use.

The card proves membership. The details are the holder's own, self-described introduction, offered with the card and never part of it.

---

## Background: How Details Differs from Card Fields

The protocol already lets a policy put fields on a card (`card_protocol_spec.md` §The Field Type System). Holder details are deliberately a different thing:

| | Card fields | Holder details |
|---|---|---|
| Who supplies the value | Issuer (offerer), validated by press against `field_definitions` | Holder |
| Who signs it | Issuer, holder, and press (three signatures) | Holder only, per use |
| Where it lives | IPFS (content-encrypted), pointer on Arbitrum One | Holder's devices, plus an E2E-encrypted backup with the keyring |
| Who can read it | Anyone holding the card's public key | Only the recipients of a specific message or login |
| Can it be withheld per use? | No — the card is presented whole | Yes — per field, per message, per login |
| Can it be changed? | Only via a policy-authorized update (§5) | Any time, by the holder, on their device |
| Trust level | Issuer-attested | **Self-asserted** |

Because holder details are self-asserted, a verifier knows they came from the holder of the card, not that it is true. An issuer who needs an attested name or unit number should put it in a card field (with the privacy cost that implies) or use the attested-details extension sketched under P2.

---

## Problem Statement

Cards are deliberately PII-free, which makes them safe to carry and present. In practice, many uses of a membership card are social: messaging other members, joining a building's group, logging into a community tool. Without a way to attach a name or photo, every one of these interactions starts with an anonymous key, and apps will work around the gap by asking for PII out of band — or issuers will start putting PII directly into card fields, where it is permanent, shared with anyone who holds the card's public key, and impossible to withhold.

The protocol needs a standard, privacy-preserving way for holders to share identifying details alongside a card, under the holder's control at every use.

## Goals

- Keep cards PII-free by default; nothing in this feature adds PII to a `CardDocument`, the registry, IPFS, or any press or auditor record.
- Let holders attach a name, photo, and other details to a card at setup and reuse them as defaults.
- Let admins (the policy's holder) request specific details at setup, with a stated purpose, without being able to force disclosure.
- Let holders review and uncheck any field at every point of use: each message and each login.
- Let holders limit a field to a specific audience ("share my unit number only with my building").
- Make an attachment tamper-evident and bound to the use it was made for, so it can be stripped but not altered or replayed onto another message.

## Non-Goals

- **Not:** Identity verification. Holder details are self-asserted; the protocol does not check that a name is real. (Issuer-attested details are a P2 consideration.)
- **Not:** Recall. Once a recipient has received details, the holder cannot un-share them. Stripping applies to future uses only.
- **Not:** A cross-card profile. Holder details are per card. A wallet may help prefill, but the protocol never links a holder's cards through shared details.
- **Not:** Storage on chain, on IPFS, at the press, or in the wallet service in readable form.
- **Not:** Changing how cards are issued, signed, verified, or revoked.

## User Stories

**As a tenant union member setting up my card,** I want to add my first name, a photo, and my unit number, so that other members recognize me — without any of it becoming part of the card itself.

**As a tenant,** I want my unit number shared only with people whose cards come from my building, so that members from other buildings and outside services never see it.

**As a card holder sending a message,** I want to see which details will go out with it and uncheck any of them, so that I decide, every time, what this recipient learns about me.

**As a card holder logging into a community tool,** I want the login screen to show which details the site is asking for and why, and let me decline the optional ones, so that logging in doesn't silently hand over my phone number.

**As a union admin setting up a card policy,** I want to ask new members for their name and phone number, and say why, so that I can reach members — while knowing members can decline and that their answers don't end up on a public ledger.

**As a message recipient,** I want to see a sender's name and photo next to their verified card, clearly marked as something they told me rather than something their union vouched for, so that I can recognize people without being misled.

**As a member forwarding a message,** I want my client to drop the original sender's personal details when I forward, so that I don't accidentally pass a neighbour's phone number to people they never chose to share it with.

---

## Requirements

### Must-Have (P0)

#### 1. Details fields

Holder details are a flat object of named fields. Each field uses the protocol's existing Field Type System (`card_protocol_spec.md` §The Field Type System), so wallets and verifiers can reuse their validators.

**Standard fields.** Wallets and apps SHOULD recognize these names so the same detail renders consistently everywhere:

| Field | Type | Notes |
|---|---|---|
| `display_name` | `text` (`^[\s\S]{1,100}$`) | How the holder wants to be addressed |
| `photo` | photo reference (below) | Encrypted image stored by the holder's wallet service; see *Photos* below |
| `pronouns` | `text` (`^[\s\S]{1,40}$`) | |
| `unit` | `text` (`^[\s\S]{1,40}$`) | Apartment, unit, or room number |
| `phone` | `text` (E.164 regex) | |
| `email` | `text` | |
| `note` | `text` (`^[\s\S]{0,500}$`) | Free-form "about me" |

**Photos** (decided in **[OQ-7]**). The image never travels inside the envelope. The holder's wallet encrypts it and stores the ciphertext as a blob on the holder's own wallet service. The attachment carries a reference:

```json
"photo": {
  "url":    "<HTTPS URL of the encrypted blob on the holder's wallet service — unguessable>",
  "key":    "<base64url — 256-bit AES-256-GCM key for this photo version>",
  "sha256": "<base64url — SHA-256 of the plaintext image>",
  "type":   "image/jpeg" | "image/webp"
}
```

- The wallet strips embedded metadata (EXIF, XMP), scales the image to at most 512×512, and encrypts it with a fresh key for each photo version. Changing the photo means a new blob, a new key, and a new URL.
- The wallet service stores only ciphertext and never receives the key. The key reaches recipients only inside the E2E-encrypted, signed attachment. Because the attachment is signed and carries `sha256`, a wallet service that swaps the blob is detected.
- Recipients fetch the blob, decrypt it, check `sha256`, and cache the image locally. A failed fetch or hash mismatch means the photo is not shown. It never invalidates the attachment's other fields.
- Recipients SHOULD fetch through OHTTP or a relay where available, because a direct fetch shows the holder's wallet service the recipient's IP address and when they looked.
- When the holder replaces or deletes the photo, the wallet SHOULD delete the old blob. Recipients who already decrypted it keep their copy (see *No recall* under Privacy Considerations).
- The blob is part of the profile's backup (§2) only as a reference. The wallet keeps the plaintext image and its key in the encrypted profile.

**Custom fields.** Any other field name MUST be prefixed `x-` (e.g. `x-shift-preference`) so it can never collide with a future standard name. Custom fields are typically introduced by an admin request (§3).

Details MUST NOT contain keys, card pointers, or any protocol-required card field names; it is presentation data only.

#### 2. Storage: device-only defaults

For each card it holds, the wallet keeps a **details profile** on the holder's device:

```json
{
  "card": "<card-pointer — the card this profile belongs to>",
  "fields": {
    "<field name>": {
      "value":         "<the holder's value>",
      "share_default": "on" | "off" | "ask",
      "audience":      <optional card predicate — see §4>
    }
  },
  "updated_at": "<ISO 8601>"
}
```

- The profile MUST be stored encrypted at rest using the device's platform keystore.
- The profile MUST NOT be written to IPFS, to the Arbitrum One registry, to any `CardDocument` or `PolicyCardDocument`, to the press, to a `PressIssuanceRecord`, or to the SCIP.
- **Backup and sync** (decided in **[OQ-8]**). Profiles are backed up and synced with the keyring (`card_protocol_spec.md` §3, `process_specs/wallet_backup_and_recovery.md`). They're encrypted under the same protection as the keyring, so the wallet service stores and replicates them but can never read them. A recovered wallet, or a holder's second device, gets the same profiles and defaults as the first. The profile MUST NOT be sent to the wallet service, or anywhere else, in readable form.
- Profiles are **per card**. A wallet MAY offer to prefill a new card's profile from another card's, but MUST make that an explicit holder choice and MUST NOT share or sync values across cards automatically. Reusing the same phone number on two cards lets recipients link them; the wallet SHOULD say so when the holder copies a linkable field (`phone`, `email`, `photo`).
- The holder can edit or delete any field at any time. Editing changes what future uses carry; it does not change what earlier recipients received.

#### 3. Admin details requests

An admin can ask holders for details at card setup. A request names the field and says why it is wanted. Every request is optional: the protocol has no notion of a required details field (decided in **[OQ-4]**).

**Details request object:**

```json
{
  "field":       "<field name — standard or x- prefixed>",
  "type":        "<type from the Field Type System — required for x- fields, ignored for standard fields>",
  "purpose":     "<human-readable reason shown to the holder>",
  "recipients":  "issuer" | "members" | "issuer_and_members",
  "audience":    <optional suggested card predicate — see §4>
}
```

- `recipients` says who the admin expects to receive the value: only the issuer, other members when they message each other, or both. It is shown to the holder and used to seed the profile's `share_default`; it does not override the holder's choices.
- `audience` lets the admin suggest a scope (e.g. "only cards issued under this building's policy"). The holder can widen or narrow it.

**Where requests are declared.** Requests live **only on the policy card**, as a new optional field `details_requests` (an array of request objects), applying to every card issued under the policy. Default update policy: `{ "is_holder": true }` (the policy's administrator). Individual offers (targeted `CardDocument` offers and `OpenCardOffer`s) cannot add or change requests (decided in **[OQ-5]**). The wallet reads the list from the policy snapshot at the offer's `policy_id`.

Requests contain field *names* and purposes, never values, so they are safe to publish in a policy card. Because they are public, members and auditors can see exactly what a policy asks for. Because they never appear on an offer, they never land on an issued card.

**At acceptance (`card_protocol_spec.md` §4).** The offer review screen (step 6 of the invitation flow, step 2 of the open offer flow) MUST list the requested fields with their purpose and intended recipients, and let the holder fill each in or skip it. The holder MAY also add fields nobody requested. Values go into the new card's details profile on the device.

**Delivering requested values to the admin.** The values MUST NOT travel in the `card_offer_accepted` message, the countersigned offer, or the `OpenOfferClaimSubmission`, because those reach the press. Instead, after the card is registered and the SCIP is received, the wallet sends a `holder_details` message (§6) from the new card to the issuer card, carrying only the fields whose `recipients` include the issuer and that the holder chose to share.

**Requests never gate issuance.** Holder details are never seen by the press and never signed by the issuer, so issuance cannot depend on them, and the request object carries no "required" flag. An admin who needs a detail should say why in `purpose`; what they do if a member declines is outside the protocol. The wallet MUST let the holder skip any requested field.

#### 4. Audience scoping

Any field in the profile may carry an `audience`: a card predicate in the same format as `recipient_predicate` / `requester_predicate` (`card_protocol_spec.md` §The Predicate System). When the wallet prepares an attachment, a field with an `audience` is pre-checked only if **every** recipient card satisfies the predicate.

Example — share the unit number only with cards issued under the building's policy:

```json
{ "unit": { "value": "4B", "share_default": "on",
            "audience": { "chain_includes": "<building policy card pointer>" } } }
```

- When a holder scopes a field to a community, the wallet SHOULD build the audience as `chain_includes` on that community's policy card pointer (decided in **[OQ-9]**). Pointer matching keeps members in the audience after the community amends its policy, which a snapshot-based `issued_under_template` would not.
- The wallet MUST evaluate the predicate against recipients' verified chains (§7 of `card_protocol_spec.md`), not against display names or claims.
- If any recipient fails the predicate, or the wallet cannot verify a recipient's chain, the field is **unchecked** for that use. The holder may still check it manually; the wallet SHOULD warn that it falls outside the field's audience.
- For login, the "recipient" is the requester's card (`requester_card`).
- One attachment goes to every recipient of an envelope, so a group message with one out-of-audience recipient drops the field for the whole group. This is deliberate (decided in **[OQ-3]**): it never over-shares. Per-recipient attachments could be added later as a refinement without breaking this rule.

#### 5. The details attachment

Holder details travel as a **`HolderDetailsAttachment`** (formal schema: `protocol-objects.md §36`), a holder-signed object that sits next to a signed envelope rather than inside its payload:

```json
{
  "message_id": "<base64url — hash of the canonical payload this attachment accompanies>",
  "fields":     { "display_name": "Ana", "unit": "4B" },
  "shared_at":  "<ISO 8601>",
  "public_key": "<base64url — ML-DSA-44 public key; MUST equal a public_key in the envelope's signatures>",
  "signature":  "<base64url — ML-DSA-44 signature over canonical RFC 8785 JSON of all fields except signature>"
}
```

Why outside the payload: the message ID is the hash of the payload (`card_protocol_spec.md` §6), and every signature covers it. If details were inside the payload, removing them would change the message ID and break every signature, so it could not be stripped after the fact. As a detached attachment, it can be dropped by the sender, by a forwarder, or by a recipient's client without affecting the message. Because it is signed by the same key as the message and names the `message_id`, it cannot be altered or moved onto a different message. (Decided in **[OQ-2]**.)

**Placement.**

- **Messages:** an optional `holder_details` field on the outer `SignedMessageEnvelope`, sibling to `payload` and `signatures`. Only one attachment per signer.
- **Login:** an optional `holder_details` field on the `AuthenticationResponse` (`protocol-objects.md §9`), sibling to `signed_statement`, with `message_id` set to the message ID of `signed_statement.payload`. It is sent as a `form_post` field or, for `mcard_message`, as the envelope attachment.

The whole envelope, attachment included, is E2E encrypted before delivery (ADR-007), so wallet services and relays never see details.

**Rules.**

- Only fields the holder left checked for this use are included. An attachment with no fields is omitted, not sent empty.
- The attachment is signed with the same sub-card key that signs the envelope. The primary card key is not used.
- A wallet MUST NOT attach details to automated or low-signal message types: `reaction`, `read_receipt`, `delete`, `error`, `api.*`, `mcp.*`, `card_update_notification`, `auth_request`, `auth_confirmation`, `notary_output`, and the `subcard_sibling_*` types. A wallet SHOULD attach details only to the first message in a conversation with a given recipient set, to `introduction`, to `auth_response`, and when the holder's profile has changed since their last attachment to that recipient set. Recipients cache the most recent verified attachment per sender card. (Decided in **[OQ-6]**: the MUST NOT list is normative; the SHOULD list is guidance wallets may refine.)

#### 6. The `holder_details` message type

A standalone message for sharing or refreshing details with no other content — used to deliver requested values to an admin after acceptance (§3), and to send an updated profile to an existing conversation.

```json
{
  "type": "holder_details",
  "content": {
    "reason": "requested_at_setup" | "updated" | "shared"
  }
}
```

The details themselves ride in the envelope's `holder_details` attachment, as for any other message, so a recipient's client strips and verifies it the same way.

#### 7. The share sheet: review at every use

Whenever a wallet is about to attach details — sending a message, answering a login, or delivering requested values — it MUST show the holder which fields will be shared before the envelope is signed:

- Each field appears with a checkbox, pre-set from `share_default` and `audience` (§4).
- `share_default: "ask"` fields start unchecked and are highlighted.
- For a login, fields the site requested appear first, labelled with the site's stated purpose.
- The holder can uncheck any field for this use without changing the default, or choose "remember for this recipient".
- Unchecking every field sends the message or login with no attachment. The card itself is still presented and verifies normally.

A wallet MAY skip the share sheet for a conversation the holder has already reviewed, as long as the field set and recipients haven't changed and the holder can reach the controls from the compose screen.

#### 8. Login requests for details

A site may ask for details in its card login request (`AuthenticationRequest` v2, `card_protocol_spec.md` §8, `protocol-objects.md §8`) with an optional `details_requests` array of request objects (§3). There, `recipients` always means the site's login service card. Because the field is covered by `request_signature` and `request_hash`, the wallet knows the request really came from the verified server card. Step by step: `process_specs/card_login.md` steps 11, 18–21 and 24a.

- The wallet shows the requested fields and their purposes in the share sheet on its approval prompt, beside the verified `response_uri` origin and login service card.
- All requested fields are optional, as for admin requests (**[OQ-4]**). The request object has no way to mark a field required, and a login with a valid card and no details is a complete, valid login.
- Shared details go back as a `HolderDetailsAttachment` beside `signed_statement`. With `form_post` it is an extra `holder_details` form field. With `mcard_message` it is the envelope's `holder_details` attachment.
- On a wallet-initiated login that skips the prompt, the wallet shares only fields the holder saved as "always share with this service".
- `details_requests` is a top-level field of the request, not part of `dcql_query`. The DCQL query decides which *card* is presented. Holder details are not claims of that card, so they aren't expressed as DCQL claims.

#### 9. Verifying and displaying details

A recipient (or a site receiving a login) processes an attachment after the envelope itself has verified (`card_protocol_spec.md` §7):

1. Confirm `message_id` equals the hash of the canonical payload it arrived with.
2. Confirm `public_key` equals a `public_key` in the envelope's `signatures`.
3. Verify `signature` over the canonical RFC 8785 JSON of the attachment minus `signature`.
4. Validate each standard field against its type.

If any step fails, the client discards the attachment and treats the message as having none. A bad attachment never invalidates an otherwise valid message.

The structured verification result gains one entry per signature:

```json
"holder_details": {
  "present":       true | false,
  "verified":      true | false,
  "self_asserted": true,
  "fields":        { "<field>": "<value>" }
}
```

**Display.** Clients MUST visually distinguish details from card fields. Details are labelled as provided by the holder (e.g. "Ana · said by holder" next to "Tenant union member · verified"). A `display_name` MUST NOT be rendered in a way that could pass for the card's policy name, issuer name, or a verified badge.

#### 10. Forwarding

A `ForwardPackage` (`protocol-objects.md §5.1`) MUST NOT carry the `holder_details` attachment of `original_envelope`. The original sender chose who saw their details; forwarding doesn't extend that choice. The forwarder may attach their own details to `forward_envelope` as usual. A recipient's client that receives a `ForwardPackage` whose `original_envelope` has a `holder_details` attachment MUST discard it.

#### Acceptance criteria

- [ ] No `CardDocument`, `PolicyCardDocument` value field, `PressIssuanceRecord`, SCIP, IPFS object, or on-chain entry produced by any flow in this spec contains a details value.
- [ ] The press never receives a details value during targeted or open-offer issuance.
- [ ] A holder can complete card setup while declining every requested field, and the card issues normally.
- [ ] Requested fields and their purposes appear on the offer review screen before countersigning.
- [ ] Before any message or login carries details, the holder sees the fields and can uncheck each one for that use.
- [ ] A field whose `audience` predicate is not satisfied by every recipient's verified chain is unchecked by default.
- [ ] Removing the `holder_details` attachment from an envelope leaves the message ID and every signature valid.
- [ ] An attachment whose `message_id` does not match its envelope, whose `public_key` is not among the envelope's signers, or whose signature fails is discarded, and the message still verifies.
- [ ] An attachment moved from one envelope to another is rejected.
- [ ] A `ForwardPackage` built by a conforming client never includes the original envelope's details attachment.
- [ ] Clients label details as holder-provided and render them distinctly from card fields.
- [ ] Wallet services and relays handling the encrypted envelope cannot read details.

### Nice-to-Have (P1)

- **Per-recipient memory.** "Always share my phone with this person" / "never share my photo with this site", stored on device alongside the profile.
- **Details history.** A local log of which fields went to which recipients and when, so the holder can see what each contact or site has.
- **Request templates.** Common admin request sets ("tenant union: name, unit, phone") offered in the policy creation flow.
- **Inline thumbnail.** An optional tiny inline preview (a few KB) in the attachment, so a recipient sees something before the blob is fetched.

### Future Considerations (P2)

- **Issuer-attested details.** An issuer who has checked a detail (e.g. the unit number against a lease) could commit to it without publishing it: the card would carry a salted hash of the value as an ordinary card field, and the holder would reveal the value and salt in the attachment only when they choose. Recipients could then see "unit 4B · confirmed by issuer" for that field. This is selective disclosure in the style of SD-JWT and needs its own spec.
- **Requests from other members.** A member asking another member for a field they withheld ("can I have your phone number?"), answered with a `holder_details` message.
- **Expiring shares.** An attachment with `valid_until`, after which conforming clients stop displaying it. Advisory only, since recipients keep what they received.

---

## Privacy Considerations

- **No recall.** A recipient keeps whatever they received. The wallet's copy of the attachment, the share sheet, and any marketing copy MUST NOT imply that unchecking a field later removes it from people who already have it.
- **Linkability.** Cards are unlinkable by default. The same phone number, email, or photo attached to two cards links them for anyone who sees both. Wallets SHOULD warn when a holder reuses a linkable value across cards.
- **Photos.** Images can carry location and device data. Wallets MUST strip embedded metadata (EXIF, XMP) from photos before storing or uploading them. A photo blob is ciphertext to the wallet service, but fetch requests show the service roughly who looked at a photo and when, unless recipients fetch through OHTTP or a relay.
- **Self-assertion.** A malicious holder can claim any name. Display rules (§9) exist so that a self-asserted `display_name` like "Union Steward" cannot pass for an issuer-attested role.
- **Admin over-collection.** Because requests are public in the policy card, anyone can see what a policy asks members for. That's a feature: members and auditors can push back on over-collection.

---

## Design Decisions (formerly Open Questions)

- **[OQ-1] Naming. — Resolved 2026-12-11:** "holder details", replacing "card metadata", which older docs use for the card document. Names: `HolderDetailsAttachment`, `details_requests`, the envelope and `AuthenticationResponse` field `holder_details`, and the `holder_details` message type. Rejected: "card profile" and keeping "card metadata".
- **[OQ-2] Integrity model. — Resolved 2026-12-11:** detached signed attachment (§5). Alternatives considered and rejected: unsigned sibling data (a forwarder or relay could alter it); details inside the payload (can't be stripped after signing, and rides along with every forward); a hash commitment in the payload with detached values (shows recipients that something was withheld).
- **[OQ-3] Mixed-audience groups. — Resolved 2026-12-11:** one attachment per envelope. A field is dropped for the whole group if any recipient is outside its audience, unless the holder checks it manually (§4). Rejected for now: per-recipient attachments inside each recipient's encryption layer.
- **[OQ-4] Admin-required vs optional. — Resolved 2026-12-11:** there is no "required". Every details request, from an admin or a login site, is optional with a stated purpose, and nothing gates issuance or login on details. Rejected: never gating while keeping a "required" label, and letting targeted-offer issuers hold the card back until required fields arrive.
- **[OQ-5] Where offer-level requests live. — Resolved 2026-12-11:** nowhere. Requests are declared only on the policy card. Rejected: requests inside the signed offer, which would become a permanent field on the issued card, and requests in the delivery wrapper, which the issuer's signature wouldn't cover. Per-offer requests can be revisited if a real need appears.
- **[OQ-6] When to attach. — Resolved 2026-12-11:** keep the draft's split (§5). The protocol forbids attaching details to automated types (MUST NOT) and recommends when to attach (SHOULD). Rejected: leaving timing entirely to wallets, and fixing exact MUST rules.
- **[OQ-7] Photo format and size. — Resolved 2026-12-11:** an encrypted blob on the holder's wallet service, with the URL, key and hash in the signed attachment (§1, *Photos*). Rejected: a small inline image in every envelope. Still to settle in the wallet-service spec: the blob endpoint, its size limit, and its retention rules.
- **[OQ-8] Backup and multi-device. — Resolved 2026-12-11:** profiles go in an encrypted backup alongside the keyring and sync to the holder's devices (§2). The wallet service can't read them. Rejected: one device only, and a per-card opt-in.
- **[OQ-9] Audience predicate vocabulary. — Resolved 2026-12-11:** use the existing `chain_includes` leaf on the community's policy card pointer. No new predicate is needed. Rejected: `issued_under_template` on a policy snapshot, which drops members issued after an amendment, and a new `issued_under_policy` leaf.
- **[OQ-10] Who counts as "admin". — Resolved 2026-12-11 by OQ-5:** only the policy's holder, through `details_requests` on the policy card. Issuers of individual offers can't make requests. Requested values still go to the card's issuer when the request's `recipients` include `issuer`.

---

## Related Spec Changes

These changes were made alongside this spec (2026-12-11):

| Document | Change |
|---|---|
| `card_protocol_spec.md` §1 | `details_requests` added to the protocol-defined policy fields |
| `card_protocol_spec.md` §3 | Details profiles backed up alongside the keyring |
| `card_protocol_spec.md` §4 | Requested details on the offer review screen; post-registration `holder_details` delivery |
| `card_protocol_spec.md` §6, §7 | `holder_details` envelope attachment; verification step 9 and the `holder_details` result entry |
| `card_protocol_spec.md` §8, `process_specs/card_login.md` | `details_requests` on the v2 login request; share sheet on the prompt; `holder_details` on the response in both response modes |
| `protocol-objects.md` §2, §5, §5.1, §8, §9, §36 | New fields; new `HolderDetailsAttachment` object (§36, after the notary objects) |
| `messaging_protocol.md` | Envelope `holder_details` sibling; `holder_details` message type (§25); summary table |
| `process_specs/card_offering_and_acceptance.md`, `open_offer_acceptance_*.md` | Requested details at review; delivery to the issuer after issuance |
| `process_specs/card_signing.md`, `card_validation.md` | Attachment signing (Phase 4a), forwarding rule, verification (Stage 9) |
| `process_specs/wallet_backup_and_recovery.md` | Details blob backup, sync, and restore |
| `object_specs/wallet.md` | `details_blobs`, `photo_blobs`, §7.11 endpoints (specified, not yet implemented) |
| `plans/card-login-strategic-plan.md` | Holder details recorded as a login design decision and a follow-up objective |
