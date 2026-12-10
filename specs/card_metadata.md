# Card Metadata — Feature Specification

**Version:** 0.1 (draft)
**Date:** 2026-12-10
**Status:** Draft — for review. Open design questions are collected in [Open Questions](#open-questions) and flagged inline as **[OQ-n]**. Nothing in this file changes a signed object elsewhere in the spec set until those are settled; see [Ripple Edits](#ripple-edits-pending-approval).

> **Terminology note.** Older notes in `raw_notes/` and `plans/completed/` use "card metadata" loosely to mean the card document itself. In this spec, **card metadata** means only the holder-supplied, strippable presentation data defined below. It is never part of a `CardDocument`. See **[OQ-1]** on whether to rename the concept to avoid the collision.

---

## Overview

A card asserts one thing: the statement its policy defines ("tenant union member", "volunteer driver"). By default it carries **no personally identifying information** — the protocol's privacy story depends on that (`branding/assurances.md`, "A card reveals why you're trustworthy and nothing else").

But people often want to share a little more. Members want to see each other's names and faces. A tenant may want neighbours to know their unit number, but only neighbours in their own building. An organizer may want a phone number on file.

**Card metadata** is a small set of holder-supplied fields — name, profile photo, unit number, phone number, and so on — that travel *alongside* a card when it is used, and that can be stripped away at every point of use:

- The **card** stays PII-free. It is issued, signed, stored on IPFS, and registered on-chain exactly as today.
- The **metadata** is entered by the holder when they set up the card (optionally prompted by an admin's request), stored **only on the holder's device** as a set of per-card defaults, and **never** written to the chain, to IPFS, to the press, or to any issuance record.
- When the holder **sends a message** or **logs in** with the card, the wallet attaches the metadata as a separate, detachable attachment. The holder sees which fields will be shared and can uncheck any of them for that particular use.

The card proves membership. The metadata is the holder's own, self-described introduction, offered with the card and never part of it.

---

## Background: How Metadata Differs from Card Fields

The protocol already lets a policy put fields on a card (`card_protocol_spec.md` §The Field Type System). Metadata is deliberately a different thing:

| | Card fields | Card metadata |
|---|---|---|
| Who supplies the value | Issuer (offerer), validated by press against `field_definitions` | Holder |
| Who signs it | Issuer, holder, and press (three signatures) | Holder only, per use |
| Where it lives | IPFS (content-encrypted), pointer on Arbitrum One | Holder's device only |
| Who can read it | Anyone holding the card's public key | Only the recipients of a specific message or login |
| Can it be withheld per use? | No — the card is presented whole | Yes — per field, per message, per login |
| Can it be changed? | Only via a policy-authorized update (§5) | Any time, by the holder, on their device |
| Trust level | Issuer-attested | **Self-asserted** |

Because metadata is self-asserted, a verifier knows it came from the holder of the card, not that it is true. An issuer who needs an attested name or unit number should put it in a card field (with the privacy cost that implies) or use the attested-metadata extension sketched under P2.

---

## Problem Statement

Cards are deliberately PII-free, which makes them safe to carry and present. In practice, many uses of a membership card are social: messaging other members, joining a building's group, logging into a community tool. Without a way to attach a name or photo, every one of these interactions starts with an anonymous key, and apps will work around the gap by asking for PII out of band — or issuers will start putting PII directly into card fields, where it is permanent, shared with anyone who holds the card's public key, and impossible to withhold.

The protocol needs a standard, privacy-preserving way for holders to share identifying details alongside a card, under the holder's control at every use.

## Goals

- Keep cards PII-free by default; nothing in this feature adds PII to a `CardDocument`, the registry, IPFS, or any press or auditor record.
- Let holders attach a name, photo, and other details to a card at setup and reuse them as defaults.
- Let admins (issuers and policy holders) request specific details at setup, with a stated purpose, without being able to force disclosure.
- Let holders review and uncheck any field at every point of use: each message and each login.
- Let holders limit a field to a specific audience ("share my unit number only with my building").
- Make an attachment tamper-evident and bound to the use it was made for, so it can be stripped but not altered or replayed onto another message.

## Non-Goals

- **Not:** Identity verification. Metadata is self-asserted; the protocol does not check that a name is real. (Issuer-attested metadata is a P2 consideration.)
- **Not:** Recall. Once a recipient has received metadata, the holder cannot un-share it. Stripping applies to future uses only.
- **Not:** A cross-card profile. Metadata is per card. A wallet may help prefill, but the protocol never links a holder's cards through shared metadata.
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

#### 1. Metadata fields

Metadata is a flat object of named fields. Each field uses the protocol's existing Field Type System (`card_protocol_spec.md` §The Field Type System), so wallets and verifiers can reuse their validators.

**Standard fields.** Wallets and apps SHOULD recognize these names so the same detail renders consistently everywhere:

| Field | Type | Notes |
|---|---|---|
| `display_name` | `text` (`^[\s\S]{1,100}$`) | How the holder wants to be addressed |
| `photo` | `base64url` | Small image (see **[OQ-7]** on format and size) |
| `pronouns` | `text` (`^[\s\S]{1,40}$`) | |
| `unit` | `text` (`^[\s\S]{1,40}$`) | Apartment, unit, or room number |
| `phone` | `text` (E.164 regex) | |
| `email` | `text` | |
| `note` | `text` (`^[\s\S]{0,500}$`) | Free-form "about me" |

**Custom fields.** Any other field name MUST be prefixed `x-` (e.g. `x-shift-preference`) so it can never collide with a future standard name. Custom fields are typically introduced by an admin request (§3).

Metadata MUST NOT contain keys, card pointers, or any protocol-required card field names; it is presentation data only.

#### 2. Storage: device-only defaults

For each card it holds, the wallet keeps a **metadata profile** on the holder's device:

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
- The profile MUST NOT be sent to the wallet service in readable form. Whether an encrypted copy may be included in wallet backup, and how it syncs across a holder's devices, is open — **[OQ-8]**.
- Profiles are **per card**. A wallet MAY offer to prefill a new card's profile from another card's, but MUST make that an explicit holder choice and MUST NOT share or sync values across cards automatically. Reusing the same phone number on two cards lets recipients link them; the wallet SHOULD say so when the holder copies a linkable field (`phone`, `email`, `photo`).
- The holder can edit or delete any field at any time. Editing changes what future uses carry; it does not change what earlier recipients received.

#### 3. Admin metadata requests

An admin can ask holders for metadata at card setup. A request names the fields, says why, and says whether the field is needed.

**Metadata request object:**

```json
{
  "field":       "<field name — standard or x- prefixed>",
  "type":        "<type from the Field Type System — required for x- fields, ignored for standard fields>",
  "purpose":     "<human-readable reason shown to the holder>",
  "need":        "required" | "optional",
  "recipients":  "issuer" | "members" | "issuer_and_members",
  "audience":    <optional suggested card predicate — see §4>
}
```

- `recipients` says who the admin expects to receive the value: only the issuer, other members when they message each other, or both. It is shown to the holder and used to seed the profile's `share_default`; it does not override the holder's choices.
- `audience` lets the admin suggest a scope (e.g. "only cards issued under this building's policy"). The holder can widen or narrow it.

**Where requests are declared.** A request list can appear in two places:

- On the **policy card**, as a new optional field `metadata_requests` (an array of request objects), applying to every card issued under the policy. Default update policy: `{ "is_holder": true }` (the policy's administrator).
- On an **individual offer** (targeted `CardDocument` offer or `OpenCardOffer`), as `metadata_requests`, adding to the policy's list for that offer. If both name the same field, the offer's entry wins.

Requests contain field *names* and purposes, never values, so they are safe to publish in a policy card. Whether offer-level requests belong inside the signed offer (and therefore inside the issued card) or in the delivery wrapper is **[OQ-5]**.

**At acceptance (`card_protocol_spec.md` §4).** The offer review screen (step 6 of the invitation flow, step 2 of the open offer flow) MUST list the requested fields with their purpose, need, and intended recipients, and let the holder fill each in or skip it. The holder MAY also add fields nobody requested. Values go into the new card's metadata profile on the device.

**Delivering requested values to the admin.** The values MUST NOT travel in the `card_offer_accepted` message, the countersigned offer, or the `OpenOfferClaimSubmission`, because those reach the press. Instead, after the card is registered and the SCIP is received, the wallet sends a `card_metadata` message (§6) from the new card to the issuer card, carrying only the fields whose `recipients` include the issuer and that the holder chose to share.

**"Required" is a request, not an enforcement.** Because metadata is never seen by the press and never signed by the issuer, the protocol cannot make issuance depend on it. `need: "required"` means the admin may refuse service or follow up if the field is missing. The wallet MUST show the holder that declining a required field may affect their membership, and MUST still let them decline. Whether an issuer of a *targeted* offer may hold back the countersigned card from the press until required metadata arrives is **[OQ-4]**.

#### 4. Audience scoping

Any field in the profile may carry an `audience`: a card predicate in the same format as `recipient_predicate` / `requester_predicate` (`card_protocol_spec.md` §The Predicate System). When the wallet prepares an attachment, a field with an `audience` is pre-checked only if **every** recipient card satisfies the predicate.

Example — share the unit number only with cards issued under the building's policy:

```json
{ "unit": { "value": "4B", "share_default": "on",
            "audience": { "any_of": [
              { "issued_under_template": "<building policy_id CID>" },
              { "chain_includes": "<building policy card pointer>" } ] } } }
```

- The wallet MUST evaluate the predicate against recipients' verified chains (§7 of `card_protocol_spec.md`), not against display names or claims.
- If any recipient fails the predicate, or the wallet cannot verify a recipient's chain, the field is **unchecked** for that use. The holder may still check it manually; the wallet SHOULD warn that it falls outside the field's audience.
- For login, the "recipient" is the requester's card (`requester_card`).
- One attachment goes to every recipient of an envelope, so a group message with one out-of-audience recipient drops the field for the whole group. Per-recipient attachments are **[OQ-3]**.

#### 5. The metadata attachment

Metadata travels as a **`CardMetadataAttachment`**, a holder-signed object that sits next to a signed envelope rather than inside its payload:

```json
{
  "message_id": "<base64url — hash of the canonical payload this attachment accompanies>",
  "fields":     { "display_name": "Ana", "unit": "4B" },
  "shared_at":  "<ISO 8601>",
  "public_key": "<base64url — ML-DSA-44 public key; MUST equal a public_key in the envelope's signatures>",
  "signature":  "<base64url — ML-DSA-44 signature over canonical RFC 8785 JSON of all fields except signature>"
}
```

Why outside the payload: the message ID is the hash of the payload (`card_protocol_spec.md` §6), and every signature covers it. If metadata were inside the payload, removing it would change the message ID and break every signature, so it could not be stripped after the fact. As a detached attachment, it can be dropped by the sender, by a forwarder, or by a recipient's client without affecting the message. Because it is signed by the same key as the message and names the `message_id`, it cannot be altered or moved onto a different message. This choice, and the alternatives, are **[OQ-2]**.

**Placement.**

- **Messages:** an optional `metadata` field on the outer `SignedMessageEnvelope`, sibling to `payload` and `signatures`. Only one attachment per signer.
- **Login:** an optional `metadata` field on the `AuthenticationResponse` (`protocol-objects.md §9`), sibling to `signed_statement`, with `message_id` set to the message ID of `signed_statement.payload`.

The whole envelope, attachment included, is E2E encrypted before delivery (ADR-007), so wallet services and relays never see metadata.

**Rules.**

- Only fields the holder left checked for this use are included. An attachment with no fields is omitted, not sent empty.
- The attachment is signed with the same sub-card key that signs the envelope. The master key is not used.
- A wallet MUST NOT attach metadata to automated or low-signal message types: `reaction`, `read_receipt`, `delete`, `error`, `api.*`, `mcp.*`, `card_update_notification`, and the `subcard_sibling_*` types. A wallet SHOULD attach metadata only to the first message in a conversation with a given recipient set, to `introduction`, to `auth_response`, and when the holder's profile has changed since their last attachment to that recipient set. Recipients cache the most recent verified attachment per sender card. **[OQ-6]** asks whether this belongs in the protocol or in wallet guidance.

#### 6. The `card_metadata` message type

A standalone message for sharing or refreshing metadata with no other content — used to deliver requested values to an admin after acceptance (§3), and to send an updated profile to an existing conversation.

```json
{
  "type": "card_metadata",
  "content": {
    "reason": "requested_at_setup" | "updated" | "shared"
  }
}
```

The metadata itself rides in the envelope's `metadata` attachment, as for any other message, so a recipient's client strips and verifies it the same way.

#### 7. The share sheet: review at every use

Whenever a wallet is about to attach metadata — sending a message, answering a login, or delivering requested values — it MUST show the holder which fields will be shared before the envelope is signed:

- Each field appears with a checkbox, pre-set from `share_default` and `audience` (§4).
- `share_default: "ask"` fields start unchecked and are highlighted.
- For a login, fields the site requested appear first, labelled with the site's stated purpose and whether the site marked them required.
- The holder can uncheck any field for this use without changing the default, or choose "remember for this recipient".
- Unchecking every field sends the message or login with no attachment. The card itself is still presented and verifies normally.

A wallet MAY skip the share sheet for a conversation the holder has already reviewed, as long as the field set and recipients haven't changed and the holder can reach the controls from the compose screen.

#### 8. Login requests for metadata

A requesting site may ask for metadata in its `AuthenticationRequest` (`card_protocol_spec.md` §8, `protocol-objects.md §8`) with an optional `metadata_requests` array of request objects (§3), where `recipients` is always the requester. Because the field is covered by `request_signature`, the wallet knows the request really came from the verified requester.

- The wallet shows the requested fields and purposes on the signing screen (§8 step 6), alongside the requester's verified chain.
- A site MUST NOT reject a login solely because an optional field was withheld. A site MAY reject a login that omits a field it marked `required`; the wallet MUST tell the holder before they approve.
- The card login redesign (`plans/card-login-strategic-plan.md`) moves requests to OpenID4VP DCQL. When that lands, metadata requests map to a DCQL claims query on the `mcard` credential format; this spec's request object defines the semantics either way.

#### 9. Verifying and displaying metadata

A recipient (or a site receiving a login) processes an attachment after the envelope itself has verified (`card_protocol_spec.md` §7):

1. Confirm `message_id` equals the hash of the canonical payload it arrived with.
2. Confirm `public_key` equals a `public_key` in the envelope's `signatures`.
3. Verify `signature` over the canonical RFC 8785 JSON of the attachment minus `signature`.
4. Validate each standard field against its type.

If any step fails, the client discards the attachment and treats the message as having none. A bad attachment never invalidates an otherwise valid message.

The structured verification result gains one entry per signature:

```json
"metadata": {
  "present":       true | false,
  "verified":      true | false,
  "self_asserted": true,
  "fields":        { "<field>": "<value>" }
}
```

**Display.** Clients MUST visually distinguish metadata from card fields. Metadata is labelled as provided by the holder (e.g. "Ana · said by holder" next to "Tenant union member · verified"). A `display_name` MUST NOT be rendered in a way that could pass for the card's policy name, issuer name, or a verified badge.

#### 10. Forwarding

A `ForwardPackage` (`protocol-objects.md §5.1`) MUST NOT carry the `metadata` attachment of `original_envelope`. The original sender chose who saw their details; forwarding doesn't extend that choice. The forwarder may attach their own metadata to `forward_envelope` as usual. A recipient's client that receives a `ForwardPackage` whose `original_envelope` has a `metadata` attachment MUST discard it.

#### Acceptance criteria

- [ ] No `CardDocument`, `PolicyCardDocument` value field, `PressIssuanceRecord`, SCIP, IPFS object, or on-chain entry produced by any flow in this spec contains a metadata value.
- [ ] The press never receives a metadata value during targeted or open-offer issuance.
- [ ] A holder can complete card setup while declining every requested field, including required ones, and the card issues normally.
- [ ] Requested fields, their purposes, and their need levels appear on the offer review screen before countersigning.
- [ ] Before any message or login carries metadata, the holder sees the fields and can uncheck each one for that use.
- [ ] A field whose `audience` predicate is not satisfied by every recipient's verified chain is unchecked by default.
- [ ] Removing the `metadata` attachment from an envelope leaves the message ID and every signature valid.
- [ ] An attachment whose `message_id` does not match its envelope, whose `public_key` is not among the envelope's signers, or whose signature fails is discarded, and the message still verifies.
- [ ] An attachment moved from one envelope to another is rejected.
- [ ] A `ForwardPackage` built by a conforming client never includes the original envelope's metadata attachment.
- [ ] Clients label metadata as holder-provided and render it distinctly from card fields.
- [ ] Wallet services and relays handling the encrypted envelope cannot read metadata.

### Nice-to-Have (P1)

- **Per-recipient memory.** "Always share my phone with this person" / "never share my photo with this site", stored on device alongside the profile.
- **Metadata history.** A local log of which fields went to which recipients and when, so the holder can see what each contact or site has.
- **Request templates.** Common admin request sets ("tenant union: name, unit, phone") offered in the policy creation flow.
- **Photo thumbnails.** Wallets generate a small, metadata-stripped (EXIF-free) thumbnail for sharing and keep any full-size image local.

### Future Considerations (P2)

- **Issuer-attested metadata.** An issuer who has checked a detail (e.g. the unit number against a lease) could commit to it without publishing it: the card would carry a salted hash of the value as an ordinary card field, and the holder would reveal the value and salt in the attachment only when they choose. Recipients could then see "unit 4B · confirmed by issuer" for that field. This is selective disclosure in the style of SD-JWT and needs its own spec.
- **Requests from other members.** A member asking another member for a field they withheld ("can I have your phone number?"), answered with a `card_metadata` message.
- **Expiring shares.** An attachment with `valid_until`, after which conforming clients stop displaying it. Advisory only, since recipients keep what they received.

---

## Privacy Considerations

- **No recall.** A recipient keeps whatever they received. The wallet's copy of the attachment, the share sheet, and any marketing copy MUST NOT imply that unchecking a field later removes it from people who already have it.
- **Linkability.** Cards are unlinkable by default. The same phone number, email, or photo attached to two cards links them for anyone who sees both. Wallets SHOULD warn when a holder reuses a linkable value across cards.
- **Photos.** Images can carry location and device data. Wallets MUST strip embedded metadata (EXIF, XMP) from photos before storing them in a profile.
- **Self-assertion.** A malicious holder can claim any name. Display rules (§9) exist so that a self-asserted `display_name` like "Union Steward" cannot pass for an issuer-attested role.
- **Admin over-collection.** Because requests are public in the policy card, anyone can see what a policy asks members for. That's a feature: members and auditors can push back on over-collection.

---

## Open Questions

- **[OQ-1] Naming.** "Card metadata" collides with older loose use of the phrase for the card document. Alternatives: "holder details", "card profile", "attached details". The object names (`CardMetadataAttachment`, `metadata_requests`) follow whichever term is chosen.
- **[OQ-2] Integrity model.** This draft uses a detached attachment signed by the message's signing key and bound to `message_id`. Alternatives: (a) **unsigned** sibling data, which is simpler but lets a forwarder or relay alter it; (b) **inside the payload**, which is fully covered by the message signature but can never be stripped after signing and so must be decided entirely at compose time, and is carried along by every forward; (c) **hash commitment in the payload plus detached values**, which lets values be withheld later while proving which ones existed, at the cost of revealing that something was withheld. Recommendation: the detached signed attachment in this draft.
- **[OQ-3] Mixed-audience groups.** One attachment per envelope means a group message drops an audience-scoped field for everyone if any recipient is out of scope. Should the sender instead produce per-recipient attachments inside each recipient's encryption layer (ADR-007 already encrypts per sub-card)? That's more precise and more complex.
- **[OQ-4] Admin-required vs optional.** Can required metadata ever gate issuance? For a targeted offer, the issuer validates `holder_signature` before forwarding to the press and could wait for required fields; for an open offer, nobody is online to wait. Options: never gate (this draft), allow issuer-side gating for targeted offers only, or drop `required` entirely and keep only `optional` plus a stated purpose.
- **[OQ-5] Where offer-level requests live.** Inside the signed offer, a `metadata_requests` field becomes part of the issued card (an undeclared field, effectively permanent and visible to anyone with the card's key). In the delivery wrapper (`card_offer` content or the invite link), it stays off the card but isn't covered by the issuer's offer signature. Policy-level requests don't have this problem.
- **[OQ-6] When to attach.** Should the protocol specify when attachments are sent (first contact, login, on change), or leave it to wallets and just define the object and the rules for stripping and forwarding?
- **[OQ-7] Photo format and size.** Inline base64url in an E2E envelope keeps photos off IPFS, but it makes envelopes larger. Proposal: JPEG or WebP, at most 256×256, at most 48 KB before encoding. Alternative: an encrypted blob on the wallet service, with a one-time key in the attachment.
- **[OQ-8] Backup and multi-device.** David's description has metadata stored on the phone. Should it be included, encrypted under the keyring, in wallet backup and recovery (`process_specs/wallet_backup_and_recovery.md`), so it survives a lost phone and appears on a holder's other devices? Or stay strictly on one device, so a recovered wallet starts with empty profiles?
- **[OQ-9] Audience predicate vocabulary.** The existing leaf predicates (`issued_under_template`, `chain_includes`) can express "only my building", as in the §4 example. But `issued_under_template` matches a `policy_id` snapshot CID, so a building that amends its policy would silently drop new members out of the audience. Is `chain_includes` on the building's policy pointer the right default, or does this need a pointer-based `issued_under_policy` leaf?
- **[OQ-10] Who counts as "admin".** This draft lets both the policy's holder (via the policy card) and the issuer of an individual offer make requests. Should requests from an issuer be limited to fields the policy already requests?

---

## Ripple Edits (pending approval)

Once the open questions above are settled, these documents need matching changes. They are listed here rather than made now, because several touch signed objects and their canonical field lists.

| Document | Change |
|---|---|
| `card_protocol_spec.md` §1 | Add `metadata_requests` to the protocol-defined policy fields table |
| `card_protocol_spec.md` §4 | Offer review screen lists requested metadata; post-registration `card_metadata` delivery step |
| `card_protocol_spec.md` §6, §7 | Optional `metadata` attachment on envelopes; verification of attachments and the `metadata` result entry |
| `card_protocol_spec.md` §8 | `metadata_requests` on the request; `metadata` on the response; share sheet in the signing step |
| `protocol-objects.md` §2, §5, §5.1, §6, §8, §9 | New fields and their signed-field lists; new object section for `CardMetadataAttachment` |
| `messaging_protocol.md` | Common envelope `metadata` sibling; new `card_metadata` type; summary table |
| `process_specs/card_offering_and_acceptance.md`, `open_offer_*` | Metadata request display and post-issuance delivery |
| `process_specs/card_signing.md`, `card_validation.md` | Attachment signing and verification steps |
| `object_specs/wallet.md` | On-device metadata profile store |
| `plans/card-login-strategic-plan.md` | Metadata as a DCQL claims query |
