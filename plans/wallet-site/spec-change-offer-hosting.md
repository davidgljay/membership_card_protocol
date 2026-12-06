# Spec change summary: the press hosts open offers (D18, closes OQ-WALLET-6)

**Status:** draft for David's approval (Checkpoint B), 2026-12-06. No spec file has been edited yet.

## Decision
The press named in an offer (`offer.press_card`) stores the signed `OpenCardOffer` and serves it by offer ID. The wallet service plays no part. The same press already handles the claim (`POST /open-offer/claim`), so one component owns an offer from publication to claim.

## Design

### Two new press endpoints (`press.md` §4 and a new §5.2 function)
- **`POST /open-offer`**: the issuer submits a signed `OpenCardOffer`. The press refuses an offer that fails any of the checks below, using the existing error codes:
  - `offer.press_card` must equal its own `PRESS_CARD_CID`;
  - the policy must have `allow_open_offers: true`;
  - the issuer binding and `issuer_signature` must verify (P-05);
  - `expires_at` must be in the future;
  - the issuer must be allowed to issue under the policy, checked as at claim time step 7.

  If the offer passes, the press computes the offer ID (`open_offer_creation.md` step 6), stores the document in KV, and pins it to IPFS. It returns `{ offer_id, offer_cid, claim_link }`. Re-posting the same document is idempotent. The endpoint is rate-limited per issuer card (§5.8).
- **`GET /open-offer/:offer_id`**: returns the stored signed document exactly as submitted, or 404. This is a public read with no authentication. The document is not secret: anyone with the link can see it. The press keeps it until `expires_at` plus 30 days, then may drop it from KV. The IPFS pin is the durable copy.
- **Oblivious transport:** both routes are added to the press's OHTTP router, so a wallet can fetch an offer without the press learning its IP address. This matches how the notary host serves job announcements.

### The claim link: no fixed host
The protocol does not name a wallet host. The issuer, or the tool making the link, picks two things, and each defaults to the issuer's own:
- **The wallet app** that opens the link: the URL's host. The issuer's own wallet app is the default.
- **The wallet service** the new card is set up with: the `w` value. If `w` is left out, the wallet app's own default service is used.

**Hosted form:** `https://<wallet app origin>/join#o=<offer_id>&p=<press origin>&w=<wallet service origin>`
- Everything identifying goes in the URL fragment, which browsers never send to the server. So whichever wallet app hosts the page can't tell which offer was opened.
- Native wallet apps get the same link through universal links or app links for their own domain.
- RLab's invite tool uses `my.membershipcard.io` and the membershipcard wallet service, but that is a deployment choice, not part of the protocol.

**Short form:** `mcard://claim?o=<base64url of offer>&w=<wallet service origin>` carries the whole offer inline, for QR codes. Any installed wallet app can register the `mcard:` scheme, so this form isn't tied to any host.

**Who trusts what:**
- The person following a link trusts the wallet app the sender chose, as with any link.
- Their keys stay on their device, so the wallet service is not trusted with custody. A hostile service can withhold messages or alerts and sees routing metadata, nothing more.
- The new wallet may offer a different service before setup finishes. v1's My Cards shows no choice and uses `w`.

**Someone who already has a wallet** may open a link that points at another wallet app. The join page then offers "Open in my wallet": it shows the `mcard://` short form, built from the fetched offer, so their own app can take it. A link never moves an existing card to a different wallet service. `w` applies only to a new wallet.

### The wallet treats the press only as a host
After fetching the document, the wallet checks it before showing anything (`open_offer_acceptance_new_wallet.md` steps 1–2):
- it recomputes the offer ID and requires it to match the link;
- it verifies the issuer binding and signature itself;
- it confirms that `offer.press_card` is the press it fetched from, using `GET /press`'s `press_card_cid`.

A wrong or malicious host can withhold an offer, but it can't alter one.

### Personal invites (D5)
A personal invite is an open offer with `max_acceptances: 1`, published this way. The RLab invite tool calls `POST /open-offer` once per invite.

## Spec files touched
1. **`press.md`:**
   - §4: two rows added;
   - §5.2: a new `publishOpenOffer(offer)` function before `processOpenOfferClaim`;
   - §5.8: an open-offer publication rate limit;
   - the OHTTP route list;
   - a changelog entry.
2. **`open_offer_creation.md`:**
   - Phase 3 steps 7–9 rewritten: the issuer posts to the press named in `press_card` and gets back the claim link;
   - the "Open architecture question" note removed.
3. **`open_offer_acceptance_new_wallet.md`:**
   - the precondition and steps 1–2: the link opens the sender's chosen wallet app, which fetches the offer from the press and verifies it;
   - the new wallet is set up with the wallet service named by `w`, or the app's default. This keeps the old spec's idea that the link decides the new wallet's service, without a wallet service having to host anything;
   - the open-question note removed.
4. **`wallet.md`:**
   - OQ-WALLET-6 closed: "decided 2026-12-06: the press hosts open offers; see `press.md` §5.2";
   - the §1 scope note removed;
   - a changelog line.

## Not changed
- The `OpenCardOffer` object and the offer ID formula.
- The claim submission, on-chain use counts and press-side checks at claim time.
- Targeted (non-open) offers, which are still delivered as encrypted messages.

## Code impact (Phase 1)
- **press:** the two handlers and routes, KV storage with a TTL, the IPFS pin, and the OHTTP router entries, with tests.
- **wallet-sdk:** `fetchOpenOffer(link)`, which parses both link forms, fetches over OHTTP, and verifies. This is M1 in `protocol-fixes.md`.
- **My Cards:** the `/join` route reads the fragment, uses `w` for a new wallet's service, and shows "Open in my wallet" for a link that points to a different wallet app (post-v1 if it doesn't fit in the timeline). MockCore already models `reviewInvite`.
