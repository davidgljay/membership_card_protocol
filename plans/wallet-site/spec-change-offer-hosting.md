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

### The claim link
- **Hosted form:** `https://<wallet origin>/join#o=<offer_id>&p=<press origin>`. For My Cards this is `https://my.membershipcard.io/join#…`.
  - The offer ID and press go in the URL fragment, so the My Cards web server never sees which offer was opened.
  - Native apps get the same link through universal links or app links.
- **Short form:** `mcard://claim?o=<base64url of offer>` stays as it is, carrying the whole offer inline for QR codes.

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
   - the precondition and steps 1–2: the link opens the wallet, and the wallet fetches from the press and verifies;
   - the "wallet service hosts the link" wording and the open-question note removed;
   - the new wallet still uses whichever wallet service it is set up with, which is unchanged.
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
- **My Cards:** the `/join` route reads the fragment. MockCore already models `reviewInvite`.
