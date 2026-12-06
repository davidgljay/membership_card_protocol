# Spec change summary: the press hosts open offers (D18, closes OQ-WALLET-6)

**Status:** approved by David and applied 2026-12-06. Additions while applying: new press error codes `P-30` (offer names another press) and `P-31` (policy disallows open offers, now also cited at claim time); the router's `/offer` takes `choose=1` so a wallet reached by `wallet_hint` can send someone who already has a wallet back to the picker.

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

### The claim link goes through the router
A person's wallet can't be found from another site's page, because browsers keep each site's storage separate. The login router (`login_router.md`) already solves this for login: it is a neutral static site that remembers this browser's wallet in its own first-party storage. Offers reuse it.

**Hosted form:** `https://<router>/offer#o=<offer_id>&p=<press origin>&w=<wallet service origin>&wallet_hint=<sender's wallet app card>`
- `o` and `p`: which offer, and the press that hosts it.
- `w` (optional): the wallet service a **new** wallet is set up with. If it's left out, the wallet app's own default is used.
- `wallet_hint` (optional): the sender's wallet, used only when this browser has no registered wallet.
- Everything is in the fragment, which never reaches the router's host, as for `/login`.
- RLab's invite tool fills these in with the membershipcard press, wallet service and My Cards. That is a deployment choice; the protocol names no wallet.

**New router route `/offer`** (`login_router.md`), which mirrors `/login`:
1. Parse the fragment. If `o` or `p` is missing, or `p` is not `https:`, show a broken-link page.
2. Load storage, and drop wallets that are no longer certified, as `/login` does.
3. Choose a wallet:
   - one stored wallet → that wallet;
   - two or more → the picker;
   - none, and `wallet_hint` is on the certified wallet list → the sender's wallet;
   - none otherwise → the recovery screen (pick your wallet, find by address, native wallets).

   Unlike `/login`, `wallet_hint` never overrides a stored wallet. The person's own wallet always wins.
4. Forward with `location.replace(handler_url + "#offer=" + <the fragment, re-encoded>)`.

**One handler URL per wallet.** Certified wallets use their existing `handler_url` for both logins and offers; the fragment key (`request_uri` or `offer`) tells them apart. So `WalletRegistrationToken` and the certified wallet list are unchanged. Certified wallets take on one new obligation: handle `#offer=` on their handler page.

**Registration** is unchanged: accepting a first card already passes through the router's `/register` (`open_offer_acceptance_new_wallet.md` step 22a). The person's next invite link then goes straight to their own wallet.

**Short form:** `mcard://claim?o=<base64url of offer>&w=<wallet service origin>` carries the whole offer inline for QR codes and opens whichever installed wallet app claims the `mcard:` scheme. It stays as it is.

**Limits, stated in the spec:**
- The router remembers wallets per browser and per router domain. A link opened in another browser or on a new device lands on the sender's wallet, or on the picker.
- Safari may clear the router's storage after 7 days without a tap on the router site (`login_router.md` §11); the fallback is the same.
- In private browsing nothing is stored, so it behaves like "no wallet registered".

**Who trusts what:**
- The router can misroute or drop a link but can't alter the offer: the wallet verifies it (below).
- A wallet reached through `wallet_hint` is the sender's choice, as with any link.
- Keys stay on the person's device, so the wallet service in `w` is not trusted with custody. A hostile service can withhold messages or alerts and sees routing metadata, nothing more.
- `w` applies only when a new wallet is created. It never moves an existing card to a different service.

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
3. **`open_offer_acceptance_new_wallet.md`** and **`open_offer_acceptance_existing_wallet.md`:**
   - the precondition and steps 1–2: the link goes through the router to the person's wallet (or the sender's, if none is registered), which fetches the offer from the press and verifies it;
   - the new wallet is set up with the wallet service named by `w`, or the app's default. This keeps the old spec's idea that the link decides the new wallet's service, without a wallet service having to host anything;
   - the open-question note removed.
4. **`login_router.md`:**
   - a new §3a `/offer`;
   - §6, the recovery screen, also serves offers, without the "Use my phone" option;
   - the acceptance criteria;
   - its title and scope say it routes logins and offers.
5. **`governance/AppCertificationBody/app_certification_body.md` §App Obligations:** a certified wallet's `handler_url` must handle `#offer=` as well as `#request_uri=`.
6. **`card_login.md`:** one sentence noting that the router also routes offer links.
7. **`wallet.md`:**
   - OQ-WALLET-6 closed: "decided 2026-12-06: the press hosts open offers; see `press.md` §5.2";
   - the §1 scope note removed;
   - a changelog line.

## Not changed
- The `OpenCardOffer` object and the offer ID formula.
- The claim submission, on-chain use counts and press-side checks at claim time.
- Targeted (non-open) offers, which are still delivered as encrypted messages.

## Code impact (Phase 1)
- **press:** the two handlers and routes, KV storage with a TTL, the IPFS pin, and the OHTTP router entries, with tests.
- **login-router:** the `/offer` route, with tests.
- **wallet-sdk:** `fetchOpenOffer(link)`, which parses the handler's `#offer=` fragment and the `mcard://` form, fetches over OHTTP, and verifies. This is M1 in `protocol-fixes.md`.
- **My Cards:** its handler page accepts `#offer=` and uses `w` for a new wallet's service. MockCore already models `reviewInvite`.
- **RLab invite tool:** builds router links.
