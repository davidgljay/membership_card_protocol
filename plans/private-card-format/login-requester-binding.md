# Login requester binding with DID-based card ids

Status: options and recommendation (2027-01-01). Spec already says (`card_login.md` 0.2): "requester binding uses the card id from the DID; login sites come from the committee-signed list in the governance record for alpha." The SDK has not caught up: login still checks `keccak256(requester_pubkey) == requester_card`, and a request carries no DID identifier.

## The problem

A card id is now the hash of the card's DID identifier, not of a public key, so a wallet can no longer check that a request's signing key belongs to `requester_card` by hashing the key. The wallet needs another way to tie the request signature to the login service's server card, and to check the site is on the allowed list.

## Options

| | What the request carries | What the wallet does | Person logging in | Privacy | Change later? |
|---|---|---|---|---|---|
| **A. Listed key (alpha)** | `requester_did` (the DID identifier) and `requester_pubkey` | Checks the origin and `requester_did` are on the committee-signed list, which also lists the server card's public key. Checks the signature against the listed key. No network call. | Same as today. A key change needs a committee update of the list. | Best: no lookup, so nothing reveals which site the wallet is contacting. | Yes: later options can sit behind the same request fields. |
| **B. Stapled proof** | `requester_did`, `requester_pubkey` and the DID log and certificate bundle | Verifies the bundle offline against the press's certified log, then the signature. | Same; the request is larger. | Good: no lookup. The site reveals only what is already public. | Yes. |
| **C. Fetch from the press** | `requester_did` only | Resolves the DID through the press over OHTTP and checks the signing key. | Same, slightly slower; needs the press to be up. | Weaker: the press operator and relay see that this wallet looked up this site's card, though not who. In the alpha they are one operator. | Yes. |

## Recommendation

Use **A for the alpha**, with the request fields of B reserved (`requester_did` now, an optional staple later). It fits the decisions already made (a committee-signed list of login sites for alpha; no DNS registry; everything through OHTTP) and needs no lookup. The list entry becomes `{ origin, requester_did, requester_pubkey }`. After the alpha, move to B so that key rotation does not need a committee update. Option C is a fallback only.

The change is small and reversible: the request gains `requester_did`, the binding check becomes "card id = hash of `requester_did`, key matches the list entry (or the staple), origin is listed".
