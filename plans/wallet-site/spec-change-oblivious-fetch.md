# Spec change: login-site fetches through oblivious transport

**Status: approved by David, 2026-12-15 ("Approve as drafted"); implemented on PR 73.** *(Drafted 2026-12-15 for his approval at Checkpoint B.)*

## Amendment 2026-12-15: Workers deployment

Approved by David (decision card "Enable on Workers"). `GET /fetch` also runs on Cloudflare Workers, which can't pin the connected address. There:

- The address check is best-effort. A and AAAA are checked over DNS-over-HTTPS (`FETCH_DOH_URL`) before the fetch, within the 5 s deadline; any non-public answer, NXDOMAIN or an empty answer is refused. The fetch itself is Workers' `fetch()` by hostname (`redirect: manual`, no cookies, fixed headers, no cache, 256 KiB of decoded bytes), one attempt.
- The deployment's own domains are refused before any DNS or fetch (`FETCH_BLOCKED_DOMAINS`, default `membershipcard.io`, plus the service's own hostnames): new code `FETCH_REFUSED_HOST` (403).
- Residual: a host can answer DNS differently at fetch time. On Workers that only reaches public destinations, because the deployment has no private network, VPC, tunnel or metadata service. A deployment that adds such bindings must not use the Workers fetch path.
- `FETCH_UNAVAILABLE` stays only for runtimes that are neither Node nor Workers. The Node deployment keeps the pin.

Spec edits: `wallet.md §7.9`, `oblivious_transport.md §Oblivious Fetch`. Operator check: `wallet-service/scripts/oblivious-fetch-private-check.mjs` (`wallet-service/DEPLOYMENT.md`).

## Why

David decided (2026-12-15) that the web wallet should not contact login sites directly. Its CSP then stays closed to arbitrary origins, and press and wallet-service calls already go through the relay. Two fetches in card login still go straight to the site today:

- `GET request_uri` (`card_login.md` step 10);
- `GET https://<origin>/.well-known/membership-login` (`card_login.md §8`, service discovery).

The response to the site (`form_post`) is a top-level form navigation, not a fetch. It stays as it is and is covered by `form-action`.

## Proposal: an oblivious fetch through the wallet service's gateway

The decision card said "route through the relay", but a plain relay fetch would let the relay see both the holder's IP and the site they log into. Instead, the fetch rides the OHTTP path we already have:

1. The wallet seals `{ method: "GET", path: "/fetch", body: { url } }` to the wallet service's gateway key and sends it to the relay, exactly like any other OHTTP call. This needs no new relay route and no new CORS.
2. The relay sees the holder's IP and an opaque blob. It does not see the site.
3. The wallet service's gateway opens the blob, fetches the site, and seals the answer back. It sees the site, but not the holder's IP, and not which card is logging in. The request carries no session.
4. The site sees the wallet service's IP, not the holder's.

This is a new dispatched route on the gateway only (`wallet.md §7.9`). It is not reachable as a plaintext route, so nobody can use it without going through the relay.

**The same-operator caveat still applies.** While we run both the relay and the wallet service, we could join the two halves. That is the same as for every other OHTTP call.

## Protections (the gateway's fetcher)

- **What it fetches.** Only `GET`, only `https://`, only port 443, and no userinfo in the URL. The host is a DNS name, not an IP literal. The URL is at most 2,048 bytes.
- **No internal targets (SSRF).** The fetcher resolves the name itself and refuses loopback, private, link-local (including `169.254.169.254`), CGNAT, multicast, reserved and unique-local addresses, IPv4-mapped IPv6 included. It connects to the address it checked, so DNS rebinding can't switch targets, with TLS verified against the hostname.
- **No redirects.** Any `3xx` becomes `LOGIN_REQUEST_UNAVAILABLE`, which step 10 already says for non-200.
- **Nothing of the holder's is sent.** There are no cookies and no credentials. Headers are fixed (`Accept: application/json` and a generic `User-Agent`), and nothing from the client is forwarded.
- **Limits.** 5 s total timeout, a 256 KiB response cap, and the body must be JSON (`application/json` or `+json`). The answer returned is `{ status, content_type, body }` and nothing else.
- **No abuse as a cannon.** There is a per-destination-host limit, for example 60 a minute, and a global limit. Every call already passed the relay's per-IP limit.
- **No caching.** Nothing is stored. Request objects are `no-store` and single-use.
- **Logging.** The fetcher never logs the URL or the host, because a `request_uri` is a capability. It keeps counts and refusal codes only.
- **Errors.** Refusals carry codes such as `FETCH_REFUSED_ADDRESS`, `FETCH_REFUSED_SCHEME`, `FETCH_TIMEOUT`, `FETCH_TOO_LARGE`, `FETCH_RATE_LIMITED` and `FETCH_UPSTREAM_STATUS`. The wallet maps them all to `LOGIN_REQUEST_UNAVAILABLE`, or to "service unavailable" for discovery.

## Who uses it

- **The web wallet: always.** Its CSP keeps `connect-src` to `'self'`, the relay, the wallet service (key config only), and the configured IPFS gateway and chain RPC origins.
- **Native wallets: also by default.** In a QR login a direct fetch would show the site the phone's IP. A direct-fetch bypass exists for tests only, as for other OHTTP calls.

## Residual risks

- The gateway operator learns which sites are fetched, and when. Without the IP that isn't tied to a holder, but timing could link it to an OHTTP call the same device made moments earlier, since all of them reach the same operator. A separate relay operator fixes the IP half of this; the timing half remains.
- The gateway sees the `request_uri`, which the login CSRF note says is "not sent to the router host". A gateway that kept it could fetch the request object itself, but it still can't finish a `form_post` login without the browser's `state` cookie. For `mcard_message` it can't hold the card key. Add this to `card_login.md`'s security notes.
- Sites see one IP for many holders, so a site's own rate limits may need to allow for it. A note goes in `card_login.md`'s site guidance.

## Spec edits (once approved)

- `card_login.md`: step 10 and §8 say a wallet fetches through oblivious fetch where its SDK supports it. Add the two security notes above.
- `wallet.md §7.9`: the gateway-only `/fetch` route, its rules and error codes.
- `oblivious_transport.md`: "Oblivious fetch" as a third use, after the wallet service and presses.
- `app_sdk.md` / `wallet_sdk.md`: a fetch helper on the transport, used for login fetches.

## Tests

- Fetcher unit tests for every refused address range (v4 and v6, mapped forms), DNS rebinding (the first lookup is public, the second private), redirects, the size cap streamed, timeout, non-JSON, header stripping, and per-host and global limits.
- An integration test where the web spike's login runs with the page reaching only the relay.
