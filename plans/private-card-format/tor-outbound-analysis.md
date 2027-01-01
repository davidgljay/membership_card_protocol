# Tor for outbound wallet connections: analysis (2026-12-31)

Requirement (David, 2026-12-31): "All outbound connections from the wallet to parts of the infrastructure should ideally happen through Tor."

## Recommendation

1. Keep OHTTP-via-relay as the one alpha transport on every platform, **including the press** (today press reads are direct HTTPS; that is the gap). Add press reads and the remaining direct calls to the oblivious path.
2. Put a `Transport` seam under `HttpPress` and the SDK call sites now (Direct, Ohttp, Tor). Ship only Direct (tests) and Ohttp in alpha.
3. Tor as a native-app implementation in beta; browser stays OHTTP (or Tor Browser users hitting an onion address). No browser can speak Tor without experimental WASM.
4. Alpha press needs no onion address. For beta, run a small onion-service gateway (a tor daemon forwarding to the Worker) only if native Tor is shipped.
5. Say plainly in the specs that "through Tor" and "through OHTTP" are different guarantees (see section 3).

## 1. Outbound connections and today's transport

Sources: `specs/process_specs/oblivious_transport.md` (scope table, §Oblivious Fetch, §Browser Clients), `app-sdk/.../press/http.ts`, `transport/ObliviousProtocolTransport.ts`, `transport/obliviousFetch.ts`, `wallet-sdk/.../*`.

| # | Connection | Destination | Today |
|---|---|---|---|
| 1 | Press registry reads: `status`, `entry`, `entries`, `subHead` (`/v1/card/:c/status`, `/v1/card/:c/entry/:v`, `/v1/obj/:o/entries|head`) | press | **Direct HTTPS** via `HttpPress` (`fetch` injected). The oblivious spec lists only six old endpoints as oblivious; `/v1` reads are not in its table |
| 2 | Blob and DID log fetch (`POST /v1/card/:c/blob`, `/did`, `/header`, `/offer/:o/fetch`) with fetch proof | press | Direct HTTPS (same class). Highest-value reads: press sees which card, from which IP |
| 3 | Press writes: `/v1/update`, `/v1/subcard/register|deregister`, `/v1/revocation`, `/v1/freeze/cancel`, `/v1/recovery/hold`, `/v1/deletion`, `/v1/offer/publish`, `/v1/issued-ack` | press | Old press endpoints (`/issue`, `/update`, `/sub-card/*`, `/open-offer/claim`) are OHTTP in the spec; the SDK writes (`postCardUpdate`, `pressSubmission`, `openOfferClaim`, `targetedOfferAcceptance`) use `transport.request` (OHTTP by default). New `/v1` routes in `press-service/src/routes.ts` are not yet in the spec's scope table |
| 4 | Offer claims, open-offer fetch (`openOfferClaim`, `fetchOpenOffer`) | press | OHTTP (`transport.request`) |
| 5 | Non-compliance report (`PressClient.reportNonCompliance`) | press | Direct (`HttpPress`) |
| 6 | Press public keys, sealing keys, `/v1/press`, `/v1/app-list`, `/v1/governance`, `/v1/checkpoints`, `/v1/log` | press | Direct HTTPS (spec says public reads stay direct) |
| 7 | Wallet service: accounts, keyring, backups, recovery, devices, details, photos, messages, UUID (de)registration | wallet service | OHTTP via relay by default; `bypass` for tests only. Needs a `use` pin of the key config |
| 8 | Login-site fetch (`request_uri`, `/.well-known/membership-login`) | arbitrary site | OHTTP to the wallet service's `/fetch` gateway (`login/siteFetch.ts`, `obliviousFetch`); the web wallet always uses it |
| 9 | OHTTP key config `GET /ohttp/key-config` | wallet service, press | Direct from the device unless pinned (a pin avoids it). Leaks IP to the destination |
| 10 | The relay POST itself | relay | Direct HTTPS; the relay sees the device IP by design |
| 11 | Messaging/mailbox poll, Matrix session and discovery (`matrix/session.ts`, `matrix/discovery.ts`, `fetchImpl`) | wallet service / homeserver | Matrix paths use plain injected `fetch`, **not** the oblivious transport; mailbox reads through the transport |
| 12 | Governance record fetch | press `/v1/governance`; independent holder | Direct HTTPS |
| 13 | Time and app-list fetches | the press fetches outside time itself (three `Date` headers, §10); app list is `GET /v1/app-list` on the press | Time is server-side, not a wallet connection. App list: direct |
| 14 | Push registration | relay -> APNs/FCM; the wallet gives a token to the wallet service/relay | Token registration goes through the transport; APNs/FCM delivery is inbound from Apple/Google and cannot be routed over Tor |
| 15 | Backups: backup registration, keyring sync, `details/backup`, photos | wallet service | OHTTP. Off-site store for press journal is a press-side concern, not a wallet connection |
| 16 | Notary submit (`notary/submit.ts`, derived) | notary host | OHTTP, double envelope |
| 17 | Webauthn/passkey platform calls, app-store updates | Apple, Google | Out of scope: not our infrastructure |

Finding: the biggest unprotected group is **1, 2, 5, 6, 12** (press reads and public data) plus **9** and **11**.

## 2. What "through Tor" means per platform

| Platform | Option | Verdict |
|---|---|---|
| iOS | Embed Tor in the app: Tor.framework (C tor, `pod 'Tor'`) or Arti variant (`Tor/Arti`, OnionMasq); Guardian Project says Arti on mobile is "experimental and not actively maintained" ([guide](https://guide.onionmobile.dev/tor-on-ios/arti-and-onionmasq-on-ios)). Orbot iOS uses C tor + IPtProxy. Needs a React Native native module (not shipped by Expo Go; needs dev client / config plugin) | Feasible with cost (native module, binary size, bootstrap 5-30 s, App Store review, background limits) |
| Android | `tor-android` TorService ([Guardian Project](https://guardianproject.info/code/tor-android)), Orbot, or Arti. `react-native-nitro-tor` bundles C tor on iOS/macOS/Android with `httpGet/httpPost` and hidden-service support, but is not fetch-compatible and has no stated maturity ([README](https://unpkg.com/react-native-nitro-tor@0.6.0/README.md)). Older `react-native-tor` exists | Feasible with cost; the least risky native platform |
| Desktop | Ship or detect a local tor/Arti SOCKS proxy; Electron/Tauri can bundle it; or Tor Browser for the web app | Feasible |
| Web browser | Browsers cannot open arbitrary TCP, so no native Tor. (a) Tor Browser users: can use the normal site, and an onion address of ours if we run one | Feasible, only for people already on Tor Browser |
| Web browser | (b) Our own `.onion` of the press/relay that Tor Browser reaches | Feasible with cost (we run a tor daemon) |
| Web browser | (c) Cloudflare Onion Routing: Cloudflare adds an `Alt-Svc` header so Tor Browser reaches a Cloudflare-run `.onion` for a proxied zone, avoiding exit nodes ([docs](https://developers.cloudflare.com/network/onion-routing)); the onion has no certificate, the address bar shows the normal domain, all plans, setting `opportunistic_onion`. It helps Tor Browser users only; it does not create an onion for us and does not help a normal browser | Feasible for Tor Browser users, no cost; no effect on others |
| Web browser | (d) Arti or C tor compiled to WASM inside the page (TorJS / webtor-rs from the Ethereum Foundation privacy work, [TorJS](https://ethereum.org/developers/tools/tor-js/)); needs a Snowflake or WebSocket-bridge entry because pages cannot reach relays directly. I could not read its docs (pages redirected), so maturity, latency and onion-service client support are **unverified**. The Arti FAQ says Arti is "ready for use as a proxy" and supports accessing and hosting onion services, with no word on browsers ([FAQ](https://arti.torproject.org/FAQs)); Arti 2.5.1 was released 2026-08 ([blog](https://blog.torproject.org/arti_2_5_1_released/)) | Not feasible for alpha (experimental, adds a bridge dependency, large WASM, slow start); revisit in beta |
| Web browser | (e) OHTTP straight to the relay (already decided) | Feasible, done. Hides IP from the press, not from the relay |

Honest differences: OHTTP needs a trusted-separate relay operator (spec §Honest Caveat: relay + destination run by one party defeats it); Tor does not. With one operator running the press, wallet service and relay in alpha (press_registry §1.3 says this explicitly), OHTTP gives **no** IP protection against that operator, and Tor would. That is the real argument for Tor, and it is strongest for native apps.

## 3. Press as a Durable Object, and the onion address

- A Worker cannot run an onion service (no listening sockets, no tor daemon). Cloudflare's Onion Routing runs the onion on their side for Tor Browser only, and it is exit-free between the browser and Cloudflare's edge. It cannot be reached by a non-Tor-Browser client, e.g. an in-app Tor client, unless that client sends the `Alt-Svc` handshake and the onion has no TLS (per the docs). Not a dependable API path.
- Options for an app that wants to reach the press over Tor:
  1. **Exit-based**: the app's Tor client connects to `press.example` through a normal exit. Works today. The exit sees only TLS, the press sees an exit IP (shared by many users). Anonymity gap: exit can see timing and volume, and a malicious exit or a global observer can correlate; the press (David) sees exit IPs, which is fine. Needs no press change.
  2. **Own onion-service gateway**: a small VPS runs tor with a hidden service and `proxy_pass` to the Worker URL. Avoids exits; adds a box, a single point of failure, and the box sees the plaintext HTTP (unless the app speaks OHTTP inside). Can use plain HTTP onion since onion auth encrypts end to end, but the gateway then terminates it. Cost: a VM, onion key backup, uptime.
  3. **OHTTP via relay** as the web path (done).
- Recommendation: exit-based Tor for beta native apps (no new infrastructure); add the gateway only if the project wants no-exit routing or Tor-only presses. The gateway must not be one more party that sees both the card and the request: keep fetch proofs and sealed bodies as they are so it sees only what the press sees.
- Anonymity gap if the press sees exit traffic: the press learns "a Tor user did X", can still link requests inside a session by timing, and can link by fetch-proof or card id. Use a fresh circuit per press session (isolation), and do not send any wallet identifier or stable header.

## 4. Spec impact

- `press_registry.md`: add a §Transport/reachability note: press reads and writes are called through the oblivious path or Tor; a press MAY publish an onion address in the governance record or `/v1/press`; Cloudflare-hosted presses have none. Add every `/v1` route to the oblivious scope table (reads with fetch proof are oblivious; public reads may be direct). Say that the press must not log IPs and must treat the relay/Tor exit address as untrusted.
- `oblivious_transport.md`: new §Tor transport, a peer of OHTTP; update the scope table to cover `/v1/*`; state the Honest Caveat applies only to OHTTP. Pin the key config for press too (item 9).
- `wallet.md` / `wallet_sdk.md` / `app_sdk.md`: the SDK takes a `Transport`; the host app picks it (SDKs hold no UX decision); platform table above; no silent fallback from Tor to direct (same rule as the OHTTP bypass).
- `card_login.md`: the site fetch can be Tor-fetch on native instead of gateway fetch; note that the wallet-service gateway then learns nothing.
- `ARCHITECTURE.md`: new ADR for transport selection and why OHTTP and Tor both stay.
- Alpha plan (`implementation-plan.md`): add a Transport seam step in Phase 6 (adapter), the press `/v1` reads moved onto the oblivious path, and a one-line "Tor: beta" non-goal. Check the guarantees at membershipcard.io (per the coordinator note) before merging: no assurance there should be weakened, and anything claiming network privacy must say what OHTTP/Tor do and do not hide.

## 5. Realistic alpha versus beta

**Alpha (David runs one press, wallet service and relay):** OHTTP everywhere in-scope, including press reads, and nothing direct except tests and public data. Be honest that, with one operator, IP privacy against that operator is absent. Web wallet: OHTTP via the relay with the CORS allowlist. Optional: a documented "use Tor Browser" note, plus Cloudflare Onion Routing toggled on at no cost if the zone is proxied (verify it does not disturb OHTTP POSTs).

**Beta:** native apps (iOS, Android, desktop) get a Tor transport (C tor or Arti in a native module), exit-based to the press and wallet service; relay stays for the browser. Evaluate WASM Tor once the Arti/WebTor status is checked. Onion gateway only on demand. Operator separation (press, relay, wallet service) is still required for OHTTP users.

### Transport abstraction

Current code: `HttpPress` takes an injected `fetch`; the oblivious transport also takes `fetch` and opens its own relay call; SDK write paths call `ObliviousProtocolTransport.request(destination, {method,path,body})`. These are two different shapes.

Proposal: one `Transport` interface with `request(dest: { kind: 'press'|'wallet_service'|'site', baseUrl }, req: { method, path, headers?, body? }, opts?: { sensitivity: 'public'|'sensitive' }) -> { status, headers, body }`. Implementations: `DirectTransport` (fetch; tests and public reads only), `OhttpTransport` (the existing `HpkeObliviousProtocolTransport`), `TorTransport` (native SOCKS/HTTP client; no browser build; refuses when Tor is not bootstrapped). `HttpPress` takes a `Transport` instead of `fetch` (an adapter `fetchFromTransport` keeps the old `fetch` option for tests). Policy: sensitive calls refuse the Direct transport unless the host app opted in; no silent fallback.

Call sites to change:
- `app-sdk/.../press/http.ts` (`send`, 1 place; all reads and `reportNonCompliance`); `card-verifier/src/http-client.ts` (same class, copy)
- `app-sdk/.../transport/ObliviousProtocolTransport.ts` (relay POST, destination call, key-config GET: lines ~188, 233, 254) and `transport/obliviousFetch.ts`
- `app-sdk/.../subcards/pressSubmission.ts`, `offers/targetedOfferAcceptance.ts`, `messaging/{uuidRegistration,uuidDeregistration}.ts`
- `wallet-sdk/.../updates/postCardUpdate.ts`, `offers/{openOfferClaim,fetchOpenOffer}.ts`, `wallet/{httpJson,backupRegistration,recovery,subCardDeregistration}.ts`, `details/{backup,photos}.ts`, `login/siteFetch.ts`
- `wallet-sdk/.../matrix/{session,discovery}.ts` (plain `fetchImpl` today; route through the Transport)
- host-app wiring in `sdk-providers-rn` and `sdk-providers-web` (pick the transport per platform)

## Open questions for David

1. Is Tor wanted as a hard requirement for beta native apps, or only "ideally"? (cost: a native module per platform)
2. Should the web wallet say plainly that the browser path is OHTTP, not Tor?
3. Do we accept exit-based Tor to the press, or require an onion gateway?
4. Who will run the relay separately from the press in alpha (the earlier note said "finding someone")?

Sources: Cloudflare Onion Routing docs, Arti FAQ and 2.5.1 blog, Guardian Project iOS and tor-android pages, react-native-nitro-tor README, TorJS page (URLs above). Items marked unverified were not readable.
