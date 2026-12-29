# Relay — Deployment

> **Current path: Droplet, not App Platform.** David chose a single
> Droplet running both dev and prod via `docker-compose.droplet.yml` (see
> "Droplet deployment" below) over App Platform, on cost grounds while
> usage stays low — cheaper than App Platform + Managed Redis for both
> environments, at the price of self-managing the host. Easy to move back
> to App Platform later if usage grows (see "Why App Platform, not a
> Droplet" below for that path's own tradeoffs). The App Platform path
> (`scripts/deploy.sh`, `.do/app.*.yaml`) is left in place, documented
> below, and still works — just not what's actually running right now.

This document covers deployment of `relay/` to either DigitalOcean App
Platform (`scripts/deploy.sh`) or a single Droplet
(`docker-compose.droplet.yml`). For the protocol/API surface, see
[`README.md`](./README.md); for local development, see its "Quick start"
section (unchanged by this document — local dev still uses
`docker-compose.yml` + `docker-compose.dev.yml` with a self-hosted Redis
container).

## Droplet deployment (current path)

One Droplet runs both `dev` and `prod` side by side via
`docker-compose.droplet.yml`, fronted by Caddy for automatic TLS. Chosen
over App Platform + Managed Redis (~$40/mo for both environments) or
App Platform + a self-hosted Redis worker (~$20/mo) as the cheapest option
while usage stays low — see the cost comparison this decision came from
in the conversation that added this section, or re-derive it from DO's
current pricing page if it's been a while.

**Real, deliberate tradeoffs, not oversights:**
- **Host management is back.** Unlike App Platform, you're responsible for
  OS patching, Docker upgrades, and uptime on this Droplet — the exact
  thing "Why App Platform, not a Droplet" below argues against. Accepted
  for now because usage is low; revisit if that changes.
- **Redis has persistence deliberately disabled** in both environments
  (`--save "" --appendonly no`, no volume mounted) — a design requirement,
  not a gap: message UUID TTL state is expected to be lost on every
  container restart. Do not add a volume or re-enable RDB/AOF without
  updating this note.
- **Single point of failure.** One Droplet down takes out both
  environments at once (unlike separate App Platform apps, which fail
  independently).
- **The SQLite device-registry gap disappears for free**, as a side
  effect: a Droplet's local disk is real persistent storage (unlike App
  Platform, which has no persistent-volume support at all), so
  `docker-compose.droplet.yml` gives each environment's `/data` a real
  named volume instead of App Platform's ephemeral `/tmp`.
- **This Droplet also runs Matrix/Synapse** (`synapse-dev`/`synapse-prod`
  — wallet-service's homeserver, not a relay concern in itself, but
  co-located here on the same host/Caddy instance for the same low-usage
  cost reasons). Synapse is meaningfully heavier than relay+redis; kept on
  the same 2GB Droplet by choice (David's call — "keep current and see"),
  not because it's known to comfortably fit. Watch for OOM once both
  Synapse instances are actually handling traffic, not just idling.

### Prerequisites

- A Droplet sized at least 2GB RAM (the 1GB/$6 tier risks OOM even before
  Synapse; with two Synapse instances added, treat 2GB as the *floor*, not
  a comfortable margin — resize up if you see OOM kills) with Docker and
  the Docker Compose plugin installed (DigitalOcean's "Docker on Ubuntu"
  marketplace image has both preinstalled).
- A domain you control, with **four** DNS `A` records pointing at the
  Droplet's public IP: `relay.membershipcard.io` / `dev.relay.membershipcard.io`
  (relay, prod/dev) and `matrix.membershipcard.io` /
  `dev.matrix.membershipcard.io` (Synapse, prod/dev). All four must
  resolve *before* first starting Caddy — its automatic Let's Encrypt
  provisioning needs to reach the Droplet over port 80 via each hostname
  to complete the HTTP-01 challenge.
- **Two more external Neon Postgres databases** (dev + prod), for
  Synapse's own storage — separate from wallet-service's own Neon
  database. Synapse requires `UTF8` encoding and `C` collation/ctype on
  its database; Neon (like most managed Postgres) won't give you `C`
  collation, so `homeserver.yaml.template` sets Synapse's own documented
  override (`allow_unsafe_locale: true`) for these two databases — see
  that template's comment for why this is a supported escape hatch, not a
  workaround outside Synapse's support surface.
- `relay/.env.dev.droplet` and `relay/.env.prod.droplet` on the Droplet
  itself (gitignored, never committed) — see "Required environment
  variables" below for what each needs (now shared between the relay and
  synapse services in that environment). Same secret-handling principle as
  every other package in this repo: real values never pass through an
  agent session.

### One-time Matrix config generation (before first `docker compose up`)

`wallet-service/scripts/generate-matrix-secrets.ts` and
`render-matrix-config.ts` are single-environment-oriented — each run
overwrites the same fixed output paths (`matrix/secrets/`,
`matrix/homeserver.yaml`, `matrix/appservice-registration.yaml`). Since
`synapse-dev` and `synapse-prod` run **simultaneously** and need
genuinely separate signing keys/tokens/config, run each script twice —
once per environment — moving its output into an environment-suffixed
path between runs, rather than modifying either script's fixed-path
design (avoids risk to the already-working single-environment local dev
flow both scripts were built for):

```bash
cd wallet-service

# --- Dev pass ---
export MATRIX_SERVER_NAME=dev.matrix.membershipcard.io
export MATRIX_DB_USER=... MATRIX_DB_PASSWORD=... MATRIX_DB_NAME=...
# MATRIX_DB_HOST: Neon's DIRECT endpoint (no "-pooler" in the hostname) --
# see wallet-service/.env.example's MATRIX_DB_HOST comment for why the
# pooled endpoint breaks Synapse's schema install partway through, and
# how to recover a database that already got left in that state.
export MATRIX_DB_HOST=<dev Neon host, direct not pooled> MATRIX_DB_PORT=5432
export MATRIX_DB_SSLMODE=require MATRIX_DB_ALLOW_UNSAFE_LOCALE=true
export ARBITRUM_RPC_URL=https://sepolia-rollup.arbitrum.io/rpc
export ARBITRUM_RPC_WS_URL=...  # WS-capable Sepolia endpoint
# REGISTRY_CONTRACT_ADDRESS must be EIP-55 checksummed -- compute it, don't
# hand-type a guess (see wallet-service/matrix/homeserver.yaml.template's
# comment for the exact command and why a wrong-case guess fails
# differently, and more confusingly, than an all-lowercase address does).
export REGISTRY_CONTRACT_ADDRESS=<checksummed address, computed not typed>
export IPFS_GATEWAY_URL=https://ipfs.filebase.io
export DATABASE_URL=...  # wallet-service's OWN Neon DB (generate-matrix-secrets.ts uses its secrets backend)
export SECRETS_BACKEND=webcrypto WEBCRYPTO_MASTER_KEY=...
npx tsx scripts/generate-matrix-secrets.ts
npx tsx scripts/render-matrix-config.ts
mv matrix/secrets matrix/secrets.dev
mv matrix/homeserver.yaml matrix/homeserver.dev.yaml
mv matrix/appservice-registration.yaml matrix/appservice-registration.dev.yaml

# --- Prod pass: repeat with MATRIX_SERVER_NAME=matrix.membershipcard.io,
#     the prod Neon DB for Synapse, and .prod output filenames. ---
```

You'd only re-run either script for one environment if rotating that
environment's signing key or AS/HS tokens — not as part of normal
operation. If you do need to re-render (e.g. after fixing a wrong env var)
**after** having already moved `matrix/secrets` to `matrix/secrets.<env>`:
`render-matrix-config.ts` still reads AS/HS tokens from the fixed
`matrix/secrets/` path even on a re-render, so copy it back first
(`cp -r matrix/secrets.<env> matrix/secrets`), re-run
`render-matrix-config.ts`, move/chown the freshly rendered
`homeserver.yaml`/`appservice-registration.yaml` into place, then remove
the temporary copy (`rm -rf matrix/secrets`) — leave the real copy only at
`secrets.<env>`.

Every file this generates must be owned by UID:GID `991:991` before
Synapse starts (or after any of the above re-render steps) — see
"Required file/volume permissions" below.

### Required file/volume permissions (UID 991)

The `matrixdotorg/synapse` image's `/start.py` entrypoint drops root
privileges to UID:GID `991:991` via `gosu` before actually running Synapse
(confirmed by reading `/start.py` inside the built image; not documented
anywhere obvious). That applies to **everything** Synapse reads or writes,
not just the bind-mounted config:

- The bind-mounted files generated above: `matrix/secrets.<env>/`,
  `matrix/homeserver.<env>.yaml`, `matrix/appservice-registration.<env>.yaml`.
- The **named volumes** `docker-compose.droplet.yml` mounts at
  `/data/media` and `/data/membership_registry` for each Synapse service.
  These are easy to miss: Docker creates a fresh named volume owned by
  `root`, and unlike the bind-mounted files above (chowned once, up front,
  as part of the generation steps), nothing chowns these until Synapse
  actually tries to write to them for the first time — which, for
  `membership_registry`, may not happen until well after the container
  looks healthy (its first write is the room-creator-attestation flow, not
  startup). A `PermissionError` here shows up as a 500 from Synapse on an
  otherwise-working-looking deployment, not a startup crash.

Fix, for the bind-mounted files (from the host, after generation):
```bash
chown 991:991 matrix/secrets.<env>/* matrix/homeserver.<env>.yaml matrix/appservice-registration.<env>.yaml
```

Fix, for the named volumes (from inside the container, as root -- there is
no host-side path to chown for a named volume):
```bash
docker exec -u root relay-synapse-<env>-1 chown -R 991:991 /data/media /data/membership_registry
```

Do the volume fix once, right after first bringing that environment's
Synapse up (or immediately if you ever see a 500 on a Matrix
state-event/message call whose logs show `PermissionError` under
`/data/...`) — it doesn't need repeating on ordinary restarts since the
volume's ownership persists.

### Running it

`redis-prod`, `relay-prod`, and `synapse-prod` are tagged with
`profiles: ["prod"]` — a plain `docker compose up` only brings up the dev
tier (`caddy`, `redis-dev`, `relay-dev`, `synapse-dev`). This is
deliberate, not an oversight: bringing up the whole file at once before
the prod tier's config actually exists (Matrix config generation done for
prod, `.env.prod.droplet` populated) starts `synapse-prod` against
bind-mounts that don't exist yet. `.env.prod.droplet` still needs to
exist as an empty file even when you're not using the prod tier yet —
Compose validates every service's `env_file:` reference before deciding
which ones to actually start, regardless of `--profile`.

```bash
# On the Droplet, after cloning this repo and completing the Matrix
# config generation above:
cd relay
touch .env.prod.droplet  # even if empty -- see note above
# Create .env.dev.droplet with real values first (see below).
docker compose -f docker-compose.droplet.yml up -d --build
```

Bring up the prod tier once it's actually ready (Matrix config generated
for prod, `.env.prod.droplet` populated for real):
```bash
docker compose -f docker-compose.droplet.yml --profile prod up -d --build
```

Redeploying after a code change:
```bash
git pull
docker compose -f docker-compose.droplet.yml up -d --build
# add --profile prod once that tier is in use, so it gets redeployed too
```

**Or, scripted (this is what CI runs — see "Phase 4: CI/CD pipeline"
below)**: `scripts/deploy.sh <dev|prod>` does the same `git pull` +
`docker compose up -d --build <service>` sequence over SSH, scoped to just
that environment's `relay-<env>` service (not the whole compose file).
Requires `DROPLET_SSH_HOST`, `DROPLET_SSH_USER`, `DROPLET_SSH_PRIVATE_KEY`
(the key's contents, not a path) as env vars — in CI these come from the
`dev`/`prod` GitHub Environment's secrets; running it yourself, export
them in your own shell first (never paste the private key into an agent
session). This is now `scripts/deploy.sh`'s default behavior
(`RELAY_DEPLOY_TARGET=droplet`); the original App Platform path from Phase
1 is still there, reachable with `RELAY_DEPLOY_TARGET=app_platform`, for
if usage ever grows enough to switch back (see "Why App Platform, not a
Droplet" below).

**`docker compose restart <service>` does not reload `env_file:` contents
or `environment:` values** — it restarts the existing container process
with whatever environment it already has. Editing `.env.dev.droplet` /
`.env.prod.droplet` (or `docker-compose.droplet.yml`'s `environment:`
block) and then running `restart` silently keeps the old values; the
service will keep failing (or keep using stale config) with no indication
why. Any env var change needs `docker compose -f docker-compose.droplet.yml
up -d <service>` instead, which recreates the container against the
current config. `restart` is only correct for picking up a change to a
**bind-mounted file's contents** (e.g. a freshly re-rendered
`homeserver.<env>.yaml` — Synapse just re-reads the file from disk) or for
recovering a crashed/stuck process with unchanged config.

Verify:
```bash
curl https://relay.membershipcard.io/health
curl https://dev.relay.membershipcard.io/health
# expect {"status":"ok","redis":"ok","sqlite":"ok"} from both

curl https://matrix.membershipcard.io/health
curl https://dev.matrix.membershipcard.io/health
# expect Synapse's own health response from both
```

### Troubleshooting — quick reference

Everything below was hit for real getting `synapse-dev` up on this
deployment; each was confusing enough in isolation (several look like a
different problem than they are) that this table exists so the prod pass
doesn't rediscover them one at a time. Check this before deep-diving a new
Synapse failure — full detail is linked inline.

| Symptom | Real cause | Fix |
|---|---|---|
| `psycopg2.ProgrammingError: invalid dsn: invalid connection option "allow_unsafe_locale"` | `allow_unsafe_locale` nested inside `database.args` in the rendered `homeserver.yaml` instead of being a sibling of `args:` | Already fixed in `homeserver.yaml.template` — if you see this, the template got edited wrong or an old render is in place; re-render. |
| `psycopg2.OperationalError: ... password authentication failed` right after fixing the DB host | Stale/wrong `MATRIX_DB_USER`/`MATRIX_DB_PASSWORD` in the shell, or copy-pasted pooled-endpoint credentials against the direct endpoint | Pull the real direct-endpoint credentials from Neon's dashboard (toggle "Pooled connection" off) and re-export all `MATRIX_DB_*` vars fresh in the same shell you render in — `echo` them right before rendering to confirm, don't assume an earlier export in a long-lived shell is still what you think it is. |
| `psycopg2.errors.DuplicateTable: relation "..." already exists`, different table each retry | See "MATRIX_DB_HOST must be Neon's DIRECT endpoint" in `wallet-service/.env.example` — the pooled endpoint broke schema install partway through on an earlier attempt, and each retry restarts `_setup_new_database` against the now-partially-populated database, getting a little further before colliding on the next already-created table | Connect to the **direct** endpoint and run `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`, then retry with `MATRIX_DB_HOST` pointed at the direct endpoint. |
| `PermissionError: [Errno 13] Permission denied` on a path under `/data/...` | UID 991 privilege drop — see "Required file/volume permissions (UID 991)" above | `chown 991:991` the specific bind-mounted file, or `docker exec -u root <container> chown -R 991:991 <path>` for a named volume. |
| `web3.exceptions.InvalidAddress: ... only accepts checksum addresses` | `REGISTRY_CONTRACT_ADDRESS` is all-lowercase | Compute the checksummed form — see `homeserver.yaml.template`'s comment. |
| `web3.exceptions.InvalidAddress: ... invalid EIP-55 checksum` | A *hand-typed* checksummed address with a wrong-cased character (different bug from the one above — this one already looks checksummed) | Recompute it with `Web3.to_checksum_address(...)`, copy-paste the output, never retype it. |
| Config change (env var or rendered file) doesn't seem to take effect after `docker compose restart` | `restart` doesn't reload `env_file:`/`environment:` values | Use `docker compose -f docker-compose.droplet.yml up -d <service>` instead — see "Redeploying after a code change" above. |
| Asked for only dev services but prod containers start anyway | A profile-less service's `depends_on` listed a `profiles: ["prod"]` service, which implicitly activates that profile | Already fixed (`caddy`'s `depends_on` only lists the dev services) — if this recurs after editing `docker-compose.droplet.yml`, check `depends_on` lists don't reference prod-tagged services from profile-less ones. |
| `env file .env.prod.droplet not found` when only asking for dev services | Compose validates every service's `env_file:` reference regardless of `--profile`/explicit service list | `touch .env.prod.droplet` even if you're not using the prod tier yet. |
| Registering a `card_*`-localpart test user returns `M_EXCLUSIVE` | This homeserver has wallet-service's real Application Service registered with an exclusive `card_*` namespace — only the AS's own `as_token` can register into it, not Synapse's shared-secret admin API | See `wallet-service/matrix/appservice-registration.yaml.template`'s comment on `exclusive: true`; use AS-token registration (`dev-tests/support/matrixAdmin.ts` is a working example). |
| `target_id is required and must be a string` / registry rejects a target at container start | `OBLIVIOUS_TARGETS_JSON`'s shape is wrong — must be `{"targets":[{"target_id","ohttp_gateway_url"}]}`, `ohttp_gateway_url` must start with `https://`, `target_id`s must be unique | Fix the JSON; `materialize-secrets.mjs` fails the container's startup loudly (`process.exit(1)` via `oblivious_targets.ts`'s own validation) rather than silently loading a broken registry, so this shows up immediately in `docker logs`, not as a mysterious later 404. |
| A registered `target_id` still 404s from `/ohttp/<target_id>` | It doesn't exactly match what that target's own `/ohttp/key-config` reports as `targetId` right now (press's is its on-chain card address; wallet-service's is its `WALLET_SERVICE_ID` — neither is something you invent) | `curl <press-or-wallet-service-url>/ohttp/key-config` and use its `targetId` verbatim in `OBLIVIOUS_TARGETS_JSON`. |

### Required environment variables (`.env.dev.droplet` / `.env.prod.droplet`)

Each environment's file is now shared between that environment's relay
and synapse services:

- **Relay**: same as App Platform's secret set below (`APP_REGISTRY_JSON`,
  `APNS_KEY_<APP_ID>_B64`/`FCM_SERVICE_ACCOUNT_<APP_ID>_B64`) —
  `REDIS_URL`, `RELAY_ID`, and the rest of relay's non-secret config are
  already set directly in `docker-compose.droplet.yml`, not read from
  these files. Also **`OBLIVIOUS_TARGETS_JSON`** (see "Oblivious-forwarding
  targets" below) — same materialize-at-startup mechanism as
  `APP_REGISTRY_JSON`, added alongside it in `scripts/materialize-secrets.mjs`.
- **Synapse**: `ARBITRUM_RPC_URL`, `ARBITRUM_RPC_WS_URL`,
  `REGISTRY_CONTRACT_ADDRESS`, `IPFS_GATEWAY_URL` — `MATRIX_SERVER_NAME`,
  `MATRIX_ENFORCEMENT_USER_ID`, and the membership-registry paths are
  already set directly in `docker-compose.droplet.yml` per environment.
  Synapse's Postgres connection and `allow_unsafe_locale` live inside the
  pre-rendered `homeserver.dev.yaml`/`homeserver.prod.yaml` from the
  one-time generation step above, not in these files.

### Oblivious-forwarding targets (`OBLIVIOUS_TARGETS_JSON`)

Wired the same way as the app registry: `docker-compose.droplet.yml` sets
`OBLIVIOUS_TARGETS_PATH: /app/config/oblivious_targets.json` for
`relay-dev`/`relay-prod`, and `scripts/materialize-secrets.mjs` writes
`OBLIVIOUS_TARGETS_JSON`'s contents there at container start if that env
var is set (no-op, feature stays off, if it isn't — see
`src/utils/oblivious_targets.ts`'s own comment).

`OBLIVIOUS_TARGETS_JSON`'s value is `{"targets":[{"target_id":"...","ohttp_gateway_url":"..."}]}`,
one entry per destination relay should forward `/ohttp/<target_id>`
requests to. Press and wallet-service each already implement their own
gateway endpoint (`POST /ohttp/gateway` — `press/server/routes/ohttp/gateway.post.ts`,
`wallet-service/server/routes/ohttp/gateway.post.ts`), so `ohttp_gateway_url`
is just `<that service's base URL>/ohttp/gateway` — no separate gateway
component to stand up. `target_id` is **not** something you pick: it must
exactly match what that service's own `GET /ohttp/key-config` currently
reports as `targetId` (press's is its on-chain card address; wallet-service's
is its `WALLET_SERVICE_ID`) — confirm live rather than assuming, since a
mismatch fails as a silent-looking 404 from relay, not a validation error:

```bash
curl https://<press-host>/ohttp/key-config
curl https://<wallet-service-host>/ohttp/key-config
# each response's "targetId" field is the value to use
```

Example dev value (real press/wallet-service dev URLs, fetched live):
```json
{"targets":[{"target_id":"<press's live targetId>","ohttp_gateway_url":"https://<press-dev-host>/ohttp/gateway"},{"target_id":"<wallet-service's live targetId>","ohttp_gateway_url":"https://<wallet-service-dev-host>/ohttp/gateway"}]}
```

Set `OBLIVIOUS_TARGETS_JSON` to this in `.env.dev.droplet` (real values —
same secret-handling principle as everything else in that file), then
recreate the container (env var change — `restart` won't pick it up, see
above):
```bash
docker compose -f docker-compose.droplet.yml up -d relay-dev
```

### Browser wallets on `/ohttp` (`OHTTP_CORS_ORIGINS`)

A web wallet calls `POST /ohttp/<target_id>` straight from the page, so the
relay must answer its CORS preflight. Put the wallet's exact origin in the
env file, e.g. `OHTTP_CORS_ORIGINS=https://my-dev.membershipcard.io` in
`.env.dev.droplet` and `OHTTP_CORS_ORIGINS=https://my.membershipcard.io` in
`.env.prod.droplet`. Only that route gets CORS. The route also has a body
cap (`OHTTP_MAX_BODY_BYTES`, default 2.5 MiB) and a per-client rate limit
(`OHTTP_RATE_LIMIT_PER_MINUTE`, default 120). The compose file already sets
`TRUSTED_PROXY_IPS` to the Docker private ranges so the limit keys on the
client address Caddy appends, not on Caddy itself. See README.md's
environment table.

## Why App Platform, not a Droplet

See `plans/deployment/strategic-plan.md` Open Question 2 for the full
rationale (cost parity with the smallest usable Droplet, zero host/OS
management). The actual platform call lives in one isolated function,
`deploy_to_app_platform()` in `scripts/deploy.sh`, so a future service that's
a worse App Platform fit can be pointed at a Droplet instead by swapping
that one function. (Superseded for now by the Droplet path above, kept
here as the rationale for switching back if usage grows.)

## Known limitations — read before relying on this for real traffic

**SQLite device registry does not persist across redeploys.** App Platform
does not support mounting a persistent volume into an app component (unlike
`docker-compose.yml`'s `db_data` volume). `.do/app.*.yaml` sets `DB_PATH` to
local ephemeral disk (`/tmp/registry.db`); every redeploy or platform-managed
restart starts from an empty device registry. Per `README.md`'s "Device
registry" section, this table only supports analytics/diagnostics (active
device counts, retention cleanup) — no message delivery or device state
depends on it — so this is a real but bounded gap. **This must be resolved
before a production cutover** (options: move the device registry to the
already-provisioned Managed Redis instead of SQLite, or fall back to the
Droplet + persistent-volume path this deploy script's isolated function was
designed to allow). Flagged for correction in `strategic-plan.md` before
Phase 2 begins, per the Phase 1 Milestone Review criteria.

**Config files and push credentials are materialized from env vars, not
mounted.** `docker-compose.yml` bind-mounts `./config` (containing
`apps.json` and per-app APNS/FCM key files) directly into the container. App
Platform has no equivalent bind-mount mechanism, so `Dockerfile`'s
`ENTRYPOINT` now runs `scripts/materialize-secrets.mjs` before starting the
server: if `APP_REGISTRY_JSON` is set, it writes that JSON to
`APP_REGISTRY_PATH` and decodes one `<PLATFORM>_<APP_ID>_B64` env var per app
into the `key_file`/`service_account_file` path that app's registry entry
declares. This is a no-op under docker-compose (`APP_REGISTRY_JSON` is unset
there), so local dev is unaffected.

## Prerequisites

- A DigitalOcean account with billing configured (Claude cannot provision
  billed infrastructure — see the Phase 1 clarification checkpoint in
  `plans/deployment/implementation-plan.md`: confirm with David before the
  first real `doctl apps create` runs).
- `doctl` installed and authenticated (`doctl auth init`), or a
  `DIGITALOCEAN_ACCESS_TOKEN` for non-interactive use (what
  `scripts/deploy.sh` uses).
- **Prod**: a DigitalOcean Managed Redis database provisioned per
  environment (replaces the self-hosted `redis` container from
  `docker-compose.yml` — see Open Question 2's note on avoiding host
  management through the back door). Note its connection string for
  `REDIS_URL`.
- **Dev**: `app.dev.yaml` instead runs Redis as a self-hosted worker
  component in the same app (cheaper for a throwaway deployment) — see
  the file's own doc comment for the tradeoff (no persistent volume, data
  wiped on every redeploy/restart, same class of gap as the SQLite device
  registry below). Set `REDIS_URL=redis://redis:6379` (the worker
  component's name as hostname, via App Platform's internal
  component-to-component networking) rather than a Managed Redis
  connection string. If that hostname doesn't resolve on first deploy,
  fall back to provisioning Managed Redis the same way prod does.
- `.do/app.dev.yaml` / `.do/app.prod.yaml` updated with your real GitHub
  `repo`/`branch` (App Platform builds from a GitHub source, not a local
  Dockerfile push — replace the `<your-github-org>/<your-repo>` placeholder
  first).

## Running the deploy script

```bash
cd relay
./scripts/deploy.sh dev    # or: ./scripts/deploy.sh prod
```

The script:
1. Validates `DIGITALOCEAN_ACCESS_TOKEN` is set.
2. Looks up whether an App Platform app named `relay-<environment>` already
   exists (`doctl apps list`). If not, creates it from
   `.do/app.<environment>.yaml`; if it does, updates it with the current
   spec.
3. Triggers a deployment and waits for it to finish (`doctl apps
   create-deployment --wait`).

Environment is always an explicit argument — the script never infers it from
branch name or hostname.

**This script does not set secret values.** Per
`strategic-plan.md` Open Question 5, secrets (`REDIS_URL`,
`APP_REGISTRY_JSON`, per-app push credential vars) are configured once,
out-of-band, directly on the DO app (dashboard, or a manual
`doctl apps update` you run yourself) — never pushed through CI or this
script, so they never transit a spec file or CI logs. The checked-in
`.do/app.*.yaml` declares these as `type: SECRET` with no value; `doctl apps
update` leaves an existing secret's value untouched when the spec omits it.

## Required environment variables

### For `scripts/deploy.sh` itself

Default target (`RELAY_DEPLOY_TARGET=droplet`, or unset):

| Variable | Description |
|---|---|
| `DROPLET_SSH_HOST` | The Droplet's hostname or IP. |
| `DROPLET_SSH_USER` | SSH user to connect as (whatever user owns `~/membership_card_protocol` on the Droplet). |
| `DROPLET_SSH_PRIVATE_KEY` | The private key's contents (not a path) — an SSH keypair authorized on the Droplet, dedicated to CI use rather than a personal key. |

`RELAY_DEPLOY_TARGET=app_platform` (fallback, not the live path — see "Why
App Platform, not a Droplet" above):

| Variable | Description |
|---|---|
| `DIGITALOCEAN_ACCESS_TOKEN` | DO API token with App Platform write access. |

### Set once, out-of-band, directly on the DO app (never via this script)

| Variable | Description |
|---|---|
| `REDIS_URL` | Connection string for the environment's Managed Redis instance. |
| `APP_REGISTRY_JSON` | Full contents of `config/apps.json` — see `README.md`'s "App registry config" section for the schema. |
| `APNS_KEY_<APP_ID>_B64` | Base64-encoded `.p8` file content, one per app with `platform: "apns"` in the registry. `<APP_ID>` is that app's `app_id`, uppercased with non-alphanumerics replaced by `_` (e.g. `example-wallet` → `EXAMPLE_WALLET`). |
| `FCM_SERVICE_ACCOUNT_<APP_ID>_B64` | Base64-encoded service account JSON, one per app with `platform: "fcm"`. Same `<APP_ID>` naming rule. |
| `OBLIVIOUS_TARGETS_JSON` | Full contents of the oblivious-forwarding targets registry — see the Droplet section's "Oblivious-forwarding targets" above for the schema and how to get real `target_id` values (same mechanism, `scripts/materialize-secrets.mjs`, works on both paths). Optional — omit to leave OHTTP forwarding disabled. |

Non-secret config (`RELAY_ID`, `PORT`, `UUID_TTL_SECONDS`,
`DEVICE_REGISTRY_RETENTION_DAYS`, `DELETE_JOB_POLL_INTERVAL_MS`,
`MAX_DELETE_DELAY_SECONDS`, `NODE_ENV`, `DB_PATH`, `APP_REGISTRY_PATH`) is
already set in `.do/app.dev.yaml` / `.do/app.prod.yaml` and pushed by
`scripts/deploy.sh` on every run — no manual step needed for these.

## First-time setup

1. Confirm DO account/billing with David (Claude cannot provision billed
   infrastructure).
2. **Prod only**: provision a Managed Redis database for the environment;
   note its connection string. **Dev**: no provisioning needed —
   `app.dev.yaml` already declares a self-hosted `redis` worker component.
3. Replace the GitHub `repo`/`branch` placeholder in
   `.do/app.<environment>.yaml`.
4. Run `./scripts/deploy.sh <environment>` once to create the app.
5. In the DO dashboard, set `REDIS_URL` (dev: `redis://redis:6379`; prod:
   the Managed Redis connection string from step 2), `APP_REGISTRY_JSON`,
   and each app's
   `APNS_KEY_*_B64`/`FCM_SERVICE_ACCOUNT_*_B64` secret, then trigger a
   redeploy from the dashboard (or re-run `scripts/deploy.sh` — it will
   update the app and trigger a new deployment; secret values you already
   set are preserved since the spec doesn't include them).
6. Verify: `curl https://<your-app>.ondigitalocean.app/health` — expect
   `{"status":"ok","redis":"ok","sqlite":"ok"}`.
