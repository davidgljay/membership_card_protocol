#!/usr/bin/env bash
# Single entry point for the integration-testing pyramid (Phase 6.1):
#   (a) every component's own unit tests
#   (b) bring the full stack up (docker compose --wait)
#   (c) every suite in suites/ + both harnesses (web/rn) smoke tests
#   (d) tear the stack down
# Exits non-zero if anything in (a) or (c) failed. Designed to run
# unattended from a clean checkout (CI) as well as interactively on a dev
# machine that already has node_modules/.venv/target present — every step
# installs its own dependencies first, so a clean checkout costs more wall
# time but not a different code path.
#
# Flags:
#   --unit-only         run (a) only, skip (b)-(d)
#   --integration-only   skip (a), run (b)-(d)
#   --with-notary        also run the Digital Notaries tests (notary-code-plan.md §7.1): fetches EAS (integrity-checked, devnode
#                         only) so suites/notary/eas_anchor runs, then the notary processes end to end (the simulated-chain
#                         scenarios and the three-host Docker scenario) and the AWS-isolation tests-ran check. Slow (about
#                         15 minutes: cargo builds and the three-host run) and needs cargo, node >= 22, pnpm and Docker.
#                         Without this flag suites/notary/ still runs in `npm test`; its EAS suite skips.
#   --suite <name>       run only one suite file within (c), e.g.
#                         `core/card_signing` or `extended/oblivious_transport`
#                         (path relative to suites/, .spec.ts optional).
#                         Implies --integration-only unless combined with
#                         no other flag alongside a full run.
#
# Known, currently-red steps NOT caused by this script: wallet-service's
# own unit-test suite has pre-existing gaps unrelated to run.sh's own
# orchestration (see reports/2026-07-24-unit-test-gaps.md) -- expect that
# step to fail until that's separately fixed.
#
# client-sdk is deprecated (renamed to client-sdk-old/) and no longer
# tested here or in CI -- see plans/deployment/client-sdk-deprecation-plan.md.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INTEGRATION_DIR="$ROOT/integration_tests"

RUN_UNIT=1
RUN_INTEGRATION=1
SUITE_FILTER=""
WITH_NOTARY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --unit-only)
      RUN_INTEGRATION=0
      shift
      ;;
    --integration-only)
      RUN_UNIT=0
      shift
      ;;
    --with-notary)
      WITH_NOTARY=1
      shift
      ;;
    --suite)
      SUITE_FILTER="${2:?--suite requires a suite name}"
      RUN_UNIT=0
      shift 2
      ;;
    *)
      echo "run.sh: unknown argument '$1'" >&2
      echo "usage: run.sh [--unit-only] [--integration-only] [--with-notary] [--suite <name>]" >&2
      exit 2
      ;;
  esac
done

FAILURES=()

# Runs one unit-test step; records the label in FAILURES on non-zero exit
# instead of aborting immediately, so a single component's failure doesn't
# hide failures in every component after it in the same run.
step() {
  local label="$1"
  shift
  echo ""
  echo "=== $label ==="
  if ! ( "$@" ); then
    echo "!!! FAILED: $label" >&2
    FAILURES+=("$label")
  fi
}

run_unit_tests() {
  echo ""
  echo "########## Unit tests ##########"

  # Scoped to protocol-types only, not `cargo test --workspace`: the other
  # three crates (verifier-module, storage-contract, logic-contract) depend
  # on stylus-sdk, whose host functions (account_balance, storage_load_bytes32,
  # etc.) are provided by the Stylus/WASM VM at runtime and have no native
  # implementation -- linking a native test binary for them fails with
  # "undefined symbols for architecture arm64" (confirmed live). protocol-types
  # is the only crate with no Stylus dependency and can compile+link natively
  # (0 tests exist today, but this is the correct scope for any that get
  # added). The Stylus crates are verified via the deployed-contract
  # integration suites instead, not native cargo test -- see
  # reports/phase-1-environment-notes.md.
  step "contracts: cargo test -p protocol-types" \
    bash -c "cd '$ROOT/contracts' && cargo test -p protocol-types"

  # The governance payload builder and signer the shell scripts and fixtures
  # use (their own workspace). Its tests check that every payload carries a
  # signed `valid_until` the contract's own parser reads (audit D2).
  step "contracts/scripts: cargo test" \
    bash -c "cd '$ROOT/contracts/scripts' && cargo test"

  # Built here, before press/wallet-service's own steps below, not down with
  # the rest of the SDK chain (line ~160) -- press and wallet-service both
  # depend on membership_card_verifier's *built* dist/ (a `file:` dependency
  # resolving real types, not just a symlink), same reason the SDK chain
  # comment below explains. Confirmed live: running press's step before this
  # one built for real (a genuinely clean checkout, not this dev machine's
  # already-built local dist/) fails with "Cannot find module
  # '@membership-card-protocol/verifier'".
  step "membership_card_verifier: pnpm -r test" \
    bash -c "cd '$ROOT/membership_card_verifier' && pnpm install --frozen-lockfile && pnpm run build && pnpm run typecheck && pnpm run test"

  # The private card format (plans/private-card-format): the new press (press-service, Node adapter and the Durable Object
  # adapter in workerd), the card verifier, and the end-to-end suite over HTTP (integration_tests/private-card, which reads
  # press-service's node_modules through a committed symlink, so press-service installs first). None of these ran in CI before.
  # The legacy suites in suites/ still run against the old press (docker stack) until each is replaced; see
  # plans/private-card-format/legacy-integration-migration.md.
  # press-core is its own package (package-lock.json): press-service, card-verifier and private-card typecheck and run
  # press-core's *source* (../press-core/src), and node resolves its imports (@noble/*, @scure/base) from
  # press-core/node_modules, so it must be installed first (confirmed live in CI: TS2307 on @noble/ciphers/chacha.js).
  # card-verifier has no lockfile of its own and reuses press-service/node_modules (same toolchain and test deps) through a
  # symlink that is gitignored there (integration_tests/private-card/node_modules is a committed one), so it is created
  # after press-service installs; do not run npm in either.
  # workerd (the Durable Object project) runs on the ubuntu-24.04 runner as installed by npm ci (workerd ships a linux-64
  # binary), so `npm test` runs both the node and the do projects.
  step "press-core: npm test" \
    bash -c "cd '$ROOT/press-core' && npm ci --no-audit --no-fund && npm run typecheck && npm test"
  step "press-service: npm test (node + workerd)" \
    bash -c "cd '$ROOT/press-service' && npm ci --no-audit --no-fund && npm run typecheck && npm test"
  step "card-verifier: npm test" \
    bash -c "cd '$ROOT/card-verifier' && ln -sfn ../press-service/node_modules node_modules && npm run typecheck && npm test"

  # Notary (code-plan §3.5, §7.4, §7.5): the Rust workspace, the AWS-format isolation check (G5), and the card
  # conformance vectors (regenerated from the TypeScript verifier; notary-cards must agree with every case).
  step "notary: cargo test --workspace" \
    bash -c "cd '$ROOT/notary' && cargo test --workspace"
  step "notary: AWS-format isolation (G5)" \
    bash -c "'$ROOT/notary/scripts/check-aws-isolation.sh'"
  step "notary: card vectors in step with the verifier" \
    bash -c "'$ROOT/notary/scripts/check-card-vectors.sh'"
  step "notary: committed template modules are what their source builds (code-plan §7.4)" \
    bash -c "for t in aggregate vote vote-yna; do '$ROOT/notary/templates/build.sh' \$t --check || exit 1; done"

  # press/wallet-service use pnpm (pnpm-lock.yaml only, no package-lock.json)
  # -- `npm ci` here would fail with EUSAGE (confirmed live).
  #
  # `npx nitro prepare` generates .nitro/types/ (nitro.d.ts, the generated
  # tsconfig.json press's own tsconfig.json extends) -- press's tsconfig
  # extends that generated config for its real target/lib settings and
  # Nitro's auto-imported globals (defineEventHandler, readBody, etc.).
  # Never run before `pnpm run typecheck` here, previously masked on dev
  # machines by an already-generated local .nitro/types/ left over from a
  # manual `nitro dev`/`build` run, but missing on a genuinely clean
  # checkout (confirmed live in CI: dozens of "Cannot find name
  # 'defineEventHandler'" / "BigInt literals are not available when
  # targeting lower than ES2020" errors, both symptoms of the same missing
  # directory, not two separate bugs).
  step "press: pnpm test" \
    bash -c "cd '$ROOT/press' && pnpm install --frozen-lockfile && npx nitro prepare && pnpm run typecheck && pnpm test"

  # wallet-service's own test suite needs a real Postgres, migrations run
  # first, and a batch of env vars (webcrypto secrets backend, WebAuthn
  # RP/origin, a dummy wallet-service signing identity, etc.) -- confirmed
  # empirically: 83 of 231 tests fail without them. Mirrors
  # .github/workflows/wallet-service-ci.yml's own job env/steps exactly
  # (values there are already committed, non-secret CI fixtures, not real
  # credentials) rather than inventing a second copy of this setup. Values
  # live in env/wallet-service/unit-test.env, not inlined here, so this
  # script doesn't carry a long secret-shaped string directly in a shell
  # command.
  #
  # `npx nitro prepare`: same reason as press's step above -- wallet-service
  # is also a Nitro app with a tsconfig.json extending its own generated
  # .nitro/types/tsconfig.json, never run before typecheck here, previously
  # masked by an already-generated local .nitro/types/ on this dev machine.
  # As of this fix, wallet-service's actual test suite is fully green (219
  # passed, 13 intentionally skipped) -- the older, larger set of failures
  # documented in reports/2026-07-24-unit-test-gaps.md (ARBITRUM_RPC_URL,
  # a registerFirst fixture mismatch, an ESM/cloudflare: harness mismatch)
  # were already fixed or turned into deliberate .skip()s by an earlier,
  # separate session; this nitro-prepare gap was the only thing actually
  # still broken, and only in a genuinely clean checkout.
  step "wallet-service: pnpm test" \
    bash -c "cd '$ROOT/wallet-service' && \
      docker rm -f run-sh-wallet-service-pg >/dev/null 2>&1 || true; \
      docker run -d --rm -p 5433:5432 --name run-sh-wallet-service-pg \
        -e POSTGRES_USER=wallet_service -e POSTGRES_PASSWORD=wallet_service -e POSTGRES_DB=wallet_service \
        postgres:16 >/dev/null && \
      trap 'docker rm -f run-sh-wallet-service-pg >/dev/null 2>&1' EXIT && \
      until docker exec run-sh-wallet-service-pg pg_isready -U wallet_service >/dev/null 2>&1; do sleep 1; done && \
      set -a && source '$INTEGRATION_DIR/env/wallet-service/unit-test.env' && set +a && \
      export DATABASE_URL=postgres://wallet_service:wallet_service@localhost:5433/wallet_service && \
      pnpm install --frozen-lockfile && \
      npx nitro prepare && \
      pnpm run typecheck && \
      pnpm exec node-pg-migrate --migrations-dir server/db/migrations up --database-url-var DATABASE_URL && \
      pnpm test"

  # relay has no "typecheck" script of its own (unlike press/wallet-service)
  # -- npx tsc --noEmit here does the same check `build` (tsc) would as a
  # side effect, without writing dist/. Its own README documents that
  # `npm test` needs a real Redis reachable at REDIS_URL (default
  # localhost:6379) -- confirmed empirically (6 of 7 test files fail with
  # ECONNREFUSED/MaxRetriesPerRequestError without one) -- so a throwaway
  # container is started/stopped around just this step, independent of the
  # integration stack's own `redis` service.
  step "relay: npm test" \
    bash -c "cd '$ROOT/relay' && npm ci && npx tsc --noEmit && \
      docker rm -f run-sh-relay-redis >/dev/null 2>&1 || true; \
      docker run -d --rm -p 6379:6379 --name run-sh-relay-redis redis:7-alpine >/dev/null && \
      trap 'docker rm -f run-sh-relay-redis >/dev/null 2>&1' EXIT && \
      REDIS_URL=redis://localhost:6379 npm test"

  # --no-cache-dir on the -e install: pip's wheel cache keys on the file:
  # dependency's path, not its contents, so a stale cached wheel of
  # membership_card_verifier's `file:./../../membership_card_verifier/
  # packages/verifier-py` dependency silently shadows real local edits to
  # that package (confirmed empirically -- ImportError for a symbol added
  # after the first cached build, resolved only by --no-cache-dir).
  step "matrix-policy-module: pytest" \
    bash -c "cd '$ROOT/wallet-service/matrix-policy-module' && \
      python3 -m venv .venv >/dev/null 2>&1 || true; \
      source .venv/bin/activate && \
      pip install --quiet --upgrade pip && \
      pip install --quiet --no-cache-dir -e '.[dev]' && \
      pytest"

  # SDK workspaces share file: dependencies across separate top-level pnpm
  # workspaces (not a single pnpm-workspace), so each must be installed
  # *and built* before the next one's install can resolve real dist/
  # output. Chain: membership_card_verifier (built above, before press/
  # wallet-service's own steps -- see that step's comment) -> app-sdk ->
  # {sdk-providers-rn, sdk-providers-web} -> wallet-sdk. client-sdk
  # (renamed client-sdk-old/) is deprecated and no longer built/tested here.
  step "app-sdk: pnpm -r test" \
    bash -c "cd '$ROOT/app-sdk' && pnpm install --frozen-lockfile && pnpm run build && pnpm run typecheck && pnpm run test"

  step "sdk-providers-web: pnpm -r test" \
    bash -c "cd '$ROOT/sdk-providers-web' && pnpm install --frozen-lockfile && pnpm run build && pnpm run typecheck && pnpm run test"

  step "sdk-providers-rn: pnpm -r test" \
    bash -c "cd '$ROOT/sdk-providers-rn' && pnpm install --frozen-lockfile && pnpm run build && pnpm run typecheck && pnpm run test"

  # wallet-sdk's notary tests import @membership-card-protocol/notary-attestation, a `file:` devDependency whose
  # package.json points at a built dist/. pnpm copies a `file:` directory at install time, so it must be built
  # before wallet-sdk's own install, not after. Same order as wallet-sdk-ci.yml's "Build the file: dependencies"
  # step. Without it, a clean checkout fails test/notary/verifyJob.test.ts with "Failed to resolve entry for
  # package @membership-card-protocol/notary-attestation".
  step "wallet-sdk: pnpm -r test" \
    bash -c "cd '$ROOT/notary' && pnpm install --frozen-lockfile --filter '@membership-card-protocol/notary-attestation...' && \
      pnpm --filter @membership-card-protocol/notary-attestation run build && \
      cd '$ROOT/wallet-sdk' && pnpm install --frozen-lockfile && pnpm run build && pnpm run typecheck && pnpm run test"

  # private-card end-to-end: its tests also import wallet-service's press readers and wallet-sdk's readCard from source, so
  # it must run after the wallet-sdk step above (app-sdk built and installed under wallet-sdk) and needs wallet-service's own
  # pnpm install (its step above only installs inside a Docker-dependent chain). Install here is idempotent.
  step "private-card end-to-end: npm test (node + workerd)" \
    bash -c "cd '$ROOT/wallet-service' && pnpm install --frozen-lockfile && cd '$INTEGRATION_DIR/private-card' && npm run typecheck && npm test"

  step "login-router: npm test" \
    bash -c "cd '$ROOT/login-router' && npm ci && npm run typecheck && npm test"
  # login_router.md §10: the acceptance tests run in Chromium, Firefox and WebKit.
  step "login-router: browser tests (3 engines)" \
    bash -c "cd '$ROOT/login-router' && npx playwright install --with-deps chromium firefox webkit && CI=1 npm run test:e2e -- --trace off"
}

run_integration() {
  echo ""
  echo "########## Integration stack ##########"

  cd "$INTEGRATION_DIR"

  # fixtures/ has its own package.json ("@membership-card-protocol/
  # integration-fixtures") with a real `build` step (tsc -> dist/), consumed
  # by suites/ and both harnesses via a real dist/ import, not a source
  # reference -- never built anywhere before this, previously masked on dev
  # machines by an already-built local dist/ left over from manual runs, but
  # missing on a genuinely clean checkout (confirmed live in CI: "Cannot
  # find module '@membership-card-protocol/integration-fixtures'" from
  # suites' typecheck and the web harness alike). Built once here, before
  # anything in this stack needs it.
  step "fixtures: npm run build" \
    bash -c "cd '$INTEGRATION_DIR/fixtures' && npm ci && npm run build && npx vitest run test/mintPrivateCard.test.ts"

  # No --build: `up` already builds any image that doesn't exist yet (the
  # clean-checkout/CI case), and forcing a rebuild of every service on
  # every run reproduces a known Docker Desktop flake (deploy-contracts'
  # rust:1.96.0-bookworm base image intermittently hits `DeadlineExceeded`
  # under a full-stack `--build`, unrelated to this repo -- see
  # reports/phase-1-environment-notes.md). If a Dockerfile/context genuinely
  # changed, run `docker compose build <service>` yourself first.
  echo "--- docker compose up --wait ---"
  docker compose up -d --wait

  # Always torn down, even if a suite below fails or this script is
  # interrupted, so a failed CI run doesn't leave orphaned containers
  # occupying the runner's ports for the next job.
  trap 'echo "--- docker compose down ---"; docker compose down -v' EXIT

  step "stack-ready.sh" ./stack-ready.sh

  # suites/notary/rpc_chain.spec.ts and suites/notary/eas_anchor.spec.ts import TypeScript source straight from
  # notary/host/src and governance/scripts. tsc and vite resolve those files' own imports (viem, the verifier's and
  # wallet-sdk's notary subpaths) from next to the imported file, so both of those directories need their
  # node_modules installed, not just suites'. Without this, `suites: typecheck` fails on a clean checkout with
  # "Cannot find module 'viem'". Installed here, not only under --with-notary, because the suites always run.
  step "notary host + governance scripts: install (imported by suites/notary)" \
    bash -c "cd '$ROOT/notary' && pnpm install --frozen-lockfile --filter ./host... && cd '$ROOT/governance/scripts' && npm ci"

  cd "$INTEGRATION_DIR/suites"
  step "suites: npm ci" npm ci
  step "suites: typecheck" npm run typecheck

  # Digital Notaries (notary-code-plan.md §7.1). EAS is deployed on the stack's devnode by suites/notary/eas_anchor from EAS
  # 1.9.0's compiled contracts, fetched here with a pinned SHA-512 (env/notary/fetch-eas-contracts.sh).
  if [[ "$WITH_NOTARY" -eq 1 ]]; then
    local eas_dir
    if eas_dir="$("$INTEGRATION_DIR/env/notary/fetch-eas-contracts.sh" "${NOTARY_EAS_CACHE:-$INTEGRATION_DIR/.cache/eas-contracts}")"; then
      export EAS_CONTRACTS_DIR="$eas_dir"
    else
      echo "!!! FAILED: notary: fetch EAS contracts" >&2
      FAILURES+=("notary: fetch EAS contracts")
    fi
  fi

  if [[ -n "$SUITE_FILTER" ]]; then
    local suite_path="$SUITE_FILTER"
    [[ "$suite_path" == *.spec.ts ]] || suite_path="${suite_path}.spec.ts"
    step "suite: $SUITE_FILTER" npx vitest run "$suite_path"
  else
    step "suites: npm test (all)" npm test

    cd "$INTEGRATION_DIR/harnesses/web"
    # --with-deps also installs the OS-level libraries a fresh Ubuntu CI
    # runner doesn't have (fonts, codecs, etc.), not just the browser
    # binary -- previously masked on dev machines by an already-downloaded
    # local browser cache (~/.cache/ms-playwright), missing on a genuinely
    # clean checkout (confirmed live in CI: "Executable doesn't exist at
    # .../chromium_headless_shell...").
    # login.spec.ts builds login-router (esbuild) from source, so its
    # dependencies must be installed even under --integration-only.
    step "harness: web (playwright)" bash -c "(cd '$ROOT/login-router' && npm ci) && npm ci && npx playwright install --with-deps chromium firefox webkit && npm test"

    cd "$INTEGRATION_DIR/harnesses/rn"
    step "harness: rn (jest)" bash -c "npm ci && npm test"
  fi

  if [[ "$WITH_NOTARY" -eq 1 && -z "$SUITE_FILTER" ]]; then
    run_notary_processes
  fi
}

# The notary processes end to end (README: notary/e2e/README.md). Host ports are moved off the stack's relay (3000); the
# three-host scenario runs in its own Docker network and publishes no ports. Each is one step, so one failing scenario does
# not hide the next.
run_notary_processes() {
  echo ""
  echo "########## Notary end to end (--with-notary) ##########"
  step "notary: install and build (host, workspace)" \
    bash -c "cd '$ROOT/notary' && pnpm install --frozen-lockfile --filter ./host... --filter ./e2e... && pnpm --filter ./host run build"
  step "notary: cargo build (runtime, simulator)" \
    bash -c "cd '$ROOT/notary' && cargo build --locked -p notary-runtime -p notary-sim"
  step "notary: e2e vitest" \
    bash -c "cd '$ROOT/notary/e2e' && pnpm exec vitest run"
  step "notary: hostile-host harness (the host's real handlers with a hostile operator's services, against the real enclave)" \
    bash -c "cd '$ROOT/notary' && bash e2e/hostile/run-hostile.sh"
  step "notary: processes on the simulated chain (setup, job, vote, adversarial, derive, expiry)" \
    bash -c "cd '$ROOT/notary' && HOST_PORT=3100 SIM_PORT=8645 bash e2e/run-local.sh"
  step "notary: three hosts, a replica killed mid-vote (Docker)" \
    bash -c "bash '$ROOT/notary/e2e/run-three.sh'"
  # the isolation tests exist only on Linux (E27); elsewhere the script exits 1 by design, so say so and skip
  step "notary: isolation tests ran unskipped (E27, Linux only)" \
    bash -c "if [ \"\$(uname)\" = Linux ]; then '$ROOT/notary/scripts/check-isolation-tests-ran.sh'; else echo 'skipped: not Linux (\$(uname)); the AWS-isolation tests run in CI on Linux'; fi"
}

if [[ "$RUN_UNIT" -eq 1 ]]; then
  run_unit_tests
fi

if [[ "$RUN_INTEGRATION" -eq 1 ]]; then
  run_integration
fi

echo ""
if [[ ${#FAILURES[@]} -gt 0 ]]; then
  echo "########## FAILED (${#FAILURES[@]}) ##########"
  for f in "${FAILURES[@]}"; do
    echo "  - $f"
  done
  exit 1
fi

echo "########## All green ##########"
exit 0
