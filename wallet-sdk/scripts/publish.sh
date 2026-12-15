#!/usr/bin/env bash
# Publishes @membership-card-protocol/wallet-sdk.
#
# Usage: scripts/publish.sh <dev|prod> [--dry-run]
#
# Depends on @membership-card-protocol/app-sdk being published to the target
# dist-tag first -- see wallet-sdk/DEPLOYMENT.md for the full publish order
# across all six packages.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
REPO_ROOT="$(git rev-parse --show-toplevel)"
# wallet-sdk's notary tests import @membership-card-protocol/notary-attestation,
# a `file:` devDependency that is copied at install time and has no dist/ until
# it is built -- so it has to be built BEFORE wallet-sdk's own `pnpm install`
# (done inside publish-npm-package.sh). Same order as integration_tests/run.sh's
# "wallet-sdk: pnpm -r test" step. It in turn needs the verifier built first,
# which deploy-all.sh does earlier (verifier is published/built before this).
(cd "$REPO_ROOT/notary" \
  && pnpm install --frozen-lockfile --filter '@membership-card-protocol/notary-attestation...' \
  && pnpm --filter @membership-card-protocol/notary-attestation run build)

# deploy-all.sh exports the environment's real wallet-service DATABASE_URL
# for its later "deploy wallet-service" step. wallet-sdk's in-process
# multi-device tests are gated on DATABASE_URL (describe.skipIf) and run
# wallet-service's real handlers against whatever database it names -- they
# need wallet-service's own installed dependencies (`pg`) and must never be
# pointed at the deployed dev/prod database. Unset it so they skip here. (They
# are opt-in: run them locally with DATABASE_URL set to a throwaway Postgres
# that has wallet-service's migrations applied and its dependencies installed.)
exec env -u DATABASE_URL "$REPO_ROOT/scripts/publish-npm-package.sh" "$(pwd)/packages/wallet-sdk" "$@"
