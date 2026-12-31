#!/bin/sh
# See env/press/entrypoint.sh's doc comment — same rationale, wallet-service
# just needs the logic contract address (REGISTRY_CONTRACT_ADDRESS), not
# storage.
set -eu

DEPLOYMENT_FILE=/repo/contracts/deployments/local.json

echo "Waiting for $DEPLOYMENT_FILE..."
until [ -f "$DEPLOYMENT_FILE" ]; do
  sleep 1
done

LOGIC_ADDRESS=$(node -e "console.log(require('$DEPLOYMENT_FILE').contracts.logic_contract)")

echo "Using local devnode contract: logic=$LOGIC_ADDRESS"

# The press (env/press-service): where a card_migration's cardholder key is read from, and the press keys that read is checked against. In
# production governance pins these keys; the stack has no governance record, so the entrypoint reads them from the stack's own press once,
# before wrangler starts. The wallet service only ever sees them as settings (PRESS_NET, PRESS_ID, PRESS_CERT_KEY, PRESS_ATTEST_KEY).
PRESS_SERVICE_URL="${PRESS_SERVICE_URL:-http://press-service:3000}"
echo "Waiting for press trust at $PRESS_SERVICE_URL/test/trust..."
until node -e "fetch(process.argv[1] + '/test/trust').then((r) => r.ok ? r.json() : Promise.reject(r.status)).then((t) => require('fs').writeFileSync('/tmp/press-trust.json', JSON.stringify(t)))" "$PRESS_SERVICE_URL" 2>/dev/null; do
  sleep 1
done
trust() { node -e "console.log(require('/tmp/press-trust.json')[process.argv[1]])" "$1"; }

exec npx wrangler dev .output-cloudflare-module/server/index.mjs --assets .output-cloudflare-module/public --ip 0.0.0.0 --port 3000 \
  --var ARBITRUM_RPC_URL:http://nitro-devnode:8547 \
  --var REGISTRY_CONTRACT_ADDRESS:"$LOGIC_ADDRESS" \
  --var ACCOUNT_CREATION_RATE_LIMIT:"${ACCOUNT_CREATION_RATE_LIMIT:-1000}" \
  --var PRESS_URL:"$PRESS_SERVICE_URL" \
  --var PRESS_GATEWAY_HOSTS:press-service \
  --var PRESS_NET:"$(trust net)" \
  --var PRESS_ID:"$(trust id)" \
  --var PRESS_CERT_KEY:"$(trust cert)" \
  --var PRESS_ATTEST_KEY:"$(trust attest)"
