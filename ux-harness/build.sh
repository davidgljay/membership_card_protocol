#!/usr/bin/env bash
# Builds everything the Pages project serves into public/:
#   - the wallet prototype, exported for the web under /prototype (opened with ?test=1 by the harness)
#   - rrweb (recorder) and rrweb-player (admin replay) copied into public/vendor
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
proto="$here/../wallet-prototype"

(cd "$proto" && [ -d node_modules ] || npm ci)
(cd "$proto" && EXPO_BASE_URL=/prototype EXPO_OFFLINE=1 npx expo export --platform web --output-dir "$here/.proto-dist")
rm -rf "$here/public/prototype" && mv "$here/.proto-dist" "$here/public/prototype"

mkdir -p "$here/public/vendor"
cp "$here/node_modules/rrweb/dist/rrweb.umd.min.cjs" "$here/public/vendor/rrweb.min.js"
cp "$here/node_modules/rrweb-player/dist/rrweb-player.umd.min.cjs" "$here/public/vendor/rrweb-player.min.js"
cp "$here/node_modules/rrweb-player/dist/style.css" "$here/public/vendor/rrweb-player.css"
node "$here/scripts/copy.mjs"
echo "Built public/"
