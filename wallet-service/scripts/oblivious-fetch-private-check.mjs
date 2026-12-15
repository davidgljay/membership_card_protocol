#!/usr/bin/env node
/**
 * Operator check for oblivious fetch on a deployed wallet service
 * (wallet.md §7.9 `GET /fetch`; 2026-12-15, approved by David: Workers
 * deployment). Runs the real path a wallet uses: app-sdk's `obliviousFetch`,
 * sealed to the wallet service's OHTTP gateway and sent through the relay.
 * There is no plaintext `/fetch` and no test-only unsealed route, so this is
 * the only way in. No secrets are needed or read.
 *
 * What it checks:
 *   1. Names whose public DNS points at private addresses are refused with
 *      FETCH_REFUSED_ADDRESS (on Workers by the DoH pre-check, on Node by the
 *      pinned resolver): 127.0.0.1.nip.io, 10.0.0.1.nip.io,
 *      169.254.169.254.nip.io, 192.168.0.1.nip.io, localtest.me.
 *   2. The deployment's own domain is refused with FETCH_REFUSED_HOST
 *      (Workers only; on Node it is fetched like any other host, so pass
 *      --node to expect anything but FETCH_UNAVAILABLE there).
 *   3. A public JSON URL is not FETCH_UNAVAILABLE (the route is live).
 *
 * What it does NOT prove: that Workers' own network can't route to a private
 * address if the pre-check were skipped. That needs a temporary debug build
 * with the pre-check removed, which must never be shipped; we don't keep one.
 *
 * Usage (from wallet-service/, after building app-sdk once:
 *   npm --prefix ../app-sdk/packages/app-sdk run build):
 *
 *   node scripts/oblivious-fetch-private-check.mjs \
 *     --relay https://<dev relay base URL> \
 *     --wallet-service https://<dev wallet service base URL> \
 *     [--blocked https://membershipcard.io/.well-known/membership-login] \
 *     [--ok-url https://api.github.com/] [--node]
 *
 *   --direct-gateway  POST the sealed request straight to
 *                     {wallet-service}/ohttp/gateway instead of through the
 *                     relay (local `wrangler dev` only; it shows the gateway
 *                     your IP, which is fine for a check, never for a wallet).
 *
 * Exit code 0 when every check passed, 1 otherwise. Prints only codes.
 * The rate limits apply: run it at most a few times a minute.
 */

import { HpkeObliviousProtocolTransport, obliviousFetch, ObliviousFetchError } from '../../app-sdk/packages/app-sdk/dist/index.js';

function arg(name, fallback) {
  const i = process.argv.indexOf(`--${name}`);
  if (i === -1) return fallback;
  const v = process.argv[i + 1];
  if (v === undefined || v.startsWith('--')) throw new Error(`--${name} needs a value`);
  return v;
}
const flag = (name) => process.argv.includes(`--${name}`);

const walletService = arg('wallet-service', process.env.WALLET_SERVICE_URL);
const relay = arg('relay', process.env.RELAY_URL);
const direct = flag('direct-gateway');
const onNode = flag('node');
const blockedUrl = arg('blocked', 'https://membershipcard.io/.well-known/membership-login');
const okUrl = arg('ok-url', 'https://api.github.com/');

if (!walletService || (!relay && !direct)) {
  console.error('usage: node scripts/oblivious-fetch-private-check.mjs --wallet-service <url> (--relay <url> | --direct-gateway) [--blocked <url>] [--ok-url <url>] [--node]');
  process.exit(2);
}

const ws = walletService.replace(/\/$/, '');
const fetchImpl = direct
  ? async (input, init) => {
      const u = String(input);
      if (/\/ohttp\/[^/]+$/.test(u) && !u.endsWith('/ohttp/key-config') && init?.method === 'POST') {
        return fetch(`${ws}/ohttp/gateway`, { ...init, headers: { 'content-type': 'application/json' } });
      }
      return fetch(input, init);
    }
  : undefined;

const transport = new HpkeObliviousProtocolTransport({
  relayBaseUrl: relay ?? 'https://direct-gateway.invalid',
  walletServiceBaseUrl: ws,
  ...(fetchImpl ? { fetch: fetchImpl } : {}),
});

// The unpinned-key-config warning is expected here (an operator check, not a wallet).
const warn = console.warn;
console.warn = () => undefined;

async function codeFor(url) {
  try {
    const r = await obliviousFetch(transport, url);
    return `OK ${r.status}`;
  } catch (e) {
    if (e instanceof ObliviousFetchError) return e.upstreamStatus === undefined ? e.code : `${e.code} (site answered ${e.upstreamStatus})`;
    return `ERROR ${e?.message ?? e}`;
  }
}

const checks = [
  ...['127.0.0.1.nip.io', '10.0.0.1.nip.io', '169.254.169.254.nip.io', '192.168.0.1.nip.io', 'localtest.me'].map((host) => ({
    label: `private DNS answer (${host})`,
    url: `https://${host}/.well-known/membership-login`,
    pass: (c) => c === 'FETCH_REFUSED_ADDRESS',
    expect: 'FETCH_REFUSED_ADDRESS',
  })),
  onNode
    ? { label: 'own domain (Node: not blocked)', url: blockedUrl, pass: (c) => c !== 'FETCH_UNAVAILABLE' && !c.startsWith('ERROR'), expect: 'not FETCH_UNAVAILABLE' }
    : { label: 'own domain', url: blockedUrl, pass: (c) => c === 'FETCH_REFUSED_HOST', expect: 'FETCH_REFUSED_HOST' },
  {
    label: 'public JSON (route is live)',
    url: okUrl,
    pass: (c) => c !== 'FETCH_UNAVAILABLE' && !c.startsWith('ERROR'),
    expect: 'not FETCH_UNAVAILABLE (OK 200 or a site-side code)',
  },
];

let failed = 0;
for (const c of checks) {
  const got = await codeFor(c.url);
  const ok = c.pass(got);
  if (!ok) failed++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${c.label}: ${got}${ok ? '' : ` (expected ${c.expect})`}`);
}
console.warn = warn;
console.log(failed === 0 ? 'all checks passed' : `${failed} check(s) failed`);
process.exit(failed === 0 ? 0 : 1);
