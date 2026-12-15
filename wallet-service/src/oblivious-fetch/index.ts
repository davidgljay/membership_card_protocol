/**
 * The service's one oblivious fetcher, wired to configuration and the Node
 * transport. Reached only through the OHTTP gateway (src/ohttp-router.ts,
 * `GET /fetch`); there is no plaintext route.
 */

import { loadConfig } from '../config.js';
import { createObliviousFetcher, type ObliviousFetcher } from './fetcher.js';
import { nodePinnedRequest, nodeResolve } from './node-transport.js';

/**
 * Only plain Node can connect to a checked address with TLS verified against
 * the hostname. workerd (the Cloudflare preset) cannot: its node:dns is
 * DNS-over-HTTPS and its node:https is built on `fetch()`, which resolves the
 * name again itself and ignores a custom `lookup` (a check made beforehand
 * could be rebound), and `cloudflare:sockets` `connect()` refuses Cloudflare's own
 * address ranges (where many sites sit) and would need a hand-written HTTP
 * client. So there the fetcher fails closed with FETCH_UNAVAILABLE.
 */
export function isPinnedFetchRuntime(): boolean {
  const nav = (globalThis as { navigator?: { userAgent?: string } }).navigator;
  if (nav?.userAgent === 'Cloudflare-Workers') return false;
  // Also workerd-only. Its nodejs_compat sets process.release.name to 'node', so that alone can't tell.
  if ('WebSocketPair' in globalThis) return false;
  const proc = (
    globalThis as { process?: { release?: { name?: string }; versions?: { node?: string } } }
  ).process;
  return proc?.release?.name === 'node' && typeof proc.versions?.node === 'string';
}

let instance: ObliviousFetcher | null = null;

export function getObliviousFetcher(): ObliviousFetcher {
  if (instance) return instance;
  const config = loadConfig();
  instance = createObliviousFetcher(
    {
      perHostPerMinute: config.FETCH_RATE_LIMIT_PER_HOST,
      globalPerMinute: config.FETCH_RATE_LIMIT_GLOBAL,
      failuresPerMinute: config.FETCH_RATE_LIMIT_FAILURES,
      maxConcurrent: config.FETCH_MAX_CONCURRENT,
      allowPrivateForTests: config.FETCH_ALLOW_PRIVATE_FOR_TESTS,
    },
    {
      resolve: nodeResolve,
      request: (req) => nodePinnedRequest(req),
      runtimeSupported: isPinnedFetchRuntime,
      log: (line) => console.info(line),
      now: () => Date.now(),
    }
  );
  return instance;
}

/** Test-only. */
export function _resetObliviousFetcherForTests(): void {
  instance = null;
}
