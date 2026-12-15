/**
 * The service's one oblivious fetcher, wired to configuration and the
 * transport for this runtime. Reached only through the OHTTP gateway
 * (src/ohttp-router.ts, `GET /fetch`); there is no plaintext route.
 *
 * - Plain Node: node-transport.ts, the address pin (connects only to the
 *   address it checked, TLS verified against the hostname).
 * - workerd (Cloudflare Workers; 2026-12-15, approved by David: Workers
 *   deployment): workers-transport.ts. Not pinned: the addresses are checked
 *   over DNS-over-HTTPS before the fetch (FETCH_DOH_URL), the deployment's own
 *   domains are refused (FETCH_BLOCKED_DOMAINS plus the service's own
 *   hostnames), and the runtime's `fetch()` then resolves the name itself.
 * - Anything else: fails closed with FETCH_UNAVAILABLE.
 */

import { loadConfig } from '../config.js';
import { createObliviousFetcher, type FetcherDeps, type ObliviousFetcher } from './fetcher.js';
import { nodePinnedRequest, nodeResolve } from './node-transport.js';
import { createDohResolver, createWorkersRequest, ownHostnames, type FetchLike } from './workers-transport.js';

/** True on workerd (the Cloudflare preset), including under nodejs_compat. */
export function isWorkerdRuntime(): boolean {
  const nav = (globalThis as { navigator?: { userAgent?: string } }).navigator;
  if (nav?.userAgent === 'Cloudflare-Workers') return true;
  // Also workerd-only. Its nodejs_compat sets process.release.name to 'node', so that alone can't tell.
  return 'WebSocketPair' in globalThis;
}

/**
 * Only plain Node can connect to a checked address with TLS verified against
 * the hostname. workerd cannot: its node:dns is DNS-over-HTTPS and its
 * node:https is built on `fetch()`, which resolves the name again itself and
 * ignores a custom `lookup`, and `cloudflare:sockets` `connect()` refuses
 * Cloudflare's own address ranges (where many sites sit) and would need a
 * hand-written HTTP client. So workerd gets the best-effort Workers transport
 * instead, and this stays false there.
 */
export function isPinnedFetchRuntime(): boolean {
  if (isWorkerdRuntime()) return false;
  const proc = (
    globalThis as { process?: { release?: { name?: string }; versions?: { node?: string } } }
  ).process;
  return proc?.release?.name === 'node' && typeof proc.versions?.node === 'string';
}

export type FetchRuntime = 'node' | 'workerd' | 'unsupported';

export function detectFetchRuntime(): FetchRuntime {
  if (isWorkerdRuntime()) return 'workerd';
  if (isPinnedFetchRuntime()) return 'node';
  return 'unsupported';
}

export interface FetchTransport {
  kind: FetchRuntime;
  /** Whether the connection is pinned to the checked address (Node only). */
  pinned: boolean;
  /** Hosts refused outright (Workers only). */
  blockedDomains: string[];
  deps: Pick<FetcherDeps, 'resolve' | 'request' | 'runtimeSupported' | 'pinned'>;
}

export interface TransportConfig {
  FETCH_DOH_URL: string;
  FETCH_BLOCKED_DOMAINS: string[];
  WEBAUTHN_ORIGIN?: string;
  WALLET_SERVICE_ENDPOINT?: string;
  RELAY_BASE_URL?: string;
}

/** The transport for `runtime`. `fetchImpl` is for tests (defaults to the global `fetch`). */
export function selectFetchTransport(runtime: FetchRuntime, config: TransportConfig, fetchImpl?: FetchLike): FetchTransport {
  if (runtime === 'workerd') {
    const blockedDomains = [
      ...new Set([
        ...config.FETCH_BLOCKED_DOMAINS,
        ...ownHostnames([config.WEBAUTHN_ORIGIN, config.WALLET_SERVICE_ENDPOINT, config.RELAY_BASE_URL]),
      ]),
    ];
    return {
      kind: 'workerd',
      pinned: false,
      blockedDomains,
      deps: {
        resolve: createDohResolver({ dohUrl: config.FETCH_DOH_URL, ...(fetchImpl ? { fetch: fetchImpl } : {}) }),
        request: createWorkersRequest(fetchImpl ? { fetch: fetchImpl } : {}),
        runtimeSupported: () => true,
        pinned: false,
      },
    };
  }
  return {
    kind: runtime,
    pinned: runtime === 'node',
    blockedDomains: [],
    deps: {
      resolve: nodeResolve,
      request: (req) => nodePinnedRequest(req),
      // 'unsupported' fails closed with FETCH_UNAVAILABLE.
      runtimeSupported: runtime === 'node' ? isPinnedFetchRuntime : () => false,
      pinned: true,
    },
  };
}

let instance: ObliviousFetcher | null = null;

export function getObliviousFetcher(): ObliviousFetcher {
  if (instance) return instance;
  const config = loadConfig();
  const transport = selectFetchTransport(detectFetchRuntime(), config);
  instance = createObliviousFetcher(
    {
      perHostPerMinute: config.FETCH_RATE_LIMIT_PER_HOST,
      globalPerMinute: config.FETCH_RATE_LIMIT_GLOBAL,
      failuresPerMinute: config.FETCH_RATE_LIMIT_FAILURES,
      maxConcurrent: config.FETCH_MAX_CONCURRENT,
      allowPrivateForTests: config.FETCH_ALLOW_PRIVATE_FOR_TESTS,
      blockedDomains: transport.blockedDomains,
    },
    {
      ...transport.deps,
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
