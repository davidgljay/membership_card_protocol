import { base64UrlToBytes } from '../util/base64url.js';
import type { ObliviousProtocolTransport } from '../providers/ObliviousProtocolTransport.js';

/**
 * Oblivious fetch (oblivious_transport.md §Oblivious Fetch, wallet.md §7.9
 * `GET /fetch`; approved by David 2026-12-15). Fetches a login site's public
 * JSON (`request_uri`, `/.well-known/membership-login`) through the wallet
 * service's OHTTP gateway: the relay sees the device's IP but not the site,
 * the gateway sees the site but not the IP, and the site sees the gateway.
 *
 * The sealed request is `{ method: "GET", path: "/fetch", body: { url } }` to
 * the wallet service, on the transport's normal OHTTP path. Nothing else is
 * sent: no cookies, no credentials, no headers. The gateway fetches only
 * `https:` on port 443, refuses non-public addresses and redirects, caps the
 * body at 256 KiB and accepts only JSON content types.
 *
 * `bypass: true` fetches the URL directly instead (no gateway). For tests
 * only, like `RequestOptions.bypass`; it shows the site the device's IP.
 *
 * The guarantee needs the wallet service's key config pinned in `use` mode
 * (`pinnedKeyConfigs`): otherwise the transport fetches
 * `GET {walletService}/ohttp/key-config` straight from the device, and the
 * gateway's operator could tie the device's IP to the `/fetch` that follows
 * (oblivious_transport.md §Oblivious Fetch, security review 2026-12-15). A
 * transport that can tell (`keyConfigPinned`) and says it is not pinned gets
 * a one-time console warning; nothing is refused.
 *
 * Browser-safe: no Node `Buffer`.
 */

export const OBLIVIOUS_FETCH_PATH = '/fetch';

export interface ObliviousFetchResult {
  /** The site's HTTP status (2xx; anything else is an {@link ObliviousFetchError}). */
  status: number;
  contentType: string;
  body: Uint8Array;
}

/**
 * The gateway refused or failed the fetch. `code` is one of the gateway's
 * `FETCH_*` codes (wallet.md §7.9), or `FETCH_GATEWAY_ERROR` if its answer
 * could not be read. Card login maps every one of them to
 * `LOGIN_REQUEST_UNAVAILABLE` (request) or "service unavailable" (discovery).
 */
export class ObliviousFetchError extends Error {
  constructor(
    readonly code: string,
    readonly status: number,
    readonly upstreamStatus?: number
  ) {
    super(`oblivious fetch failed: ${code}${upstreamStatus === undefined ? '' : ` (site answered ${upstreamStatus})`}`);
    this.name = 'ObliviousFetchError';
  }
}

export interface ObliviousFetchOptions {
  /** Tests only: fetch directly, not through the gateway. */
  bypass?: boolean;
  /** The fetch used for `bypass`. Defaults to the global `fetch`. */
  fetch?: typeof fetch;
}

const warnedUnpinned = new WeakSet<object>();

function warnIfUnpinned(transport: ObliviousProtocolTransport): void {
  if (typeof transport.keyConfigPinned !== 'function' || warnedUnpinned.has(transport)) return;
  if (transport.keyConfigPinned({ kind: 'wallet_service' })) return;
  warnedUnpinned.add(transport);
  console.warn(
    'obliviousFetch: the wallet service OHTTP key config is not pinned (pinnedKeyConfigs, mode "use"). ' +
      'Its key config is fetched directly from this device, so the gateway operator could link this IP to the fetch. ' +
      'Pin it for oblivious fetch (oblivious_transport.md §Oblivious Fetch).'
  );
}

interface GatewayFetchAnswer {
  status?: number;
  content_type?: string;
  body?: string;
  error?: string;
  upstream_status?: number;
}

export async function obliviousFetch(
  transport: ObliviousProtocolTransport,
  url: string,
  options: ObliviousFetchOptions = {}
): Promise<ObliviousFetchResult> {
  if (options.bypass) {
    const f = options.fetch ?? globalThis.fetch.bind(globalThis);
    const res = await f(url, { method: 'GET', credentials: 'omit', headers: { accept: 'application/json' } });
    if (res.status < 200 || res.status > 299) throw new ObliviousFetchError('FETCH_UPSTREAM_STATUS', 502, res.status);
    return {
      status: res.status,
      contentType: res.headers?.get?.('content-type') ?? '',
      body: new Uint8Array(await res.arrayBuffer()),
    };
  }

  warnIfUnpinned(transport);
  const res = await transport.request(
    { kind: 'wallet_service' },
    { method: 'GET', path: OBLIVIOUS_FETCH_PATH, body: new TextEncoder().encode(JSON.stringify({ url })) }
  );
  let answer: GatewayFetchAnswer;
  try {
    answer = JSON.parse(new TextDecoder().decode(res.body)) as GatewayFetchAnswer;
  } catch {
    throw new ObliviousFetchError('FETCH_GATEWAY_ERROR', res.status);
  }
  if (res.status !== 200) {
    throw new ObliviousFetchError(answer?.error ?? 'FETCH_GATEWAY_ERROR', res.status, answer?.upstream_status);
  }
  if (typeof answer.status !== 'number' || typeof answer.content_type !== 'string' || typeof answer.body !== 'string') {
    throw new ObliviousFetchError('FETCH_GATEWAY_ERROR', res.status);
  }
  return { status: answer.status, contentType: answer.content_type, body: base64UrlToBytes(answer.body) };
}

/** Parses a fetch result as JSON (UTF-8). Throws on anything else. */
export function obliviousFetchJson<T = unknown>(result: ObliviousFetchResult): T {
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(result.body)) as T;
}
