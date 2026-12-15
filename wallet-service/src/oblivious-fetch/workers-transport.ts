/**
 * Cloudflare Workers transport for the oblivious fetcher (fetcher.ts)
 * (2026-12-15, approved by David: Workers deployment; wallet.md §7.9
 * `GET /fetch`, oblivious_transport.md §Oblivious Fetch).
 *
 * workerd can't connect to an address the service checked: its `fetch()`
 * resolves the name itself, and `cloudflare:sockets` refuses Cloudflare's own
 * ranges. So on Workers the address check is a best-effort pre-check, not a
 * pin:
 *
 * - `createDohResolver`: A and AAAA asked over DNS-over-HTTPS (JSON API,
 *   `application/dns-json`, FETCH_DOH_URL, default Cloudflare's
 *   https://cloudflare-dns.com/dns-query), cancelled by the fetcher's deadline
 *   signal. NXDOMAIN, any other DNS error, or no A/AAAA answer at all rejects.
 *   Every A and AAAA record in either answer is returned (for a CNAME chain
 *   those are the final records), and the fetcher refuses if any is refused
 *   by address-policy.ts.
 * - `createWorkersRequest`: the global `fetch` by hostname, `redirect:
 *   'manual'` (a 3xx, or an `opaqueredirect` with status 0, comes back as a
 *   non-2xx and the fetcher refuses it with FETCH_UPSTREAM_STATUS), the fixed
 *   headers only, `cache: 'no-store'`, the deadline signal. No cookies: no
 *   cookie header is set and workerd's fetch keeps no cookie jar. The body is
 *   handed to the fetcher as a stream of the bytes the runtime decoded (it
 *   undoes gzip/br itself), and the fetcher counts those, so the 256 KiB cap
 *   applies to decoded bytes and a body is cancelled as soon as it goes over.
 *
 * Residual (stated in the spec): the name is resolved again by the runtime at
 * fetch time and a host can answer differently then. On Workers that reaches
 * only public destinations, since the deployment has no private network, VPC,
 * tunnel or metadata service. A deployment that adds such bindings must not
 * use this path. The deployment's own domains are refused outright
 * (FETCH_BLOCKED_DOMAINS, `ownHostnames`), since a Worker's fetch to its own
 * zone does not leave Cloudflare.
 *
 * Never logs: the fetcher logs codes only.
 */

import type { PinnedRequest, UpstreamResponse } from './fetcher.js';

export const FETCH_DOH_URL_DEFAULT = 'https://cloudflare-dns.com/dns-query';
export const FETCH_BLOCKED_DOMAINS_DEFAULT = 'membershipcard.io';
/** A DoH JSON answer larger than this is refused (an A/AAAA answer is a few hundred bytes). */
export const DOH_MAX_RESPONSE_BYTES = 64 * 1024;

const DNS_TYPE_A = 1;
const DNS_TYPE_AAAA = 28;
const DNS_RCODE_NOERROR = 0;
const DNS_RCODE_NXDOMAIN = 3;

export type FetchLike = (input: string, init: RequestInit) => Promise<Response>;

function dnsError(message: string, code: string): Error {
  return Object.assign(new Error(message), { code });
}

/** Reads a whole body, refusing (and cancelling) past `max` bytes. */
async function readCapped(res: Response, max: number): Promise<Uint8Array> {
  if (!res.body) return new Uint8Array(0);
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > max) throw dnsError('DoH answer too large', 'EDOHSIZE');
      chunks.push(value);
    }
  } finally {
    reader.cancel().catch(() => undefined);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

interface DohJson {
  Status?: unknown;
  Answer?: unknown;
}

export interface DohResolverOptions {
  /** The DoH JSON endpoint (FETCH_DOH_URL). */
  dohUrl?: string;
  /** Defaults to the global `fetch`. */
  fetch?: FetchLike;
}

/**
 * Every A and AAAA address for the name, over DNS-over-HTTPS, or a rejection.
 * Rejects on NXDOMAIN, any other non-zero DNS status, a non-200 or unreadable
 * DoH answer, or no A/AAAA record in either answer. Aborting `signal`
 * cancels both queries.
 */
export function createDohResolver(
  options: DohResolverOptions = {}
): (hostname: string, signal: AbortSignal) => Promise<string[]> {
  const dohUrl = options.dohUrl ?? FETCH_DOH_URL_DEFAULT;
  const doFetch: FetchLike = options.fetch ?? ((i, init) => globalThis.fetch(i, init));

  const query = async (hostname: string, type: 'A' | 'AAAA', signal: AbortSignal): Promise<string[]> => {
    const u = new URL(dohUrl);
    u.searchParams.set('name', hostname);
    u.searchParams.set('type', type);
    const res = await doFetch(u.toString(), {
      method: 'GET',
      headers: { accept: 'application/dns-json' },
      // 'manual', not 'error' (workerd refuses 'error' without a compatibility
      // flag): a redirect is a non-200 and rejects below.
      redirect: 'manual',
      cache: 'no-store',
      signal,
    });
    if (res.status !== 200) {
      res.body?.cancel().catch(() => undefined);
      throw dnsError(`DoH answered ${res.status}`, 'EDOHSTATUS');
    }
    let json: DohJson;
    try {
      json = JSON.parse(new TextDecoder().decode(await readCapped(res, DOH_MAX_RESPONSE_BYTES))) as DohJson;
    } catch (e) {
      if ((e as { code?: string }).code === 'EDOHSIZE') throw e;
      if (signal.aborted) throw e;
      throw dnsError('DoH answer is not JSON', 'EDOHPARSE');
    }
    if (json.Status === DNS_RCODE_NXDOMAIN) throw dnsError('NXDOMAIN', 'ENOTFOUND');
    if (json.Status !== DNS_RCODE_NOERROR) throw dnsError('DNS error', 'ESERVFAIL');
    if (json.Answer === undefined) return [];
    if (!Array.isArray(json.Answer)) throw dnsError('DoH answer malformed', 'EDOHPARSE');
    const out: string[] = [];
    for (const rr of json.Answer as Array<{ type?: unknown; data?: unknown }>) {
      // CNAME (5) and other records are skipped; the A/AAAA records at the end
      // of the chain are what the fetch would reach. Records of either address
      // type are kept whichever was asked, so nothing an answer carries is unchecked.
      if (rr?.type !== DNS_TYPE_A && rr?.type !== DNS_TYPE_AAAA) continue;
      // Not a string: kept as a marker that address-policy.ts refuses (unparsable).
      out.push(typeof rr.data === 'string' ? rr.data.trim() : '<malformed>');
    }
    return out;
  };

  return async (hostname, signal) => {
    if (signal.aborted) throw dnsError('DNS query cancelled', 'ECANCELLED');
    const [v4, v6] = await Promise.all([query(hostname, 'A', signal), query(hostname, 'AAAA', signal)]);
    const all = [...v4, ...v6];
    if (all.length === 0) throw dnsError('no A or AAAA records', 'ENODATA');
    return all;
  };
}

export interface WorkersRequestOptions {
  /** Defaults to the global `fetch`. */
  fetch?: FetchLike;
}

/**
 * One GET by hostname with the global `fetch`. `req.address` is not used
 * (workerd can't connect to it); the fetcher has already checked every
 * address the name had a moment earlier.
 */
export function createWorkersRequest(
  options: WorkersRequestOptions = {}
): (req: PinnedRequest) => Promise<UpstreamResponse> {
  const doFetch: FetchLike = options.fetch ?? ((i, init) => globalThis.fetch(i, init));
  return async (req) => {
    const url = `https://${req.hostname}${req.path}`;
    const res = await doFetch(url, {
      method: 'GET',
      // A fresh copy of exactly the fetcher's fixed headers; nothing else.
      headers: { ...req.headers },
      redirect: 'manual',
      cache: 'no-store',
      signal: req.signal,
    });
    const headers: Record<string, string | undefined> = {};
    res.headers.forEach((value, name) => {
      headers[name.toLowerCase()] = value;
    });
    // `opaqueredirect` (a browser-style manual redirect) has status 0: non-2xx, refused.
    const status = res.type === 'opaqueredirect' ? 0 : res.status;
    const reader = res.body?.getReader();
    let cancelled = false;
    const cancel = () => {
      if (cancelled) return;
      cancelled = true;
      reader?.cancel().catch(() => undefined);
    };
    const body: AsyncIterable<Uint8Array> = {
      async *[Symbol.asyncIterator]() {
        if (!reader) return;
        for (;;) {
          const { done, value } = await reader.read();
          if (done) return;
          yield value;
        }
      },
    };
    return { status, headers, body, destroy: cancel };
  };
}

/** Lower-case, no surrounding space, no leading `*.` or `.`, one trailing dot dropped. '' if nothing is left. */
export function normaliseBlockedDomain(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/^\*\./, '')
    .replace(/^\./, '')
    .replace(/\.$/, '');
}

/**
 * FETCH_BLOCKED_DOMAINS: comma-separated domain names, each refused together
 * with everything under it. Unset means `membershipcard.io`; an empty string
 * means none. An entry that is not a DNS name stops startup.
 */
export function parseBlockedDomains(raw: string | undefined): string[] {
  const src = raw === undefined ? FETCH_BLOCKED_DOMAINS_DEFAULT : raw;
  const out: string[] = [];
  for (const part of src.split(',')) {
    if (part.trim() === '') continue;
    const d = normaliseBlockedDomain(part);
    if (!/^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$/.test(d)) {
      throw new Error(`FETCH_BLOCKED_DOMAINS: '${part.trim()}' is not a domain name.`);
    }
    if (!out.includes(d)) out.push(d);
  }
  return out;
}

/** FETCH_DOH_URL: an `https:` URL; unset means Cloudflare's DoH JSON endpoint. Anything else stops startup. */
export function parseDohUrl(raw: string | undefined): string {
  if (raw === undefined || raw.trim() === '') return FETCH_DOH_URL_DEFAULT;
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    throw new Error(`FETCH_DOH_URL must be an https URL, got '${raw}'.`);
  }
  if (u.protocol !== 'https:' || u.username !== '' || u.password !== '') {
    throw new Error(`FETCH_DOH_URL must be an https URL without credentials, got '${raw}'.`);
  }
  return u.toString();
}

/**
 * The service's own hostnames, from its base URL settings (WEBAUTHN_ORIGIN,
 * WALLET_SERVICE_ENDPOINT, RELAY_BASE_URL). Unparsable or missing values are
 * skipped; IP literals too (the fetcher refuses them anyway).
 */
export function ownHostnames(urls: ReadonlyArray<string | undefined>): string[] {
  const out: string[] = [];
  for (const raw of urls) {
    if (!raw) continue;
    let host: string;
    try {
      host = normaliseBlockedDomain(new URL(raw).hostname);
    } catch {
      continue;
    }
    if (host === '' || host.startsWith('[') || /^[0-9.]+$/.test(host)) continue;
    if (!out.includes(host)) out.push(host);
  }
  return out;
}
