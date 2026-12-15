/**
 * Node transport for the oblivious fetcher (fetcher.ts). Resolves with a
 * c-ares `Resolver` (DNS queries to the system's configured servers, A and
 * AAAA asked explicitly), never `dns.lookup`: getaddrinfo runs on libuv's
 * small threadpool and can't be cancelled, so names whose servers never answer
 * could pin every pool thread. A c-ares query is cancelled (`resolver.cancel()`)
 * when the fetcher's deadline aborts the signal (security review, 2026-12-15).
 * It connects to the one address the fetcher checked:
 * `lookup` is replaced by a function that only ever returns that address, so
 * nothing re-resolves the name between the check and the connection (no DNS
 * rebinding). TLS: SNI and certificate verification use the hostname
 * (`servername`, `rejectUnauthorized: true`, the default CA store plus
 * NODE_EXTRA_CA_CERTS). No agent (no connection reuse, no cookies), no
 * redirect handling (node:https never follows them), and only the headers the
 * fetcher passes.
 */

import https from 'node:https';
import { promises as dnsPromises } from 'node:dns';
import type { LookupFunction } from 'node:net';
import type { PinnedRequest, UpstreamResponse } from './fetcher.js';

export interface NodeResolverOptions {
  /** c-ares per-try timeout, ms. Default 2,000. */
  timeoutMs?: number;
  /** c-ares tries per server. Default 2. */
  tries?: number;
  /** Tests only: DNS servers to ask instead of the system's. */
  servers?: string[];
}

/** "This family has no records": an empty answer for that family, not a failure. */
const NO_RECORDS = new Set(['ENODATA', 'ENOTFOUND']);

async function family(p: Promise<string[]>): Promise<string[]> {
  try {
    return await p;
  } catch (e) {
    if (NO_RECORDS.has((e as { code?: string }).code ?? '')) return [];
    throw e;
  }
}

/**
 * A resolver for the fetcher: every A and AAAA address for the name, or a
 * rejection. No records in either family is a rejection; any other DNS error
 * (SERVFAIL, timeout, refused) rejects too, so nothing is decided on a
 * partial answer. Aborting `signal` cancels the outstanding queries.
 */
export function createNodeResolver(
  options: NodeResolverOptions = {}
): (hostname: string, signal?: AbortSignal) => Promise<string[]> {
  return async (hostname, signal) => {
    if (signal?.aborted) throw Object.assign(new Error('DNS query cancelled'), { code: 'ECANCELLED' });
    const resolver = new dnsPromises.Resolver({ timeout: options.timeoutMs ?? 2000, tries: options.tries ?? 2 });
    if (options.servers) resolver.setServers(options.servers);
    const onAbort = () => resolver.cancel();
    signal?.addEventListener('abort', onAbort, { once: true });
    try {
      const [v4, v6] = await Promise.all([family(resolver.resolve4(hostname)), family(resolver.resolve6(hostname))]);
      const all = [...v4, ...v6];
      if (all.length === 0) throw Object.assign(new Error('no A or AAAA records'), { code: 'ENODATA' });
      return all;
    } finally {
      signal?.removeEventListener('abort', onAbort);
      // Nothing may outlive the call (one family can still be pending after the other failed).
      resolver.cancel();
    }
  };
}

export const nodeResolve = createNodeResolver();

/** A `lookup` that answers every query with the pinned address, whatever name is asked. */
export function pinnedLookup(address: string, family: 4 | 6): LookupFunction {
  return ((
    _hostname: string,
    options: { all?: boolean },
    callback: (...args: unknown[]) => void
  ) => {
    if (options?.all) callback(null, [{ address, family }]);
    else callback(null, address, family);
  }) as unknown as LookupFunction;
}

export interface NodeRequestTestOptions {
  /** Tests only: connect to this port instead of 443, and trust this CA. Never set by the service. */
  portOverride?: number;
  ca?: string | Buffer;
}

export function nodePinnedRequest(
  req: PinnedRequest,
  test: NodeRequestTestOptions = {}
): Promise<UpstreamResponse> {
  return new Promise((resolve, reject) => {
    const options: https.RequestOptions & { autoSelectFamily: boolean } = {
      host: req.hostname,
      servername: req.hostname,
      port: test.portOverride ?? req.port,
      path: req.path,
      method: 'GET',
      headers: { ...req.headers },
      agent: false,
      lookup: pinnedLookup(req.address, req.family),
      autoSelectFamily: false,
      rejectUnauthorized: true,
      ...(test.ca ? { ca: test.ca } : {}),
      signal: req.signal,
      maxHeaderSize: 16 * 1024,
    };
    const r = https.request(options, (res) => {
      // Belt and braces: the socket must be on the checked address. An unknown
      // remote address (socket already gone) fails closed too.
      const remote = res.socket.remoteAddress?.replace(/^::ffff:/, '');
      if (remote === undefined || remote !== req.address) {
        res.destroy();
        reject(new Error('connected address differs from the checked address'));
        return;
      }
      const headers: Record<string, string | undefined> = {};
      for (const [k, v] of Object.entries(res.headers))
        headers[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : v;
      resolve({
        status: res.statusCode ?? 0,
        headers,
        body: res as AsyncIterable<Uint8Array>,
        destroy: () => res.destroy(),
      });
    });
    r.on('error', reject);
    r.end();
  });
}
