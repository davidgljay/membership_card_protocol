/**
 * Node transport for the oblivious fetcher (fetcher.ts). Resolves with the
 * system resolver, and connects to the one address the fetcher checked:
 * `lookup` is replaced by a function that only ever returns that address, so
 * nothing re-resolves the name between the check and the connection (no DNS
 * rebinding). TLS: SNI and certificate verification use the hostname
 * (`servername`, `rejectUnauthorized: true`, the default CA store plus
 * NODE_EXTRA_CA_CERTS). No agent (no connection reuse, no cookies), no
 * redirect handling (node:https never follows them), and only the headers the
 * fetcher passes.
 */

import https from 'node:https';
import { lookup as dnsLookup } from 'node:dns/promises';
import type { LookupFunction } from 'node:net';
import type { PinnedRequest, UpstreamResponse } from './fetcher.js';

export async function nodeResolve(hostname: string): Promise<string[]> {
  const results = await dnsLookup(hostname, { all: true, verbatim: true });
  return results.map((r) => r.address);
}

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
      // Belt and braces: the socket must be on the checked address.
      const remote = res.socket.remoteAddress?.replace(/^::ffff:/, '');
      if (remote !== undefined && remote !== req.address) {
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
