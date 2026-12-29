/**
 * The client IP used for per-IP rate limits (H3, review 2, approved
 * 2026-12-13). `X-Forwarded-For` is honoured only when the TCP peer is one of
 * the configured relays (`TRUSTED_RELAY_IPS`); from anyone else it is ignored,
 * because any client can write that header and would otherwise pick a fresh
 * "IP" for every request. From a trusted relay the rightmost entry is used:
 * the address the relay itself appended, the only one it vouches for.
 *
 * Under oblivious transport the relay does not forward the client's address,
 * so the IP seen through `/ohttp/gateway` is the relay's own. Limits keyed on
 * it count everyone behind the relay together, which is why no limit that
 * could lock a holder out is keyed on an IP alone.
 */

import { isIP } from 'node:net';

/** Strips an IPv4-mapped IPv6 prefix so `::ffff:10.0.0.1` matches `10.0.0.1`. */
function normalize(ip: string): string {
  const t = ip.trim();
  return t.toLowerCase().startsWith('::ffff:') && isIP(t.slice(7)) === 4 ? t.slice(7) : t;
}

export function parseTrustedRelayIps(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0)
    .map(normalize);
}

export function resolveClientIp(params: {
  /** The TCP peer address (never from a header). */
  socketIp: string | undefined;
  /** The raw `X-Forwarded-For` header, if any. */
  forwardedFor: string | string[] | undefined;
  trustedRelays: readonly string[];
}): string {
  const peer = params.socketIp ? normalize(params.socketIp) : undefined;
  if (!peer) return 'unknown';
  if (!params.trustedRelays.includes(peer)) return peer;
  const header = Array.isArray(params.forwardedFor) ? params.forwardedFor.join(',') : params.forwardedFor;
  const last = header
    ?.split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0)
    .at(-1);
  return last && isIP(normalize(last)) ? normalize(last) : peer;
}
