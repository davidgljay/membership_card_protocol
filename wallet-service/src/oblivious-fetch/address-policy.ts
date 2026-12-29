/**
 * Address policy for the gateway's oblivious fetcher (wallet.md §7.9,
 * `GET /fetch`; plans/wallet-site/spec-change-oblivious-fetch.md). Decides
 * which resolved addresses the fetcher may connect to. Everything that is not
 * ordinary public unicast is refused: loopback, private, link-local (including
 * the cloud metadata address 169.254.169.254), CGNAT, multicast, broadcast,
 * reserved and documentation ranges, unique-local, and every IPv6 form that
 * embeds or translates to an IPv4 address (IPv4-mapped, IPv4-compatible,
 * NAT64, 6to4, Teredo).
 *
 * IPv6 is an allowlist: only global unicast 2000::/3 passes, minus the special
 * blocks inside it. IPv4 is a denylist of the IANA special-purpose registry's
 * non-global blocks. Unparsable input is refused.
 *
 * Pure TypeScript (no node:net), so the same rules run anywhere.
 */

/** [network, prefix length] in dotted-quad form, refused for IPv4. */
const REFUSED_V4: ReadonlyArray<readonly [string, number]> = [
  ['0.0.0.0', 8], // "this network", includes 0.0.0.0
  ['10.0.0.0', 8], // private
  ['100.64.0.0', 10], // CGNAT shared address space
  ['127.0.0.0', 8], // loopback
  ['169.254.0.0', 16], // link-local, includes 169.254.169.254 (cloud metadata)
  ['172.16.0.0', 12], // private
  ['192.0.0.0', 24], // IETF protocol assignments
  ['192.0.2.0', 24], // TEST-NET-1
  ['192.88.99.0', 24], // 6to4 relay anycast (deprecated)
  ['192.168.0.0', 16], // private
  ['198.18.0.0', 15], // benchmarking
  ['198.51.100.0', 24], // TEST-NET-2
  ['203.0.113.0', 24], // TEST-NET-3
  ['224.0.0.0', 4], // multicast
  ['240.0.0.0', 4], // reserved, includes 255.255.255.255 broadcast
];

/** Blocks inside 2000::/3 that are still refused. */
const REFUSED_V6_IN_GLOBAL: ReadonlyArray<readonly [string, number]> = [
  ['2001::', 23], // IETF protocol assignments, includes Teredo 2001::/32 (embeds IPv4) and benchmarking
  ['2001:db8::', 32], // documentation
  ['2002::', 16], // 6to4 (embeds IPv4)
  ['3fff::', 20], // documentation (RFC 9637)
];

/** Strict dotted-decimal IPv4 (four parts, 0–255, no leading zeros). */
export function parseIPv4(s: string): number | null {
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n;
}

/** IPv6 text (RFC 4291 §2.2, including a dotted IPv4 tail) to a 128-bit integer. Zone ids are refused. */
export function parseIPv6(input: string): bigint | null {
  let s = input;
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
  if (s.includes('%') || !s.includes(':')) return null;
  let tailV4: number | null = null;
  const lastColon = s.lastIndexOf(':');
  const tail = s.slice(lastColon + 1);
  if (tail.includes('.')) {
    tailV4 = parseIPv4(tail);
    if (tailV4 === null) return null;
    s = s.slice(0, lastColon + 1) + '0:0';
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const parseGroups = (h: string): string[] | null => (h === '' ? [] : h.split(':'));
  const head = parseGroups(halves[0]!);
  const rest = halves.length === 2 ? parseGroups(halves[1]!) : [];
  if (!head || !rest) return null;
  let groups: string[];
  if (halves.length === 2) {
    const missing = 8 - head.length - rest.length;
    if (missing < 1) return null;
    groups = [...head, ...Array<string>(missing).fill('0'), ...rest];
  } else {
    groups = head;
  }
  if (groups.length !== 8) return null;
  let n = 0n;
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    n = (n << 16n) | BigInt(parseInt(g, 16));
  }
  if (tailV4 !== null) n = (n & ~0xffffffffn) | BigInt(tailV4);
  return n;
}

function inV4(addr: number, net: string, len: number): boolean {
  const base = parseIPv4(net)!;
  const size = 2 ** (32 - len);
  return addr >= base && addr < base + size;
}

function inV6(addr: bigint, net: string, len: number): boolean {
  const base = parseIPv6(net)!;
  const shift = BigInt(128 - len);
  return addr >> shift === base >> shift;
}

export function isRefusedIPv4(addr: number): boolean {
  return REFUSED_V4.some(([net, len]) => inV4(addr, net, len));
}

export function isRefusedIPv6(addr: bigint): boolean {
  // Allowlist: global unicast only. Everything else (::, ::1, ::ffff:0:0/96
  // IPv4-mapped, ::/96 IPv4-compatible, 64:ff9b::/96 and 64:ff9b:1::/48 NAT64,
  // 100::/64 discard, fc00::/7 unique-local, fe80::/10 link-local, fec0::/10
  // site-local, ff00::/8 multicast) lies outside 2000::/3.
  if (!inV6(addr, '2000::', 3)) return true;
  return REFUSED_V6_IN_GLOBAL.some(([net, len]) => inV6(addr, net, len));
}

/** True if the fetcher must not connect to this address (or it is not an address at all). */
export function isRefusedAddress(address: string): boolean {
  const v4 = parseIPv4(address);
  if (v4 !== null) return isRefusedIPv4(v4);
  const v6 = parseIPv6(address);
  if (v6 !== null) return isRefusedIPv6(v6);
  return true;
}

/** True if a URL host is an IP literal in any form the WHATWG URL parser accepts (it normalizes 0x7f.1, 2130706433, etc. to dotted quads). */
export function isIpLiteralHost(hostname: string): boolean {
  if (hostname.startsWith('[')) return true;
  if (parseIPv4(hostname) !== null) return true;
  // A last label that is all digits or hex-looking makes WHATWG treat the host as IPv4; after
  // normalization that is a dotted quad (caught above), but refuse numeric-only names regardless.
  return /^[0-9.]+$/.test(hostname) || /^0x[0-9a-f]+$/i.test(hostname.split('.').pop() ?? '');
}
