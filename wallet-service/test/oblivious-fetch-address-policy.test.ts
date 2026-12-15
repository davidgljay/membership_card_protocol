import { describe, it, expect } from 'vitest';
import { isRefusedAddress, isIpLiteralHost, parseIPv6, parseIPv4 } from '../src/oblivious-fetch/address-policy.js';

// wallet.md §7.9 GET /fetch: every non-public address is refused, IPv4 and
// IPv6, including IPv6 forms that embed or translate to IPv4.

const REFUSED_V4 = [
  ['0.0.0.0', 'this network'],
  ['0.255.255.255', 'this network (top)'],
  ['10.0.0.1', 'private 10/8'],
  ['10.255.255.255', 'private 10/8 (top)'],
  ['100.64.0.1', 'CGNAT 100.64/10'],
  ['100.127.255.254', 'CGNAT 100.64/10 (top)'],
  ['127.0.0.1', 'loopback'],
  ['127.255.255.254', 'loopback (top)'],
  ['169.254.169.254', 'link-local, cloud metadata'],
  ['169.254.0.1', 'link-local'],
  ['172.16.0.1', 'private 172.16/12'],
  ['172.31.255.255', 'private 172.16/12 (top)'],
  ['192.0.0.8', 'IETF protocol assignments 192.0.0/24'],
  ['192.0.2.10', 'TEST-NET-1'],
  ['192.88.99.1', '6to4 relay anycast'],
  ['192.168.1.1', 'private 192.168/16'],
  ['198.18.0.1', 'benchmarking 198.18/15'],
  ['198.19.255.255', 'benchmarking 198.18/15 (top)'],
  ['198.51.100.7', 'TEST-NET-2'],
  ['203.0.113.9', 'TEST-NET-3'],
  ['224.0.0.1', 'multicast'],
  ['239.255.255.250', 'multicast (SSDP)'],
  ['240.0.0.1', 'reserved 240/4'],
  ['255.255.255.255', 'broadcast'],
] as const;

const ALLOWED_V4 = ['93.184.216.34', '1.1.1.1', '8.8.8.8', '100.63.255.255', '100.128.0.0', '172.15.255.255', '172.32.0.0', '192.0.1.1', '198.17.255.255', '198.20.0.0', '223.255.255.255', '11.0.0.1', '169.253.255.255', '126.255.255.255'];

const REFUSED_V6 = [
  ['::', 'unspecified'],
  ['::1', 'loopback'],
  ['::ffff:127.0.0.1', 'IPv4-mapped loopback (dotted)'],
  ['::ffff:7f00:1', 'IPv4-mapped loopback (hex)'],
  ['::ffff:10.0.0.1', 'IPv4-mapped private'],
  ['::ffff:169.254.169.254', 'IPv4-mapped metadata'],
  ['::ffff:93.184.216.34', 'IPv4-mapped public (all mapped forms are refused)'],
  ['0:0:0:0:0:ffff:192.168.0.1', 'IPv4-mapped, long form'],
  ['::127.0.0.1', 'IPv4-compatible (deprecated)'],
  ['::ffff:0:10.0.0.1', 'IPv4-translated'],
  ['64:ff9b::7f00:1', 'NAT64 well-known prefix to loopback'],
  ['64:ff9b::a9fe:a9fe', 'NAT64 to metadata'],
  ['64:ff9b::5db8:d822', 'NAT64 to a public address (prefix refused outright)'],
  ['64:ff9b:1::1', 'NAT64 local-use 64:ff9b:1::/48'],
  ['100::1', 'discard-only 100::/64'],
  ['2001::1', 'Teredo 2001::/32 (embeds IPv4)'],
  ['2001:2::1', 'benchmarking 2001:2::/48'],
  ['2001:10::1', 'ORCHID'],
  ['2001:db8::1', 'documentation'],
  ['2002:7f00:1::1', '6to4 embedding 127.0.0.1'],
  ['2002:c0a8:101::1', '6to4 embedding 192.168.1.1'],
  ['2002:a9fe:a9fe::', '6to4 embedding 169.254.169.254'],
  ['3fff::1', 'documentation 3fff::/20'],
  ['fc00::1', 'unique-local fc00::/7'],
  ['fd12:3456:789a::1', 'unique-local fd00::/8'],
  ['fe80::1', 'link-local'],
  ['febf:ffff::1', 'link-local (top of fe80::/10)'],
  ['fec0::1', 'site-local (deprecated)'],
  ['ff02::1', 'multicast'],
  ['ff05::1:3', 'multicast'],
  ['fe80::1%eth0', 'zone id'],
  ['4000::1', 'outside 2000::/3 (unassigned)'],
  ['5f00::1', 'SRv6 SIDs'],
] as const;

const ALLOWED_V6 = ['2606:4700:4700::1111', '2a00:1450:4001:80b::200e', '2001:4860:4860::8888', '2400:cb00::1', '2001:200::1'];

describe('oblivious fetch address policy', () => {
  for (const [addr, why] of REFUSED_V4) {
    it(`refuses IPv4 ${addr} (${why})`, () => expect(isRefusedAddress(addr)).toBe(true));
  }
  for (const addr of ALLOWED_V4) {
    it(`allows public IPv4 ${addr}`, () => expect(isRefusedAddress(addr)).toBe(false));
  }
  for (const [addr, why] of REFUSED_V6) {
    it(`refuses IPv6 ${addr} (${why})`, () => expect(isRefusedAddress(addr)).toBe(true));
  }
  for (const addr of ALLOWED_V6) {
    it(`allows public IPv6 ${addr}`, () => expect(isRefusedAddress(addr)).toBe(false));
  }

  it('refuses anything that is not an address', () => {
    for (const s of ['', 'example.com', '1.2.3', '1.2.3.4.5', '256.1.1.1', '01.2.3.4', '1:2:3:4:5:6:7:8:9', ':::', '1::2::3', 'g::1']) {
      expect(isRefusedAddress(s), s).toBe(true);
    }
  });

  it('parses IPv6 with an IPv4 tail and compressed zeros', () => {
    expect(parseIPv6('::ffff:1.2.3.4')).toBe(0xffff01020304n);
    expect(parseIPv6('1::')).toBe(1n << 112n);
    expect(parseIPv6('[::1]')).toBe(1n);
    expect(parseIPv4('1.2.3.4')).toBe(0x01020304);
  });

  it('recognizes IP-literal URL hosts', () => {
    for (const h of ['127.0.0.1', '[::1]', '[::ffff:127.0.0.1]', '8.8.8.8', '2130706433', '0x7f.0x1']) expect(isIpLiteralHost(h), h).toBe(true);
    for (const h of ['example.com', 'login.example.org', 'a1.example', '1password.com']) expect(isIpLiteralHost(h), h).toBe(false);
  });
});
