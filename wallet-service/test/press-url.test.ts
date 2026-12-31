// SPDX-License-Identifier: Apache-2.0
// L7 (code review): PRESS_URL must name a Tor address or a gateway the operator listed; a plain press address would expose the wallet service.
import { describe, it, expect } from 'vitest';
import { parsePressUrl } from '../src/config.js';

describe('L7: PRESS_URL is a gateway or Tor address', () => {
  it('unset is allowed; a Tor address and a listed gateway pass; a plain address, a bad scheme and an unlisted host are refused', () => {
    expect(parsePressUrl(undefined, undefined)).toBeUndefined();
    expect(parsePressUrl('http://abcdefghijklmnop.onion/', undefined)).toBe('http://abcdefghijklmnop.onion/');
    expect(parsePressUrl('https://gw.example.net/p', 'gw.example.net, other.example.net')).toBe('https://gw.example.net/p');
    expect(() => parsePressUrl('https://press.example.com', undefined)).toThrow(/PRESS_URL/);
    expect(() => parsePressUrl('https://press.example.com', 'gw.example.net')).toThrow(/PRESS_URL/);
    expect(() => parsePressUrl('ftp://x.onion', undefined)).toThrow(/PRESS_URL/);
    expect(() => parsePressUrl('not a url', undefined)).toThrow(/PRESS_URL/);
  });
});
