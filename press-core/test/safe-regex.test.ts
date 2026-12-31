// SPDX-License-Identifier: Apache-2.0
// C6 (security-review-code-2): the pattern matcher is linear whatever the pattern, and agrees with RegExp on the supported subset.
import { describe, it, expect } from 'vitest';
import { safeRegexTest, compileRegex, isLinearTimeRegex } from '../src/index.js';

describe('safeRegexTest', () => {
  const cases: [string, string[]][] = [
    ['^[a-z]+@[a-z]+\\.[a-z]{2,4}$', ['a@b.com', 'a@b.c', 'A@b.com', 'ab@cd.example']],
    ['^(admin|mod(erator)?)$', ['admin', 'mod', 'moderator', 'modera', 'xadmin']],
    ['^\\d{3}-\\d{4}$', ['555-1234', '55-1234', '555-12345']],
    ['abc', ['xabcx', 'ab', '']], ['^a*$', ['', 'aaa', 'aab']], ['^.*!$', ['hi!', 'hi', '!\n']],
    ['^[^x]+$', ['abc', 'axc']], ['^(?:ab)+c?$', ['abab', 'ababc', 'aba']], ['^a{2}b{0,1}$', ['aa', 'aab', 'aabb', 'a']], ['^\\w+\\s\\S+$', ['a b', 'a  ', 'a bc']],
    ['^(a*)*$', ['aaaa', 'aaab']], ['^(a|b)*abb$', ['abb', 'aabb', 'ab']], ['x?y', ['y', 'xy', 'z']],
  ];
  for (const [src, vals] of cases) it(src, () => { for (const v of vals) expect(safeRegexTest(src, v), `${src} on ${JSON.stringify(v)}`).toBe(new RegExp(src).test(v)); });

  it('the review patterns finish at once on the longest value', () => {
    for (const src of ['^.*.*.*!$', '^.*.*.*.*.*.*!$', '^(a+)+$', '^(.*a){12}$']) {
      const t = Date.now(); const r = safeRegexTest(src, 'a'.repeat(4096));
      expect(r === false || src === '^(a+)+$' || src === '^(.*a){12}$').toBe(true);
      expect(Date.now() - t, src).toBeLessThan(2000);
    }
  });
  it('unsupported constructs are refused to compile', () => {
    for (const src of ['(a)\\1', '(?=a)', '(?<n>a)', '\\bx', '\\p{L}', 'a{2', '(', 'a**', 'x'.repeat(257)]) expect(() => compileRegex(src), src).toThrow();
  });
  it('isLinearTimeRegex also requires a pattern the engine can run', () => {
    expect(isLinearTimeRegex('^a+$')).toBe(true);
    expect(isLinearTimeRegex('\\bword')).toBe(false);
    expect(isLinearTimeRegex('^(a+)+$')).toBe(false);
  });
});
