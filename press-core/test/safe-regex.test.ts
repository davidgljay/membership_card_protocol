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

// security-review-code-3 R1 and C6: compiling is bounded too, and a class costs the same as a literal.
describe('compile bounds (R1)', () => {
  it('nested repeats of an empty group are refused fast', () => {
    for (const src of ['(((){999}){999}){99}', '(((){999}){999}){999}', '((((){9999}){9999}){9999}){9999}', '((((((){9999}){9999}){9999}){9999}){9999}){9999}']) {
      const t = Date.now();
      expect(() => compileRegex(src), src).toThrow(/UNSUPPORTED_REGEX/);
      expect(isLinearTimeRegex(src)).toBe(false);
      expect(Date.now() - t, src).toBeLessThan(100);
    }
  });
  it('deep nesting and a node count above the limit are refused', () => {
    expect(() => compileRegex('('.repeat(40) + 'a' + ')'.repeat(40))).toThrow(/nesting/);
    expect(() => compileRegex('a'.repeat(250))).toThrow();
    expect(compileRegex('^(a|b)+$')).toBeTruthy();
  });
  it('the work done compiling is counted, not only the states kept', () => {
    const t = Date.now();
    expect(() => compileRegex('((){2000}){2000}')).toThrow(/UNSUPPORTED_REGEX/);
    expect(Date.now() - t).toBeLessThan(100);
  });
});
describe('classes and the card budget (C6)', () => {
  const big = '[' + Array.from({ length: 80 }, (_, i) => String.fromCharCode(0x4e00 + i * 3) + String.fromCharCode(0x4e00 + i * 3 + 1)).join('') + ']{999}b';
  it('a large class matches like RegExp', () => {
    const cls = '[a-ce-gi-k\\d_x-z]'; const re = new RegExp('^' + cls + '+$');
    for (const v of ['abc', 'dfg', 'k9_z', 'h', '']) expect(safeRegexTest('^' + cls + '+$', v)).toBe(re.test(v));
    expect(safeRegexTest('^[^a-c\\s]+$', 'xyz')).toBe(true); expect(safeRegexTest('^[^a-c\\s]+$', 'x z')).toBe(false);
  });
  it('a shared budget refuses with BUDGET and stays fast', () => {
    const budget = { left: 300_000 }; const t = Date.now(); let thrown = '';
    for (let i = 0; i < 40; i++) { try { safeRegexTest(big, 'a'.repeat(4096), undefined, budget); } catch (e) { thrown = (e as Error).message; break; } }
    expect(thrown).toMatch(/budget/); expect(Date.now() - t).toBeLessThan(1000);
  });
  it('the cost of one test of the large-class pattern on 4096 characters is small', () => {
    const t = Date.now(); try { safeRegexTest(big, 'a'.repeat(4096)); } catch { /* budget is fine */ }
    expect(Date.now() - t).toBeLessThan(400);
  });
});
