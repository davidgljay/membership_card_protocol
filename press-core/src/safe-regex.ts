// SPDX-License-Identifier: Apache-2.0
// C6 (security-review-code-2): a linear-time matcher for the regex subset policy and sub-card patterns may use (PCF 4.8, W71, W79).
// The pattern is compiled to an NFA and run as a state-set simulation, so the cost is at most (states x value length), whatever the pattern.
// Supported: literals, `.`, classes (ranges, negation, \d \w \s and their negations), escapes, `(...)`, `(?:...)`, `|`, `* + ? {n} {n,} {n,m}` (lazy forms are
// read as greedy: only a yes/no answer is wanted), `^` and `$` (no multiline). Refused: back-references, look-around, named groups, \b, \p, flags.
// Text is read as UTF-16 code units, as `new RegExp(src).test(v)` does without the `u` flag.

export const MAX_REGEX_STATES = 2048;
export const MAX_MATCH_STEPS = 4_000_000;
/** R1: limits on compiling. Nesting of groups, nodes in the parsed pattern, and build steps (an empty group costs a step too). */
export const MAX_REGEX_NESTING = 12;
export const MAX_REGEX_NODES = 200;
export const MAX_BUILD_STEPS = 20_000;
/** C6: one budget for all matching done for one card */
export interface MatchBudget { left: number }

type Node =
  | { t: 'set'; test: (c: number) => boolean }
  | { t: 'bol' } | { t: 'eol' }
  | { t: 'cat'; a: Node[] } | { t: 'alt'; a: Node[] }
  | { t: 'rep'; n: Node; min: number; max: number };   // max Infinity = unbounded

export class UnsupportedRegex extends Error { constructor(why: string) { super('UNSUPPORTED_REGEX:' + why); } }

const isDigit = (c: number) => c >= 48 && c <= 57;
const isWord = (c: number) => isDigit(c) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
const isSpace = (c: number) => c === 32 || (c >= 9 && c <= 13) || c === 0xa0 || c === 0x1680 || (c >= 0x2000 && c <= 0x200a) || c === 0x2028 || c === 0x2029 || c === 0x202f || c === 0x205f || c === 0x3000 || c === 0xfeff;
const isLineEnd = (c: number) => c === 10 || c === 13 || c === 0x2028 || c === 0x2029;

function parse(src: string): Node {
  let i = 0, depth = 0, nodes = 0;
  const fail = (w: string): never => { throw new UnsupportedRegex(w); };
  const count = () => { if (++nodes > MAX_REGEX_NODES) fail('too many nodes'); };
  const peek = () => src[i];
  type Ranges = [number, number][];
  const D: Ranges = [[48, 57]], W: Ranges = [[48, 57], [65, 90], [95, 95], [97, 122]];
  const S: Ranges = [[9, 13], [32, 32], [0xa0, 0xa0], [0x1680, 0x1680], [0x2000, 0x200a], [0x2028, 0x2029], [0x202f, 0x202f], [0x205f, 0x205f], [0x3000, 0x3000], [0xfeff, 0xfeff]];
  const complement = (r: Ranges): Ranges => { const o: Ranges = []; let at = 0; for (const [l, h] of r) { if (l > at) o.push([at, l - 1]); at = h + 1; } if (at <= 0xffff) o.push([at, 0xffff]); return o; };
  const classEscape = (n: string): Ranges | null => {
    switch (n) {
      case 'd': return D; case 'D': return complement(D);
      case 'w': return W; case 'W': return complement(W);
      case 's': return S; case 'S': return complement(S);
      default: return null;
    }
  };
  const simpleEscape = (): number => {
    const n = src[i++]; if (n === undefined) return fail('trailing backslash');
    switch (n) {
      case 't': return 9; case 'n': return 10; case 'r': return 13; case 'f': return 12; case 'v': return 11; case '0': return 0;
      case 'x': { const h = /^[0-9a-fA-F]{2}/.exec(src.slice(i)); if (!h) return fail('\\x'); i += 2; return parseInt(h[0], 16); }
      case 'u': { const h = /^[0-9a-fA-F]{4}/.exec(src.slice(i)); if (!h) return fail('\\u'); i += 4; return parseInt(h[0], 16); }
      default:
        if (/[1-9kKbBpPcu]/.test(n)) return fail('escape ' + n);
        if (/[A-Za-z]/.test(n)) return fail('escape ' + n);
        return n.charCodeAt(0);
    }
  };
  const rangeTest = (ranges: Ranges, neg: boolean) => {
    const sorted = ranges.slice().sort((a, b) => a[0] - b[0]); const m: Ranges = [];
    for (const r of sorted) { const last = m[m.length - 1]; if (last && r[0] <= last[1] + 1) last[1] = Math.max(last[1], r[1]); else m.push([r[0], r[1]]); }
    return (c: number) => { let lo = 0, hi = m.length - 1; while (lo <= hi) { const mid = (lo + hi) >> 1; const [l, h] = m[mid]!; if (c < l) hi = mid - 1; else if (c > h) lo = mid + 1; else return !neg; } return neg; };
  };
  const parseClass = (): Node => {
    let neg = false; if (peek() === '^') { neg = true; i++; }
    const parts: Ranges = []; let first = true;
    for (;;) {
      const ch = src[i]; if (ch === undefined) return fail('unterminated class');
      if (ch === ']') { if (first) return fail('empty class'); i++; break; }     // R4: `[]` and `[^]` are an empty class in JavaScript, not a literal `]`
      first = false; count();
      let lo: number;
      if (ch === '\\') { i++; const n = src[i]; const ce = n === undefined ? null : classEscape(n); if (ce) { i++; parts.push(...ce); continue; } if (n === 'b') { i++; lo = 8; } else lo = simpleEscape(); }
      else { lo = ch.charCodeAt(0); i++; }
      if (src[i] === '-' && src[i + 1] !== undefined && src[i + 1] !== ']') {
        i++; let hi: number;
        if (src[i] === '\\') { i++; if (src[i] !== undefined && classEscape(src[i]!)) return fail('range to class'); hi = simpleEscape(); } else { hi = src.charCodeAt(i); i++; }
        if (hi < lo) return fail('bad range');
        parts.push([lo, hi]);
      } else parts.push([lo, lo]);
    }
    return { t: 'set', test: rangeTest(parts, neg) };
  };
  const parseAlt = (): Node => {
    const alts: Node[] = [parseCat()];
    while (peek() === '|') { i++; alts.push(parseCat()); }
    return alts.length === 1 ? alts[0]! : { t: 'alt', a: alts };
  };
  const parseCat = (): Node => {
    const items: Node[] = [];
    while (i < src.length && peek() !== '|' && peek() !== ')') items.push(parseQuant());
    return { t: 'cat', a: items };
  };
  const parseQuant = (): Node => {
    let n = parseAtom();
    for (let once = true; once; once = false) {
      const ch = peek(); let min: number, max: number;
      if (ch === '*') { min = 0; max = Infinity; i++; }
      else if (ch === '+') { min = 1; max = Infinity; i++; }
      else if (ch === '?') { min = 0; max = 1; i++; }
      else if (ch === '{') {
        const m = /^\{(\d{1,4})(,(\d{0,4}))?\}/.exec(src.slice(i));
        if (!m) return fail('literal brace');
        min = Number(m[1]); max = m[2] === undefined ? min : m[3] === '' ? Infinity : Number(m[3]); i += m[0].length;
        if (max < min) return fail('bad count');
      } else break;
      if (peek() === '?') i++;      // lazy: same answer for a yes/no test
      if (n.t === 'bol' || n.t === 'eol') return fail('quantified anchor');
      n = { t: 'rep', n, min, max };
      if (peek() === '*' || peek() === '+' || peek() === '?' || peek() === '{') return fail('nothing to repeat');
    }
    return n;
  };
  const parseAtom = (): Node => {
    count();
    const ch = src[i++]!;
    switch (ch) {
      case '^': return { t: 'bol' };
      case '$': return { t: 'eol' };
      case '.': return { t: 'set', test: (c) => !isLineEnd(c) };
      case '[': return parseClass();
      case '(': {
        if (src[i] === '?') { if (src[i + 1] !== ':') return fail('group kind'); i += 2; }
        if (++depth > MAX_REGEX_NESTING) fail('nesting too deep');
        const n = parseAlt(); if (src[i] !== ')') return fail('unbalanced'); i++; depth--; return n;
      }
      case ')': case '*': case '+': case '?': return fail('misplaced ' + ch);
      case '{': return fail('brace');
      case '\\': {
        const n = src[i]; const ce = n === undefined ? null : classEscape(n);
        if (ce) { i++; return { t: 'set', test: rangeTest(ce, false) }; }
        const c = simpleEscape(); return { t: 'set', test: (x) => x === c };
      }
      default: { const c = ch.charCodeAt(0); return { t: 'set', test: (x) => x === c }; }
    }
  };
  const root = parseAlt();
  if (i < src.length) fail('unbalanced');
  return root;
}

// ---- NFA (Thompson) -----------------------------------------------------------------------------------------------------------------
type St = { k: 'set'; test: (c: number) => boolean; next: number } | { k: 'split'; a: number; b: number } | { k: 'bol'; next: number } | { k: 'eol'; next: number } | { k: 'match' };
export interface Compiled { states: St[]; start: number }

export function compileRegex(src: string): Compiled {
  if (src.length > 256) throw new UnsupportedRegex('too long');
  const ast = parse(src);
  // R1: the size the pattern would expand to, worked out first and without building anything; an empty group counts as one
  const cost = (n: Node): number => {
    switch (n.t) {
      case 'set': case 'bol': case 'eol': return 1;
      case 'cat': { let c = 1; for (const x of n.a) { c += cost(x); if (c > MAX_BUILD_STEPS) return c; } return c; }
      case 'alt': { let c = 1; for (const x of n.a) { c += cost(x) + 1; if (c > MAX_BUILD_STEPS) return c; } return c; }
      case 'rep': { const k = Math.max(1, n.max === Infinity ? n.min + 1 : n.max); return Math.min(MAX_BUILD_STEPS + 1, (cost(n.n) + 1) * k); }
    }
  };
  if (cost(ast) > MAX_REGEX_STATES) throw new UnsupportedRegex('too large');
  let work = 0;
  const states: St[] = [];
  const add = (s: St): number => { if (states.length >= MAX_REGEX_STATES) throw new UnsupportedRegex('too large'); states.push(s); return states.length - 1; };
  // build returns the entry state; `out` is the state that follows
  const build = (n: Node, out: number): number => {
    if (++work > MAX_BUILD_STEPS) throw new UnsupportedRegex('too much work');
    switch (n.t) {
      case 'set': return add({ k: 'set', test: n.test, next: out });
      case 'bol': return add({ k: 'bol', next: out });
      case 'eol': return add({ k: 'eol', next: out });
      case 'cat': { let nx = out; for (let j = n.a.length - 1; j >= 0; j--) nx = build(n.a[j]!, nx); return nx; }
      case 'alt': { const entries = n.a.map((x) => build(x, out)); let e = entries[entries.length - 1]!; for (let j = entries.length - 2; j >= 0; j--) e = add({ k: 'split', a: entries[j]!, b: e }); return e; }
      case 'rep': {
        let nx = out;
        if (n.max === Infinity) {
          const sp = add({ k: 'split', a: -1, b: out }); (states[sp] as { a: number }).a = build(n.n, sp);
          nx = sp; for (let j = 0; j < n.min; j++) nx = build(n.n, nx);
          return nx;
        }
        for (let j = n.max - n.min; j > 0; j--) { const e = build(n.n, nx); nx = add({ k: 'split', a: e, b: out }); }   // optional copies, each skippable to the end
        for (let j = 0; j < n.min; j++) nx = build(n.n, nx);
        return nx;
      }
    }
  };
  const m = add({ k: 'match' });
  const start = build(ast, m);
  return { states, start };
}

/** `new RegExp(src).test(value)` for the supported subset, in time at most (states x value length), with a step budget. Throws `UnsupportedRegex` otherwise. */
export function safeRegexTest(src: string, value: string, c: Compiled = compileRegex(src), budget?: MatchBudget): boolean {
  const { states, start } = c; const n = value.length;
  let steps = 0;
  const spend = () => {
    if (++steps > MAX_MATCH_STEPS) throw new UnsupportedRegex('step budget');
    if (budget && --budget.left < 0) throw new UnsupportedRegex('card budget');
  };
  let cur = new Set<number>(), nxt = new Set<number>();
  const mark = new Uint32Array(states.length).fill(0xffffffff);
  const stack: number[] = [];
  // add the closure of `s` at position `pos` to `into`
  const close = (s0: number, pos: number, into: Set<number>, gen: number) => {
    stack.push(s0);
    while (stack.length) {
      const s = stack.pop()!;
      if (mark[s] === gen) continue; mark[s] = gen;
      spend();
      const st = states[s]!;
      if (st.k === 'split') { stack.push(st.b, st.a); }
      else if (st.k === 'bol') { if (pos === 0) stack.push(st.next); }
      else if (st.k === 'eol') { if (pos === n) stack.push(st.next); }
      else into.add(s);
    }
  };
  for (let pos = 0; pos <= n; pos++) {
    close(start, pos, cur, pos * 2);           // an unanchored search may begin at every position (^ stops it past 0)
    for (const s of cur) if (states[s]!.k === 'match') return true;
    if (pos === n) break;
    const ch = value.charCodeAt(pos); nxt.clear();
    for (const s of cur) {
      spend();
      const st = states[s]!; if (st.k === 'set' && st.test(ch)) close(st.next, pos + 1, nxt, pos * 2 + 1);
    }
    [cur, nxt] = [nxt, cur];
  }
  return false;
}
