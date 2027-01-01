import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

// The wallet runs the verifier in browsers and under Hermes, where there is no Node `Buffer`, no `node:` module, no `fs` and no `process`. The same rule
// holds for the press-core modules the verifier imports (the wallet SDK has the same scan over its own source). Comments are ignored.
const here = dirname(fileURLToPath(import.meta.url));
const roots = [join(here, '../src'), join(here, '../../press-core/src')];
const files: string[] = [];
const walk = (dir: string): void => {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p);
    else if (p.endsWith('.ts')) files.push(p);
  }
};
roots.forEach(walk);
const strip = (s: string): string => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`\\])\/\/.*$/gm, '$1');

const NODE_MODULES = 'assert|buffer|child_process|cluster|crypto|dns|events|fs|http|https|net|os|path|perf_hooks|process|readline|stream|string_decoder|tls|url|util|worker_threads|zlib';
const rules: Array<[string, RegExp]> = [
  ['Node Buffer', /(?<![A-Za-z0-9_$])Buffer\b/],
  ['node: import', /(?:from|import|require\()\s*\(?\s*['"]node:/],
  ['Node builtin import', new RegExp(`(?:from|import|require\\()\\s*\\(?\\s*['"](?:${NODE_MODULES})(?:/[^'"]*)?['"]`)],
  ['process global', /(?<![A-Za-z0-9_$.])process\s*\./],
  ['require()', /(?<![A-Za-z0-9_$.])require\s*\(/],
  ['__dirname / __filename', /\b__(?:dirname|filename)\b/],
];

describe('card-verifier/src and press-core/src are browser-safe', () => {
  it('found source files to scan in both roots', () => {
    expect(files.filter((f) => f.includes('/card-verifier/src/')).length).toBeGreaterThan(10);
    expect(files.filter((f) => f.includes('/press-core/src/')).length).toBeGreaterThan(10);
  });

  it.each(rules)('no %s', (_name, re) => {
    const hits = files.filter((f) => re.test(strip(readFileSync(f, 'utf8'))));
    expect(hits).toEqual([]);
  });

  it('the scan itself catches what it is for', () => {
    expect(rules[0]![1].test('Buffer.from(x)')).toBe(true);
    expect(rules[1]![1].test("import { x } from 'node:crypto'")).toBe(true);
    expect(rules[2]![1].test("import fs from 'fs'")).toBe(true);
    expect(rules[3]![1].test('process.env.X')).toBe(true);
    expect(rules[0]![1].test('const unBuffered = 1')).toBe(false);
    expect(strip('const a = 1; // Buffer.from')).not.toContain('Buffer');
  });
});
