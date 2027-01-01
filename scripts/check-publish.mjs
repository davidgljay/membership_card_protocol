#!/usr/bin/env node
// Pre-publish readiness check for a package directory (run from inside it, after `npm run build`):
//   1. `npm pack --dry-run` lists the built dist files (and no src/test files);
//   2. the built .js/.d.ts contain no Buffer / node: / Node-builtin imports (comments ignored);
//   3. the packed tarball installs into an empty project and imports in plain Node (ESM).
// It never publishes. Used by `npm run check:publish` in press-core and card-verifier.
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const dir = process.cwd();
const pkg = JSON.parse(fs.readFileSync('package.json', 'utf8'));
const fail = (m) => { console.error(`check-publish FAILED (${pkg.name}): ${m}`); process.exit(1); };
if (!fs.existsSync('dist')) fail('dist/ missing; run `npm run build` first');

// 1. pack listing
const packOut = execFileSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], { encoding: 'utf8' });
const files = JSON.parse(packOut)[0].files.map((f) => f.path);
const dist = files.filter((f) => f.startsWith('dist/'));
if (dist.length < 10) fail(`only ${dist.length} dist files in the tarball`);
const entry = pkg.main.replace(/^\.\//, '');
if (!files.includes(entry)) fail(`main ${entry} not in tarball`);
if (!files.includes(pkg.types.replace(/^\.\//, ''))) fail('types entry not in tarball');
const stray = files.filter((f) => !(f.startsWith('dist/') || ['package.json', 'README.md', 'LICENSE'].includes(f)));
if (stray.length) fail(`unexpected files in tarball: ${stray.join(', ')}`);

// 2. browser-safety scan of the built output
const strip = (s) => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`\\])\/\/.*$/gm, '$1');
const BUILTINS = 'assert|buffer|child_process|cluster|crypto|dns|events|fs|http|https|net|os|path|perf_hooks|process|readline|stream|string_decoder|tls|url|util|worker_threads|zlib';
const rules = [
  ['Buffer', /(?<![A-Za-z0-9_$])Buffer\b/],
  ['node: import', /(?:from|import|require\()\s*\(?\s*['"]node:/],
  ['Node builtin import', new RegExp(`(?:from|import|require\\()\\s*\\(?\\s*['"](?:${BUILTINS})(?:/[^'"]*)?['"]`)],
  ['process global', /(?<![A-Za-z0-9_$.])process\s*\./],
];
for (const f of dist.filter((x) => /\.(js|d\.ts)$/.test(x))) {
  const text = strip(fs.readFileSync(f, 'utf8'));
  for (const [name, re] of rules) if (re.test(text)) fail(`${f} contains ${name}`);
}

// 3. plain-Node ESM import of the packed tarball, installed into an empty temp project exactly as a consumer would
//    (so missing `dependencies` entries are caught too).
import os from 'node:os';
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'check-publish-'));
try {
  const packed = JSON.parse(execFileSync('npm', ['pack', '--json', '--ignore-scripts', '--pack-destination', tmp], { encoding: 'utf8' }))[0].filename;
  fs.writeFileSync(path.join(tmp, 'package.json'), '{"name":"consumer","private":true,"type":"module"}');
  execFileSync('npm', ['install', '--ignore-scripts', '--no-audit', '--no-fund', path.join(tmp, packed)], { cwd: tmp, stdio: 'pipe' });
  const probe = `const m = await import(${JSON.stringify(pkg.name)}); if (Object.keys(m).length === 0) process.exit(3); console.log(Object.keys(m).length);`;
  const n = execFileSync('node', ['--input-type=module', '-e', probe], { cwd: tmp, encoding: 'utf8' }).trim();
  console.log(`check-publish OK (${pkg.name}): ${dist.length} dist files in tarball, browser-safe scan clean, installed tarball imports in plain Node with ${n} exports`);
} catch (e) {
  fail(`tarball install/import failed: ${String(e.stderr || e.message).slice(0, 800)}`);
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
