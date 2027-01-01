// SPDX-License-Identifier: Apache-2.0
// Tests 159, 195, 229 (library side): committed fixtures equal freshly generated ones; the second
// implementation (fixtures/second_impl.py) reproduces them when python3 with `cryptography` is available.
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { generateFixtures } from '../scripts/fixtures.js';

const dir = join(dirname(fileURLToPath(import.meta.url)), '..', 'fixtures');

describe('byte-vector fixtures (test 159)', () => {
  it('committed fixtures match a fresh deterministic generation, file for file', async () => {
    const fresh = await generateFixtures();
    const files = readdirSync(dir).filter((f) => f.endsWith('.json')).map((f) => f.replace(/\.json$/, '')).sort();
    expect(files).toEqual(Object.keys(fresh).sort());
    for (const name of files) expect(JSON.parse(readFileSync(join(dir, name + '.json'), 'utf8')), name).toEqual(JSON.parse(JSON.stringify(fresh[name])));
  });
  it('every fixture file has a spec reference', () => {
    for (const f of readdirSync(dir).filter((x) => x.endsWith('.json'))) {
      const j = JSON.parse(readFileSync(join(dir, f), 'utf8'));
      if (f !== 'objects.json' && !f.startsWith('did-')) expect(j.spec, f).toMatch(/PCF/);
    }
  });
});

describe('second implementation (tests 195, 229)', () => {
  const py = spawnSync('python3', ['-c', 'import cryptography'], { encoding: 'utf8' });
  const run = py.status === 0 ? it : it.skip;
  run('python3 fixtures/second_impl.py reproduces every hash input, layout and canonical form', () => {
    const r = spawnSync('python3', ['-I', join(dir, 'second_impl.py')], { encoding: 'utf8' });
    expect(r.stdout.split('\n').filter((l) => l.startsWith('FAIL'))).toEqual([]);
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/\b0 failures/);
  });
});
