// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

describe('runtime-neutral core', () => {
  const src = join(dirname(fileURLToPath(import.meta.url)), '..', 'src');
  const files = readdirSync(src).filter((f) => f.endsWith('.ts'));
  it('no Buffer, no node: imports, no process, no fs in src', () => {
    for (const f of files) {
      const text = readFileSync(join(src, f), 'utf8').replace(/\/\/.*$/gm, '');
      expect(/\bBuffer\b/.test(text), f + ' Buffer').toBe(false);
      expect(/from 'node:|require\(/.test(text), f + ' node import').toBe(false);
      expect(/\bprocess\./.test(text), f + ' process').toBe(false);
    }
  });
  it('every source file carries the SPDX Apache-2.0 header', () => {
    for (const f of files) expect(readFileSync(join(src, f), 'utf8').startsWith('// SPDX-License-Identifier: Apache-2.0'), f).toBe(true);
  });
});
