// SPDX-License-Identifier: Apache-2.0
import { mkdirSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { generateFixtures } from './fixtures.js';

const dir = join(dirname(fileURLToPath(import.meta.url)), '..', 'fixtures');
mkdirSync(dir, { recursive: true });
for (const [name, value] of Object.entries(await generateFixtures())) writeFileSync(join(dir, name + '.json'), JSON.stringify(value, null, 2) + '\n');
console.log('fixtures written to', dir);
