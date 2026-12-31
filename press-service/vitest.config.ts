import { defineConfig } from 'vitest/config';
import { cloudflareTest } from '@cloudflare/vitest-pool-workers';

export default defineConfig({
  test: {
    projects: [
      { test: { name: 'node', include: ['test/node.test.ts', 'test/unit/*.test.ts'], environment: 'node', testTimeout: 120000 } },
      {
        plugins: [cloudflareTest({ wrangler: { configPath: './wrangler.test.jsonc' } })],
        test: { name: 'do', include: ['test/do.test.ts'], testTimeout: 120000 },
      },
    ],
  },
});
