import { defineConfig } from 'vitest/config';
import { cloudflareTest } from '@cloudflare/vitest-pool-workers';

// Two projects, one suite: the press as the Node adapter behind a real HTTP server, and as the Durable Object adapter in workerd behind the Worker.
export default defineConfig({
  test: {
    projects: [
      { resolve: { alias: { '@membership-card-protocol/app-sdk': new URL('../../app-sdk/packages/app-sdk/src/press/index.ts', import.meta.url).pathname } }, test: { name: 'node', include: ['test/node.test.ts'], environment: 'node', testTimeout: 120000 } },
      {
        resolve: { alias: { '@membership-card-protocol/app-sdk': new URL('../../app-sdk/packages/app-sdk/src/press/index.ts', import.meta.url).pathname } },
        plugins: [cloudflareTest({ wrangler: { configPath: '../../press-service/wrangler.test.jsonc' } })],
        test: { name: 'do', include: ['test/do.test.ts'], testTimeout: 120000 },
      },
    ],
  },
});
