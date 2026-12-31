import { afterAll } from 'vitest';
import { TestNodePress } from '../../../press-service/adapters/node.js';
import { servePress } from '../../../press-service/adapters/node-http.js';
import { SEEDS } from '../../../press-service/test/world.js';
import { defineE2E } from './e2e-suite.js';

const servers: { close(): Promise<void> }[] = [];
afterAll(async () => { for (const s of servers) await s.close(); });

// the Node adapter behind a real HTTP server on a local port: every message crosses a socket
defineE2E('end to end over HTTP against the Node adapter (real server)', async () => {
  const press = new TestNodePress(SEEDS);
  const srv = await servePress(press as never); servers.push(srv);
  return { send: async (r: Request) => fetch(r.url.replace('http://press.test', srv.url), { method: r.method, headers: r.headers, body: r.method === 'GET' ? undefined : await r.text() }), hooks: press, base: 'http://press.test' };
});
