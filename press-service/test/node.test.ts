import { defineSealingSuite } from './sealing-suite.js';
import { defineOfferSuite } from './offer-suite.js';
import { defineSubcardSuite } from './subcard-suite.js';
import { defineSuite } from './suite.js';
import { TestNodePress } from '../adapters/node.js';
import { SEEDS } from './world.js';

defineSuite('node adapter (better-sqlite3 + mutex)', async () => new TestNodePress(SEEDS) as never);
import { defineGovSuite } from './gov-suite.js';
defineGovSuite('governance on the node adapter', async () => new TestNodePress(SEEDS) as never);
import { defineTakeoverSuite } from './takeover-suite.js';
import { defineBackupSuite } from './backup-suite.js';
import { defineIssuedSuite } from './issued-suite.js';
import { defineRecoverySuite } from './recovery-suite.js';
defineRecoverySuite('recovery requests on the node adapter', async () => new TestNodePress(SEEDS) as never);
import { defineLimitsSuite } from './limits-suite.js';
defineLimitsSuite('limits and successor links on the node adapter', async () => new TestNodePress(SEEDS) as never);

defineIssuedSuite('issued-card index on the node adapter', async () => new TestNodePress(SEEDS) as never);

defineBackupSuite('backup and restore on the node adapter', async () => new TestNodePress(SEEDS) as never);

defineTakeoverSuite('standby takeover on the node adapter', async () => new TestNodePress(SEEDS) as never);
defineSubcardSuite('sub-cards on the node adapter', async () => new TestNodePress(SEEDS) as never);
defineOfferSuite('open offers on the node adapter', async () => new TestNodePress(SEEDS) as never);
import { definePolicySuite } from './policy-suite.js';
definePolicySuite('policy reader on the node adapter', async () => new TestNodePress(SEEDS) as never);
defineSealingSuite('sealing keys on the node adapter', async () => new TestNodePress(SEEDS) as never);

import { defineHttpSuite } from './http-suite.js';
import { handleHttp } from '../src/http.js';
import { servePress } from '../adapters/node-http.js';
const rigFor = (press: TestNodePress) => ({ send: (r: Request) => handleHttp(press as never, r, { clientAddr: (q) => q.headers.get('x-test-client') ?? undefined }), hooks: press, base: 'http://press.test' });
defineHttpSuite('HTTP layer on the node adapter (handler)', async () => rigFor(new TestNodePress(SEEDS)));
const servers: { close(): Promise<void> }[] = [];
import { afterAll } from 'vitest';
afterAll(async () => { for (const s of servers) await s.close(); });
defineHttpSuite('HTTP layer on the node adapter (real HTTP server)', async () => {
  const press = new TestNodePress(SEEDS);
  const srv = await servePress(press as never, { clientAddr: (q) => q.headers.get('x-test-client') ?? undefined }); servers.push(srv);
  return { send: async (r: Request) => fetch(r.url.replace('http://press.test', srv.url), { method: r.method, headers: r.headers, body: r.method === 'GET' ? undefined : await r.text() }), hooks: press, base: 'http://press.test' };
});
import { defineReviewSuite } from './review-suite.js';
defineReviewSuite('code review findings on the node adapter', async () => new TestNodePress(SEEDS) as never);
import { defineRound6Suite } from './round6-suite.js';
import { defineStateSuite } from './state-suite.js';
defineStateSuite('press state redesign on the node adapter', async () => new TestNodePress(SEEDS) as never);
defineRound6Suite('round 6 findings on the node adapter', async () => new TestNodePress(SEEDS) as never);
import { defineRound7Suite } from './round7-suite.js';
defineRound7Suite('round 7 findings on the node adapter', async () => new TestNodePress(SEEDS) as never);
import { defineRound9Suite } from './round9-suite.js';
defineRound9Suite('round 9 findings on the node adapter', async () => new TestNodePress(SEEDS) as never);
