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
