import { defineSuite } from './suite.js';
import { TestNodePress } from '../adapters/node.js';
import { SEEDS } from './world.js';

defineSuite('node adapter (better-sqlite3 + mutex)', async () => new TestNodePress(SEEDS) as never);
