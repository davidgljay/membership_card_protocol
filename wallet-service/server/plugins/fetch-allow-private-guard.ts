/**
 * Startup guard for FETCH_ALLOW_PRIVATE_FOR_TESTS (wallet.md §7.9 `GET /fetch`).
 * Configuration is otherwise loaded on first use; this one flag is checked as
 * the server starts, so a misconfigured deployment never serves a request.
 */

import { parseFetchAllowPrivate } from '../../src/config.js';

export default defineNitroPlugin(() => {
  try {
    parseFetchAllowPrivate(process.env);
  } catch (err) {
    console.error(`Wallet service startup error: ${(err as Error).message}`);
    process.exit(1);
  }
});
