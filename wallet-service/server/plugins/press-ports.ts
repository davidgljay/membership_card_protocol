/**
 * Startup wiring of the press ports (src/press/wiring.ts): builds the card key resolver from PRESS_URL and the pinned press keys so a
 * card_migration can be accepted. Without them it logs why and migrations stay refused (fail closed). A malformed PRESS_URL or pinned key stops
 * startup, as for the other settings. Only these settings are read here (the rest of the configuration is loaded on first use, as in
 * fetch-allow-private-guard.ts); the announce route repeats the idempotent call in case a Worker had no settings at module load.
 */
import { parsePressPins, parsePressUrl } from '../../src/config.js';
import { wirePressPorts } from '../../src/press/wiring.js';

export default defineNitroPlugin(() => {
  try {
    wirePressPorts({
      PRESS_URL: parsePressUrl(process.env['PRESS_URL'] || undefined, process.env['PRESS_GATEWAY_HOSTS']),
      PRESS_PINS: parsePressPins(process.env),
    });
  } catch (err) {
    console.error(`Wallet service startup error: ${(err as Error).message}`);
    process.exit(1);
  }
});
