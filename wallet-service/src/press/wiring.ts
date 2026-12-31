// SPDX-License-Identifier: Apache-2.0
/**
 * Startup wiring of the press ports (step 6.2/6.3). A `card_migration` is accepted only when the wallet service can read the card's DID log from the
 * press and check it against the governance-pinned press keys (`CardKeyResolver`, card-verifier; src/federation/binding.ts). Nothing supplied that
 * resolver outside tests, so in a real deployment every migration was refused. `wirePressPorts` builds it from `PRESS_URL` and the pinned keys
 * (`PRESS_NET`, `PRESS_ID`, `PRESS_CERT_KEY`, `PRESS_ATTEST_KEY`) and hands it to `setPressPorts`.
 *
 * Fail closed: without `PRESS_URL`, or without the pinned keys, no resolver is set, the log says so, and a migration is refused (401, "no card key
 * resolver"). Nothing here weakens the check in binding.ts.
 *
 * Anonymity is as in readers.ts: `PRESS_URL` is the OHTTP gateway's or Tor's address for the press; the resolver reads through the same HTTP client
 * and sends nothing the route does not need.
 */
import type { WalletServiceConfig } from '../config.js';
import { CardKeyResolver } from '../../../card-verifier/src/ports.js';
import { HttpPress } from './http-client.js';
import { setPressPorts } from './readers.js';

export interface PressWiringLog { info(message: string): void; error(message: string): void }
export type PressWiring = { wired: true } | { wired: false; reason: 'PRESS_URL_NOT_SET' | 'PRESS_PINS_NOT_SET' };

const consoleLog: PressWiringLog = { info: (m) => console.info(m), error: (m) => console.error(m) };
let wiredFor: string | null = null;
/** the last refusal logged, so a route that calls `wirePressPorts` on every request does not repeat the same startup line */
let refusalLogged: string | null = null;

/** Test-only: forget what was wired (readers.ts `resetPressReaders` clears the ports themselves). */
export function resetPressWiring(): void { wiredFor = null; refusalLogged = null; }

export function wirePressPorts(config: Pick<WalletServiceConfig, 'PRESS_URL' | 'PRESS_PINS'>, deps: { log?: PressWiringLog; fetch?: typeof fetch; now?: () => number } = {}): PressWiring {
  const log = deps.log ?? consoleLog;
  const url = config.PRESS_URL;
  if (!url) {
    if (refusalLogged !== 'url') log.error('Wallet service: PRESS_URL is not set, so no card key resolver is wired; card migrations are refused (401) until it is set.');
    refusalLogged = 'url';
    return { wired: false, reason: 'PRESS_URL_NOT_SET' };
  }
  const pins = config.PRESS_PINS;
  if (!pins) {
    if (refusalLogged !== 'pins') log.error('Wallet service: PRESS_URL is set but PRESS_NET, PRESS_ID, PRESS_CERT_KEY and PRESS_ATTEST_KEY (the governance-pinned press keys) are not; no card key resolver is wired and card migrations are refused (401).');
    refusalLogged = 'pins';
    return { wired: false, reason: 'PRESS_PINS_NOT_SET' };
  }
  const fingerprint = JSON.stringify([url, pins.net, pins.id, Buffer.from(pins.cert).toString('base64url'), Buffer.from(pins.attest).toString('base64url')]);
  if (wiredFor === fingerprint) return { wired: true };
  const http = new HttpPress({ baseUrl: url, ...(deps.fetch ? { fetch: deps.fetch } : {}) });
  const cardKeys = new CardKeyResolver(
    { net: pins.net, pressId: pins.id, presses: [{ id: pins.id, cert: pins.cert, attest: pins.attest }], trustedRoots: [], now: deps.now ?? (() => Date.now()) },
    { registry: http as never, blobs: http as never },
  );
  setPressPorts({ cardKeys });
  wiredFor = fingerprint;
  log.info(`Wallet service: card key resolver wired for press ${pins.id} (${url}); card migrations are accepted when the card's DID log verifies.`);
  return { wired: true };
}
