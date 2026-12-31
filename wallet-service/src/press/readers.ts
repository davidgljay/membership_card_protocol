/**
 * Production wiring seam for the press and verifier client interfaces
 * (steps 6.2 and 6.3). Route handlers read through the readers set at startup
 * (`setPressReaders`, tests) or built from `PRESS_URL` over the press HTTP
 * layer (`http-client.ts`); with neither they answer a structured code, never a
 * silent allow.
 *
 * Anonymity: the wallet service reaches a press only through the OHTTP gateway
 * or Tor. Whatever is set here must do the same; this module adds no plaintext
 * proxy of its own. `PRESS_URL` must be the address the gateway (or the Tor
 * hidden service) gives the press; the HTTP client sends no identifier, no
 * cookie and no header the route does not need.
 */
import type { WalletServiceConfig } from '../config.js';
import type { ContentKeySource, PressReaders } from './interfaces.js';
import { HttpPress } from './http-client.js';

export const PRESS_NOT_CONFIGURED = 'PRESS_NOT_CONFIGURED';

let current: PressReaders | null = null;
let ports: Pick<PressReaders, 'opener' | 'cardKeys'> = {};
let built: { url: string; readers: PressReaders } | null = null;
/** The wallet service holds no content key: whatever needs a key is given it by the caller. */
const noKeys: ContentKeySource = { async keyFor() { return null; } };

/**
 * Step 6.3: the verifier ports (`CardOpener`, `CardKeyResolver`, supplied by card-verifier, which needs the governance-pinned press keys) are
 * wired by the deployment at startup. Without them a route that needs one answers PRESS_NOT_CONFIGURED, as before.
 */
export function setPressPorts(p: Pick<PressReaders, 'opener' | 'cardKeys'>): void {
  ports = p;
  built = null;
}

/** Sets the readers for this process (startup wiring, and tests injecting fakes). */
export function setPressReaders(readers: PressReaders | null): void {
  current = readers;
}

/** Test-only: clears the readers so a fresh fake can be injected. */
export function resetPressReaders(): void {
  current = null; ports = {}; built = null;
}

/** Returns the process-wide readers, or null when none are wired (callers answer `PRESS_NOT_CONFIGURED`). `_config` keeps call sites stable for the eventual real wiring. */
export function getPressReaders(config: WalletServiceConfig): PressReaders | null {
  if (current) return current;
  const url = config.PRESS_URL;
  if (!url) return null;
  if (!built || built.url !== url) {
    // The URL is the OHTTP gateway's or Tor's address for the press (see the header comment); the client sends nothing the route does not need.
    const http = new HttpPress({ baseUrl: url });
    built = { url, readers: { registry: http, blobs: http, keys: noKeys, ...ports } };
  }
  return built.readers;
}
