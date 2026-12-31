/**
 * Production wiring seam for the press and verifier client interfaces
 * (step 6.2). Mirrors `matrix/card-chain-verifier.ts`: nothing in this
 * service implements `RegistryReader` over the wire yet (the press has no HTTP
 * layer in alpha step 5.x), so rather than invent a transport here, the route
 * handlers read through whatever was set at startup, and until then answer with
 * a structured code, never a silent allow.
 *
 * Anonymity: the wallet service reaches a press only through the OHTTP gateway
 * or Tor. Whatever is set here must do the same; this module adds no plaintext
 * proxy and no direct connection of its own, and `config.ts` has no press URL
 * for it to open.
 */
import type { WalletServiceConfig } from '../config.js';
import type { PressReaders } from './interfaces.js';

export const PRESS_NOT_CONFIGURED = 'PRESS_NOT_CONFIGURED';

let current: PressReaders | null = null;

/** Sets the readers for this process (startup wiring, and tests injecting fakes). */
export function setPressReaders(readers: PressReaders | null): void {
  current = readers;
}

/** Test-only: clears the readers so a fresh fake can be injected. */
export function resetPressReaders(): void {
  current = null;
}

/** Returns the process-wide readers, or null when none are wired (callers answer `PRESS_NOT_CONFIGURED`). `_config` keeps call sites stable for the eventual real wiring. */
export function getPressReaders(_config: WalletServiceConfig): PressReaders | null {
  return current;
}
