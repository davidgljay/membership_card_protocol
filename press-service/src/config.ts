// SPDX-License-Identifier: Apache-2.0
import { genRecipient, sigKeygen, unhex } from '../../press-core/src/index.js';
import type { Hooks, PolicyProvider, PressConfig } from './types.js';

export interface Seeds { PRESS_ID: string; NET: string; PRESS_CERT_SEED: string; PRESS_ATTEST_SEED: string; PRESS_SEAL_SEED: string; PRESS_STORAGE_KEY: string }
/** Keys come from 32-byte hex seeds (secrets in a real deployment; the vars of wrangler.jsonc are test values). */
export function configFromSeeds(s: Seeds, hooks: Hooks, policies: PolicyProvider, debug = false): PressConfig {
  return {
    net: s.NET, pressId: s.PRESS_ID, govVersion: 1,
    certKey: sigKeygen(unhex(s.PRESS_CERT_SEED, 32)), attestKey: sigKeygen(unhex(s.PRESS_ATTEST_SEED, 32)),
    sealing: genRecipient(unhex(s.PRESS_SEAL_SEED, 32)), storageKey: unhex(s.PRESS_STORAGE_KEY, 32), policies, hooks, debug,
  };
}

/** Test hook helper: give a press the keys and id of another seed set (a standby is built from its own seeds in a real deployment). */
export function applySeeds(cfg: PressConfig, s: Seeds) {
  const k = configFromSeeds(s, cfg.hooks, cfg.policies, cfg.debug);
  cfg.pressId = k.pressId; cfg.certKey = k.certKey; cfg.attestKey = k.attestKey; cfg.sealing = k.sealing; cfg.storageKey = k.storageKey;
}
