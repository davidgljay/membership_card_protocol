// SPDX-License-Identifier: Apache-2.0
import { genRecipient, sigKeygen, unb64u, unhex, type GovRecord } from '../../press-core/src/index.js';
import type { Hooks, PolicyProvider, PressConfig } from './types.js';

export interface Seeds { PRESS_ID: string; NET: string; PRESS_CERT_SEED: string; PRESS_ATTEST_SEED: string; PRESS_SEAL_SEED: string; PRESS_STORAGE_KEY: string; /** the built-in governance record, as JSON (production) */ GENESIS?: string; /** M8: comma-separated addresses of the OHTTP gateway in front of the press */ GATEWAY_ADDRS?: string; /** base64url public key of the operator: the only key whose `init` and `restore` commands leave CLOSED (required in production) */ OPERATOR_PUBLIC_KEY?: string }
/** C7: a seed of one repeated byte (the values in the test configuration, `0a0a...`) is public. A production press refuses it. */
export function assertNoPublicSeeds(s: Seeds) {
  for (const k of ['PRESS_CERT_SEED', 'PRESS_ATTEST_SEED', 'PRESS_SEAL_SEED', 'PRESS_STORAGE_KEY'] as const) {
    const v = unhex(s[k], 32);
    if (v.every((b) => b === v[0])) throw new Error('PUBLIC_TEST_SEED:' + k);
  }
}
/** The built-in governance record of a production press, from the `GENESIS` variable. */
export const genesisFromSeeds = (s: Seeds): GovRecord | undefined => (s.GENESIS ? (JSON.parse(s.GENESIS) as GovRecord) : undefined);
/** Keys come from 32-byte hex seeds (secrets in a real deployment; the vars of wrangler.jsonc are test values). */
export function configFromSeeds(s: Seeds, hooks: Hooks, policies: PolicyProvider, debug = false): PressConfig {
  return {
    net: s.NET, pressId: s.PRESS_ID, govVersion: 1,
    certKey: sigKeygen(unhex(s.PRESS_CERT_SEED, 32)), attestKey: sigKeygen(unhex(s.PRESS_ATTEST_SEED, 32)),
    sealing: genRecipient(unhex(s.PRESS_SEAL_SEED, 32)), storageKey: unhex(s.PRESS_STORAGE_KEY, 32), policies, hooks, debug,
    ...(s.OPERATOR_PUBLIC_KEY ? { operatorKey: unb64u(s.OPERATOR_PUBLIC_KEY) } : {}),
    ...(s.GATEWAY_ADDRS ? { gatewayAddrs: s.GATEWAY_ADDRS.split(',').map((x) => x.trim()).filter(Boolean) } : {}),
  };
}

/** Test hook helper: give a press the keys and id of another seed set (a standby is built from its own seeds in a real deployment). */
export function applySeeds(cfg: PressConfig, s: Seeds) {
  const k = configFromSeeds(s, cfg.hooks, cfg.policies, cfg.debug);
  cfg.pressId = k.pressId; cfg.certKey = k.certKey; cfg.attestKey = k.attestKey; cfg.sealing = k.sealing; cfg.storageKey = k.storageKey;
}
