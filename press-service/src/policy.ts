// SPDX-License-Identifier: Apache-2.0
// The production policy source (PCF 4.8 policy document, W60; 10.1 ancestor-key reader rule). A press reads the policy a card names from the
// ancestor list of that card's proof part: the entry for the policy card carries the content key of the version the card relies on.
import { cardIdHex, checkContent, findPolicyAncestor, policyFromContent, unb64u, type AncestorKey, type PolicyDocument } from '../../press-core/src/index.js';
import type { Ctx } from './core.js';
import type { PressService } from './press.js';
import type { PolicyView, WireBlob } from './types.js';
import { pad10 } from './util.js';

/** What a reader needs from a policy document, in the shape the checks use. */
export function viewFromDocument(d: PolicyDocument): PolicyView {
  const dp = d.deletion_permissions;
  return {
    policy: { key_recipients: d.key_recipients, parties: d.parties },
    auditors: d.auditors ?? [],
    ...(dp ? { deletion: { ...(dp.holder_may !== undefined ? { holder_may: dp.holder_may } : {}), ...(dp.named ? { named: dp.named } : {}) } } : {}),
    subcard: {
      ...(d.subcard_capabilities ? { subcard_capabilities: d.subcard_capabilities } : {}),
      ...(d.subcard_max_validity_days !== undefined ? { subcard_max_validity_days: d.subcard_max_validity_days } : {}),
      ...(d.max_active_subcards !== undefined ? { max_active_subcards: d.max_active_subcards } : {}),
      ...(d.accept_t1 !== undefined ? { accept_t1: d.accept_t1 } : {}),
    },
    offers: { ...(d.allow_open_offers !== undefined ? { allow_open_offers: d.allow_open_offers } : {}), ...(d.open_offer_limits ? { open_offer_limits: d.open_offer_limits } : {}) },
    ...(d.dns_admin !== undefined ? { dns_admin: d.dns_admin } : {}),
  };
}

/**
 * Read the policy version `ref` with the key in `ancestors`. Fails closed (null) on every defect: no single matching ancestor entry,
 * a card id that is not H(scid), a version this press does not hold, a blob hash that differs from the certified entry, a key that
 * does not open the proof part or the content part, deleted content, or a document the schema refuses.
 */
export async function readPolicyFromAncestors(svc: PressService, c: Ctx, ref: { scid: string; version: number }, ancestors: AncestorKey[]): Promise<PolicyView | null> {
  const a = findPolicyAncestor(ancestors, ref);
  if (!a) return null;
  try {
    const card = cardIdHex(a.scid), K = unb64u(a.key);
    const head = await c.tx.get<{ version: number }>(`c/${card}/head`);
    const ent = await c.tx.get<{ entry: { blob: string } }>(`c/${card}/e/${pad10(a.version)}`);
    const cw = await c.tx.get<WireBlob>(`c/${card}/k/${pad10(a.version)}`);
    if (!head || !ent || !cw || ent.entry.blob !== a.blob) return null;
    const { proof, ids } = await svc.openVersion(c, card, a.version, K);
    const cres = checkContent(K, proof, ids, { headerBytes: unb64u(cw.header), ciphertext: unb64u(cw.ciphertext) }, { isLatest: a.version === head.version, deletionCertified: false });
    if (cres.kind !== 'ok') return null;
    return viewFromDocument(policyFromContent(cres.content));
  } catch { return null; }
}
