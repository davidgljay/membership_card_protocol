// SPDX-License-Identifier: Apache-2.0
// The two ports step 6.2 added to the SDKs and left to this package (plan 6.3): `CardKeyResolver` and `CardOpener`. Both structurally fit the
// interfaces in `app-sdk/src/press/interfaces.ts` and `wallet-service/src/press/interfaces.ts`. Structured results only.
import { CardVerifier, type Deps } from './card.js';
import { checkAttestation, checkCertificate, checkDidLog, currentKey, keyAt } from './trust.js';
import type { BlobReader, DidAuth, RegistryReader } from './interfaces.js';
import type { VerifierConfig } from './types.js';

/**
 * The signing key of a card from its DID log, read through `BlobReader.getDidLog` and checked against the card's registry head: the head's
 * certificate and attestation must verify, and the log must contain the certified version and recompute the head's `did_log` (PCF 3.1, test 16).
 * With no `keyRef` it is the card's current key; with one it is the key of that log version (what an older statement names).
 * Null when the card, the log or the reference is unknown, or when anything fails: a key is never returned on trust.
 */
export class CardKeyResolver {
  constructor(private cfg: VerifierConfig, private deps: { registry: RegistryReader; blobs: BlobReader }) {}
  async signingKey(card: string, keyRef?: string, auth?: DidAuth): Promise<Uint8Array | null> {
    let st;
    try { st = await this.deps.registry.status({ cards: [{ card }] }); } catch { return null; }
    if (!st.ok) return null;
    const head = st.results.find((r) => r.card === card)?.head;
    if (!head || head.entry.obj !== card) return null;
    if (checkCertificate(head.certificate, this.cfg, head.entry)) return null;
    if (checkAttestation(head.attestation, head.entry, this.cfg, this.cfg.maxHeadAgeMs ?? 60_000)) return null;
    let served;
    try { served = await this.deps.blobs.getDidLog(card, auth); } catch { return null; }
    const log = checkDidLog(head.entry, served, this.cfg);
    if (!log.ok) return null;
    try { return keyRef === undefined ? currentKey(log.value.log) : keyAt(log.value.log, keyRef); } catch { return null; }
  }
}

/**
 * The face of a card from the content key the caller holds: its fields, the policy it names and its issuer. **Not a verification** (G11):
 * the card is read through the verifier's own loading (certificate, hash, DID log, signatures, inner version rule, so a version that does not
 * open is never shown), and whatever the verdict (revoked, frozen, a chain not trusted) the face is returned if the latest version opens.
 * A version that does not open, a missing key or card, or a deleted content part gives `{ code }`.
 */
export class CardOpener {
  constructor(private cfg: VerifierConfig) {}
  async open(args: { card: string; key: Uint8Array; deps: Pick<Deps, 'registry' | 'blobs'> }): Promise<{ fields: Record<string, unknown>; policy: { scid: string; version: number } | null; issuer: { scid: string } | null } | { code: string }> {
    const keys = { keyFor: async (c: string) => (c === args.card ? args.key : null) };
    const v = new CardVerifier({ registry: args.deps.registry, blobs: args.deps.blobs, keys }, this.cfg);
    const sink: NonNullable<Parameters<CardVerifier['verifyCard']>[1]>['sink'] = {};
    let res;
    try { res = await v.verifyCard(args.card, { key: args.key, sink }); } catch { return { code: 'PRESS_UNREACHABLE' }; }
    const main = sink.main;
    if (!main) return { code: res.reason ?? res.result };
    if (!main.content) return { code: 'CONTENT_MISSING' };
    const fields = main.content.fields;
    return { fields: (fields && typeof fields === 'object' && !Array.isArray(fields) ? fields : {}) as Record<string, unknown>, policy: main.proof.policy ?? null, issuer: main.proof.issuer ?? null };
  }
}
