// SPDX-License-Identifier: Apache-2.0
// The sub-card registration request of a holder (design 1.4): the three-signature document and the holder's request, as `POST /v1/subcard/register` takes it.
// Pure and runtime-neutral. The press-side checks (R1 to R14) are the press's; this only builds what they read.
import { b64u, randomBytes, unhex } from './bytes.js';
import { cardIdHex as cardIdOf } from './hash.js';
import { sealEnvelope } from './envelope.js';
import { signRegisterRequest, signSubDocument, type Limitation, type SubCardDocument, type SubCardRegisterRequest } from './subcard.js';
import type { SigKey } from './sig.js';

const isoSec = (ms: number): string => new Date(Math.floor(ms / 1000) * 1000).toISOString().replace('.000Z', 'Z');

export interface SubcardRegistrationInput {
  net: string; pressId: string; now: number;
  /** the holder's card as the holder holds it: the DID identifier, the key reference of the signing key, the current sub-card epoch, the head version, the content key and the head's proof nonce */
  holder: { scid: string; keyRef: string; epoch: number; version: number; K: Uint8Array; proofNonce: Uint8Array; signingKey: Uint8Array };
  /** the app card that vouches for the sub-card: its DID identifier, key reference and signing key */
  app: { scid: string; keyRef: string; signingKey: Uint8Array };
  sub: SigKey; kemPublicKey?: Uint8Array;
  purpose: 'app' | 'device' | 'server'; capabilities: string[]; limitations?: Limitation[]; attestationLevel: 'T2' | 'T1' | 'S1'; validUntil?: number;
  /** the press's current sealing public key (X-Wing) */
  sealingPublicKey: Uint8Array;
}
export function buildSubcardRegistration(i: SubcardRegistrationInput): SubCardRegisterRequest {
  const document: SubCardDocument = signSubDocument({
    v: 2, net: i.net, purpose: i.purpose, holder: { scid: i.holder.scid, key_ref: i.holder.keyRef, epoch: i.holder.epoch }, app: { scid: i.app.scid, key_ref: i.app.keyRef },
    sub: { pubkey: b64u(i.sub.publicKey), ...(i.kemPublicKey ? { kem_pubkey: b64u(i.kemPublicKey) } : {}) }, capabilities: i.capabilities, limitations: i.limitations ?? [],
    issued_at: isoSec(i.now), ...(i.validUntil !== undefined ? { valid_until: isoSec(i.validUntil) } : {}), attestation_level: i.attestationLevel, nonce: b64u(randomBytes(16)),
  }, { sub: i.sub.secretKey, app: i.app.signingKey, holder: i.holder.signingKey });
  const e = sealEnvelope(i.holder.K, i.sealingPublicKey, { net: i.net, card: unhex(cardIdOf(i.holder.scid), 32), version: i.holder.version, nonce: i.holder.proofNonce }, 'random');
  return signRegisterRequest({
    v: 1, kind: 'subcard-register', net: i.net, document, primary: { scid: i.holder.scid, version: i.holder.version },
    sealed_keys: [{ press: i.pressId, sealed: { tag: b64u(e.tag), sealed: b64u(e.sealed) } }], expires_at: isoSec(i.now + 300_000), sent_at: isoSec(i.now),
  }, i.holder.signingKey);
}
