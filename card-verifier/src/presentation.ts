// SPDX-License-Identifier: Apache-2.0
// The presentation of PCF 2.2: one signed object bound to the verifier, a nonce, the purpose, the sealed key and the statement.
// Building helpers are here because the verifier's tests (and the wallet adapters of step 6.2) need the same bytes the verifier checks.
import {
  CTX, H, L, b64u, canonBytes, hex, openEnvelope, sealEnvelope, signObject, unb64u, unhex, utf8, verifyObject, type Recipient,
} from '../../press-core/src/index.js';
import type { Presentation } from './types.js';

/** A content key sealed to the verifier (random-form X-Wing envelope, PCF 2.2 and press-service Q-sealed-key); `nonce` is the proof blob header nonce of that version. */
export interface SealedKey { card: string; version: number; nonce: string; env: { tag: string; sealed: string } }

export const LABEL_KEY = 'mcp/pres/v1/key';
export const keyHashOf = (s: SealedKey): string => hex(H(LABEL_KEY, unb64u(s.env.sealed)));
export const statementHashOf = (statement: unknown): string => hex(H(L.statement, canonBytes(statement)));
export const multiVerifier = (recipientCards: string[]): string => 'multi:' + hex(H('mcp/pres/v1/recipients', ...[...recipientCards].sort().map((c) => utf8(c))));

export function sealKeyFor(recipientPk: Uint8Array, ids: { net: string; card: string; version: number; nonce: Uint8Array }, K: Uint8Array): SealedKey {
  const e = sealEnvelope(K, recipientPk, { net: ids.net, card: unhex(ids.card, 32), version: ids.version, nonce: ids.nonce }, 'random');
  return { card: ids.card, version: ids.version, nonce: b64u(ids.nonce), env: { tag: b64u(e.tag), sealed: b64u(e.sealed) } };
}
export function openSealedKey(r: Recipient, net: string, s: SealedKey): Uint8Array | null {
  try { return openEnvelope({ tag: unb64u(s.env.tag), sealed: unb64u(s.env.sealed) }, r, { net, card: unhex(s.card, 32), version: s.version, nonce: unb64u(s.nonce) }); } catch { return null; }
}

export function buildPresentation(a: {
  net: string; holder: string; subObj: string | null; verifier: string; nonce: string; purpose: string; issuedAt: number; sealed: SealedKey; statement: unknown;
  sk: Uint8Array; deterministic?: boolean;
}): Presentation {
  const body = {
    v: 1 as const, net: a.net, holder: a.holder, sub_obj: a.subObj, verifier: a.verifier, nonce: a.nonce, purpose: a.purpose,
    issued_at: new Date(a.issuedAt).toISOString().replace(/\.\d{3}Z$/, 'Z'), key_hash: keyHashOf(a.sealed), statement_hash: statementHashOf(a.statement),
  };
  return { ...body, signature: b64u(signObject(CTX.pres, body, a.sk, a.deterministic ?? false)) };
}
export function verifyPresentationSignature(p: Presentation, pk: Uint8Array): boolean {
  const { signature, ...body } = p;
  try { return verifyObject(CTX.pres, body, unb64u(signature), pk); } catch { return false; }
}
