// SPDX-License-Identifier: Apache-2.0
// Signing and checking of the signed orders a wallet sends: revocation order, freeze cancel, deletion order,
// envelope deletion order (PCF 7.2, 6.1, 4.3). Also used by tests as the "wallet".
import { CTX, H, L, b64u, canonBytes, hex, signObject, unb64u, verifyObject } from '../../press-core/src/index.js';
import type { DeletionOrder, EnvelopeDeletionOrder, FreezeCancel, RevocationOrder } from './types.js';

export const CTX_DELETION = 'mcp/deletion/v1/order';
export const CTX_ENV_DELETION = 'mcp/deletion/v1/envelope';
export const CTX_ENV_AGREE = 'mcp/deletion/v1/agreement'; // Q-env-agreement: the spec names no context
type Signed = { signature: string };
const body = <T extends Signed>(o: T) => { const { signature: _s, ...rest } = o; void _s; return rest; };
const sign = <T extends Signed>(ctx: string, o: Omit<T, 'signature'>, sk: Uint8Array, det = false): T => ({ ...o, signature: b64u(signObject(ctx, o, sk, det)) }) as T;
const check = <T extends Signed>(ctx: string, o: T, pk: Uint8Array) => { try { return verifyObject(ctx, body(o), unb64u(o.signature), pk); } catch { return false; } };

export const signRevocationOrder = (o: Omit<RevocationOrder, 'signature'>, sk: Uint8Array) => sign<RevocationOrder>(CTX.revocationOrder, o, sk);
export const checkRevocationOrder = (o: RevocationOrder, pk: Uint8Array) => check(CTX.revocationOrder, o, pk);
export const signFreezeCancel = (o: Omit<FreezeCancel, 'signature'>, sk: Uint8Array) => sign<FreezeCancel>(CTX.revocationCancel, o, sk);
export const checkFreezeCancel = (o: FreezeCancel, pk: Uint8Array) => check(CTX.revocationCancel, o, pk);
export const signDeletionOrder = (o: Omit<DeletionOrder, 'signature'>, sk: Uint8Array) => sign<DeletionOrder>(CTX_DELETION, o, sk);
export const checkDeletionOrderSig = (o: DeletionOrder, pk: Uint8Array) => check(CTX_DELETION, o, pk);
export const signEnvelopeDeletion = (o: Omit<EnvelopeDeletionOrder, 'signature'>, sk: Uint8Array) => sign<EnvelopeDeletionOrder>(CTX_ENV_DELETION, o, sk);
export const checkEnvelopeDeletionSig = (o: EnvelopeDeletionOrder, pk: Uint8Array) => check(CTX_ENV_DELETION, o, pk);
export const signAgreement = (orderId: string, sk: Uint8Array) => b64u(signObject(CTX_ENV_AGREE, { order_id: orderId }, sk));
export const checkAgreement = (orderId: string, sig: string, pk: Uint8Array) => { try { return verifyObject(CTX_ENV_AGREE, { order_id: orderId }, unb64u(sig), pk); } catch { return false; } };

/** order_hash and the deletion object id (PCF 4.0). */
export const orderHash = (o: DeletionOrder | EnvelopeDeletionOrder) => hex(H(L.delOrder, canonBytes(o)));
export const deletionObjId = (card: string, orderId: string) => hex(H(L.delObj, hex32(card), hex32(orderId)));
const hex32 = (s: string) => { const b = new Uint8Array(s.length / 2); for (let i = 0; i < b.length; i++) b[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16); return b; };
