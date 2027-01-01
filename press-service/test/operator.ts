// SPDX-License-Identifier: Apache-2.0
// Test keys of the two parties the press state design (state.ts) trusts to leave CLOSED: the operator (signed `init` and `restore`) and the independent holder
// (the signed journal head a restore reads). Public test values, like the seeds in world.ts; a production press refuses nothing of this kind to be missing.
import { b64u, sigKeygen, signObject, unhex } from '../../press-core/src/index.js';
import { CTX_HEAD_ACK } from '../src/holder.js';
import { signOperatorCommand, type OperatorKind } from '../src/state.js';

export const TEST_OPERATOR = sigKeygen(unhex('0e'.repeat(32), 32));
export const TEST_HOLDER = sigKeygen(unhex('0f'.repeat(32), 32));
export const OPERATOR_PUBLIC_KEY = b64u(TEST_OPERATOR.publicKey);
export const operatorCommand = (kind: OperatorKind, net: string, press: string, at: number, sk = TEST_OPERATOR.secretKey) => signOperatorCommand(kind, net, press, at, sk);
/** the holder's signed head, as the holder would hand it over as a file */
export const holderHead = (net: string, press: string, head: number, sk = TEST_HOLDER.secretKey) => ({ net, press, head, signature: b64u(signObject(CTX_HEAD_ACK, { net, press, head }, sk)) });
