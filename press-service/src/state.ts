// SPDX-License-Identifier: Apache-2.0
// The press state redesign (security-review-code-5, section 5; press_registry 10.1, W95 and later).
//
// ONE stored state: CLOSED, DEGRADED or OPEN. It lives in the store, so a restart changes nothing. A store with no state is empty, and empty is CLOSED.
// Only two signed operator commands leave CLOSED: `init` (once per press) and `restore`. One health test moves the press between OPEN and DEGRADED.
// ONE table says what each operation is. ONE time rule: dates are checked against the press's own clock; outside sources only decide OPEN or DEGRADED.
import { b64u, hex, signObject, unb64u, verifyObject, H, canonBytes, randomBytes } from '../../press-core/src/index.js';
import { MIN } from './util.js';

export type PressState = 'CLOSED' | 'DEGRADED' | 'OPEN';
export type OpClass = 'ordinary' | 'protective' | 'read';

/**
 * Every operation of the press and its fixed class. Protective: freeze, revocation, deregistration, recovery, recovery hold, deletion, ending an offer and
 * governance records (plus the checkpoint cadence, which publishes what the protective operations did). Ordinary: everything else that writes. Read: no write
 * a requester causes beyond counters. An update is classified by what it carries: `update` (ordinary), `update.revocation` and `update.recovery` (protective);
 * a change of the date of a revocation is `update.date_correction` (ordinary: nobody backdates while the press is not OPEN).
 */
export const OP_CLASS = {
  // updates, by content
  update: 'ordinary', 'update.revocation': 'protective', 'update.recovery': 'protective', 'update.date_correction': 'ordinary',
  claim_offer: 'ordinary', publish_offer: 'ordinary', update_offer: 'ordinary', register_subcard: 'ordinary', ack_issued: 'ordinary', receive_report: 'ordinary',
  // protective
  revocation_order: 'protective', freeze_cancel: 'protective', recovery_hold: 'protective', deletion_order: 'protective', envelope_deletion_order: 'protective',
  deregister_subcard: 'protective', delete_offer_packages: 'protective', adopt_app_list: 'protective', adopt_record: 'protective', accept_witness: 'protective',
  begin_takeover: 'protective', recertify: 'protective', accept_recertified_list: 'protective', apply_gap: 'protective', tick: 'protective',
  // reads
  get_status: 'read', get_blob: 'read', get_did_log: 'read', get_deletion_order: 'read', get_header: 'read', get_key_notices: 'read', get_issued_index: 'read',
  get_sealing_keys: 'read', get_app_list: 'read', get_sub_head: 'read', get_governance: 'read', get_offer: 'read', get_offer_header: 'read',
} as const satisfies Record<string, OpClass>;
export type OpName = keyof typeof OP_CLASS;

/** The one rule: what a state lets through. */
export const allowed = (s: PressState, c: OpClass): boolean => (c === 'ordinary' ? s === 'OPEN' : s !== 'CLOSED');
export const refusalCode = (s: PressState): string => (s === 'CLOSED' ? 'PRESS_CLOSED' : 'PRESS_DEGRADED');

/** A shipment with the holder's acknowledgement must have worked this recently for the press to be OPEN. */
export const SHIP_FRESH_MS = 5 * MIN;
/** The outside median may differ from the press clock by this much. */
export const SOURCE_TOLERANCE_MS = 5 * MIN;
/** While the press is not OPEN a revocation must be dated now, within this much, whoever signs it. */
export const DEGRADED_DATE_WINDOW_MS = 30_000;

export interface StoredState { state: PressState; since: string; reason?: string }

/**
 * The median of the outside answers must be within 5 minutes of the press clock. With an even number of answers both middle ones must be: two sources that
 * disagree with each other are no agreement, whatever their mean is. Fewer answers than `min` is no agreement; one false or silent source cannot move the median of three.
 */
export function sourcesAgree(now: number, times: number[], min: number): boolean {
  if (times.length < min || times.length === 0) return false;
  const s = [...times].sort((a, b) => a - b);
  return [s[(s.length - 1) >> 1]!, s[s.length >> 1]!].every((t) => Math.abs(t - now) <= SOURCE_TOLERANCE_MS);
}

// ---- the two signed operator commands --------------------------------------------------------------------------------------
export const CTX_OPERATOR = 'mcp/press/v1/operator-command';
export type OperatorKind = 'init' | 'restore' | 'gap';
export interface OperatorCommand { v: 1; kind: OperatorKind; net: string; press: string; at: string; nonce: string; signature: string }
export const COMMAND_WINDOW_MS = 5 * MIN;
export function signOperatorCommand(kind: OperatorKind, net: string, press: string, at: number, secretKey: Uint8Array): OperatorCommand {
  const body = { v: 1 as const, kind, net, press, at: new Date(at).toISOString().replace(/\.\d{3}Z$/, 'Z'), nonce: hex(randomBytes(16)) };
  return { ...body, signature: b64u(signObject(CTX_OPERATOR, body, secretKey)) };
}
/** Returns an error code, or null when the command is the operator's, for this press, of this kind, and recent. */
export function checkOperatorCommand(cmd: unknown, kind: OperatorKind, id: { net: string; press: string }, operatorKey: Uint8Array | undefined, now: number): string | null {
  const c = cmd as OperatorCommand | null;
  if (!operatorKey) return 'OPERATOR_KEY_MISSING';
  if (!c || typeof c !== 'object' || c.v !== 1 || c.kind !== kind || c.net !== id.net || c.press !== id.press || typeof c.signature !== 'string' || typeof c.nonce !== 'string') return 'OPERATOR_COMMAND_INVALID';
  const { signature, ...body } = c;
  let ok = false; try { ok = verifyObject(CTX_OPERATOR, body, unb64u(signature), operatorKey); } catch { ok = false; }
  if (!ok) return 'OPERATOR_COMMAND_INVALID';
  const at = Date.parse(c.at);
  if (!Number.isFinite(at) || Math.abs(at - now) > COMMAND_WINDOW_MS) return 'OPERATOR_COMMAND_STALE';
  return null;
}
export const commandHash = (c: OperatorCommand): string => hex(H('mcp/press/v1/operator-command-hash', canonBytes(c as never)));
