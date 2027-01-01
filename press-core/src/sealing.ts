// SPDX-License-Identifier: Apache-2.0
// Press sealing keys (press_registry.md 8.1, 8.6; R4-H4, R5-L3; step 5.4 pure part) and the app keyring rules (design document 1.13, row 76).
import { DAY_MS } from './governance.js';
import { FormatError, b64u, unb64u } from './bytes.js';
import { signObject, verifyObject } from './sig.js';
import { type AppEntry, type AppList, type GovRecord } from './governance.js';

export const SEALING_CTX = 'mcp/press/v1/sealing';
export const SEALING_MAX_DAYS = 31, SEALING_PUBLISH_AHEAD_DAYS = 7;
export interface SealingKey { alg: 'X-Wing'; key: string; valid_from: string; valid_until: string }
export interface SealingKeySet { v: 1; kind: 'press-sealing-keys'; net: string; press: string; seq: number; keys: SealingKey[]; issued_at: string; signature: string }
export const signSealingKeys = (s: Omit<SealingKeySet, 'signature'>, certSk: Uint8Array): SealingKeySet => ({ ...s, signature: b64u(signObject(SEALING_CTX, s, certSk)) });
/** Checked with the certificate key; an expired record still names that key, so the set stays checkable (R4-H4). */
export function verifySealingKeys(s: SealingKeySet, certPk: Uint8Array): boolean {
  const { signature, ...body } = s;
  try { return verifyObject(SEALING_CTX, body, unb64u(signature), certPk); } catch { return false; }
}
export function checkSealingKeySet(s: SealingKeySet): void {
  if (s.kind !== 'press-sealing-keys' || s.v !== 1 || s.keys.length === 0 || !Number.isInteger(s.seq) || s.seq < 1) throw new FormatError('SEALING_KEYS_INVALID');
  for (const k of s.keys) {
    if (k.alg !== 'X-Wing') throw new FormatError('SEALING_KEYS_INVALID');
    if (Date.parse(k.valid_until) - Date.parse(k.valid_from) > SEALING_MAX_DAYS * DAY_MS) throw new FormatError('SEALING_KEY_TOO_LONG');
  }
}
/** A wallet refuses a set whose seq is lower than one it has seen; a request sealed to an older set gets SEALING_KEY_STALE (R5-L3). */
export function checkSealingSeq(offered: number, seen: number): void { if (offered < seen) throw new FormatError('SEALING_KEY_STALE'); }
/** The next key must be published at least 7 days before the current one expires. */
export const rotationDue = (cur: SealingKey, now: number): boolean => now >= Date.parse(cur.valid_until) - SEALING_PUBLISH_AHEAD_DAYS * DAY_MS;
/** The newest key whose validity covers `now`; for a trust-reducing request the last published key counts whatever its `valid_until` says. */
export function selectSealingKey(s: SealingKeySet, now: number, trustReducing: boolean): SealingKey | null {
  const live = s.keys.filter((k) => Date.parse(k.valid_from) <= now && now <= Date.parse(k.valid_until));
  if (live.length) return live.sort((a, b) => Date.parse(b.valid_from) - Date.parse(a.valid_from))[0]!;
  if (trustReducing) return [...s.keys].sort((a, b) => Date.parse(b.valid_from) - Date.parse(a.valid_from))[0] ?? null;
  return null;
}

// ---- app keyring (1.13) ----------------------------------------------------------------------------------------------------------------
export const resolveApp = (l: AppList, scid: string): AppEntry | undefined => l.apps.find((a) => a.scid === scid);
/** Key changes on the app branch are forbidden: a change is a new scid. Every entry carries a 32-byte content key. */
export function checkAppListUpdate(prev: AppList | null, next: AppList): void {
  for (const a of next.apps) { let n = 0; try { n = unb64u(a.key).length; } catch { n = 0; } if (n !== 32) throw new FormatError('APP_LIST_INVALID'); }
  if (!prev) return;
  for (const a of prev.apps) { const b = resolveApp(next, a.scid); if (b && (b.key !== a.key || (b.branch ?? 'app') !== (a.branch ?? 'app') || b.parent !== a.parent)) throw new FormatError('APP_KEY_CHANGE_FORBIDDEN'); }
}
/** The app-list key is the record's separate limited key, never a committee key. */
export const appListKeyIsLimited = (rec: GovRecord, pk: Uint8Array): boolean => rec.app_list.key.public_key === b64u(pk) && !rec.committee.members.some((m) => m.public_key === b64u(pk));
