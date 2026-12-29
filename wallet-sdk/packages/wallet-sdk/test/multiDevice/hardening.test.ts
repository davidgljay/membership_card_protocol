/**
 * Step 1.10 hardening that needs no spec change (SDK side): the signing-oracle
 * guards, the "immediate" vs "delayed" rule for a device-add authorization, the
 * package's public surface (M6), and the purpose label on a recovery approval.
 */
import { describe, it, expect } from 'vitest';
import { bytesToBase64Url, canonicalize } from '@membership-card-protocol/app-sdk';
import * as pkg from '../../src/index.js';
import { isCanonicalRecoveryId, assertCanonicalRecoveryId, serviceChallengeBytes, SERVICE_CHALLENGE_BYTES } from '../../src/wallet/signingGuards.js';
import { classifyAuthorization } from '../../src/wallet/transfer.js';
import { recoveryApprovalMessage } from '../../src/wallet/devices.js';

describe('signing guards', () => {
  it('a recovery id is signed only in canonical lowercase UUID form', () => {
    expect(isCanonicalRecoveryId('0f8fad5b-d9cb-469f-a165-70867728950e')).toBe(true);
    for (const bad of [
      '0F8FAD5B-D9CB-469F-A165-70867728950E',
      '0f8fad5b-d9cb-469f-a165-70867728950e ',
      '{0f8fad5b-d9cb-469f-a165-70867728950e}',
      '0f8fad5bd9cb469fa16570867728950e',
      '"},"purpose":"device-add","x":{"',
      'a\u0000b',
      '',
      42,
      null,
    ]) {
      expect(isCanonicalRecoveryId(bad), JSON.stringify(bad)).toBe(false);
      expect(() => assertCanonicalRecoveryId(bad, 'test')).toThrow();
    }
  });

  it('a service challenge is signed only if it is exactly 32 bytes of canonical base64url', () => {
    const good = bytesToBase64Url(new Uint8Array(SERVICE_CHALLENGE_BYTES).fill(7));
    expect(serviceChallengeBytes(good, 'test')).toHaveLength(32);
    const crafted = new TextDecoder().decode(canonicalize({ purpose: 'device-add', challenge: 'x', payload: {} }));
    for (const bad of [
      bytesToBase64Url(new Uint8Array(31)),
      bytesToBase64Url(new Uint8Array(33)),
      bytesToBase64Url(new TextEncoder().encode(crafted)),
      `${good}=`,
      good.slice(0, -1) + '+', // not base64url
      good.slice(0, -1) + 'B', // decodes to the same length but is not the canonical encoding (non-zero padding bits)
      '',
      undefined,
      123,
    ]) {
      expect(() => serviceChallengeBytes(bad, 'test'), JSON.stringify(bad)).toThrow();
    }
  });
});

describe('authorizeDeviceAdd outcome classification', () => {
  const now = Date.parse('2026-01-01T00:00:00Z');
  const iso = (ms: number) => new Date(ms).toISOString();

  it('"immediate" only with no security action, a releases_at not in the future, and a transfer window sent', () => {
    expect(classifyAuthorization({ windowSent: true, securityActionId: undefined, releasesAt: iso(now), now })).toEqual({ path: 'immediate' });
    expect(classifyAuthorization({ windowSent: true, securityActionId: undefined, releasesAt: iso(now + 60_000), now }).path).toBe('immediate'); // clock skew
  });

  it('anything else is "delayed"; an inconsistent answer says why', () => {
    expect(classifyAuthorization({ windowSent: true, securityActionId: 'a', releasesAt: iso(now), now })).toEqual({ path: 'delayed' });
    expect(classifyAuthorization({ windowSent: false, securityActionId: 'a', releasesAt: iso(now + 72 * 3_600_000), now })).toEqual({ path: 'delayed' });
    for (const r of [
      { windowSent: true, securityActionId: undefined, releasesAt: iso(now + 72 * 3_600_000) }, // dropped action id, 72h away
      { windowSent: true, securityActionId: undefined, releasesAt: 'not a date' },
      { windowSent: true, securityActionId: undefined, releasesAt: undefined },
      { windowSent: false, securityActionId: undefined, releasesAt: iso(now) }, // "immediate" without a window
    ]) {
      const out = classifyAuthorization({ ...r, now });
      expect(out.path, JSON.stringify(r)).toBe('delayed');
      expect(out.inconsistent).toBeTruthy();
    }
  });
});

describe('public surface (M6)', () => {
  it('does not export the raw wrapper and keyring-key primitives', () => {
    const names = Object.keys(pkg);
    for (const hidden of ['unwrapDeviceWrapper', 'deriveDeviceWrapKey', 'generateKeyringKey']) {
      expect(names, hidden).not.toContain(hidden);
    }
    expect(names).toContain('resumePendingKeyring');
  });
});

describe('recovery approval signature (L4)', () => {
  it('signs a purpose-labelled message, never the bare approval struct', () => {
    const approval = { recovery_id: 'r', card_hash: 'c', transfer_window_id: 'w', approved_at: 't' };
    const msg = new TextDecoder().decode(recoveryApprovalMessage(approval));
    expect(JSON.parse(msg)).toEqual({ purpose: 'recovery-approval', payload: approval });
    expect(msg).not.toBe(new TextDecoder().decode(canonicalize(approval)));
  });
});
