import { describe, it, expect } from 'vitest';
import {
  RECOVERY_USER_HANDLE_BYTES,
  WEBAUTHN_USER_HANDLE_MAX_BYTES,
  accountWordsToRecoveryIds,
  newBackupId,
  recoveryIdsFromUserHandle,
  recoveryIdsToAccountWords,
  recoveryUserHandle,
  recoveryUserHandleBase64Url,
} from '../../src/wallet/recoveryIds.js';

const ids = { cardHash: '11'.repeat(32), backupId: '00000000-0000-4000-8000-000000000001' };

describe('recovery ids in the synced passkey user handle (review 4 part 4, §Byte Formats)', () => {
  it('matches the pinned layout: 0x02 || card_hash || backup_id, 49 bytes, within WebAuthn\'s 64', () => {
    const uh = recoveryUserHandle(ids);
    expect(uh.length).toBe(RECOVERY_USER_HANDLE_BYTES);
    expect(uh.length).toBeLessThanOrEqual(WEBAUTHN_USER_HANDLE_MAX_BYTES);
    expect(Buffer.from(uh).toString('hex')).toBe('02' + '11'.repeat(32) + '00000000000040008000000000000001');
    expect(recoveryUserHandleBase64Url(ids)).toBe('AhERERERERERERERERERERERERERERERERERERERERERAAAAAAAAQACAAAAAAAAAAQ');
  });

  it('reads the ids back from bytes or base64url, and gives null for any other handle', () => {
    expect(recoveryIdsFromUserHandle(recoveryUserHandle(ids))).toEqual(ids);
    expect(recoveryIdsFromUserHandle(recoveryUserHandleBase64Url(ids))).toEqual(ids);
    // A provider's random user.id, a D19 0x01 locator, a truncated handle, nothing at all.
    expect(recoveryIdsFromUserHandle(new Uint8Array(16).fill(7))).toBeNull();
    const v1 = recoveryUserHandle(ids);
    v1[0] = 0x01;
    expect(recoveryIdsFromUserHandle(v1)).toBeNull();
    expect(recoveryIdsFromUserHandle(recoveryUserHandle(ids).subarray(0, 48))).toBeNull();
    expect(recoveryIdsFromUserHandle(null)).toBeNull();
    expect(recoveryIdsFromUserHandle(undefined)).toBeNull();
    expect(recoveryIdsFromUserHandle('!!not base64url')).toBeNull();
  });

  it('refuses non-canonical ids rather than writing a handle that reads back differently', () => {
    expect(() => recoveryUserHandle({ ...ids, cardHash: '0x' + ids.cardHash })).toThrow(/no 0x/);
    expect(() => recoveryUserHandle({ ...ids, cardHash: 'AB'.repeat(32) })).toThrow(/lowercase hex/);
    expect(() => recoveryUserHandle({ ...ids, backupId: '0000000A-0000-4000-8000-000000000001' })).toThrow(/lowercase UUID/);
    expect(() => recoveryUserHandle({ ...ids, backupId: 'backup-1' })).toThrow(/lowercase UUID/);
  });

  it('newBackupId gives a lowercase v4 UUID that round-trips through the handle', () => {
    const b = newBackupId();
    expect(b).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(recoveryIdsFromUserHandle(recoveryUserHandle({ ...ids, backupId: b }))).toEqual({ ...ids, backupId: b });
  });
});

describe('account words (card_hash and backup_id as BIP-39 words)', () => {
  it('24 words for card_hash and 12 for backup_id, each group checked', () => {
    const words = recoveryIdsToAccountWords(ids);
    expect(words).toHaveLength(36);
    expect(accountWordsToRecoveryIds(words)).toEqual({ ok: true, ids });
    expect(accountWordsToRecoveryIds(words.slice(0, 35))).toMatchObject({ ok: false, reason: 'word_count' });
    expect(accountWordsToRecoveryIds([...words.slice(0, 35), 'notaword'])).toMatchObject({ ok: false, reason: 'unknown_word' });
    // Fixed tamper: the last backup_id word 'adapt' -> 'abandon' breaks that group's checksum.
    expect(accountWordsToRecoveryIds([...words.slice(0, 35), 'abandon'])).toMatchObject({ ok: false, reason: 'checksum' });
  });
});
