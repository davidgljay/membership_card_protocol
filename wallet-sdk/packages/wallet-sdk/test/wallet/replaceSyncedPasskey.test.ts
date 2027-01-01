import { describe, it, expect, vi, beforeEach } from 'vitest';

const addBackupsFromDevice = vi.fn();
const removeBackup = vi.fn();
const requestOutcome = vi.fn();

vi.mock('../../src/wallet/devices.js', () => ({ addBackupsFromDevice: (o: unknown) => addBackupsFromDevice(o), removeBackup: (o: unknown) => removeBackup(o) }));
vi.mock('../../src/wallet/deviceSession.js', () => ({
  withUnlockedWallet: async (_o: unknown, fn: (w: unknown) => unknown) => fn({ cardHash: 'W', sessionToken: 'tok' }),
}));
vi.mock('../../src/wallet/httpJson.js', () => ({ requestOutcome: (...a: unknown[]) => requestOutcome(...a) }));

import { replaceSyncedPasskeyAfterRecovery } from '../../src/wallet/replaceSyncedPasskey.js';

function memory() {
  const m = new Map<string, Uint8Array>();
  return { get: async (k: string) => m.get(k), set: async (k: string, v: Uint8Array) => void m.set(k, v), delete: async (k: string) => void m.delete(k) };
}

const H = 3600_000;
let clock = { t: 0 };
function opts(storage: ReturnType<typeof memory>) {
  return {
    transport: {} as never,
    storageProvider: storage as never,
    oldSyncedBackupIds: ['old1'],
    notificationChannels: {} as never,
    now: () => clock.t,
  } as never;
}

beforeEach(() => {
  clock = { t: 0 };
  vi.clearAllMocks();
  addBackupsFromDevice.mockResolvedValue({
    syncedPasskeyBackupId: 'new1',
    pendingBackups: [{ type: 'synced_passkey', backupId: 'new1', securityActionId: 'a', executeAt: new Date(72 * H).toISOString() }],
  });
});

describe('replaceSyncedPasskeyAfterRecovery', () => {
  it('registers the new passkey first and removes nothing yet', async () => {
    const out = await replaceSyncedPasskeyAfterRecovery(opts(memory()));
    expect(out.stage).toBe('registered');
    expect(removeBackup).not.toHaveBeenCalled();
  });

  it('waits without any call until the new passkey is due', async () => {
    const st = memory();
    await replaceSyncedPasskeyAfterRecovery(opts(st));
    clock.t = 10 * H;
    expect((await replaceSyncedPasskeyAfterRecovery(opts(st))).stage).toBe('waiting');
    expect(requestOutcome).not.toHaveBeenCalled();
    expect(addBackupsFromDevice).toHaveBeenCalledTimes(1);
  });

  it('schedules removal of the old passkeys once the new one is live', async () => {
    const st = memory();
    await replaceSyncedPasskeyAfterRecovery(opts(st));
    clock.t = 73 * H;
    requestOutcome.mockResolvedValue({ status: 200, body: { backup_id: 'new1' } });
    removeBackup.mockResolvedValue({ ok: true, removal: 'pending', securityActionId: 'r', executeAt: 'x' });
    const out = await replaceSyncedPasskeyAfterRecovery(opts(st));
    expect(out.stage).toBe('removal-scheduled');
    expect(removeBackup).toHaveBeenCalledTimes(1);
    expect(removeBackup.mock.calls[0]![0]).toMatchObject({ backupId: 'old1' });
  });

  it('does not remove or re-register while the add is just late', async () => {
    const st = memory();
    await replaceSyncedPasskeyAfterRecovery(opts(st));
    clock.t = 73 * H;
    requestOutcome.mockResolvedValue({ status: 404, body: {} });
    expect((await replaceSyncedPasskeyAfterRecovery(opts(st))).stage).toBe('waiting');
    expect(removeBackup).not.toHaveBeenCalled();
    expect(addBackupsFromDevice).toHaveBeenCalledTimes(1);
  });

  it('removes nothing and starts again when the new registration never appears', async () => {
    const st = memory();
    await replaceSyncedPasskeyAfterRecovery(opts(st));
    clock.t = 72 * H + 25 * H;
    requestOutcome.mockResolvedValue({ status: 404, body: {} });
    expect((await replaceSyncedPasskeyAfterRecovery(opts(st))).stage).toBe('new-backup-missing');
    expect(removeBackup).not.toHaveBeenCalled();
    expect((await replaceSyncedPasskeyAfterRecovery(opts(st))).stage).toBe('registered');
    expect(addBackupsFromDevice).toHaveBeenCalledTimes(2);
  });
});
