import { describe, it, expect, vi, beforeEach } from 'vitest';

const enqueueMessage = vi.fn();
const deliverMessage = vi.fn();
const findRoutingEntry = vi.fn();

vi.mock('../server/db/messages.js', () => ({ enqueueMessage: (...a: unknown[]) => enqueueMessage(...a) }));
vi.mock('../server/utils/message-delivery.js', () => ({ deliverMessage: (...a: unknown[]) => deliverMessage(...a) }));
vi.mock('../server/db/routing.js', () => ({ findRoutingEntry: (...a: unknown[]) => findRoutingEntry(...a) }));

import { handleMessagesCreate, noticeDelaySeconds } from '../src/routes/messages-create.js';

const config = { WALLET_SERVICE_ID: 'ws', NOTICE_DELAY_MIN_SECONDS: 300, NOTICE_DELAY_MAX_SECONDS: 21600 } as never;
const pool = {} as never;

beforeEach(() => {
  vi.clearAllMocks();
  findRoutingEntry.mockResolvedValue({ wallet_service_id: 'ws', endpoint: 'e' });
  enqueueMessage.mockResolvedValue({ id: 'm1' });
});

describe('noticeDelaySeconds', () => {
  it('stays inside [min, max]', () => {
    expect(noticeDelaySeconds(300, 21600, () => 0)).toBe(300);
    expect(noticeDelaySeconds(300, 21600, () => 0.999999999)).toBe(21600);
    for (let i = 0; i < 200; i++) {
      const d = noticeDelaySeconds(300, 21600);
      expect(d).toBeGreaterThanOrEqual(300);
      expect(d).toBeLessThanOrEqual(21600);
    }
  });
});

describe('POST /messages delay_class', () => {
  it('holds a notice and does not hand it to the relay', async () => {
    const out = await handleMessagesCreate({
      pool,
      config,
      now: () => 1_000_000,
      random: () => 0.5,
      rawBody: { to: 'c', subcard_hash: 's', payload: 'p', delay_class: 'notice' },
    });
    expect(out).toMatchObject({ ok: true, status: 202 });
    const deliverAfter = enqueueMessage.mock.calls[0]![4] as Date;
    expect(deliverAfter.getTime()).toBe(1_000_000 + 1000 * (300 + Math.floor(0.5 * (21600 - 300 + 1))));
    expect(deliverMessage).not.toHaveBeenCalled();
  });

  it('delivers an ordinary message at once', async () => {
    await handleMessagesCreate({ pool, config, rawBody: { to: 'c', subcard_hash: 's', payload: 'p' } });
    expect(enqueueMessage.mock.calls[0]![4]).toBeUndefined();
    expect(deliverMessage).toHaveBeenCalledTimes(1);
  });

  it('refuses an unknown delay_class', async () => {
    const out = await handleMessagesCreate({ pool, config, rawBody: { to: 'c', subcard_hash: 's', payload: 'p', delay_class: 'soon' } });
    expect(out).toMatchObject({ ok: false, statusCode: 400 });
    expect(enqueueMessage).not.toHaveBeenCalled();
  });
});
