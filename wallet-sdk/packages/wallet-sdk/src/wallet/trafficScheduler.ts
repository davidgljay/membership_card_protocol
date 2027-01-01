import type { StorageProvider } from '@membership-card-protocol/app-sdk';

/**
 * Keeps slot traffic and per-card traffic apart in time (`wallet.md §4.1`
 * item 5; `notification_relay.md §Registration Privacy`).
 *
 * The wallet service sees two kinds of calls: **slot** calls (unlock, keyring
 * and details updates, device and backup changes) and **per-card** calls
 * (UUID registration, manifests, Matrix). If a card's call arrives seconds
 * after a slot call, or two cards' calls arrive together, the service can
 * link them even with the network address hidden. This scheduler gives every
 * per-card task a not-before time that
 *
 *  - is at least `minSlotGapMs` after the latest slot activity, and
 *    slot activity noted later pushes back any task it now falls close to,
 *  - is at least `minCardGapMs` after every other scheduled task (so two
 *    cards never share a request or a burst), and
 *  - carries random jitter of up to `jitterMs`.
 *
 * Tasks persist in the supplied `StorageProvider`, so a restart keeps them.
 * Timing is the caller's: it asks {@link TrafficScheduler.takeDue} when it
 * wakes and runs each returned task in its own oblivious session.
 */

export interface TrafficSchedulerOptions {
  storage: StorageProvider;
  /** Storage key; default `traffic-schedule`. */
  storageKey?: string;
  /** Minimum gap between slot activity and any per-card task. Default 1 hour. */
  minSlotGapMs?: number;
  /** Minimum gap between any two per-card tasks. Default 10 minutes. */
  minCardGapMs?: number;
  /** Extra random delay, 0..jitterMs. Default 2 hours. */
  jitterMs?: number;
  now?: () => number;
  /** A number in [0, 1). Default `crypto.getRandomValues`. */
  random?: () => number;
}

export interface ScheduledTask {
  id: string;
  /** Opaque to the scheduler; the caller's own label (for example a card id kept on the device). */
  card: string;
  kind: string;
  notBefore: number;
}

interface State {
  lastSlotActivity: number | null;
  tasks: ScheduledTask[];
}

const DEFAULT_KEY = 'traffic-schedule';

function defaultRandom(): number {
  const b = new Uint32Array(1);
  crypto.getRandomValues(b);
  return b[0]! / 2 ** 32;
}

export class TrafficScheduler {
  private readonly storage: StorageProvider;
  private readonly key: string;
  private readonly minSlotGapMs: number;
  private readonly minCardGapMs: number;
  private readonly jitterMs: number;
  private readonly now: () => number;
  private readonly random: () => number;

  constructor(options: TrafficSchedulerOptions) {
    this.storage = options.storage;
    this.key = options.storageKey ?? DEFAULT_KEY;
    this.minSlotGapMs = options.minSlotGapMs ?? 60 * 60 * 1000;
    this.minCardGapMs = options.minCardGapMs ?? 10 * 60 * 1000;
    this.jitterMs = options.jitterMs ?? 2 * 60 * 60 * 1000;
    this.now = options.now ?? Date.now;
    this.random = options.random ?? defaultRandom;
  }

  private async load(): Promise<State> {
    const raw = await this.storage.get(this.key);
    if (!raw) return { lastSlotActivity: null, tasks: [] };
    return JSON.parse(new TextDecoder().decode(raw)) as State;
  }

  private async save(state: State): Promise<void> {
    await this.storage.set(this.key, new TextEncoder().encode(JSON.stringify(state)));
  }

  /** Earliest time at or after `t` that is `minCardGapMs` clear of every task in `others`. */
  private clearOfTasks(t: number, others: ScheduledTask[]): number {
    let candidate = t;
    const sorted = [...others].sort((a, b) => a.notBefore - b.notBefore);
    for (const o of sorted) {
      if (Math.abs(candidate - o.notBefore) < this.minCardGapMs) candidate = o.notBefore + this.minCardGapMs;
    }
    return candidate;
  }

  private place(earliest: number, others: ScheduledTask[]): number {
    const jitter = Math.floor(this.random() * (this.jitterMs + 1));
    return this.clearOfTasks(earliest + jitter, others);
  }

  /** Record a slot call (unlock, keyring or details update, device or backup change). Pushes back any task now too close to it. */
  async noteSlotActivity(): Promise<void> {
    const state = await this.load();
    const t = this.now();
    state.lastSlotActivity = t;
    const floor = t + this.minSlotGapMs;
    const moved: ScheduledTask[] = [];
    for (const task of state.tasks) {
      if (task.notBefore < floor) {
        const others = state.tasks.filter((x) => x.id !== task.id && !moved.includes(x));
        task.notBefore = this.place(floor, [...others, ...moved]);
        moved.push(task);
      }
    }
    await this.save(state);
  }

  /** Queue a per-card task; returns its not-before time (ms since the epoch). Re-scheduling the same id keeps its time. */
  async schedule(task: { id: string; card: string; kind: string }): Promise<number> {
    const state = await this.load();
    const existing = state.tasks.find((x) => x.id === task.id);
    if (existing) return existing.notBefore;
    const earliest = Math.max(this.now(), state.lastSlotActivity === null ? 0 : state.lastSlotActivity + this.minSlotGapMs);
    const notBefore = this.place(earliest, state.tasks);
    state.tasks.push({ ...task, notBefore });
    await this.save(state);
    return notBefore;
  }

  /** The tasks whose time has come, removed from the queue. Because tasks are at least `minCardGapMs` apart, this is normally one. */
  async takeDue(): Promise<ScheduledTask[]> {
    const state = await this.load();
    const t = this.now();
    const due = state.tasks.filter((x) => x.notBefore <= t).sort((a, b) => a.notBefore - b.notBefore);
    if (due.length === 0) return [];
    state.tasks = state.tasks.filter((x) => x.notBefore > t);
    await this.save(state);
    return due;
  }

  async pending(): Promise<ScheduledTask[]> {
    return (await this.load()).tasks;
  }

  /** Milliseconds until the next task is due, or `null` if none. */
  async nextDueIn(): Promise<number | null> {
    const tasks = (await this.load()).tasks;
    if (tasks.length === 0) return null;
    return Math.max(0, Math.min(...tasks.map((x) => x.notBefore)) - this.now());
  }
}
