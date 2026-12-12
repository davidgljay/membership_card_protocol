import type { MultiInstanceLock } from '@membership-card-protocol/app-sdk';

/**
 * React Native `MultiInstanceLock`: a mutex keyed by name, inside one JS
 * runtime.
 *
 * RN has no second tab sharing storage (the web case OQ-SDK-8 was written
 * for), but one runtime can still run two flows at once: a push or
 * background-fetch handler can wake while a foreground setup, recovery or
 * UUID-pool refill is mid-way, and both read-modify-write the same storage.
 * This lock serialises callers that share a name, in arrival order.
 *
 * It does not coordinate across processes. An iOS app extension or an
 * Android service in its own process has its own runtime and its own lock.
 */
export class InProcessMultiInstanceLock implements MultiInstanceLock {
  /** Tail of each name's queue: resolves when the latest holder releases. */
  readonly #tails = new Map<string, Promise<void>>();

  async acquire(name: string): Promise<() => void> {
    const previous = this.#tails.get(name) ?? Promise.resolve();
    let releaseThis!: () => void;
    const current = new Promise<void>((resolve) => {
      releaseThis = resolve;
    });
    const tail = previous.then(() => current);
    this.#tails.set(name, tail);

    await previous;

    let released = false;
    return () => {
      if (released) return;
      released = true;
      releaseThis();
      // Drop the entry once nobody is queued behind this holder.
      if (this.#tails.get(name) === tail) this.#tails.delete(name);
    };
  }
}

/**
 * A lock that never blocks. Kept for host apps that already inject it; new
 * code should use {@link InProcessMultiInstanceLock}.
 *
 * @deprecated Two flows in one runtime can race on shared storage; use
 *   {@link InProcessMultiInstanceLock}.
 */
export class NoopMultiInstanceLock implements MultiInstanceLock {
  async acquire(_name: string): Promise<() => void> {
    return () => {};
  }
}
