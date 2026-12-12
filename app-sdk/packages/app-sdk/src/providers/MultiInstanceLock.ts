/**
 * Injected named-lock abstraction for multi-tab/multi-instance coordination
 * (OQ-SDK-8).
 *
 * On web, two tabs may share the same `StorageProvider`-backed state; this
 * lock prevents them from independently consuming the same UUID from a pool
 * or racing a shared-state update against each other. On React Native
 * there is no second tab, but one JS runtime can still run a background
 * handler and a foreground flow against the same storage at once.
 *
 * Default implementations: a `BroadcastChannel`-based lock on web
 * (`@membership-card-protocol/sdk-providers-web`); an in-process mutex on
 * React Native (`@membership-card-protocol/sdk-providers-rn`'s
 * `InProcessMultiInstanceLock`).
 */
export interface MultiInstanceLock {
  /**
   * Acquire the named lock, waiting if another instance currently holds it.
   *
   * @param name - Lock name; callers sharing a name contend for the same
   *   lock.
   * @returns A release function. Must be called exactly once to release the
   *   lock.
   */
  acquire(name: string): Promise<() => void>;
}
