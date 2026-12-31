/** Runtime-neutral storage the press core needs. Keys are strings, values are structured-cloneable
 *  (JSON-ish objects, strings, Uint8Array). `transaction` MUST be atomic and isolated:
 *  no other transaction/operation may interleave between its first read and its commit. */
export interface Tx {
  get<T = unknown>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<void>;
  /** keys with the prefix, ascending lexicographic order */
  list<T = unknown>(prefix: string): Promise<Array<[string, T]>>;
}
export interface Storage extends Tx {
  transaction<T>(fn: (tx: Tx) => Promise<T>): Promise<T>;
  /** Atomic compare-and-set on one key. `expected` is compared by canonical JSON (undefined = absent). */
  compareAndSet(key: string, expected: unknown, next: unknown): Promise<boolean>;
}

const canon = (v: unknown) => JSON.stringify(v, (_k, x) => (x instanceof Uint8Array ? { $u8: Array.from(x) } : x));

/** Shared CAS implementation on top of `transaction` so adapters only need transaction(). */
export async function casViaTransaction(s: Pick<Storage, 'transaction'>, key: string, expected: unknown, next: unknown) {
  return s.transaction(async (tx) => {
    const cur = await tx.get(key);
    if (canon(cur) !== canon(expected)) return false;
    await tx.put(key, next);
    return true;
  });
}
