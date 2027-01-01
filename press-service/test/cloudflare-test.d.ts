// Minimal types for the one helper of `cloudflare:test` the DO tests use (the pool provides it at run time).
declare module 'cloudflare:test' {
  export function runInDurableObject<T>(stub: unknown, fn: (instance: any, state: DurableObjectState) => Promise<T> | T): Promise<T>;
}
