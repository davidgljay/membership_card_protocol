// SPDX-License-Identifier: Apache-2.0
import { FormatError, b64u, unb64u, hex, unhex, canonBytes, type Envelope } from '../../press-core/src/index.js';

export { b64u, unb64u, hex, unhex, canonBytes, FormatError };
export const iso = (ms: number): string => new Date(Math.floor(ms / 1000) * 1000).toISOString().replace('.000Z', 'Z');
export const secs = (ms: number): number => Math.floor(ms / 1000) * 1000;
export const encEnv = (e: Envelope) => ({ tag: b64u(e.tag), sealed: b64u(e.sealed) });
export const decEnv = (o: { tag: string; sealed: string }): Envelope => ({ tag: unb64u(o.tag), sealed: unb64u(o.sealed) });
export const pad10 = (n: number) => String(n).padStart(10, '0');
export const HEX64 = /^[0-9a-f]{64}$/;
export const HEX32 = /^[0-9a-f]{32}$/;
export const MIN = 60_000, HOUR = 3_600_000, DAY = 86_400_000;
