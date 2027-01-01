import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { gcm } from '@noble/ciphers/aes.js';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { bytesToBase64Url, keccak256, routeIdFromPubkey } from '@membership-card-protocol/app-sdk';
import { encryptKeyring, decryptKeyring } from '../../src/wallet/keyring.js';
import { resolveActiveSubCardTargets } from '../../src/messaging/resolveActiveSubCardTargets.js';

// Browsers and Hermes have no Node `Buffer`. The 0.1 runtime spike found
// setupWallet failing in Chromium with "Buffer is not defined". These tests
// run the affected paths with `Buffer` removed from the global scope.

const NodeBuffer = globalThis.Buffer;

describe('SDK paths run without a global Buffer', () => {
  beforeEach(() => {
    // @ts-expect-error removing a Node global on purpose
    delete globalThis.Buffer;
    expect(typeof (globalThis as { Buffer?: unknown }).Buffer).toBe('undefined');
  });
  afterEach(() => {
    globalThis.Buffer = NodeBuffer;
  });

  it('keccak256 returns lowercase hex', () => {
    expect(keccak256(new Uint8Array())).toBe(
      'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470',
    );
  });

  it('keyring round-trips across key lengths', () => {
    const key = new Uint8Array(32).fill(7);
    for (const len of [0, 1, 2, 3, 4, 5, 2560]) {
      const privateKey = new Uint8Array(len).map((_, i) => (i * 37 + len) & 0xff);
      const out = decryptKeyring(encryptKeyring([{ cardAddress: 'a', privateKey }], key), key);
      expect(out[0]!.privateKey).toEqual(privateKey);
    }
  });

  it('resolveActiveSubCardTargets decodes base64url keys', () => {
    const pub = new Uint8Array(1312).map((_, i) => (i * 13) & 0xff);
    const targets = resolveActiveSubCardTargets({ active_subcards: [bytesToBase64Url(pub)] } as never);
    expect(targets).toHaveLength(1);
    expect(targets[0]!.address).toBe(routeIdFromPubkey(pub));
  });
});

describe('keyring serialization is unchanged', () => {
  it('writes the same padded base64 that Buffer wrote, and reads keyrings Buffer wrote', () => {
    const key = new Uint8Array(32).fill(9);
    for (const len of [1, 2, 3, 4, 31, 32, 33, 2560]) {
      const privateKey = new Uint8Array(len).map((_, i) => (i * 101 + 3) & 0xff);
      const blob = encryptKeyring([{ cardAddress: 'x', privateKey }], key);
      const plain = gcm(key, blob.slice(0, 12)).decrypt(blob.slice(12));
      const json = JSON.parse(new TextDecoder().decode(plain));
      expect(json.entries[0].privateKey).toBe(NodeBuffer.from(privateKey).toString('base64'));

      // A keyring written by the earlier Buffer-based code still decodes.
      const legacyPlain = new TextEncoder().encode(
        JSON.stringify({ entries: [{ cardAddress: 'x', privateKey: NodeBuffer.from(privateKey).toString('base64') }] }),
      );
      const nonce = new Uint8Array(12).fill(1);
      const legacy = new Uint8Array([...nonce, ...gcm(key, nonce).encrypt(legacyPlain)]);
      expect(decryptKeyring(legacy, key)[0]!.privateKey).toEqual(privateKey);
    }
  });
});

describe('no Node Buffer in browser-facing source', () => {
  const here = dirname(fileURLToPath(import.meta.url));
  const roots = [
    join(here, '../../src'),
    join(here, '../../../../../app-sdk/packages/app-sdk/src'),
  ];
  const files: string[] = [];
  const walk = (dir: string): void => {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      // src/testing holds Node-only test doubles (the fake authenticator).
      if (statSync(p).isDirectory()) { if (name !== 'testing') walk(p); }
      else if (p.endsWith('.ts')) files.push(p);
    }
  };
  roots.forEach(walk);

  it('found source files to scan', () => {
    expect(files.length).toBeGreaterThan(20);
  });

  it.each(files.map((f) => [f]))('%s does not call Buffer', (file) => {
    const code = readFileSync(file, 'utf8').replace(/\/\/.*$/gm, '').replace(/\/\*[\s\S]*?\*\//g, '');
    expect(code).not.toMatch(/(?<![A-Za-z])Buffer\s*[.(]/);
  });
});
