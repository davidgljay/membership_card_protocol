import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { CARD_RESULTS } from '../../src/press/interfaces.js';

const here = dirname(fileURLToPath(import.meta.url));
const SRC = join(here, '../../src');
/** The app-sdk call sites changed in step 6.2 (coupling table section 4). */
const CHANGED = ['press/interfaces.ts', 'press/ids.ts', 'press/index.ts', 'verification/CardVerifier.ts', 'offers/targetedOffer.ts'];

/** Source with comments and string-free line comments removed, so labelled legacy prose does not trip a scan. */
function code(file: string): string {
  return readFileSync(join(SRC, file), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
}

describe('step 6.2 source scans, app-sdk (rows 272, 273, 274)', () => {
  for (const f of CHANGED) {
    it(`${f}: no keccak256 card id, no content-key derivation, no ancestry_pubkeys, no Node Buffer`, () => {
      const c = code(f);
      expect(c).not.toMatch(/keccak256\s*\(/);
      expect(c).not.toMatch(/card-content-v1/);
      expect(c).not.toMatch(/ancestry_pubkeys|ancestryPubkeys/);
      expect(c).not.toMatch(/\bBuffer\b/);
    });
    it(`${f}: no IPFS gateway, no chain RPC, no network call`, () => {
      const c = code(f);
      expect(c).not.toMatch(/FilebaseIpfsProvider|verifier-ipfs-provider|verifier-rpc-provider/);
      expect(c).not.toMatch(/https?:\/\//);
      expect(c).not.toMatch(/\bfetch\s*\(/);
      expect(c).not.toMatch(/arbitrum|ethers|viem/i);
    });
  }
  it('the interfaces carry names and codes only: every verifier result is a lowercase code, with no prose', () => {
    for (const r of CARD_RESULTS) expect(r).toMatch(/^[a-z_]+$/);
    const c = readFileSync(join(SRC, 'press/interfaces.ts'), 'utf8');
    // No sentence-like string literal in the interface module.
    expect(c).not.toMatch(/'[A-Z][a-z]+ [a-z]+ [a-z]+[^']*'/);
  });
});
