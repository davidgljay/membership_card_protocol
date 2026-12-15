import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { keccak256 } from "../src/crypto.js";

// Wallets run the verifier in browsers and under Hermes, where there is no
// Node `Buffer` (found by the 0.1 runtime spike in Chromium).

const NodeBuffer = globalThis.Buffer;

describe("keccak256 without a global Buffer", () => {
  beforeEach(() => {
    // @ts-expect-error removing a Node global on purpose
    delete globalThis.Buffer;
  });
  afterEach(() => {
    globalThis.Buffer = NodeBuffer;
  });

  it("returns lowercase hex", () => {
    expect(keccak256(new Uint8Array())).toBe("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
  });
});

describe("no Node Buffer in verifier source", () => {
  const here = dirname(fileURLToPath(import.meta.url));
  const roots = [join(here, "../src"), join(here, "../../verifier-rpc-provider/src")];
  const files: string[] = [];
  const walk = (dir: string): void => {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      if (statSync(p).isDirectory()) walk(p);
      else if (p.endsWith(".ts")) files.push(p);
    }
  };
  roots.forEach(walk);

  it("found source files to scan", () => {
    expect(files.length).toBeGreaterThan(10);
  });

  it.each(files.map((f) => [f]))("%s does not call Buffer", (file) => {
    const code = readFileSync(file, "utf8").replace(/\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");
    expect(code).not.toMatch(/(?<![A-Za-z])Buffer\s*[.(]/);
  });
});
