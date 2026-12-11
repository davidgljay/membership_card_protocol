import { describe, it, expect, vi } from "vitest";
import { verifyStage3 } from "../../src/stages/stage3.js";
import { generateKeypair, encryptForCard, makeCardDoc, makeOpenOfferCardDoc, TEST_PRESS, TEST_PRESS_AUTH } from "../fixtures.js";
import type { RpcProvider, IpfsProvider, CardDocument } from "../../src/types.js";

function mockRpc(overrides: Partial<RpcProvider> = {}): RpcProvider {
  return {
    getCardEntry: vi.fn().mockResolvedValue(null),
    isPolicyAuthorizer: vi.fn().mockResolvedValue(false),
    getPressAuthorization: vi.fn().mockResolvedValue(TEST_PRESS_AUTH),
    getSubCardEntry: vi.fn().mockResolvedValue(null),
    getCardEventLog: vi.fn().mockResolvedValue([]),
    getEasAnnotations: vi.fn().mockResolvedValue([]),
    ...overrides,
  };
}

function mockIpfs(responses: Record<string, Uint8Array> = {}): IpfsProvider {
  return {
    fetch: vi.fn().mockImplementation((cid: string) => {
      if (cid in responses) return Promise.resolve(responses[cid]);
      return Promise.reject(new Error(`CID not found: ${cid}`));
    }),
  };
}

const b64 = (k: Uint8Array) => Buffer.from(k).toString("base64url");
const enc = (doc: unknown) => new TextEncoder().encode(JSON.stringify(doc));
const entry = (cid: string) => ({ exists: true, log_head_cid: cid, policy_address: "0x", last_press_address: "0x", forward_to: null });

describe("stage3 — chain walk", () => {
  it("chain terminates at trusted root in config", async () => {
    const root = generateKeypair();
    const child = generateKeypair();
    const grandchild = generateKeypair();
    const press = generateKeypair();

    // grandchild has ancestry_pubkeys pointing to child, child is in trustedRoots
    const grandchildDoc: CardDocument = makeCardDoc(
      grandchild.publicKey, child.secretKey, grandchild.secretKey, press.secretKey,
      [Buffer.from(child.publicKey).toString("base64url")]
    );

    const rpc = mockRpc({
      isPolicyAuthorizer: vi.fn().mockResolvedValue(false),
      getCardEntry: vi.fn().mockImplementation((addr: string) => {
        if (addr === child.address) return Promise.resolve({ exists: true, log_head_cid: "QmChild", policy_address: "0x", last_press_address: "0x", forward_to: null });
        return Promise.resolve(null);
      }),
    });
    const childDoc = makeCardDoc(child.publicKey, root.secretKey, child.secretKey, press.secretKey, []);
    const ipfs = mockIpfs({ QmChild: encryptForCard(child.publicKey, enc(childDoc)) });

    const result = await verifyStage3(grandchildDoc, grandchild.address, rpc, ipfs, {
      trustedRoots: [child.address],
      maxChainDepth: 64,
    });
    expect(result.chain_reaches_trusted_root).toBe(true);
    expect(result.chain_card_addresses).toContain(child.address);
    // G1: the root joins `chain`, so Stage 4 checks its revocation too.
    expect(result.chain.map((l) => l.card_address)).toEqual([grandchild.address, child.address]);
    expect(result.chain[1]!.card_content).toEqual(childDoc);
  });

  it("a trusted root with no CardEntry still terminates the walk and stays out of `chain`", async () => {
    const root = generateKeypair();
    const holder = generateKeypair();
    const press = generateKeypair();
    const doc = makeCardDoc(holder.publicKey, root.secretKey, holder.secretKey, press.secretKey, [b64(root.publicKey)]);
    const result = await verifyStage3(doc, holder.address, mockRpc(), mockIpfs(), { trustedRoots: [root.address], maxChainDepth: 64 });
    expect(result.chain_reaches_trusted_root).toBe(true);
    expect(result.chain).toHaveLength(1);
  });

  it("a trusted root whose head can't be decrypted is a hard reject", async () => {
    const root = generateKeypair();
    const holder = generateKeypair();
    const other = generateKeypair();
    const press = generateKeypair();
    const doc = makeCardDoc(holder.publicKey, root.secretKey, holder.secretKey, press.secretKey, [b64(root.publicKey)]);
    const rootDoc = makeCardDoc(root.publicKey, root.secretKey, root.secretKey, press.secretKey, []);
    const rpc = mockRpc({ getCardEntry: vi.fn().mockImplementation(async (a: string) => (a === root.address ? entry("QmRoot") : null)) });
    // Encrypted under the wrong key.
    const ipfs = mockIpfs({ QmRoot: encryptForCard(other.publicKey, enc(rootDoc)) });
    const result = await verifyStage3(doc, holder.address, rpc, ipfs, { trustedRoots: [root.address], maxChainDepth: 64 });
    expect(result.chain_reaches_trusted_root).toBe(false);
    expect(result.errors.length).toBeGreaterThan(0);
  });

  describe("start card ancestry_pubkeys vs the resolved chain (G1)", () => {
    // holder <- parent <- grandparent <- root (trusted)
    function world(startAncestry: (k: ReturnType<typeof generateKeypair>[]) => string[], extra: Record<string, unknown> = {}) {
      const root = generateKeypair();
      const grandparent = generateKeypair();
      const parent = generateKeypair();
      const holder = generateKeypair();
      const press = generateKeypair();
      const gpDoc = makeCardDoc(grandparent.publicKey, root.secretKey, grandparent.secretKey, press.secretKey, [b64(root.publicKey)]);
      const pDoc = makeCardDoc(parent.publicKey, grandparent.secretKey, parent.secretKey, press.secretKey, [b64(grandparent.publicKey), b64(root.publicKey)]);
      const holderDoc = makeCardDoc(holder.publicKey, parent.secretKey, holder.secretKey, press.secretKey,
        startAncestry([parent, grandparent, root]), extra);
      const heads: Record<string, string> = { [parent.address]: "QmP", [grandparent.address]: "QmGP" };
      const rpc = mockRpc({ getCardEntry: vi.fn().mockImplementation(async (a: string) => (heads[a] ? entry(heads[a]!) : null)) });
      const ipfs = mockIpfs({
        QmP: encryptForCard(parent.publicKey, enc(pDoc)),
        QmGP: encryptForCard(grandparent.publicKey, enc(gpDoc)),
      });
      return { run: () => verifyStage3(holderDoc, holder.address, rpc, ipfs, { trustedRoots: [root.address], maxChainDepth: 64 }) };
    }

    it("accepts a full array that matches every hop", async () => {
      const r = await world((k) => k.map((x) => b64(x.publicKey))).run();
      expect(r.chain_reaches_trusted_root).toBe(true);
      expect(r.errors).toEqual([]);
    });

    it("accepts a start array that lists only the issuer (open-offer cards)", async () => {
      const r = await world((k) => [b64(k[0]!.publicKey)]).run();
      expect(r.chain_reaches_trusted_root).toBe(true);
    });

    it("rejects a start array whose later entry differs from the ancestor's own", async () => {
      const forged = generateKeypair();
      const r = await world((k) => [b64(k[0]!.publicKey), b64(forged.publicKey), b64(k[2]!.publicKey)]).run();
      expect(r.chain_reaches_trusted_root).toBe(false);
      expect(r.errors.some((e) => e.code === "ANCESTRY_MISMATCH")).toBe(true);
    });

    it("a derived card's [notary card, template] array is not compared (Stage 5 step 3a checks it)", async () => {
      const template = generateKeypair();
      const r = await world((k) => [b64(k[0]!.publicKey), b64(template.publicKey)], {
        press_card: "issuer-is-press", issuer_card: "issuer-is-press", dup_tag: "AAAA",
      }).run();
      expect(r.errors.filter((e) => e.code === "ANCESTRY_MISMATCH")).toEqual([]);
      expect(r.chain_reaches_trusted_root).toBe(true);
    });

    it("rejects a start array longer than the real chain", async () => {
      const extra = generateKeypair();
      const r = await world((k) => [...k.map((x) => b64(x.publicKey)), b64(extra.publicKey)]).run();
      expect(r.chain_reaches_trusted_root).toBe(false);
      expect(r.errors.some((e) => e.code === "ANCESTRY_MISMATCH")).toBe(true);
    });
  });

  it("chain exhausted without trusted root returns false", async () => {
    const issuer = generateKeypair();
    const holder = generateKeypair();
    const press = generateKeypair();

    // ancestry_pubkeys is empty and card is not in PolicyAuthorizerKeys
    const cardDoc = makeCardDoc(holder.publicKey, issuer.secretKey, holder.secretKey, press.secretKey, []);
    const rpc = mockRpc({ isPolicyAuthorizer: vi.fn().mockResolvedValue(false) });
    const result = await verifyStage3(cardDoc, holder.address, rpc, mockIpfs(), { trustedRoots: [], maxChainDepth: 64 });
    expect(result.chain_reaches_trusted_root).toBe(false);
  });

  it("card with empty ancestry and isPolicyAuthorizer=true reaches trusted root", async () => {
    const issuer = generateKeypair();
    const holder = generateKeypair();
    const press = generateKeypair();

    const cardDoc = makeCardDoc(holder.publicKey, issuer.secretKey, holder.secretKey, press.secretKey, []);
    const rpc = mockRpc({ isPolicyAuthorizer: vi.fn().mockResolvedValue(true) });
    const result = await verifyStage3(cardDoc, holder.address, rpc, mockIpfs(), { trustedRoots: [], maxChainDepth: 64 });
    expect(result.chain_reaches_trusted_root).toBe(true);
  });

  it("depth exceeded returns chain_reaches_trusted_root: false with CHAIN_DEPTH_EXCEEDED", async () => {
    const issuer = generateKeypair();
    const holder = generateKeypair();
    const press = generateKeypair();
    const fakeAncestor = generateKeypair();

    // Card with a non-empty ancestry_pubkeys, so it keeps walking
    const cardDoc = makeCardDoc(
      holder.publicKey, issuer.secretKey, holder.secretKey, press.secretKey,
      [Buffer.from(fakeAncestor.publicKey).toString("base64url")]
    );
    const fakeEncDoc = encryptForCard(
      fakeAncestor.publicKey,
      new TextEncoder().encode(JSON.stringify(makeCardDoc(
        fakeAncestor.publicKey, fakeAncestor.secretKey, fakeAncestor.secretKey, press.secretKey,
        [Buffer.from(fakeAncestor.publicKey).toString("base64url")] // points to itself (and signs itself)
      )))
    );
    const rpc = mockRpc({
      isPolicyAuthorizer: vi.fn().mockResolvedValue(false),
      getCardEntry: vi.fn().mockResolvedValue({ exists: true, log_head_cid: "QmAncestor", policy_address: "0x", last_press_address: "0x", forward_to: null }),
    });
    const ipfs = mockIpfs({ QmAncestor: fakeEncDoc });

    const result = await verifyStage3(cardDoc, holder.address, rpc, ipfs, {
      trustedRoots: [],
      maxChainDepth: 2,
    });
    expect(result.chain_reaches_trusted_root).toBe(false);
    expect(result.errors.some((e) => e.code === "CHAIN_DEPTH_EXCEEDED")).toBe(true);
  });
});
