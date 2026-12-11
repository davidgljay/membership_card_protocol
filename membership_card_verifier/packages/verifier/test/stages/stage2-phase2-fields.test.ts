// G3 (protocol-fixes.md): card_verifier.md §7.2 steps 7, 8 and 14 in the general pipeline, and §7.7 (Stage 7).
import { describe, it, expect, vi } from "vitest";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { verifyStage2 } from "../../src/stages/stage2.js";
import { CardVerifier } from "../../src/CardVerifier.js";
import { canonicalize } from "../../src/canonicalize.js";
import { generateKeypair, encryptForCard, makeCardDoc, makeSubCardDoc, resignCardDoc, TEST_PRESS_AUTH, FIXTURE_POLICY_CID, FIXTURE_POLICY_BYTES } from "../fixtures.js";
import type { RpcProvider, IpfsProvider, SubCardDocument, SignedMessageEnvelope } from "../../src/types.js";

type Kp = ReturnType<typeof generateKeypair>;
const b64 = (k: Kp) => Buffer.from(k.publicKey).toString("base64url");
const LOGIN_ROOT = "5e".repeat(32);

/** root (trusted) ← primary ← sub-card; app card ← appRoot. */
function world(overrides: Partial<Pick<SubCardDocument, "capabilities" | "attestation_level" | "valid_until">> = {}, policy: Uint8Array | null = FIXTURE_POLICY_BYTES) {
  const root = generateKeypair(), holder = generateKeypair(), sub = generateKeypair(), app = generateKeypair(), appRoot = generateKeypair();
  const subDoc = makeSubCardDoc(holder.publicKey, holder.secretKey, app.publicKey, app.secretKey, sub.publicKey, overrides);
  const primaryDoc = makeCardDoc(holder.publicKey, root.secretKey, holder.secretKey, new Uint8Array(), [b64(root)]);
  primaryDoc.active_subcards = [b64(sub)];
  resignCardDoc(primaryDoc);
  const appDoc = makeCardDoc(app.publicKey, appRoot.secretKey, app.secretKey, new Uint8Array(), [b64(appRoot)]);
  const docs: Record<string, [Kp, unknown]> = { [sub.address]: [sub, subDoc], [holder.address]: [holder, primaryDoc], [app.address]: [app, appDoc] };
  const rpc: RpcProvider = {
    getCardEntry: vi.fn().mockImplementation(async (a: string) => (docs[a] ? { exists: true, log_head_cid: `Qm${a}`, policy_address: "0x", last_press_address: "0x", forward_to: null } : null)),
    isPolicyAuthorizer: vi.fn().mockImplementation(async (a: string) => a === root.address),
    getPressAuthorization: vi.fn().mockResolvedValue(TEST_PRESS_AUTH),
    getSubCardEntry: vi.fn().mockResolvedValue({ primary_card_address: holder.address, registration_log_head: "0x", sub_card_doc_cid: `Qm${sub.address}`, active: true, registered_at: "2026-01-01T00:00:00Z", deregistered_at: null }),
    getCardEventLog: vi.fn().mockResolvedValue([]),
    getEasAnnotations: vi.fn().mockResolvedValue([]),
  };
  const ipfs: IpfsProvider = {
    fetch: vi.fn().mockImplementation(async (cid: string) => {
      if (cid === FIXTURE_POLICY_CID) return policy ? policy : Promise.reject(new Error("policy unavailable"));
      const e = docs[cid.slice(2)];
      if (!e) throw new Error(`no ${cid}`);
      return encryptForCard(e[0].publicKey, new TextEncoder().encode(JSON.stringify(e[1])));
    }),
  };
  const cfg = { appCertificationRoot: appRoot.address, loginServiceCertificationRoot: LOGIN_ROOT };
  const envelope = (payload: SignedMessageEnvelope["payload"]): SignedMessageEnvelope => ({
    payload,
    signatures: [{ public_key: b64(sub), signature: Buffer.from(ml_dsa44.sign(canonicalize(payload), sub.secretKey)).toString("base64url") }],
  });
  return { root, holder, sub, rpc, ipfs, cfg, envelope };
}
const codes = (r: { errors: { code: string }[] }) => r.errors.map((e) => e.code);

describe("Stage 2 step 7: capabilities", () => {
  it("a message type the sub-card wasn't granted → CAPABILITY_NOT_GRANTED", async () => {
    const w = world({ capabilities: ["note"] });
    const r = await verifyStage2(w.sub.publicKey, w.rpc, w.ipfs, { ...w.cfg, messageType: "card_offer_accept" });
    expect(r.scope_clean).toBe(false);
    expect(codes(r)).toEqual(["CAPABILITY_NOT_GRANTED"]);
  });
  it("a granted message type passes", async () => {
    const w = world({ capabilities: ["note", "card_offer_accept"] });
    const r = await verifyStage2(w.sub.publicKey, w.rpc, w.ipfs, { ...w.cfg, messageType: "card_offer_accept" });
    expect(r.scope_clean).toBe(true);
  });
  it("no message type (verifyCard, or a path that checks its own capability) skips the check", async () => {
    const w = world({ capabilities: [] });
    const r = await verifyStage2(w.sub.publicKey, w.rpc, w.ipfs, w.cfg);
    expect(r.scope_clean).toBe(true);
  });
  it("verifyEnvelope reads the type from payload.type (messaging) or payload.message (generic)", async () => {
    const w = world({ capabilities: ["note"] });
    const v = new CardVerifier({ rpc: w.rpc, ipfs: w.ipfs, ...w.cfg, trustedRoots: [w.root.address] });
    const typed = await v.verifyEnvelope(w.envelope({ type: "text", message: "note", protocol_version: "0.1", timestamp: "2026-06-20T00:00:00Z" }));
    expect(codes(typed.signatures[0]!)).toContain("CAPABILITY_NOT_GRANTED");
    const generic = await v.verifyEnvelope(w.envelope({ message: "note", protocol_version: "0.1", timestamp: "2026-06-20T00:00:00Z" }));
    expect(generic.signatures[0]!.scope_clean).toBe(true);
  });
});

describe("Stage 2 step 8: valid_until", () => {
  it("an expired sub-card → SUBCARD_EXPIRED", async () => {
    const w = world({ valid_until: "2026-01-01T00:00:00Z" });
    const r = await verifyStage2(w.sub.publicKey, w.rpc, w.ipfs, { ...w.cfg, nowMs: Date.parse("2026-06-01T00:00:00Z") });
    expect(codes(r)).toEqual(["SUBCARD_EXPIRED"]);
  });
  it("a sub-card before its valid_until passes; none means no expiry", async () => {
    for (const valid_until of ["2027-01-01T00:00:00Z", undefined]) {
      const w = world(valid_until ? { valid_until } : {});
      const r = await verifyStage2(w.sub.publicKey, w.rpc, w.ipfs, { ...w.cfg, nowMs: Date.parse("2026-06-01T00:00:00Z") });
      expect(r.scope_clean).toBe(true);
    }
  });
});

describe("Stage 2 step 14: attestation level", () => {
  it("T1 under the default [\"T2\"] → ATTESTATION_LEVEL_INSUFFICIENT", async () => {
    const w = world({ attestation_level: "T1" });
    const r = await verifyStage2(w.sub.publicKey, w.rpc, w.ipfs, w.cfg);
    expect(codes(r)).toEqual(["ATTESTATION_LEVEL_INSUFFICIENT"]);
  });
  it("T1 passes when listed (wallet-signed messages, D17)", async () => {
    const w = world({ attestation_level: "T1" });
    const r = await verifyStage2(w.sub.publicKey, w.rpc, w.ipfs, { ...w.cfg, acceptedAttestationLevels: ["T1", "T2"] });
    expect(r.scope_clean).toBe(true);
  });
});

describe("Stage 7: recipient set", () => {
  const payload = (recipients: string[]) => ({ type: "note", message: "x", recipients, protocol_version: "0.1", timestamp: "2026-06-20T00:00:00Z" });
  it("true when the verifier's card is a recipient (config or per-call), false otherwise or when unconfigured", async () => {
    const w = world();
    const me = "ab".repeat(32);
    const base = { rpc: w.rpc, ipfs: w.ipfs, ...w.cfg, trustedRoots: [w.root.address] };
    const configured = new CardVerifier({ ...base, verifierCardAddress: me });
    expect((await configured.verifyEnvelope(w.envelope(payload(["0x" + me])))).signatures[0]!.addressed_to_verifier).toBe(true);
    expect((await configured.verifyEnvelope(w.envelope(payload(["cd".repeat(32)])))).signatures[0]!.addressed_to_verifier).toBe(false);
    const unconfigured = new CardVerifier(base);
    expect((await unconfigured.verifyEnvelope(w.envelope(payload([me])))).signatures[0]!.addressed_to_verifier).toBe(false);
    expect((await unconfigured.verifyEnvelope(w.envelope(payload([me])), { verifierCardAddress: me })).signatures[0]!.addressed_to_verifier).toBe(true);
  });
});

describe("Stage 2 step 13a: scope attenuation (D25)", () => {
  const policy = (limit: unknown) => new TextEncoder().encode(JSON.stringify({ field_definitions: {}, subcard_capabilities: limit }));
  it("capabilities beyond the primary card's policy subcard_capabilities → SUBCARD_SCOPE_EXCEEDED", async () => {
    const w = world({ capabilities: ["note", "card_offer_accept"] }, policy(["note"]));
    const r = await verifyStage2(w.sub.publicKey, w.rpc, w.ipfs, w.cfg);
    expect(r.scope_clean).toBe(false);
    expect(codes(r)).toEqual(["SUBCARD_SCOPE_EXCEEDED"]);
  });
  it("capabilities within the limit pass; a policy without the field limits nothing", async () => {
    for (const p of [policy(["note", "card_offer_accept"]), FIXTURE_POLICY_BYTES]) {
      const w = world({ capabilities: ["note", "card_offer_accept"] }, p);
      expect((await verifyStage2(w.sub.publicKey, w.rpc, w.ipfs, w.cfg)).scope_clean).toBe(true);
    }
  });
  it("an empty limit allows no capabilities", async () => {
    const w = world({ capabilities: ["note"] }, policy([]));
    expect(codes(await verifyStage2(w.sub.publicKey, w.rpc, w.ipfs, w.cfg))).toEqual(["SUBCARD_SCOPE_EXCEEDED"]);
  });
  it("a policy that can't be read fails closed → POLICY_FETCH_FAILED", async () => {
    const w = world({}, null);
    const r = await verifyStage2(w.sub.publicKey, w.rpc, w.ipfs, w.cfg);
    expect(r.scope_clean).toBe(false);
    expect(codes(r)).toEqual(["POLICY_FETCH_FAILED"]);
  });
});
