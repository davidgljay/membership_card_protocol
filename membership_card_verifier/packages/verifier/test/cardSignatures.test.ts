/**
 * D24 card document signature checks (protocol-objects.md §1.0a, §1.0b;
 * card_verifier.md §7.3 step 3d).
 */
import { describe, it, expect, vi } from "vitest";
import { checkAuthorSignatures, checkCardSignatures } from "../src/cardSignatures.js";
import { generateKeypair, makeCardDoc, makeOpenOfferCardDoc, sign, TEST_PRESS, TEST_PRESS_AUTH } from "./fixtures.js";
import type { CardEntry, RpcProvider } from "../src/types.js";

const b64 = (k: Uint8Array) => Buffer.from(k).toString("base64url");
const entry = (over: Partial<CardEntry> = {}): CardEntry => ({
  log_head_cid: "QmHead", policy_address: "0xpolicy", last_press_address: "0xpress", forward_to: null, exists: true, ...over,
});
function rpc(over: Partial<RpcProvider> = {}): RpcProvider {
  return {
    getCardEntry: vi.fn(), isPolicyAuthorizer: vi.fn(), getSubCardEntry: vi.fn(), getEasAnnotations: vi.fn(),
    getPressAuthorization: vi.fn().mockResolvedValue(TEST_PRESS_AUTH),
    getCardEventLog: vi.fn().mockResolvedValue([]),
    ...over,
  } as RpcProvider;
}
function targeted() {
  const parent = generateKeypair();
  const holder = generateKeypair();
  const doc = makeCardDoc(holder.publicKey, parent.secretKey, holder.secretKey, new Uint8Array(), [b64(parent.publicKey)], { role: "member" });
  return { parent, holder, doc: doc as unknown as Record<string, unknown> };
}
/** Re-signs as TEST_PRESS after a change, so only the targeted signature breaks. */
function repress(doc: Record<string, unknown>): Record<string, unknown> {
  const { press_signature: _ignored, ...rest } = doc;
  return { ...rest, press_signature: sign(TEST_PRESS.secretKey, rest) };
}

describe("targeted cards (§1.0a)", () => {
  it("a correctly signed card passes every check", async () => {
    const { holder, doc } = targeted();
    expect(checkAuthorSignatures(doc)).toBeNull();
    expect(await checkCardSignatures(holder.address, { genesis: doc, entry: null }, entry(), rpc())).toBeNull();
  });

  it("an issuer signature by a key other than ancestry_pubkeys[0] is rejected", () => {
    const { doc } = targeted();
    const imposter = generateKeypair();
    expect(checkAuthorSignatures({ ...doc, issuer_signature: sign(imposter.secretKey, { x: 1 }) })).toBe("issuer_signature");
  });

  it("an issuer_card that is not keccak256(ancestry_pubkeys[0]) is rejected", () => {
    const { doc } = targeted();
    expect(checkAuthorSignatures({ ...doc, issuer_card: generateKeypair().address })).toBe("issuer_card");
  });

  it("a field changed after signing breaks the issuer signature", () => {
    const { doc } = targeted();
    expect(checkAuthorSignatures({ ...doc, role: "admin" })).toBe("issuer_signature");
  });

  it("a substituted recipient_pubkey breaks the holder signature", () => {
    const { doc } = targeted();
    expect(checkAuthorSignatures({ ...doc, recipient_pubkey: b64(generateKeypair().publicKey) })).toBe("holder_signature");
  });

  it("a root card (empty ancestry) needs no issuer signature but still needs the holder's", () => {
    const holder = generateKeypair();
    const doc = makeCardDoc(holder.publicKey, holder.secretKey, holder.secretKey, new Uint8Array(), []) as unknown as Record<string, unknown>;
    // The issuer signature isn't checked: junk there only matters through the holder's countersignature.
    expect(checkAuthorSignatures(doc)).toBeNull();
    expect(checkAuthorSignatures({ ...doc, holder_signature: "AAAA" })).toBe("holder_signature");
  });

  it("a press key whose hash isn't the registered one is rejected, even if it signed the card", async () => {
    const { holder, doc } = targeted();
    const rogue = generateKeypair();
    const { press_signature: _p, ...rest } = doc;
    const withRogue = { ...rest, press_pubkey: b64(rogue.publicKey) };
    const signed = { ...withRogue, press_signature: sign(rogue.secretKey, withRogue) };
    const err = await checkCardSignatures(holder.address, { genesis: signed, entry: null }, entry(), rpc());
    expect(err?.code).toBe("INVALID_CARD_SIGNATURE");
    expect(err?.message).toMatch(/press_pubkey/);
  });

  it("no PressAuthorizations entry for the writing press is rejected", async () => {
    const { holder, doc } = targeted();
    const err = await checkCardSignatures(holder.address, { genesis: doc, entry: null }, entry(),
      rpc({ getPressAuthorization: vi.fn().mockResolvedValue(null) }));
    expect(err?.code).toBe("INVALID_CARD_SIGNATURE");
  });

  it("the press authorization is looked up for the card's policy and its writing press", async () => {
    const { holder, doc } = targeted();
    const r = rpc();
    await checkCardSignatures(holder.address, { genesis: doc, entry: null }, entry({ policy_address: "0xP", last_press_address: "0xW" }), r);
    expect(r.getPressAuthorization).toHaveBeenCalledWith("0xP", "0xW");
  });

  it("a forged press signature is rejected", async () => {
    const { holder, doc } = targeted();
    const err = await checkCardSignatures(holder.address, { genesis: { ...doc, press_signature: sign(generateKeypair().secretKey, {}) }, entry: null }, entry(), rpc());
    expect(err?.message).toMatch(/press_signature/);
  });

  it("a card with no press_pubkey (pre-D24) is rejected", async () => {
    const { holder, doc } = targeted();
    const { press_pubkey: _k, ...old } = doc;
    expect((await checkCardSignatures(holder.address, { genesis: old, entry: null }, entry(), rpc()))?.code).toBe("INVALID_CARD_SIGNATURE");
  });
});

describe("open-offer cards (§1.0b)", () => {
  function openCard(fields: Record<string, unknown> = { tier: "First 100" }) {
    const issuer = generateKeypair();
    const holder = generateKeypair();
    return { issuer, holder, doc: makeOpenOfferCardDoc(issuer, holder, fields) as unknown as Record<string, unknown> };
  }

  it("a correctly claimed card passes every check", async () => {
    const { holder, doc } = openCard();
    expect(checkAuthorSignatures(doc)).toBeNull();
    expect(await checkCardSignatures(holder.address, { genesis: doc, entry: null }, entry(), rpc())).toBeNull();
  });

  it("a card field that differs from proposed_fields is rejected", () => {
    const { doc } = openCard();
    expect(checkAuthorSignatures(repress({ ...doc, tier: "First 10" }))).toMatch(/field tier/);
  });

  it("an offer altered after the issuer signed it is rejected", () => {
    const { doc } = openCard();
    const offer = { ...(doc["open_offer"] as Record<string, unknown>), max_acceptances: 1_000_000 };
    expect(checkAuthorSignatures({ ...doc, open_offer: offer })).toBe("open_offer.issuer_signature");
  });

  it("an offer whose issuer_pubkey doesn't hash to issuer_card is rejected", () => {
    const { doc } = openCard();
    const offer = { ...(doc["open_offer"] as Record<string, unknown>), issuer_card: generateKeypair().address };
    expect(checkAuthorSignatures({ ...doc, open_offer: offer })).toBe("open_offer.issuer_pubkey");
  });

  it("a claim signature by a key other than recipient_pubkey is rejected", () => {
    const { doc } = openCard();
    expect(checkAuthorSignatures({ ...doc, claim_signature: sign(generateKeypair().secretKey, { x: 1 }) })).toBe("claim_signature");
  });

  it("a card moved to another policy than its offer's is rejected", () => {
    const { doc } = openCard();
    expect(checkAuthorSignatures({ ...doc, policy_id: "QmOther" })).toMatch(/card fields differ/);
  });

  it("ancestry_pubkeys[0] must be the offer's issuer", () => {
    const { doc } = openCard();
    expect(checkAuthorSignatures({ ...doc, ancestry_pubkeys: [b64(generateKeypair().publicKey)] })).toMatch(/ancestry/);
  });

  it("issuer_signature or holder_signature on an open-offer card is ignored, not trusted", () => {
    const { doc } = openCard();
    expect(checkAuthorSignatures({ ...doc, issuer_signature: "junk", holder_signature: "junk" })).toBeNull();
  });
});

describe("updated cards (LogEntry head)", () => {
  function logEntry(over: Record<string, unknown> = {}, signer = TEST_PRESS) {
    const body = { entry_type: "field_update", code: 100, history: ["QmGenesis"], card_state: { role: "admin" }, version: 1, ...over };
    return { ...body, press_signature: { public_key: b64(signer.publicKey), signature: sign(signer.secretKey, body) } };
  }

  it("checks the genesis document and the entry's own press signature", async () => {
    const { holder, doc } = targeted();
    const r = rpc({ getCardEventLog: vi.fn().mockResolvedValue([{ cid: "QmGenesis", timestamp: "t", press_address: "0xgen" }]) });
    expect(await checkCardSignatures(holder.address, { genesis: doc, entry: logEntry() }, entry(), r)).toBeNull();
    expect(r.getPressAuthorization).toHaveBeenCalledWith("0xpolicy", "0xgen");   // genesis: its CardRegistered press
    expect(r.getPressAuthorization).toHaveBeenCalledWith("0xpolicy", "0xpress"); // head: last_press_address
  });

  it("an entry signed by an unregistered press key is rejected", async () => {
    const { holder, doc } = targeted();
    const r = rpc({ getCardEventLog: vi.fn().mockResolvedValue([{ cid: "QmGenesis", timestamp: "t", press_address: "0xgen" }]) });
    const err = await checkCardSignatures(holder.address, { genesis: doc, entry: logEntry({}, generateKeypair()) }, entry(), r);
    expect(err?.message).toMatch(/log entry press key/);
  });

  it("an entry altered after the press signed it is rejected", async () => {
    const { holder, doc } = targeted();
    const r = rpc({ getCardEventLog: vi.fn().mockResolvedValue([{ cid: "QmGenesis", timestamp: "t", press_address: "0xgen" }]) });
    const tampered = { ...logEntry(), card_state: { role: "owner" } };
    expect((await checkCardSignatures(holder.address, { genesis: doc, entry: tampered }, entry(), r))?.message).toMatch(/log entry press_signature/);
  });

  it("an updated card whose genesis press can't be found is rejected", async () => {
    const { holder, doc } = targeted();
    const err = await checkCardSignatures(holder.address, { genesis: doc, entry: logEntry() }, entry(), rpc());
    expect(err?.code).toBe("INVALID_CARD_SIGNATURE");
  });
});
