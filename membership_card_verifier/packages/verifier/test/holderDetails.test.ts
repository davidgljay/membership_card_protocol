// card_protocol_spec.md §7 step 9; protocol-objects.md §36; card_login.md step 24a.
import { describe, it, expect } from "vitest";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { canonicalize } from "../src/canonicalize.js";
import { checkHolderDetails, holderDetailsMessageId, detailsAllowedFor, holderDetailsFieldsProblem, withoutHolderDetails } from "../src/holderDetails.js";
import { generateKeypair } from "./fixtures.js";
import { buildWorld } from "./login/world.js";
import { readFileSync } from "node:fs";

const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64url");
type Kp = ReturnType<typeof generateKeypair>;

function envelope(kp: Kp, body = "hello", type = "text") {
  const payload = { type, content: { body }, protocol_version: "0.1", recipients: ["r"], senders: ["s"], timestamp: "2026-12-13T00:00:00Z" };
  return { payload, signatures: [{ public_key: b64(kp.publicKey), signature: b64(ml_dsa44.sign(canonicalize(payload), kp.secretKey)) }] };
}
function attach(env: ReturnType<typeof envelope>, kp: Kp, fields: Record<string, unknown> = { display_name: "Ana" }, over: Record<string, unknown> = {}) {
  const body = { message_id: holderDetailsMessageId(env.payload), fields, shared_at: "2026-12-13T00:00:01Z", public_key: b64(kp.publicKey), ...over };
  return { ...env, holder_details: { ...body, signature: b64(ml_dsa44.sign(canonicalize(body), kp.secretKey)) } };
}

describe("checkHolderDetails", () => {
  const kp = generateKeypair();

  it("verifies a good attachment as self-asserted and returns its fields", () => {
    const r = checkHolderDetails(attach(envelope(kp), kp, { display_name: "Ana", unit: "4B" }));
    expect(r).toMatchObject({ present: true, verified: true, self_asserted: true, fields: { display_name: "Ana", unit: "4B" }, signer_public_key: b64(kp.publicKey) });
  });

  it("absent attachment: present false", () => {
    expect(checkHolderDetails(envelope(kp))).toEqual({ present: false, verified: false, self_asserted: true, fields: {} });
  });

  it("an attachment replayed onto another message is rejected", () => {
    const a = attach(envelope(kp, "one"), kp);
    const b = envelope(kp, "two");
    const r = checkHolderDetails({ ...b, holder_details: a.holder_details });
    expect(r).toMatchObject({ present: true, verified: false, fields: {} });
    expect(r.reason).toMatch(/message_id/);
  });

  it("altered fields, shared_at, or signature are rejected", () => {
    const a = attach(envelope(kp), kp);
    const h = a.holder_details;
    for (const tampered of [{ ...h, fields: { display_name: "Admin" } }, { ...h, shared_at: "2030-01-01T00:00:00Z" }, { ...h, fields: { ...h.fields, unit: "9" } }, { ...h, signature: h.signature.slice(0, -4) + "AAAA" }]) {
      expect(checkHolderDetails({ ...a, holder_details: tampered }).verified).toBe(false);
    }
  });

  it("rewriting message_id to the new message does not help (signature covers it)", () => {
    const a = attach(envelope(kp, "one"), kp);
    const b = envelope(kp, "two");
    const forged = { ...a.holder_details, message_id: holderDetailsMessageId(b.payload) };
    expect(checkHolderDetails({ ...b, holder_details: forged }).reason).toMatch(/signature/);
  });

  it("an attachment signed by a key that did not sign the envelope is rejected, even if self-consistent", () => {
    const intruder = generateKeypair();
    expect(checkHolderDetails(attach(envelope(kp), intruder)).reason).toMatch(/envelope signer/);
  });

  it("every automated type is refused even with a perfect signature", () => {
    for (const type of ["reaction", "read_receipt", "delete", "error", "card_update_notification", "auth_request", "auth_confirmation", "notary_output", "api.call", "mcp.tool", "subcard_sibling_request"]) {
      expect(detailsAllowedFor(type), type).toBe(false);
      expect(checkHolderDetails(attach(envelope(kp, "x", type), kp)).verified, type).toBe(false);
    }
    expect(detailsAllowedFor("text")).toBe(true);
    expect(detailsAllowedFor("auth_response")).toBe(true);
    expect(detailsAllowedFor(undefined)).toBe(false);
  });

  it("garbage attachments are a discard, not a throw", () => {
    for (const junk of [null, "x", 5, [], {}, { message_id: 1 }, { message_id: "a", fields: {}, shared_at: "now", public_key: "!!", signature: "!!" }]) {
      expect(() => checkHolderDetails({ ...envelope(kp), holder_details: junk })).not.toThrow();
      expect(checkHolderDetails({ ...envelope(kp), holder_details: junk }).verified).toBe(false);
    }
  });

  it("rejects invalid fields even when correctly signed (bad phone, unknown name, bad photo)", () => {
    for (const fields of [{ phone: "123" }, { nickname: "x" }, { photo: { url: "http://x", key: "a", sha256: "b", type: "image/png" } }, {}]) {
      expect(checkHolderDetails(attach(envelope(kp), kp, fields)).verified).toBe(false);
    }
    expect(holderDetailsFieldsProblem({ "x-shift": "night", photo: { url: "https://ws.example/p/1", key: b64(new Uint8Array(32)), sha256: b64(new Uint8Array(32)), type: "image/webp" } })).toBeNull();
  });

  it("message_id is the base64url keccak256 of the canonical payload", () => {
    const env = envelope(kp);
    expect(holderDetailsMessageId(env.payload)).toBe(b64(keccak_256(canonicalize(env.payload))));
  });

  it("withoutHolderDetails leaves payload and signatures untouched", () => {
    const a = attach(envelope(kp), kp);
    const s = withoutHolderDetails(a);
    expect("holder_details" in s).toBe(false);
    expect(s.payload).toEqual(a.payload);
    expect(s.signatures).toEqual(a.signatures);
  });
});

describe("login: verifyLoginResponse reports holder_details (card_login.md step 24a)", () => {
  const ORIGIN = "https://forum.example.org";
  function go(mutate?: (response: ReturnType<ReturnType<typeof buildWorld>["makeResponse"]>, w: ReturnType<typeof buildWorld>) => unknown) {
    const w = buildWorld();
    const request = w.makeRequest();
    const response = w.makeResponse(request);
    const payload = response.signed_statement.payload;
    const device = w.keys.device;
    const body = { message_id: holderDetailsMessageId(payload), fields: { display_name: "Ana" }, shared_at: "2026-11-09T12:04:00Z", public_key: w.b64(device) };
    const good = { ...body, signature: b64(ml_dsa44.sign(canonicalize(body), device.secretKey)) };
    const input = mutate ? mutate({ ...response, holder_details: good } as never, w) : { ...response, holder_details: good };
    return { w, request, input, good, response };
  }
  const verify = (w: ReturnType<typeof buildWorld>, request: unknown, response: unknown) =>
    w.verifier.verifyLoginResponse({ response: response as never, request: request as never, expectedOrigin: ORIGIN, now: w.now.toISOString() });

  it("form_post: wrapper holder_details is verified against signed_statement", async () => {
    const { w, request, input } = go();
    expect(await verify(w, request, input)).toMatchObject({ valid: true, holder_details: { present: true, verified: true, self_asserted: true, fields: { display_name: "Ana" } } });
  });

  it("mcard_message: the envelope's own attachment is verified", async () => {
    const { w, request, response, good } = go();
    expect(await verify(w, request, { ...response.signed_statement, holder_details: good })).toMatchObject({ valid: true, holder_details: { verified: true } });
  });

  it("no attachment: login valid, present false", async () => {
    const { w, request, response } = go();
    expect(await verify(w, request, response)).toMatchObject({ valid: true, holder_details: { present: false, verified: false } });
  });

  it("replayed from another message, altered, or signed by a stranger: login still valid, details discarded", async () => {
    const stranger = generateKeypair();
    const { w, request, response, good } = go();
    const otherEnv = envelope(w.keys.device, "other message");
    const replayed = attach(otherEnv, w.keys.device).holder_details;
    const altered = { ...good, fields: { display_name: "Union Steward" } };
    const strangerBody = { message_id: holderDetailsMessageId(response.signed_statement.payload), fields: { display_name: "Ana" }, shared_at: "2026-11-09T12:04:00Z", public_key: b64(stranger.publicKey) };
    const strangers = { ...strangerBody, signature: b64(ml_dsa44.sign(canonicalize(strangerBody), stranger.secretKey)) };
    for (const att of [replayed, altered, strangers, "junk"]) {
      const r = await verify(w, request, { ...response, holder_details: att });
      expect(r.valid).toBe(true);
      expect(r).toMatchObject({ holder_details: { present: true, verified: false, fields: {} } });
    }
  });

  it("a failed attachment never changes a login failure's code", async () => {
    const { w, request, input } = go();
    const r = await verify(w, request, { ...(input as object), state: "wrong" });
    expect(r).toMatchObject({ valid: false, code: "LOGIN_STATE_MISMATCH" });
  });
});

describe("verifyEnvelope: per-signature holder_details and a detachable attachment", () => {
  it("envelope_id and the message's result are the same with or without the attachment (stripped one still verifies)", async () => {
    const w = buildWorld();
    const request = w.makeRequest();
    const response = w.makeResponse(request);
    const env = response.signed_statement;
    const body = { message_id: holderDetailsMessageId(env.payload), fields: { display_name: "Ana" }, shared_at: "2026-11-09T12:04:00Z", public_key: w.b64(w.keys.device) };
    const withDetails = { ...env, holder_details: { ...body, signature: b64(ml_dsa44.sign(canonicalize(body), w.keys.device.secretKey)) } };
    const a = await w.verifier.verifyEnvelope(env);
    const b = await w.verifier.verifyEnvelope(withDetails);
    expect(b.envelope_id).toBe(a.envelope_id);
    expect(a.signatures[0]!.signature_valid).toBe(true);
    expect(b.signatures[0]!.signature_valid).toBe(true);
    expect(a.signatures[0]!.holder_details).toMatchObject({ present: false });
    expect(b.signatures[0]!.holder_details).toMatchObject({ present: true, verified: true, self_asserted: true, fields: { display_name: "Ana" } });
  });

  it("an attachment on an envelope whose signature fails is never reported verified", async () => {
    const w = buildWorld();
    const response = w.makeResponse(w.makeRequest());
    const env = response.signed_statement;
    const body = { message_id: holderDetailsMessageId(env.payload), fields: { display_name: "Ana" }, shared_at: "2026-11-09T12:04:00Z", public_key: w.b64(w.keys.device) };
    const att = { ...body, signature: b64(ml_dsa44.sign(canonicalize(body), w.keys.device.secretKey)) };
    const forgedSig = { ...env, signatures: [{ ...env.signatures[0]!, signature: env.signatures[0]!.signature.slice(0, -4) + "AAAA" }], holder_details: att };
    const r = await w.verifier.verifyEnvelope(forgedSig);
    expect(r.signatures[0]!.signature_valid).toBe(false);
    expect(r.signatures[0]!.holder_details).toMatchObject({ verified: false });
  });
});

describe("cross-language vector (shared with verifier-py)", () => {
  it("an attachment generated here verifies, and its message_id matches", () => {
    const v = JSON.parse(readFileSync(new URL("../../verifier-py/vectors/holder_details_vectors.json", import.meta.url), "utf8")) as { envelope: Parameters<typeof checkHolderDetails>[0]; message_id: string };
    expect(holderDetailsMessageId(v.envelope.payload)).toBe(v.message_id);
    expect(checkHolderDetails(v.envelope)).toMatchObject({ present: true, verified: true, fields: { display_name: "Ana Ñ", unit: "4B", "x-shift": "night", note: "café" } });
  });
});
