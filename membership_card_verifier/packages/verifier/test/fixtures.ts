/**
 * Shared crypto fixtures for stage tests.
 * All keys are generated once and reused across tests using the same seed patterns.
 */
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { createCipheriv, randomBytes } from "node:crypto";
import { canonicalize } from "../src/canonicalize.js";
import { keccak256, hkdfSha3256 } from "../src/crypto.js";
import type { CardDocument, SubCardDocument } from "../src/types.js";

export function generateKeypair() {
  const { secretKey, publicKey } = ml_dsa44.keygen();
  const address = keccak256(publicKey);
  return { secretKey, publicKey, address };
}

export function sign(secretKey: Uint8Array, data: unknown): string {
  const bytes = canonicalize(data);
  const sig = ml_dsa44.sign(bytes, secretKey);
  return Buffer.from(sig).toString("base64url");
}

export function encryptForCard(pubkey: Uint8Array, plaintext: Uint8Array): Uint8Array {
  const contentKey = hkdfSha3256(pubkey, "card-content-v1");
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", contentKey, nonce);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return new Uint8Array(Buffer.concat([nonce, ciphertext, tag]));
}

/**
 * The press every fixture card is signed by (D24). Mocks authorize it with
 * `TEST_PRESS_AUTH`; `makeCardDoc`'s `pressSk` argument is kept for call-site
 * compatibility but ignored, so one authorization covers every fixture card.
 */
export const TEST_PRESS = generateKeypair();
export const TEST_PRESS_ADDRESS = "00000000000000000000000000000000000000000000000000000000000000aa";
/** The policy_id makeCardDoc gives every fixture card, and a policy snapshot for it with no sub-card scope limit (D25). */
export const FIXTURE_POLICY_CID = "QmFakePolicyCID";
export const FIXTURE_POLICY_BYTES = new TextEncoder().encode(JSON.stringify({ field_definitions: {} }));

export const TEST_PRESS_AUTH = {
  press_public_key: "",
  mldsa44_key_hash: "0x" + TEST_PRESS.address,
  active: true,
  authorized_at: "2026-01-01T00:00:00Z",
  revoked_at: null,
};

/**
 * A spec-shaped targeted CardDocument (protocol-objects.md §1, §1.0a): the
 * issuer signs the offer with `issuerSk` (its card is `keccak256(ancestry[0])`
 * when an ancestry is given), the holder countersigns, and TEST_PRESS signs
 * last over the document including `press_pubkey`.
 */
export function makeCardDoc(
  recipientPubkey: Uint8Array,
  issuerSk: Uint8Array,
  holderSk: Uint8Array,
  _pressSk: Uint8Array,
  ancestryPubkeys: string[] = [],
  extra: Record<string, unknown> = {}
): CardDocument {
  const recipientPubkeyB64 = Buffer.from(recipientPubkey).toString("base64url");
  const issuerCard = ancestryPubkeys[0]
    ? keccak256(new Uint8Array(Buffer.from(ancestryPubkeys[0], "base64url")))
    : keccak256(new Uint8Array(ml_dsa44.keygen().publicKey));

  const offer: Record<string, unknown> = {
    policy_id: "QmFakePolicyCID",
    issuer_card: issuerCard,
    press_card: "QmFakePressCardCID",
    issued_at: "2026-06-20T00:00:00Z",
    ancestry_pubkeys: ancestryPubkeys,
    ...extra,
  };
  const issuerSig = sign(issuerSk, offer);
  const countersigned = { ...offer, issuer_signature: issuerSig, recipient_pubkey: recipientPubkeyB64 };
  const holderSig = sign(holderSk, countersigned);
  const pressed = {
    ...countersigned,
    holder_signature: holderSig,
    protocol_version: "0.1",
    press_pubkey: Buffer.from(TEST_PRESS.publicKey).toString("base64url"),
  };
  const doc = { ...pressed, press_signature: sign(TEST_PRESS.secretKey, pressed) } as unknown as CardDocument;
  SIGNERS.set(doc, { issuerSk, holderSk });
  return doc;
}

const SIGNERS = new WeakMap<object, { issuerSk: Uint8Array; holderSk: Uint8Array }>();
const SIGNATURE_FIELDS = ["issuer_signature", "holder_signature", "press_signature", "protocol_version", "press_pubkey", "recipient_pubkey"];

/**
 * Re-signs a `makeCardDoc` document in place after a test changed its fields,
 * so the change reads as issued rather than tampered with.
 */
export function resignCardDoc(doc: CardDocument): CardDocument {
  const keys = SIGNERS.get(doc);
  if (!keys) throw new Error("resignCardDoc: not a makeCardDoc document");
  const d = doc as unknown as Record<string, unknown>;
  const offer: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(d)) if (!SIGNATURE_FIELDS.includes(k)) offer[k] = v;
  const issuerSig = sign(keys.issuerSk, offer);
  const countersigned = { ...offer, issuer_signature: issuerSig, recipient_pubkey: d["recipient_pubkey"] };
  const pressed = { ...countersigned, holder_signature: sign(keys.holderSk, countersigned), protocol_version: d["protocol_version"], press_pubkey: d["press_pubkey"] };
  Object.assign(d, pressed, { press_signature: sign(TEST_PRESS.secretKey, pressed) });
  return doc;
}

/**
 * A spec-shaped open-offer CardDocument (protocol-objects.md §1.0b), signed by
 * TEST_PRESS. `issuer` is the offer's signer; `recipient` claims it.
 */
export function makeOpenOfferCardDoc(
  issuer: { publicKey: Uint8Array; secretKey: Uint8Array; address: string },
  recipient: { publicKey: Uint8Array; secretKey: Uint8Array },
  proposedFields: Record<string, unknown> = { role: "member" }
): CardDocument {
  const issuerPubkey = Buffer.from(issuer.publicKey).toString("base64url");
  const recipientPubkey = Buffer.from(recipient.publicKey).toString("base64url");
  const unsignedOffer = {
    offer_type: "open",
    policy_id: "QmFakePolicyCID",
    press_card: "QmFakePressCardCID",
    issuer_card: issuer.address,
    issuer_pubkey: issuerPubkey,
    proposed_fields: proposedFields,
  };
  const offer = { ...unsignedOffer, issuer_signature: sign(issuer.secretKey, unsignedOffer) };
  const claimSignature = sign(recipient.secretKey, { offer, recipient_pubkey: recipientPubkey });
  const pressed = {
    ...proposedFields,
    policy_id: offer.policy_id,
    issuer_card: offer.issuer_card,
    press_card: "QmFakePressCardCID",
    issued_at: "2026-06-20T00:00:00Z",
    ancestry_pubkeys: [issuerPubkey],
    recipient_pubkey: recipientPubkey,
    protocol_version: "0.1",
    press_pubkey: Buffer.from(TEST_PRESS.publicKey).toString("base64url"),
    open_offer: offer,
    claim_signature: claimSignature,
  };
  return { ...pressed, press_signature: sign(TEST_PRESS.secretKey, pressed) } as unknown as CardDocument;
}

export function makeSubCardDoc(
  holderPubkey: Uint8Array,
  holderSk: Uint8Array,
  appPubkey: Uint8Array,
  appSk: Uint8Array,
  recipientPubkey: Uint8Array,
  overrides: Partial<Pick<SubCardDocument, "capabilities" | "attestation_level" | "valid_until">> = {}
): SubCardDocument {
  const holderAddress = keccak256(holderPubkey);
  const appAddress = keccak256(appPubkey);

  const base = {
    holder_primary_card: holderAddress,
    holder_primary_card_pubkey: Buffer.from(holderPubkey).toString("base64url"),
    app_card: appAddress,
    app_card_pubkey: Buffer.from(appPubkey).toString("base64url"),
    capabilities: ["note"],
    recipient_pubkey: Buffer.from(recipientPubkey).toString("base64url"),
    issued_at: "2026-06-20T00:00:00Z",
    attestation_level: "T2" as const,
    ...overrides,
  } as Omit<SubCardDocument, "app_signature" | "holder_signature">;

  const appSig = sign(appSk, base);
  const holderSigInput = { ...base, app_signature: appSig };
  const holderSig = sign(holderSk, holderSigInput);

  return { ...holderSigInput, holder_signature: holderSig };
}
