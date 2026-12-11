/**
 * Card document signature checks (card_verifier.md §7.3 step 3d;
 * protocol-objects.md §1.0a targeted cards, §1.0b open-offer cards; D24).
 *
 * Every card a verifier relies on is checked: the issuer's (or the open
 * offer's) signature, the holder's (or the claim's) signature, and the press
 * signature, whose key must hash to the `mldsa44_key_hash` registered for the
 * press that wrote the object. For an updated card the genesis document is
 * checked, plus the head LogEntry's own press signature.
 */
import { canonicalize } from "./canonicalize.js";
import { base64UrlToBytes, keccak256, mlDsa44Verify } from "./crypto.js";
import type { CardHeadParts } from "./head.js";
import type { CardChainEvent, CardEntry, RpcProvider, VerificationError } from "./types.js";

export const INVALID_CARD_SIGNATURE = "INVALID_CARD_SIGNATURE";

/** Fields the press adds after the issuer and holder have signed (§1). */
const PRESS_ADDED = ["protocol_version", "press_pubkey", "press_signature"];

function without(doc: Record<string, unknown>, exclude: string[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(doc)) if (!exclude.includes(k)) out[k] = v;
  return out;
}

const norm = (hex: string): string => hex.replace(/^0x/i, "").toLowerCase();

function verifyB64(pubkeyB64: unknown, payload: unknown, sigB64: unknown): boolean {
  if (typeof pubkeyB64 !== "string" || typeof sigB64 !== "string") return false;
  try {
    return mlDsa44Verify(base64UrlToBytes(pubkeyB64), canonicalize(payload), base64UrlToBytes(sigB64));
  } catch {
    return false;
  }
}

function sameJson(a: unknown, b: unknown): boolean {
  try {
    return new TextDecoder().decode(canonicalize(a)) === new TextDecoder().decode(canonicalize(b));
  } catch {
    return false;
  }
}

/**
 * Checks the issuer and holder signatures of a genesis CardDocument. Returns
 * the name of the first signature that fails, or null.
 */
export function checkAuthorSignatures(doc: Record<string, unknown>): string | null {
  const recipient = doc["recipient_pubkey"];
  const ancestry = Array.isArray(doc["ancestry_pubkeys"]) ? (doc["ancestry_pubkeys"] as unknown[]) : [];
  const offer = doc["open_offer"];

  if (offer !== undefined) {
    // §1.0b open-offer card.
    if (typeof offer !== "object" || offer === null || Array.isArray(offer)) return "open_offer";
    const o = offer as Record<string, unknown>;
    const issuerPubkey = o["issuer_pubkey"];
    if (typeof issuerPubkey !== "string" || typeof o["issuer_card"] !== "string") return "open_offer";
    let bound = false;
    try {
      bound = keccak256(base64UrlToBytes(issuerPubkey)) === norm(o["issuer_card"] as string);
    } catch {
      bound = false;
    }
    if (!bound) return "open_offer.issuer_pubkey";
    if (!verifyB64(issuerPubkey, without(o, ["issuer_signature"]), o["issuer_signature"])) return "open_offer.issuer_signature";
    if (!verifyB64(recipient, { offer: o, recipient_pubkey: recipient }, doc["claim_signature"])) return "claim_signature";
    if (doc["policy_id"] !== o["policy_id"] || doc["issuer_card"] !== o["issuer_card"]) return "open_offer (card fields differ)";
    if (ancestry[0] !== issuerPubkey) return "open_offer (ancestry_pubkeys[0])";
    const proposed = o["proposed_fields"];
    if (proposed !== undefined) {
      if (typeof proposed !== "object" || proposed === null) return "open_offer.proposed_fields";
      for (const [k, v] of Object.entries(proposed as Record<string, unknown>)) {
        if (!sameJson(doc[k], v)) return `open_offer (field ${k})`;
      }
    }
    return null;
  }

  // §1.0a targeted card.
  if (ancestry.length > 0) {
    const issuerPubkey = ancestry[0];
    if (typeof issuerPubkey !== "string" || typeof doc["issuer_card"] !== "string") return "issuer_signature";
    let bound = false;
    try {
      bound = keccak256(base64UrlToBytes(issuerPubkey)) === norm(doc["issuer_card"] as string);
    } catch {
      bound = false;
    }
    if (!bound) return "issuer_card";
    const issuerPayload = without(doc, ["recipient_pubkey", "holder_signature", ...PRESS_ADDED, "issuer_signature"]);
    if (!verifyB64(issuerPubkey, issuerPayload, doc["issuer_signature"])) return "issuer_signature";
  }
  const holderPayload = without(doc, ["holder_signature", ...PRESS_ADDED]);
  if (!verifyB64(recipient, holderPayload, doc["holder_signature"])) return "holder_signature";
  return null;
}

async function pressKeyAuthorized(
  rpc: RpcProvider,
  policyAddress: string,
  pressAddress: string | undefined,
  pressPubkeyB64: unknown
): Promise<boolean> {
  if (!pressAddress || typeof pressPubkeyB64 !== "string") return false;
  const auth = await rpc.getPressAuthorization(policyAddress, pressAddress);
  if (!auth || !auth.mldsa44_key_hash) return false;
  try {
    return keccak256(base64UrlToBytes(pressPubkeyB64)) === norm(auth.mldsa44_key_hash);
  } catch {
    return false;
  }
}

/**
 * Runs every signature check on one card. Returns a VerificationError naming
 * the card and the failing signature, or null when every check passes.
 */
export async function checkCardSignatures(
  cardAddress: string,
  parts: CardHeadParts,
  entry: CardEntry,
  rpc: RpcProvider,
  events?: CardChainEvent[]
): Promise<VerificationError | null> {
  const fail = (which: string): VerificationError => ({
    stage: 3,
    code: INVALID_CARD_SIGNATURE,
    message: `Card ${cardAddress}: ${which} does not verify`,
  });
  const { genesis } = parts;

  const author = checkAuthorSignatures(genesis);
  if (author) return fail(author);

  // The press that wrote the head is the entry's last_press_address. For an
  // updated card the genesis document was written by the card's first event
  // (CardRegistered), read from the event log.
  let genesisPress: string | undefined = entry.last_press_address || undefined;
  let log: CardChainEvent[] | undefined = events;
  if (parts.entry) {
    log = log ?? (await rpc.getCardEventLog(cardAddress));
    genesisPress = log[0]?.press_address;
  }
  if (!(await pressKeyAuthorized(rpc, entry.policy_address, genesisPress, genesis["press_pubkey"]))) {
    return fail("press_pubkey (not the key registered for the press that wrote it)");
  }
  if (!verifyB64(genesis["press_pubkey"], without(genesis, ["press_signature"]), genesis["press_signature"])) {
    return fail("press_signature");
  }

  if (parts.entry) {
    const e = parts.entry;
    const ps = e["press_signature"] as { public_key?: unknown; signature?: unknown } | undefined;
    if (!ps || !(await pressKeyAuthorized(rpc, entry.policy_address, entry.last_press_address || undefined, ps.public_key))) {
      return fail("log entry press key (not the key registered for the press that wrote it)");
    }
    if (!verifyB64(ps.public_key, without(e, ["press_signature"]), ps.signature)) return fail("log entry press_signature");
  }
  return null;
}
