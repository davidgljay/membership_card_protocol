/**
 * Generates `notary/vectors/cards/cases.json` and `coverage.json` (code-plan §7.5, mechanism 1).
 *
 * Builds card worlds with real ML-DSA-44 keys and AES-256-GCM-encrypted card documents (deterministic seeds and
 * nonces, so the output is stable), applies one mutation per check, and records the verdict of the **TypeScript
 * verifier** (`checkContributor`, which runs the real Stage 2/3/4 code and the predicate evaluator). The Rust port
 * (`notary-cards`) must reproduce every verdict and code.
 *
 *   node --experimental-strip-types scripts/gen-notary-conformance.ts           # write
 *   node --experimental-strip-types scripts/gen-notary-conformance.ts --check   # fail if the committed files differ
 *
 * Reads the built verifier (`dist/`): run `pnpm build` first.
 */
import { createCipheriv } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { keccak_256, sha3_256 } from "@noble/hashes/sha3.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { b64uEncode, canonicalNotary, cidOfBytes, withoutFields, checkContributor, readPolicy, requesterAllowed } from "../dist/notary/index.js";
import { canonicalize } from "../dist/canonicalize.js";

const OUT = new URL("../../../../notary/vectors/cards/", import.meta.url);
const te = new TextEncoder();
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

type Key = { pub: Uint8Array; sec: Uint8Array; b64: string; addr: string };
const keyCache = new Map<string, Key>();
function key(name: string): Key {
  let k = keyCache.get(name);
  if (!k) {
    const kp = ml_dsa44.keygen(sha256(te.encode(`card-notary-conformance-key-${name}`)));
    k = { pub: kp.publicKey, sec: kp.secretKey, b64: b64uEncode(kp.publicKey), addr: hex(keccak_256(kp.publicKey)) };
    keyCache.set(name, k);
  }
  return k;
}
const sign = (k: Key, msg: Uint8Array) => b64uEncode(ml_dsa44.sign(msg, k.sec, { extraEntropy: false }));

function encrypt(forKey: Key, obj: unknown, nonceSeed: string): Uint8Array {
  const contentKey = hkdf(sha3_256, forKey.pub, undefined, te.encode("card-content-v1"), 32);
  const nonce = sha256(te.encode(`nonce-${nonceSeed}`)).subarray(0, 12);
  const c = createCipheriv("aes-256-gcm", contentKey, nonce);
  const ct = Buffer.concat([c.update(Buffer.from(JSON.stringify(obj))), c.final()]);
  return new Uint8Array(Buffer.concat([nonce, ct, c.getAuthTag()]));
}

type World = {
  cards: Record<string, { log_head_cid: string; policy_address: string; last_press_address: string; events: { cid: string; timestamp: string }[] }>;
  subcards: Record<string, { primary_card_address: string; sub_card_doc_cid: string; active: boolean }>;
  ipfs: Record<string, string>;
};

const T_ISSUED = "2026-01-01T00:00:00.000Z";
const NOW = "2027-06-01T00:00:00.000Z";

/** A mutable description of everything a case can change. */
interface Spec {
  pDoc: Record<string, unknown>;
  mDoc: Record<string, unknown>;
  aDoc: Record<string, unknown>;
  sDoc: Record<string, unknown>;
  lsDoc?: Record<string, unknown>;
  /** Sign the sub-card document with these keys (defaults: app A, holder M). */
  appSigner: string;
  holderSigner: string;
  subActive: boolean;
  subPrimary: string;
  input: Record<string, unknown>;
  inputSigner: string;
  inputSigKey: string;
  predicate: unknown;
  parameters: Record<string, unknown>;
  config: { trustedRoots: string[]; appCertificationRoot: string; loginServiceCertificationRoot: string; nowIso: string; maxChainDepth?: number };
  /** Per-card hooks applied to the built world. */
  post?: (w: World) => void;
  /** Replace a card's head by a log entry (revocation etc.). */
  heads?: Record<string, { entry: Record<string, unknown>; at: string; claimedHistory?: (genesis: string) => string[] }>;
}

function base(): Spec {
  const [R, P, M, S, A, AC, LS] = ["R", "P", "M", "S", "A", "AC", "LS"].map(key);
  const card = (k: Key, policy: string, ancestry: string[], extra: Record<string, unknown> = {}) => ({
    ancestry_pubkeys: ancestry, holder_signature: "h", issued_at: T_ISSUED, issuer_card: "x", issuer_signature: "i",
    policy_id: policy, press_card: "p", press_signature: "s", protocol_version: "0.1", recipient_pubkey: k.b64, ...extra,
  });
  return {
    pDoc: card(P!, "bafkreirootpolicy", [R!.b64], { tier: "chapter" }),
    mDoc: card(M!, "bafkreisource", [P!.b64, R!.b64], { active_subcards: [S!.b64], member_level: "gold" }),
    aDoc: card(A!, "bafkreiapps", [AC!.b64]),
    sDoc: { app_card: A!.addr, app_card_pubkey: A!.b64, attestation_level: "T2", capabilities: ["notary_input"], holder_primary_card: M!.addr,
      holder_primary_card_pubkey: M!.b64, issued_at: T_ISSUED, recipient_pubkey: S!.b64, valid_until: "2099-01-01T00:00:00.000Z" },
    appSigner: "A", holderSigner: "M", subActive: true, subPrimary: M!.addr,
    input: { chain_ref: { block_hash: b64uEncode(new Uint8Array(32)), block_number: 1 }, contributor_card: M!.addr, contributor_card_pubkey: M!.b64,
      evidence: [], job_hash: b64uEncode(sha256(te.encode("job"))), payload: { choice: "yes" }, revision: 0, signed_at: "2027-05-01T00:00:00.000Z", type: "notary.input.v1" },
    inputSigner: "S", inputSigKey: "S",
    predicate: { all_of: [{ issued_under_template: { param: "source_policy" } }, { card_field_matches: { template: "bafkreisource", field: "member_level", regex: "gold|silver" } }] },
    parameters: { source_policy: "bafkreisource" },
    config: { trustedRoots: [R!.addr], appCertificationRoot: AC!.addr, loginServiceCertificationRoot: LS!.addr, nowIso: NOW },
  };
}

function build(s: Spec): { world: World; input: Record<string, unknown> } {
  const w: World = { cards: {}, subcards: {}, ipfs: {} };
  const put = (bytes: Uint8Array) => { const cid = cidOfBytes(bytes); w.ipfs[cid] = b64uEncode(bytes); return cid; };
  const addCard = (name: string, doc: Record<string, unknown>) => {
    const k = key(name);
    const genesis = put(encrypt(k, doc, `${name}-genesis-${JSON.stringify(doc)}`));
    const events = [{ cid: genesis, timestamp: T_ISSUED }];
    let head = genesis;
    const h = s.heads?.[name];
    if (h) {
      const entry = { ...h.entry, history: h.claimedHistory ? h.claimedHistory(genesis) : [genesis] };
      head = put(encrypt(k, entry, `${name}-head-${JSON.stringify(entry)}`));
      events.push({ cid: head, timestamp: h.at });
    }
    w.cards[k.addr] = { log_head_cid: head, policy_address: "0xpolicy", last_press_address: "0xpress", events };
  };
  addCard("P", s.pDoc);
  addCard("M", s.mDoc);
  addCard("A", s.aDoc);
  if (s.lsDoc) addCard("LS", s.lsDoc);
  const unsigned = { ...s.sDoc };
  const appSig = sign(key(s.appSigner), canonicalize(withoutFields(unsigned, "app_signature", "holder_signature")));
  const withApp = { ...unsigned, app_signature: appSig };
  const sub = { ...withApp, holder_signature: sign(key(s.holderSigner), canonicalize(withoutFields(withApp, "holder_signature"))) };
  w.subcards[key("S").addr] = { primary_card_address: s.subPrimary, sub_card_doc_cid: put(canonicalNotary(sub)), active: s.subActive };
  const sigKey = key(s.inputSigKey);
  const input = { ...s.input, contributor_signature: { public_key: sigKey.b64, signature: sign(key(s.inputSigner), canonicalNotary(s.input)) } };
  s.post?.(w);
  return { world: w, input };
}

type Case = { id: string; checks: string[]; mutate: (s: Spec) => void };
const K = key;
const revoked = (code: number, at: string) => ({ entry: { card_state: {}, code, entry_type: "revocation", prev_log_root: "x", revocation: { effective_date: at }, version: 1 }, at });

const cases: Case[] = [
  { id: "ok", checks: ["*"], mutate: () => {} },
  { id: "ok_root_key_from_past_keys", checks: ["root_key"], mutate: (s) => { s.mDoc["past_keys"] = [{ pubkey: K("Mold").b64, rotated_at: T_ISSUED, valid_from: "2025-01-01T00:00:00.000Z" }]; } },
  // B5: the signing sub-card
  { id: "b5_subcard_unregistered", checks: ["B5.registered"], mutate: (s) => { s.post = (w) => { delete w.subcards[K("S").addr]; }; } },
  { id: "b5_signer_not_a_subcard", checks: ["B5.registered"], mutate: (s) => { s.inputSigKey = "X"; s.inputSigner = "X"; } },
  { id: "b5_subcard_recipient_mismatch", checks: ["B5.recipient_binding"], mutate: (s) => { s.sDoc["recipient_pubkey"] = K("X").b64; } },
  { id: "b5_holder_pointer_mismatch", checks: ["B5.holder_binding"], mutate: (s) => { s.sDoc["holder_primary_card"] = K("P").addr; } },
  { id: "b5_app_pointer_mismatch", checks: ["B5.app_binding"], mutate: (s) => { s.sDoc["app_card"] = K("P").addr; } },
  { id: "b5_primary_card_missing", checks: ["B5.primary_exists"], mutate: (s) => { s.post = (w) => { delete w.cards[K("M").addr]; }; } },
  { id: "b5_not_in_active_subcards", checks: ["B5.active_subcards"], mutate: (s) => { s.mDoc["active_subcards"] = []; } },
  { id: "b5_registration_other_primary", checks: ["B5.registration_primary"], mutate: (s) => { s.subPrimary = K("P").addr; } },
  { id: "b5_bad_holder_signature", checks: ["B5.holder_signature"], mutate: (s) => { s.holderSigner = "X"; } },
  { id: "b5_subcard_inactive", checks: ["B5.active"], mutate: (s) => { s.subActive = false; } },
  { id: "b5_bad_app_signature", checks: ["B5.app_signature"], mutate: (s) => { s.appSigner = "X"; } },
  { id: "b5_app_chain_untrusted", checks: ["B5.app_chain"], mutate: (s) => { s.aDoc["ancestry_pubkeys"] = [K("R").b64]; } },
  { id: "b5_login_service_scope", checks: ["B5.login_scope"], mutate: (s) => {
    s.aDoc["ancestry_pubkeys"] = [K("LS").b64];
    s.lsDoc = { ancestry_pubkeys: [K("AC").b64], policy_id: "bafkreilogin", recipient_pubkey: K("LS").b64 };
  } },
  { id: "b5_attestation_s1", checks: ["B5.attestation_level"], mutate: (s) => { s.sDoc["attestation_level"] = "S1"; } },
  { id: "b5_attestation_t1", checks: ["B5.attestation_level"], mutate: (s) => { s.sDoc["attestation_level"] = "T1"; } },
  { id: "b5_missing_capability", checks: ["B5.capability"], mutate: (s) => { s.sDoc["capabilities"] = ["chat_message"]; } },
  { id: "b5_valid_until_passed", checks: ["B5.valid_until"], mutate: (s) => { s.sDoc["valid_until"] = "2027-01-01T00:00:00.000Z"; } },
  { id: "b5_bad_input_signature", checks: ["B5.input_signature"], mutate: (s) => { s.inputSigner = "M"; } },
  // B6
  { id: "b6_contributor_card_mismatch", checks: ["B6"], mutate: (s) => { s.input["contributor_card"] = K("P").addr; } },
  { id: "b6_contributor_pubkey_mismatch", checks: ["B6"], mutate: (s) => { s.input["contributor_card_pubkey"] = K("P").b64; } },
  // B7
  { id: "b7_no_trusted_root", checks: ["B7.trusted_root"], mutate: (s) => { s.config.trustedRoots = []; } },
  { id: "b7_ancestor_missing", checks: ["B7.ancestor_exists"], mutate: (s) => { s.post = (w) => { delete w.cards[K("P").addr]; }; } },
  { id: "b7_ancestor_undecryptable", checks: ["B7.ancestor_decrypts"], mutate: (s) => {
    s.post = (w) => { const c = w.cards[K("P").addr]!; const bytes = encrypt(K("X"), s.pDoc, "wrong-key"); const cid = cidOfBytes(bytes); w.ipfs[cid] = b64uEncode(bytes); c.log_head_cid = cid; c.events = [{ cid, timestamp: T_ISSUED }]; };
  } },
  { id: "b7_chain_too_deep", checks: ["B7.depth"], mutate: (s) => { s.config.maxChainDepth = 1; } },
  { id: "b7_primary_revoked_8xx", checks: ["B7.revocation"], mutate: (s) => { s.heads = { M: revoked(810, "2027-03-01T00:00:00.000Z") }; } },
  { id: "b7_ancestor_revoked_9xx", checks: ["B7.revocation"], mutate: (s) => { s.heads = { P: revoked(910, "2027-02-01T00:00:00.000Z") }; } },
  { id: "b7_revoked_after_chain_time", checks: ["B7.revocation"], mutate: (s) => { s.heads = { M: revoked(810, "2027-09-01T00:00:00.000Z") }; } },
  { id: "b7_primary_expired", checks: ["B7.expires_at"], mutate: (s) => { s.mDoc["expires_at"] = "2026-06-01T00:00:00.000Z"; } },
  { id: "b7_not_yet_expired", checks: ["B7.expires_at"], mutate: (s) => { s.mDoc["expires_at"] = "2099-06-01T00:00:00.000Z"; } },
  { id: "b7_history_mismatch", checks: ["B7.history"], mutate: (s) => { s.heads = { M: { ...revoked(810, "2027-09-01T00:00:00.000Z"), claimedHistory: (g) => [g, "bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"] } }; } },
  { id: "b7_history_empty_breaks_state", checks: ["B7.history"], mutate: (s) => { s.heads = { M: { ...revoked(810, "2027-09-01T00:00:00.000Z"), claimedHistory: () => [] } }; } },
  { id: "b7_field_update_not_revoked", checks: ["B7.revocation"], mutate: (s) => { s.heads = { M: { entry: { card_state: { member_level: "silver" }, code: 301, entry_type: "field_update", prev_log_root: "x", version: 1 }, at: "2027-01-01T00:00:00.000Z" } }; } },
  // B8: predicates
  { id: "b8_template_param_mismatch", checks: ["B8.issued_under_template", "B8.param"], mutate: (s) => { s.parameters = { source_policy: "bafkreiother" }; } },
  { id: "b8_param_missing", checks: ["B8.param"], mutate: (s) => { s.parameters = {}; } },
  { id: "b8_field_regex_mismatch", checks: ["B8.card_field_matches", "B8.all_of"], mutate: (s) => { s.mDoc["member_level"] = "bronze"; } },
  { id: "b8_field_regex_is_full_match", checks: ["B8.card_field_matches"], mutate: (s) => { s.mDoc["member_level"] = "golden"; } },
  { id: "b8_field_on_ancestor", checks: ["B8.card_field_matches"], mutate: (s) => { s.predicate = { card_field_matches: { field: "tier", regex: "chap.*", template: "bafkreirootpolicy" } }; } },
  { id: "b8_field_after_update", checks: ["B8.card_field_matches"], mutate: (s) => {
    s.heads = { M: { entry: { card_state: { member_level: "bronze" }, code: 301, entry_type: "field_update", prev_log_root: "x", version: 1 }, at: "2027-01-01T00:00:00.000Z" } };
  } },
  { id: "b8_chain_includes_ok", checks: ["B8.chain_includes"], mutate: (s) => { s.predicate = { chain_includes: K("P").addr }; } },
  { id: "b8_chain_includes_root_ok", checks: ["B8.chain_includes"], mutate: (s) => { s.predicate = { chain_includes: K("R").addr }; } },
  { id: "b8_chain_includes_no", checks: ["B8.chain_includes"], mutate: (s) => { s.predicate = { chain_includes: K("A").addr }; } },
  { id: "b8_depth_at_most_3_ok", checks: ["B8.chain_depth_at_most"], mutate: (s) => { s.predicate = { chain_depth_at_most: 3 }; } },
  { id: "b8_depth_at_most_2_no", checks: ["B8.chain_depth_at_most"], mutate: (s) => { s.predicate = { chain_depth_at_most: 2 }; } },
  { id: "b8_none_of", checks: ["B8.none_of"], mutate: (s) => { s.predicate = { none_of: [{ issued_under_template: "bafkreisource" }] }; } },
  { id: "b8_none_of_ok", checks: ["B8.none_of"], mutate: (s) => { s.predicate = { none_of: [{ issued_under_template: "bafkreiother" }] }; } },
  { id: "b8_any_of_one", checks: ["B8.any_of"], mutate: (s) => { s.predicate = { any_of: [{ issued_under_template: "bafkreiother" }, { chain_includes: K("P").addr }] }; } },
  { id: "b8_any_of_empty", checks: ["B8.any_of"], mutate: (s) => { s.predicate = { any_of: [] }; } },
  { id: "b8_all_of_empty", checks: ["B8.all_of"], mutate: (s) => { s.predicate = { all_of: [] }; } },
  { id: "b8_unknown_leaf", checks: ["B8.fail_closed"], mutate: (s) => { s.predicate = { is_member_of: "anything" }; } },
  { id: "b8_code_equals_invalid_here", checks: ["B8.fail_closed"], mutate: (s) => { s.predicate = { code_equals: 810 }; } },
  { id: "b8_is_holder_false", checks: ["B8.fail_closed"], mutate: (s) => { s.predicate = { is_holder: true }; } },
  { id: "b8_two_keys", checks: ["B8.fail_closed"], mutate: (s) => { s.predicate = { chain_includes: K("P").addr, issued_under_template: "bafkreisource" }; } },
  { id: "b8_lookaround_regex", checks: ["B8.regex_subset"], mutate: (s) => { s.predicate = { card_field_matches: { field: "member_level", regex: "(?=g)gold", template: "bafkreisource" } }; } },
  { id: "b8_backreference_regex", checks: ["B8.regex_subset"], mutate: (s) => { s.predicate = { card_field_matches: { field: "member_level", regex: "(g)\\1?old", template: "bafkreisource" } }; } },
  { id: "b8_invalid_regex", checks: ["B8.regex_subset"], mutate: (s) => { s.predicate = { card_field_matches: { field: "member_level", regex: "(gold", template: "bafkreisource" } }; } },
  { id: "b8_param_object_value", checks: ["B8.param"], mutate: (s) => { s.predicate = { chain_includes: { param: "who" } }; s.parameters = { who: K("P").addr }; } },
];

// ---------------------------------------------------------------------------------------------------------------
// Algorithm R (notary_lifecycle.md Appendix A.7): the policy at policy_state_cid, and the requester

interface PSpec {
  genesis: Record<string, unknown>;
  /** Encrypt the genesis under the policy key instead of pinning it plain. */
  genesisEncrypted?: boolean;
  /** Replace the policy's head by a log entry (state change or revocation). */
  head?: { entry: Record<string, unknown>; at: string; encrypted?: boolean };
  /** Which document the job names as policy_state_cid: "genesis" (default), "head", or a literal CID. */
  state?: string;
  replicaCards: string[];
  requester: string;
  requesterDoc: Record<string, unknown>;
  predicate: unknown;
  parameters: Record<string, unknown>;
  config: { trustedRoots: string[]; nowIso: string; maxChainDepth?: number };
  post?: (w: World, ids: { policyId: string; registryGenesis: string }) => void;
}

const NC1 = "a".repeat(64), NC2 = "b".repeat(64), NC3 = "c".repeat(64);
const NOTARY_SECTION = { mode: "aggregate", output_action: "statement", platform: "simulator", program_cid: "bafkreiprogram" };

function pbase(): PSpec {
  const [R, Y, Q] = ["R", "Y", "Q"].map(key);
  return {
    genesis: { ancestry_pubkeys: [R!.b64], approved_notaries: [NC1, NC2], issued_at: T_ISSUED, issuer_card: "x", notary: NOTARY_SECTION,
      policy_id: "bafkreimetapolicy", recipient_pubkey: Y!.b64 },
    replicaCards: [NC1, NC2], requester: "Q",
    requesterDoc: { ancestry_pubkeys: [Y!.b64, R!.b64], issued_at: T_ISSUED, policy_id: "bafkreisource", recipient_pubkey: Q!.b64, role: "organizer" },
    predicate: null, parameters: {},
    config: { trustedRoots: [R!.addr], nowIso: NOW },
  };
}

function pbuild(s: PSpec) {
  const w: World = { cards: {}, subcards: {}, ipfs: {} };
  const put = (bytes: Uint8Array) => { const cid = cidOfBytes(bytes); w.ipfs[cid] = b64uEncode(bytes); return cid; };
  const Y = key("Y");
  // policy_id: the plain snapshot verifiers read (card_verifier §7.5); the registry holds the card, encrypted (ADR-006)
  const policyId = put(s.genesisEncrypted ? encrypt(Y, s.genesis, "policy-genesis-snapshot") : canonicalNotary(s.genesis));
  const genesisCid = put(encrypt(Y, s.genesis, "policy-genesis-registry"));
  const events = [{ cid: genesisCid, timestamp: T_ISSUED }];
  let head = genesisCid;
  if (s.head) {
    const entry = { ...s.head.entry, history: [genesisCid] };
    head = put(s.head.encrypted ? encrypt(Y, entry, `policy-head-${JSON.stringify(entry)}`) : canonicalNotary(entry));
    events.push({ cid: head, timestamp: s.head.at });
  }
  w.cards[Y.addr] = { log_head_cid: head, policy_address: "0xmeta", last_press_address: "0xpress", events };
  const Q = key(s.requester);
  if (s.requester !== "Y") {
    const rq = put(encrypt(Q, s.requesterDoc, `requester-${JSON.stringify(s.requesterDoc)}`));
    w.cards[Q.addr] = { log_head_cid: rq, policy_address: "0xpolicy", last_press_address: "0xpress", events: [{ cid: rq, timestamp: T_ISSUED }] };
  }
  let stateCid = s.state === undefined || s.state === "genesis" ? genesisCid : s.state === "head" ? head : s.state;
  if (s.state === "orphan") stateCid = put(canonicalNotary({ ...s.genesis, display_name: "a state the registry never had" }));
  s.post?.(w, { policyId, registryGenesis: genesisCid });
  const job = { parameters: s.parameters, requester_card: Q.addr, requester_pubkey: Q.b64 };
  return { world: w, policyId, stateCid, job };
}

const fieldUpdate = (state: Record<string, unknown>) => ({ card_state: state, code: 301, entry_type: "field_update", prev_log_root: "x", version: 1 });

const pcases: { id: string; checks: string[]; mutate: (s: PSpec) => void }[] = [
  { id: "r_ok", checks: ["*"], mutate: () => {} },
  { id: "r_state_is_current_head", checks: ["R2.history"], mutate: (s) => { s.head = { entry: fieldUpdate({ display_name: "Club" }), at: "2027-01-01T00:00:00.000Z" }; s.state = "head"; } },
  { id: "r_head_updated_elsewhere_ok", checks: ["R2.unchanged"], mutate: (s) => { s.head = { entry: fieldUpdate({ display_name: "Club" }), at: "2027-01-01T00:00:00.000Z" }; } },
  { id: "r_state_not_in_history", checks: ["R2.history"], mutate: (s) => { s.state = "orphan"; } },
  { id: "r_state_missing", checks: ["R1.fetch"], mutate: (s) => { s.state = "bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; } },
  { id: "r_notary_changed_at_head", checks: ["R2.unchanged"], mutate: (s) => { s.head = { entry: fieldUpdate({ notary: { ...NOTARY_SECTION, program_cid: "bafkreiother" } }), at: "2027-01-01T00:00:00.000Z" }; } },
  { id: "r_approved_changed_at_head", checks: ["R2.unchanged"], mutate: (s) => { s.head = { entry: fieldUpdate({ approved_notaries: [NC1] }), at: "2027-01-01T00:00:00.000Z" }; } },
  { id: "r_encrypted_head_ok", checks: ["R1.encrypted"], mutate: (s) => { s.head = { entry: fieldUpdate({ display_name: "Club" }), at: "2027-01-01T00:00:00.000Z", encrypted: true }; s.state = "head"; } },
  { id: "r_genesis_encrypted", checks: ["R1.genesis_plain"], mutate: (s) => { s.genesisEncrypted = true; } },
  { id: "r_genesis_missing", checks: ["R1.fetch"], mutate: (s) => { s.post = (w, ids) => { delete w.ipfs[ids.policyId]; }; } },
  { id: "r_genesis_bytes_not_cid", checks: ["R1.cid_check"], mutate: (s) => { s.post = (w, ids) => { w.ipfs[ids.policyId] = b64uEncode(canonicalNotary({ ...s.genesis, approved_notaries: [NC1, NC2, NC3] })); }; } },
  { id: "r_not_registered", checks: ["R2.registered"], mutate: (s) => { s.post = (w) => { delete w.cards[key("Y").addr]; }; } },
  { id: "r_no_trusted_root", checks: ["R3.root"], mutate: (s) => { s.config.trustedRoots = []; } },
  { id: "r_policy_revoked", checks: ["R3.revocation"], mutate: (s) => { s.head = { entry: { card_state: {}, code: 910, entry_type: "revocation", prev_log_root: "x", revocation: { effective_date: "2027-02-01T00:00:00.000Z" }, version: 1 }, at: "2027-02-01T00:00:00.000Z" }; } },
  { id: "r_replica_not_approved", checks: ["R4"], mutate: (s) => { s.replicaCards = [NC1, NC3]; } },
  // R5: requester
  { id: "r5_holder_ok", checks: ["R5.is_holder"], mutate: (s) => { s.requester = "Y"; s.requesterDoc = { ...s.genesis }; s.predicate = { is_holder: true }; } },
  { id: "r5_not_holder", checks: ["R5.is_holder"], mutate: (s) => { s.predicate = { is_holder: true }; } },
  { id: "r5_field_ok", checks: ["R5.predicate"], mutate: (s) => { s.predicate = { card_field_matches: { field: "role", regex: "organizer|admin", template: "bafkreisource" } }; } },
  { id: "r5_field_no", checks: ["R5.predicate"], mutate: (s) => { s.predicate = { card_field_matches: { field: "role", regex: "admin", template: "bafkreisource" } }; } },
  { id: "r5_param_ok", checks: ["R5.param"], mutate: (s) => { s.predicate = { issued_under_template: { param: "p" } }; s.parameters = { p: "bafkreisource" }; } },
  { id: "r5_requester_untrusted", checks: ["R5.chain"], mutate: (s) => { s.predicate = { issued_under_template: "bafkreisource" }; s.requesterDoc = { ...s.requesterDoc, ancestry_pubkeys: [key("X").b64] }; } },
];

async function policyCases() {
  const out = [];
  for (const c of pcases) {
    const spec = pbase();
    c.mutate(spec);
    const { world, policyId, stateCid, job } = pbuild(spec);
    const r = await readPolicy({ policyId, stateCid, replicaCards: spec.replicaCards, world, config: spec.config });
    let expect: Record<string, unknown>;
    if (!r.ok) expect = { ok: false, code: r.code };
    else {
      expect = { ok: true, policy_address: r.policyAddress, notary: r.notary, approved_notaries: r.approvedNotaries };
      if (spec.predicate !== null) expect["requester_allowed"] = await requesterAllowed({ job, predicate: spec.predicate, policyAddress: r.policyAddress, world, config: spec.config });
    }
    out.push({ id: c.id, checks: c.checks, config: spec.config, policy_id: policyId, policy_state_cid: stateCid, replica_cards: spec.replicaCards, job, predicate: spec.predicate, world, expect });
  }
  return out;
}

async function main() {
  const out = [];
  for (const c of cases) {
    const spec = base();
    c.mutate(spec);
    const { world, input } = build(spec);
    const result = await checkContributor({ input, contributorPredicate: spec.predicate, parameters: spec.parameters, world, config: spec.config });
    const expect = result.ok ? { ok: true, root_key_hash: result.root_key_hash, chain_addresses: result.chain_addresses } : { ok: false, code: result.code };
    out.push({ id: c.id, checks: c.checks, config: spec.config, predicate: spec.predicate, parameters: spec.parameters, input, world, expect });
  }
  const allChecks = [...new Set(cases.flatMap((c) => c.checks).filter((x) => x !== "*"))].sort();
  const coverage = {
    about: "Each ported check (code-plan §7.5) with the cases that exercise it. CI fails if a check lacks an accepting or a rejecting case (shared accepting case: ok).",
    checks: Object.fromEntries(allChecks.map((ch) => {
      const ids = out.filter((o) => o.checks.includes(ch));
      return [ch, { accept: ["ok", ...ids.filter((o) => o.expect.ok).map((o) => o.id)], reject: ids.filter((o) => !o.expect.ok).map((o) => o.id) }];
    })),
  };
  const pout = await policyCases();
  const files: Record<string, string> = {
    "policy_cases.json": JSON.stringify({ about: "Algorithm R (notary_lifecycle.md Appendix A.7), judged by the TypeScript verifier (readPolicy, requesterAllowed). Generated by gen-notary-conformance.ts; do not edit.", cases: pout }, null, 1) + "\n",
    "cases.json": JSON.stringify({ about: "Contributor checks B5–B8 (notary_lifecycle.md Appendix B), judged by the TypeScript verifier (checkContributor). Generated by membership_card_verifier/packages/verifier/scripts/gen-notary-conformance.ts; do not edit.", cases: out }, null, 1) + "\n",
    "coverage.json": JSON.stringify(coverage, null, 1) + "\n",
  };
  const check = process.argv.includes("--check");
  let stale = false;
  mkdirSync(OUT, { recursive: true });
  for (const [name, text] of Object.entries(files)) {
    const url = new URL(name, OUT);
    if (check) {
      let cur = "";
      try { cur = readFileSync(url, "utf8"); } catch { /* missing */ }
      if (cur !== text) { console.error(`stale: notary/vectors/cards/${name} — regenerate with gen-notary-conformance.ts`); stale = true; }
    } else writeFileSync(url, text);
  }
  for (const [ch, v] of Object.entries(coverage.checks)) if (v.reject.length === 0 && ch !== "root_key") { console.error(`coverage: ${ch} has no rejecting case`); stale = true; }
  if (stale) process.exit(1);
  console.log(`${check ? "checked" : "wrote"} ${out.length} contributor cases, ${allChecks.length} checks, ${pout.length} policy cases`);
}
await main();
