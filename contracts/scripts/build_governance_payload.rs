//! build_governance_payload — build the canonical JSON governance payload for one
//! quorum-gated operation (`registry_contract.md §4`, §6.2).
//!
//! Since notary step 6.4b the contract checks `op` and every action field of the
//! payload against the calldata (§6.2 step 0, E-49). This builder therefore:
//! - requires every action field of the operation, and has no defaults;
//! - writes bytes (bytes32, EVM addresses, keys) as unpadded base64url, converting
//!   from the `0x…` hex the shell scripts hold;
//! - writes integers as JSON numbers and strings without escapes (a string that
//!   would need one is refused, as the contract would refuse it);
//! - sorts keys (RFC 8785 order; every value here is canonical as written).
//!
//! # Usage
//!
//!   build_governance_payload --op <op> --version <governance_version> \
//!     --chain-id <n> --registry 0x<20-byte storage address> [--nonce <s>] \
//!     [--b64 name=0x<hex>]... [--num name=<n>]... [--str name=<text>]... \
//!     [--keys name=0x<flat hex>:<count>] [--strs name=<a>,<b>,...] \
//!     [--valid-for <seconds> | --valid-until <unix seconds> | --no-expiry]
//!
//! §6.0: every payload also carries `chain_id` (the chain's `block.chainid`, a JSON
//! number) and `registry` (the storage contract's address, base64url). Both are
//! required, from `--chain-id` / `--registry` or, failing those, from the
//! `PAYLOAD_CHAIN_ID` / `PAYLOAD_REGISTRY` environment variables (so shell scripts
//! export them once). There is no default: a payload for the wrong chain or
//! deployment is refused on chain (E-49), so guessing would only hide the mistake.
//!
//! Expiry (audit D2, `registry_contract.md §6.0a`): the payload carries a top-level
//! `valid_until`, a unix time in seconds written as a JSON number, and the contract
//! refuses it once the block time is past that (PAYLOAD_EXPIRED). By default it is
//! the build time plus 900 s, which covers signing, the scripts' confirmation
//! prompt and inclusion. `--valid-for <seconds>` (or `PAYLOAD_VALID_FOR`) changes
//! the window, for a quorum whose signers need longer; `--valid-until` sets the time
//! outright. `--no-expiry` (or `PAYLOAD_NO_EXPIRY=1`) leaves the field out: §6.0a
//! allows that, and such a payload stays valid until its nonce is used or the
//! body's version changes, so use it only when you mean to.
//!
//! Examples:
//!   build_governance_payload --op register_policy --version 0 \
//!     --b64 policy_address=0x<32 bytes> --b64 authorizer_pubkey=0x<64 bytes>
//!   build_governance_payload --op rotate_governance_keys --version 0 \
//!     --num body_id=0 --keys new_keys=0x<3×64 bytes>:3 --num new_quorum=2
//!
//! Prints the payload with no trailing newline (for `vm.ffi` and `$(...)`).
use rand_core::{OsRng, RngCore};
use serde_json::{Map, Value};
use std::env;
use std::time::{SystemTime, UNIX_EPOCH};

/// Default life of a payload, in seconds (audit D2): signing, the scripts'
/// confirmation prompt and a few blocks of inclusion fit well inside it.
const DEFAULT_VALID_FOR_SECS: u64 = 900;

/// Action fields per operation (§4). The builder refuses a missing or extra one.
const OPS: &[(&str, &[&str])] = &[
    ("register_policy", &["policy_address", "authorizer_pubkey"]),
    ("deregister_policy", &["policy_address"]),
    ("authorize_press", &["policy_address", "press_address", "press_pubkey", "mldsa44_key_hash"]),
    ("revoke_press", &["policy_address", "press_address"]),
    ("rotate_authorizer_key", &["policy_address", "new_authorizer_key"]),
    ("rotate_governance_keys", &["body_id", "new_keys", "new_quorum"]),
    ("set_protocol_version", &["new_version"]),
    ("disable_policy_delete_permanently", &[]),
    ("propose_logic_upgrade", &["new_logic_address"]),
    ("confirm_logic_upgrade", &["proposed_logic_address"]),
    ("cancel_logic_upgrade", &["proposed_logic_address"]),
    ("propose_verifier_upgrade", &["new_verifier_address"]),
    ("confirm_verifier_upgrade", &["proposed_verifier_address"]),
    ("cancel_verifier_upgrade", &["proposed_verifier_address"]),
    ("register_domain", &["domain", "admin_card_address", "admin_secp256r1_key"]),
    ("deregister_domain", &["domain"]),
    ("governance_remove_policy_address", &["domain", "path"]),
    ("clear_domain_entries", &["domain", "paths"]),
    ("flag_domain_fraud_risk", &["domain", "fraud_risk", "suspension_expires_at"]),
    ("governance_set_policy_address", &["domain", "path", "policy_card_address"]),
    ("set_dns_governance_policy_address", &["new_policy_address"]),
];

fn die(msg: &str) -> ! {
    eprintln!("build_governance_payload: {msg}");
    std::process::exit(2);
}

fn b64url(raw: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

fn hex_bytes(s: &str, what: &str) -> Vec<u8> {
    let h = s.strip_prefix("0x").unwrap_or(s);
    hex::decode(h).unwrap_or_else(|_| die(&format!("{what}: not hex: {s}")))
}

/// A string the contract compares byte for byte must need no JSON escape.
fn plain(s: &str, what: &str) -> String {
    if s.bytes().any(|b| b == b'"' || b == b'\\' || b < 0x20) {
        die(&format!("{what}: contains a character JSON escapes (\", \\ or a control character)"));
    }
    s.to_string()
}

/// The storage contract's address: 20 bytes of hex. A 32-byte left-padded form is
/// accepted and trimmed, since the shell scripts also hold bytes32 addresses.
fn registry_bytes(s: &str) -> Vec<u8> {
    let b = hex_bytes(s, "registry");
    match b.len() {
        20 => b,
        32 if b[..12].iter().all(|x| *x == 0) => b[12..].to_vec(),
        n => die(&format!("registry must be a 20-byte address, got {n} bytes")),
    }
}

/// A whole number of seconds, at least 1.
fn positive(s: &str, what: &str) -> u64 {
    match s.parse::<u64>() {
        Ok(n) if n > 0 => n,
        _ => die(&format!("{what} must be a whole number of seconds, at least 1: {s}")),
    }
}

fn split_kv(s: &str) -> (&str, &str) {
    s.split_once('=').unwrap_or_else(|| die(&format!("expected name=value, got {s}")))
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_else(|_| die("system clock is before 1970"))
}

fn timestamp(secs: u64) -> String {
    let (sec, min, hour) = (secs % 60, (secs / 60) % 60, (secs / 3600) % 24);
    let mut days = secs / 86400;
    let mut year = 1970u64;
    let leap = |y: u64| y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    loop {
        let n = if leap(year) { 366 } else { 365 };
        if days < n {
            break;
        }
        days -= n;
        year += 1;
    }
    let md = [31, if leap(year) { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut month = 1;
    for m in md {
        if days < m {
            break;
        }
        days -= m;
        month += 1;
    }
    format!("{year:04}-{month:02}-{:02}T{hour:02}:{min:02}:{sec:02}Z", days + 1)
}

fn main() {
    let raw: Vec<String> = env::args().skip(1).collect();
    let mut op = String::new();
    let mut version: Option<u64> = None;
    let mut nonce: Option<String> = None;
    let mut chain_id: Option<u64> = env::var("PAYLOAD_CHAIN_ID").ok().filter(|v| !v.is_empty()).map(|v| v.parse().unwrap_or_else(|_| die("PAYLOAD_CHAIN_ID must be a number")));
    let mut registry: Option<Vec<u8>> = env::var("PAYLOAD_REGISTRY").ok().filter(|v| !v.is_empty()).map(|v| registry_bytes(&v));
    let mut valid_for: Option<u64> = env::var("PAYLOAD_VALID_FOR").ok().filter(|v| !v.is_empty()).map(|v| positive(&v, "PAYLOAD_VALID_FOR"));
    let mut valid_until: Option<u64> = None;
    let mut valid_for_flag = false;
    let mut no_expiry = matches!(env::var("PAYLOAD_NO_EXPIRY").ok().as_deref(), Some("1") | Some("true"));
    let mut fields = Map::new();
    let mut it = raw.iter();
    while let Some(flag) = it.next() {
        if flag == "--no-expiry" {
            no_expiry = true;
            continue;
        }
        let val = it.next().unwrap_or_else(|| die(&format!("{flag} needs a value")));
        match flag.as_str() {
            "--op" => op = val.clone(),
            "--version" => version = Some(val.parse().unwrap_or_else(|_| die("--version must be a number"))),
            "--chain-id" => chain_id = Some(val.parse().unwrap_or_else(|_| die("--chain-id must be a number"))),
            "--registry" => registry = Some(registry_bytes(val)),
            "--nonce" => nonce = Some(plain(val, "--nonce")),
            "--valid-for" => {
                valid_for = Some(positive(val, "--valid-for"));
                valid_for_flag = true;
            }
            "--valid-until" => valid_until = Some(positive(val, "--valid-until")),
            "--b64" => {
                let (k, v) = split_kv(val);
                fields.insert(k.into(), Value::String(b64url(&hex_bytes(v, k))));
            }
            "--num" => {
                let (k, v) = split_kv(val);
                let n: u64 = v.parse().unwrap_or_else(|_| die(&format!("{k}: not a number: {v}")));
                fields.insert(k.into(), Value::from(n));
            }
            "--str" => {
                let (k, v) = split_kv(val);
                fields.insert(k.into(), Value::String(plain(v, k)));
            }
            "--strs" => {
                let (k, v) = split_kv(val);
                let items: Vec<Value> = if v.is_empty() { vec![] } else { v.split(',').map(|s| Value::String(plain(s, k))).collect() };
                fields.insert(k.into(), Value::Array(items));
            }
            "--keys" => {
                let (k, v) = split_kv(val);
                let (flat, count) = v.rsplit_once(':').unwrap_or_else(|| die("--keys needs 0x<flat>:<count>"));
                let flat = hex_bytes(flat, k);
                let count: usize = count.parse().unwrap_or_else(|_| die("--keys count must be a number"));
                if count == 0 || flat.len() % count != 0 {
                    die(&format!("{k}: {} bytes don't split into {count} keys", flat.len()));
                }
                let size = flat.len() / count;
                fields.insert(k.into(), Value::Array(flat.chunks(size).map(|c| Value::String(b64url(c))).collect()));
            }
            other => die(&format!("unknown flag {other}")),
        }
    }
    let required = OPS
        .iter()
        .find(|(name, _)| *name == op)
        .map(|(_, f)| *f)
        .unwrap_or_else(|| die(&format!("unknown --op {op:?}")));
    for f in required {
        if !fields.contains_key(*f) {
            die(&format!("{op} needs {f}"));
        }
    }
    for k in fields.keys() {
        if !required.contains(&k.as_str()) {
            die(&format!("{op} has no field {k}"));
        }
    }
    let version = version.unwrap_or_else(|| die("--version is required"));
    let nonce = nonce.unwrap_or_else(|| {
        let mut b = [0u8; 32];
        OsRng.fill_bytes(&mut b);
        b64url(&b)
    });
    let chain_id = chain_id.unwrap_or_else(|| die("--chain-id (or PAYLOAD_CHAIN_ID) is required (§6.0)"));
    let registry = registry.unwrap_or_else(|| die("--registry (or PAYLOAD_REGISTRY) is required (§6.0)"));
    fields.insert("chain_id".into(), Value::from(chain_id));
    fields.insert("registry".into(), Value::String(b64url(&registry)));
    fields.insert("op".into(), Value::String(op));
    fields.insert("governance_version".into(), Value::from(version));
    fields.insert("nonce".into(), Value::String(nonce));
    let now = now_secs();
    fields.insert("timestamp".into(), Value::String(timestamp(now)));
    if no_expiry {
        if valid_until.is_some() || valid_for_flag {
            die("--no-expiry can't be combined with --valid-for or --valid-until");
        }
    } else {
        let until = match valid_until {
            Some(t) => {
                if valid_for_flag {
                    die("give --valid-for or --valid-until, not both");
                }
                if t <= now {
                    die(&format!("--valid-until {t} is not in the future (now {now})"));
                }
                t
            }
            None => now.checked_add(valid_for.unwrap_or(DEFAULT_VALID_FOR_SECS)).unwrap_or_else(|| die("--valid-for is too large")),
        };
        // §6.0a: a JSON number in shortest decimal form, top level, signed with the rest.
        fields.insert("valid_until".into(), Value::from(until));
    }
    // serde_json's Map is a BTreeMap here (no preserve_order), so keys come out sorted.
    print!("{}", serde_json::to_string(&Value::Object(fields)).unwrap());
}
