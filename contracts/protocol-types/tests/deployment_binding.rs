//! §6.0 chain and registry binding: every signed payload names the chain
//! (`chain_id`, a JSON number in shortest decimal form) and the registry
//! (`registry`, the STORAGE contract's 20-byte address as unpadded base64url).
//!
//! `deployment()` is the check the contract runs on every payload it verifies
//! (press, governance, the forward holder payload, the admin payload). These
//! cases cover the honest payload and the forms an attacker or a careless
//! producer might use: another chain, off-by-one, non-shortest numbers, a
//! string, a missing, duplicated or nested field; and for `registry` the logic
//! contract's address, a changed byte, padding, standard base64, hex, a missing,
//! duplicated or nested field.
use protocol_types::calldata_binding as cb;

const ONE: u64 = 42161; // Arbitrum One
const SEPOLIA: u64 = 421614; // Arbitrum Sepolia
const STORAGE: [u8; 20] = [0x92, 0x72, 0xa5, 0x12, 0x3a, 0x3a, 0x77, 0x3d, 0x67, 0xd9, 0x09, 0xf7, 0x74, 0xfb, 0x88, 0xe4, 0xb2, 0x60, 0xce, 0x82];
const LOGIC: [u8; 20] = [0xc6, 0xbf, 0x99, 0x8e, 0x1c, 0x8e, 0x1d, 0xd9, 0x89, 0xb2, 0x96, 0x40, 0x5a, 0xf9, 0xc5, 0xd0, 0x7c, 0xc8, 0x33, 0xf9];

fn b64(raw: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for c in raw.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() {
            s.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    s
}

/// Standard (not URL-safe) base64 with padding, to show it is refused.
fn std_b64(raw: &[u8]) -> String {
    let mut s = b64(raw).replace('-', "+").replace('_', "/");
    while s.len() % 4 != 0 {
        s.push('=');
    }
    s
}

fn hex(raw: &[u8]) -> String {
    raw.iter().map(|b| format!("{b:02x}")).collect()
}

/// A payload with the given raw JSON values for `chain_id` and `registry` (`None` leaves the field out), among other fields.
fn payload(chain_id: Option<&str>, registry: Option<&str>) -> Vec<u8> {
    let mut parts = vec![r#""op":"register_card""#.to_string(), r#""sequence":7"#.to_string()];
    if let Some(c) = chain_id {
        parts.push(format!(r#""chain_id":{c}"#));
    }
    if let Some(r) = registry {
        parts.push(format!(r#""registry":{r}"#));
    }
    parts.push(r#""timestamp":"2026-12-12T00:00:00Z""#.to_string());
    format!("{{{}}}", parts.join(",")).into_bytes()
}

fn q(s: &str) -> String {
    format!("\"{s}\"")
}

fn ok(p: &[u8]) -> bool {
    cb::deployment(p, ONE, &STORAGE)
}

#[test]
fn honest_payload_binds() {
    let reg = q(&b64(&STORAGE));
    assert!(ok(&payload(Some("42161"), Some(&reg))));
    // The same on another chain and another registry: the check is against its arguments, not constants.
    assert!(cb::deployment(&payload(Some("421614"), Some(&q(&b64(&LOGIC)))), SEPOLIA, &LOGIC));
    assert!(cb::deployment(&payload(Some("412346"), Some(&reg)), 412346, &STORAGE), "a local devnode's own chain id");
    // Whitespace between tokens is insignificant JSON, so it does not change the number or the string.
    assert!(ok(format!(r#"{{ "chain_id" : 42161 , "registry" : {reg} }}"#).as_bytes()));
    // Key order doesn't matter.
    let swapped = format!(r#"{{"registry":{reg},"timestamp":"t","chain_id":42161,"op":"x"}}"#);
    assert!(ok(swapped.as_bytes()));
}

#[test]
fn wrong_chain_id_is_refused() {
    let reg = q(&b64(&STORAGE));
    let with = |c: &str| payload(Some(c), Some(&reg));
    assert!(!cb::deployment(&with("421614"), ONE, &STORAGE), "a Sepolia payload on One");
    assert!(!cb::deployment(&with("42161"), SEPOLIA, &STORAGE), "a One payload on Sepolia");
    assert!(!ok(&with("42162")), "off by one, up");
    assert!(!ok(&with("42160")), "off by one, down");
    assert!(!ok(&with("0")));
    assert!(!ok(&with("1")), "Ethereum mainnet");
    assert!(!ok(&with("4216")), "a prefix");
    assert!(!ok(&with("421610")), "a longer number sharing a prefix");
    assert!(!ok(&with("-42161")), "negative");
    assert!(!ok(&with("18446744073709593777")), "2^64 + 42161 does not wrap onto it");
}

#[test]
fn non_shortest_or_other_forms_of_the_right_number_are_refused() {
    let reg = q(&b64(&STORAGE));
    let with = |c: &str| payload(Some(c), Some(&reg));
    for form in ["042161", "0042161", "+42161", "42161.0", "42161.00", "4.2161e4", "4.2161E4", "42161e0", "0x62b1", "42_161", "042161.0"] {
        assert!(!ok(&with(form)), "{form}");
    }
    assert!(!ok(&with(r#""42161""#)), "a string, not a number");
    assert!(!ok(&with(r#""042161""#)));
    assert!(!ok(&with("true")));
    assert!(!ok(&with("null")));
    assert!(!ok(&with("[42161]")), "an array");
    assert!(!ok(&with(r#"{"v":42161}"#)), "an object");
}

#[test]
fn missing_duplicated_or_nested_chain_id_is_refused() {
    let reg = q(&b64(&STORAGE));
    assert!(!ok(&payload(None, Some(&reg))), "missing");
    // Duplicated at the top level: even with the same value twice, and with a good one first or last.
    let dup_same = format!(r#"{{"chain_id":42161,"chain_id":42161,"registry":{reg}}}"#);
    let dup_good_first = format!(r#"{{"chain_id":42161,"chain_id":421614,"registry":{reg}}}"#);
    let dup_good_last = format!(r#"{{"chain_id":421614,"chain_id":42161,"registry":{reg}}}"#);
    for p in [dup_same, dup_good_first, dup_good_last] {
        assert!(!ok(p.as_bytes()), "{p}");
    }
    // Nested only: the top level has none.
    let nested = format!(r#"{{"meta":{{"chain_id":42161}},"registry":{reg}}}"#);
    assert!(!ok(nested.as_bytes()));
    let nested_array = format!(r#"{{"updates":[{{"chain_id":42161}}],"registry":{reg}}}"#);
    assert!(!ok(nested_array.as_bytes()));
    // A nested copy does not stand in for a wrong top-level value, and a wrong nested one does not break a right top level.
    let both_right_top = format!(r#"{{"chain_id":42161,"meta":{{"chain_id":1}},"registry":{reg}}}"#);
    assert!(ok(both_right_top.as_bytes()), "only the top level counts");
    let wrong_top = format!(r#"{{"chain_id":1,"meta":{{"chain_id":42161}},"registry":{reg}}}"#);
    assert!(!ok(wrong_top.as_bytes()));
    // A key that merely contains the name, or differs in case, is not the field.
    for k in ["Chain_Id", "chainId", "chain_id ", "xchain_id", "chain_ids"] {
        let p = format!(r#"{{"{k}":42161,"registry":{reg}}}"#);
        assert!(!ok(p.as_bytes()), "{k}");
    }
    // The value appearing inside a string value is not the field.
    let in_string = format!(r#"{{"note":"\"chain_id\":42161","registry":{reg}}}"#);
    assert!(!ok(in_string.as_bytes()));
    assert!(!ok(b"{}"));
    assert!(!ok(b""));
    assert!(!ok(b"not json"));
}

#[test]
fn wrong_registry_is_refused() {
    let with = |r: &str| payload(Some("42161"), Some(r));
    assert!(ok(&with(&q(&b64(&STORAGE)))), "control");
    assert!(!ok(&with(&q(&b64(&LOGIC)))), "the logic contract's address, not the storage contract's");
    // One byte changed, at the start, the middle and the end.
    for i in [0usize, 9, 19] {
        let mut other = STORAGE;
        other[i] ^= 1;
        assert!(!ok(&with(&q(&b64(&other)))), "byte {i} changed");
    }
    // One character of the encoding changed.
    let good = b64(&STORAGE);
    let mut chars: Vec<char> = good.chars().collect();
    chars[3] = if chars[3] == 'A' { 'B' } else { 'A' };
    assert!(!ok(&with(&q(&chars.iter().collect::<String>()))));
    // Truncated or extended.
    assert!(!ok(&with(&q(&b64(&STORAGE[..19])))), "19 bytes");
    let mut longer = STORAGE.to_vec();
    longer.push(0);
    assert!(!ok(&with(&q(&b64(&longer)))), "21 bytes");
    // The address left-padded to 32 bytes (how a bytes32 holds it) is not the 20-byte address.
    let mut padded = [0u8; 32];
    padded[12..].copy_from_slice(&STORAGE);
    assert!(!ok(&with(&q(&b64(&padded)))), "bytes32-padded");
    assert!(!ok(&with(&q(""))), "empty");
}

#[test]
fn wrong_registry_encodings_are_refused() {
    let with = |r: &str| payload(Some("42161"), Some(r));
    let good = b64(&STORAGE);
    assert!(!ok(&with(&q(&format!("{good}=")))), "padded");
    assert!(!ok(&with(&q(&format!("{good}==")))));
    assert!(!ok(&with(&q(&std_b64(&STORAGE)))), "standard base64 with padding");
    let std_alphabet = std_b64(&STORAGE).trim_end_matches('=').to_string();
    // Only different from the URL-safe form if the encoding uses `+` or `/`; force a case that does.
    let plus_slash: [u8; 20] = [0xfb, 0xff, 0xbf, 0xfb, 0xff, 0xbf, 0xfb, 0xff, 0xbf, 0xfb, 0xff, 0xbf, 0xfb, 0xff, 0xbf, 0xfb, 0xff, 0xbf, 0xfb, 0xff];
    assert!(cb::deployment(&payload(Some("42161"), Some(&q(&b64(&plus_slash)))), ONE, &plus_slash), "url-safe form of bytes that need - and _");
    let std_of_plus_slash = std_b64(&plus_slash).trim_end_matches('=').to_string();
    assert!(std_of_plus_slash.contains('+') || std_of_plus_slash.contains('/'));
    assert!(!cb::deployment(&payload(Some("42161"), Some(&q(&std_of_plus_slash))), ONE, &plus_slash), "the `+` and `/` alphabet");
    let _ = std_alphabet;
    assert!(!ok(&with(&q(&hex(&STORAGE)))), "hex");
    assert!(!ok(&with(&q(&format!("0x{}", hex(&STORAGE))))), "0x hex");
    assert!(!ok(&with(&q(&good.to_uppercase()))), "case changed");
    assert!(!ok(&with(&q(&format!(" {good}")))), "whitespace");
    assert!(!ok(&with(&q(&format!("{good}\\n")))), "an escape sequence");
    // The right characters, escaped: a A-style escape for a character of the encoding doesn't match.
    let esc = format!("\\u{:04x}{}", good.as_bytes()[0], &good[1..]);
    assert!(!ok(&with(&q(&esc))), "escaped character");
    // Not a string.
    assert!(!ok(&with("null")));
    assert!(!ok(&with("0")));
    assert!(!ok(&with(&format!("[{}]", q(&good)))), "an array of the right string");
    assert!(!ok(&with(&format!(r#"{{"v":{}}}"#, q(&good)))), "an object");
}

#[test]
fn missing_duplicated_or_nested_registry_is_refused() {
    let good = q(&b64(&STORAGE));
    let evil = q(&b64(&LOGIC));
    assert!(!ok(&payload(Some("42161"), None)), "missing");
    for p in [
        format!(r#"{{"chain_id":42161,"registry":{good},"registry":{good}}}"#),
        format!(r#"{{"chain_id":42161,"registry":{good},"registry":{evil}}}"#),
        format!(r#"{{"chain_id":42161,"registry":{evil},"registry":{good}}}"#),
    ] {
        assert!(!ok(p.as_bytes()), "{p}");
    }
    let nested = format!(r#"{{"chain_id":42161,"meta":{{"registry":{good}}}}}"#);
    assert!(!ok(nested.as_bytes()), "only nested");
    let wrong_top = format!(r#"{{"chain_id":42161,"registry":{evil},"meta":{{"registry":{good}}}}}"#);
    assert!(!ok(wrong_top.as_bytes()), "a nested copy doesn't stand in for the top level");
    for k in ["Registry", "registry_address", "registry ", "storage", "xregistry"] {
        let p = format!(r#"{{"chain_id":42161,"{k}":{good}}}"#);
        assert!(!ok(p.as_bytes()), "{k}");
    }
    // Both fields wrong, or each right alone.
    assert!(!cb::deployment(&payload(Some("421614"), Some(&evil)), ONE, &STORAGE));
    assert!(!cb::deployment(&payload(Some("421614"), Some(&good)), ONE, &STORAGE), "right registry, wrong chain");
    assert!(!cb::deployment(&payload(Some("42161"), Some(&evil)), ONE, &STORAGE), "right chain, wrong registry");
}

#[test]
fn a_payload_for_another_deployment_never_binds_here() {
    // A Sepolia payload (chain 421614, the Sepolia registry) is no authorization on mainnet or on a redeploy.
    let sepolia_registry = [0x11u8; 20];
    let p = payload(Some("421614"), Some(&q(&b64(&sepolia_registry))));
    assert!(cb::deployment(&p, SEPOLIA, &sepolia_registry));
    assert!(!cb::deployment(&p, ONE, &sepolia_registry), "same registry address on another chain");
    assert!(!cb::deployment(&p, SEPOLIA, &STORAGE), "same chain, a redeployed registry");
    assert!(!cb::deployment(&p, ONE, &STORAGE));
}
