//! Step 1.7 security audit (2026-12-13): proof-of-concept tests for parser
//! findings. Each test states the behaviour the contract needs; before the
//! audit fixes, tests 1-3 failed.

use protocol_types::payload_parser as pp;

/// A governance_version that does not fit in u32 must not be read as a smaller
/// version. 4294967296 (2^32) used to truncate to 0, the bootstrap version.
#[test]
fn governance_version_does_not_truncate() {
    let p = br#"{"op":"set_protocol_version","governance_version":4294967296,"nonce":"n"}"#;
    assert_eq!(pp::extract_governance_version(p), None);
    let p = br#"{"op":"x","governance_version":4294967297,"nonce":"n"}"#;
    assert_eq!(pp::extract_governance_version(p), None);
    let p = br#"{"op":"x","governance_version":4294967295,"nonce":"n"}"#;
    assert_eq!(pp::extract_governance_version(p), Some(u32::MAX));
}

/// Numbers must be in shortest decimal form, so one value has one spelling.
#[test]
fn numbers_reject_leading_zeros() {
    assert_eq!(pp::extract_sequence(br#"{"sequence":7}"#), Some(7));
    assert_eq!(pp::extract_sequence(br#"{"sequence":0}"#), Some(0));
    assert_eq!(pp::extract_sequence(br#"{"sequence":007}"#), None);
    assert_eq!(pp::extract_sequence(br#"{"sequence":00}"#), None);
    assert_eq!(pp::extract_governance_version(br#"{"governance_version":01}"#), None);
    assert_eq!(pp::extract_deadline_block(br#"{"deadline_block":0100}"#), None);
}

/// Parser differential: a key spelled with an escape (`op` is "op" to any
/// JSON library) must not be treated as a different key. Otherwise a payload
/// can carry two "op" members: this parser sees the first, a JS/serde reader
/// of the same bytes sees the last.
#[test]
fn escaped_keys_are_rejected() {
    let p = "{\"op\":\"register_card\",\"\\u006fp\":\"revoke_press\",\"sequence\":1}".as_bytes();
    assert_eq!(pp::extract_op(p), None);
    assert_eq!(pp::extract_sequence(p), None);
    let p = br#"{"op":"register_card","sequence":1}"#;
    assert_eq!(pp::extract_op(p), Some(&b"register_card"[..]));
}
