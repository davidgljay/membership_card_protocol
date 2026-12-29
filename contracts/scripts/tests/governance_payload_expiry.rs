//! Audit D2 (2026-12-13, `registry_contract.md §6.0a`): `build_governance_payload`
//! writes a top-level `valid_until` by default, in the encoding the logic contract
//! reads, and the bytes `sign_payload` signs are the bytes that carry it.
//!
//! The payload is read back with the contract's own parser
//! (`protocol_types::payload_parser`), so a change to either side that would make
//! the contract miss or refuse the field fails here.

use p256::ecdsa::{signature::hazmat::PrehashVerifier, Signature, SigningKey, VerifyingKey};
use protocol_types::payload_parser::{check_expiry, valid_until, ExpiryError};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use tiny_keccak::{Hasher, Keccak};

const BUILDER: &str = env!("CARGO_BIN_EXE_build_governance_payload");
const SIGNER: &str = env!("CARGO_BIN_EXE_sign_payload");
/// A throwaway test scalar, not any deployment's key.
const TEST_KEY: &str = "0x0101010101010101010101010101010101010101010101010101010101010101";
const POLICY: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";
const PRESS: &str = "0x2222222222222222222222222222222222222222222222222222222222222222";
const REGISTRY: &str = "0x3333333333333333333333333333333333333333";

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// Runs the builder for a `revoke_press` payload with `extra` flags and `env` set.
fn build(extra: &[&str], env: &[(&str, &str)]) -> Result<String, String> {
    let mut cmd = Command::new(BUILDER);
    cmd.args(["--op", "revoke_press", "--version", "3", "--chain-id", "412346", "--registry", REGISTRY]);
    cmd.args(["--b64", &format!("policy_address={POLICY}"), "--b64", &format!("press_address={PRESS}")]);
    cmd.args(extra);
    for k in ["PAYLOAD_CHAIN_ID", "PAYLOAD_REGISTRY", "PAYLOAD_VALID_FOR", "PAYLOAD_NO_EXPIRY"] {
        cmd.env_remove(k);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run build_governance_payload");
    if out.status.success() {
        Ok(String::from_utf8(out.stdout).unwrap())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

fn keccak(data: &[u8]) -> [u8; 32] {
    let mut h = Keccak::v256();
    h.update(data);
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

fn sign(payload: &str) -> Vec<u8> {
    let out = Command::new(SIGNER).args(["--key-hex", TEST_KEY, "--payload", payload]).output().expect("run sign_payload");
    assert!(out.status.success(), "sign_payload: {}", String::from_utf8_lossy(&out.stderr));
    hex::decode(String::from_utf8(out.stdout).unwrap().trim().trim_start_matches("0x")).unwrap()
}

fn verifies(payload: &[u8], sig: &[u8]) -> bool {
    let key = SigningKey::from_slice(&hex::decode(TEST_KEY.trim_start_matches("0x")).unwrap()).unwrap();
    let sig = Signature::from_slice(sig).unwrap();
    VerifyingKey::from(&key).verify_prehash(&keccak(payload), &sig).is_ok()
}

#[test]
fn valid_until_is_set_by_default_and_read_by_the_contract_parser() {
    let before = now();
    let p = build(&[], &[]).unwrap();
    let after = now();
    let t = valid_until(p.as_bytes()).expect("well formed").expect("present by default");
    assert!(t >= before + 900 && t <= after + 900, "default window is 900 s: {t} vs now {before}..{after}");
    // A top-level JSON number in shortest decimal form, in RFC 8785 key order.
    assert!(p.contains(&format!(",\"valid_until\":{t}}}")) || p.contains(&format!(",\"valid_until\":{t},")), "{p}");
    let v: serde_json::Value = serde_json::from_str(&p).unwrap();
    let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted, "keys stay sorted");
    assert_eq!(serde_json::to_string(&v).unwrap(), p, "the output is already canonical");
    // The contract accepts it now and refuses it after the window (PAYLOAD_EXPIRED).
    assert_eq!(check_expiry(p.as_bytes(), after, false), Ok(()));
    assert_eq!(check_expiry(p.as_bytes(), t, false), Ok(()));
    assert_eq!(check_expiry(p.as_bytes(), t + 1, false), Err(ExpiryError::Expired));
}

#[test]
fn the_signature_covers_valid_until() {
    let p = build(&[], &[]).unwrap();
    let t = valid_until(p.as_bytes()).unwrap().unwrap();
    let sig = sign(&p);
    assert!(verifies(p.as_bytes(), &sig), "sign_payload signs keccak256 of exactly these bytes");
    // Moving the expiry (later, or dropping it) breaks the signature.
    let later = p.replace(&format!("\"valid_until\":{t}"), &format!("\"valid_until\":{}", t + 86_400));
    assert_ne!(later, p);
    assert!(!verifies(later.as_bytes(), &sig));
    let dropped = p.replace(&format!(",\"valid_until\":{t}"), "");
    assert_eq!(valid_until(dropped.as_bytes()), Ok(None));
    assert!(!verifies(dropped.as_bytes(), &sig));
}

#[test]
fn the_window_can_be_changed_by_flag_or_env() {
    let n = now();
    let t = valid_until(build(&["--valid-for", "300"], &[]).unwrap().as_bytes()).unwrap().unwrap();
    assert!(t >= n + 300 && t <= now() + 300);
    let n = now();
    let t = valid_until(build(&[], &[("PAYLOAD_VALID_FOR", "3600")]).unwrap().as_bytes()).unwrap().unwrap();
    assert!(t >= n + 3600 && t <= now() + 3600);
    // The flag wins over the environment.
    let n = now();
    let t = valid_until(build(&["--valid-for", "60"], &[("PAYLOAD_VALID_FOR", "3600")]).unwrap().as_bytes()).unwrap().unwrap();
    assert!(t >= n + 60 && t <= now() + 60);
    let fixed = now() + 12_345;
    let t = valid_until(build(&["--valid-until", &fixed.to_string()], &[]).unwrap().as_bytes()).unwrap().unwrap();
    assert_eq!(t, fixed);
}

#[test]
fn no_expiry_is_an_explicit_opt_out() {
    for p in [build(&["--no-expiry"], &[]).unwrap(), build(&[], &[("PAYLOAD_NO_EXPIRY", "1")]).unwrap()] {
        assert_eq!(valid_until(p.as_bytes()), Ok(None), "{p}");
        assert!(!p.contains("valid_until"));
        // §6.0a: an absent field is allowed on governance payloads.
        assert_eq!(check_expiry(p.as_bytes(), u64::MAX, false), Ok(()));
    }
}

#[test]
fn bad_or_conflicting_expiry_flags_are_refused() {
    let past = (now() - 1).to_string();
    let future = (now() + 600).to_string();
    for (args, env) in [
        (vec!["--valid-for", "0"], vec![]),
        (vec!["--valid-for", "-5"], vec![]),
        (vec!["--valid-for", "soon"], vec![]),
        (vec!["--valid-until", past.as_str()], vec![]),
        (vec!["--valid-until", "0"], vec![]),
        (vec!["--valid-for", "300", "--valid-until", future.as_str()], vec![]),
        (vec!["--no-expiry", "--valid-for", "300"], vec![]),
        (vec!["--no-expiry", "--valid-until", future.as_str()], vec![]),
        (vec!["--valid-for", "18446744073709551615"], vec![]),
        (vec![], vec![("PAYLOAD_VALID_FOR", "0")]),
        // The field is the builder's: it can't be smuggled in as an action field.
        (vec!["--num", "valid_until=1"], vec![]),
    ] {
        assert!(build(&args, &env).is_err(), "accepted {args:?} {env:?}");
    }
}
