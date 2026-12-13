//! Step 1.7 (wallet plan): adversarial tests for the press-gated write bindings
//! (`registry_contract.md` §6.1 step 8, E-49 `PAYLOAD_CALLDATA_MISMATCH`).
//!
//! A relayed signature must bind exactly one set of calldata. For every
//! binding function this suite builds the honest payload as a press would,
//! then checks, one at a time:
//!   * the honest payload binds;
//!   * each calldata value replaced by something else no longer binds
//!     (substitution / front-running with a relayed signature);
//!   * payload-side attacks: field missing, duplicated, nested, escaped,
//!     mistyped, mis-encoded base64url, trailing bytes, empty vs missing.
//!
//! The binding runs inside the logic contract (Stylus WASM, which Foundry can't
//! execute), so this is the code-level coverage; the devnode coverage is
//! `integration_tests/suites/core/registry_write_gate.spec.ts`.
use protocol_types::calldata_binding as cb;

// ── Encoding helpers (independent of the implementation under test) ─────────

const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64(raw: &[u8]) -> String {
    let mut s = String::new();
    for c in raw.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() {
            s.push(ALPHA[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    s
}

fn q(s: &str) -> String {
    format!("\"{s}\"")
}

/// Bytes whose base64url form contains `-` and `_` (so the standard alphabet
/// differs from it), distinct per `seed`, `len` bytes long.
fn val(seed: u8, len: usize) -> Vec<u8> {
    let mut v = vec![0xfb, 0xef, 0xbe, 0xff, 0xff, 0xff];
    while v.len() < len {
        v.push(seed.wrapping_add(v.len() as u8));
    }
    v.truncate(len);
    v[len - 1] = seed;
    v
}

// ── A table of operations ───────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    /// Base64url string of a 32-byte calldata value.
    B32,
    /// Base64url string of a variable-length calldata value (CIDs).
    Cid,
    /// Plain JSON string equal to the calldata bytes (DNS domain / path).
    Text,
    /// A bound field whose calldata is fixed by the test (e.g. the offer limits):
    /// the JSON literal that an honest press writes.
    Lit(&'static str),
    /// A field in the signed payload the binding does not look at (e.g. `nonce`).
    Unbound(&'static str),
}

struct Op {
    name: &'static str,
    op: &'static str,
    fields: Vec<(&'static str, Kind)>,
    /// Honest calldata, aligned with `fields` (empty for `Lit` and `Unbound`).
    honest: Vec<Vec<u8>>,
    call: fn(&[u8], &[Vec<u8>]) -> bool,
}

fn ops() -> Vec<Op> {
    use Kind::*;
    let b = |n: u8| val(n, 32);
    let cid = |n: u8, len: usize| val(n, len);
    vec![
        Op {
            name: "register_card",
            op: "register_card",
            fields: vec![("card_address", B32), ("initial_log_cid", Cid), ("policy_address", B32), ("press_address", B32)],
            honest: vec![b(1), cid(2, 36), b(3), b(4)],
            call: |p, v| cb::register_card(p, &v[0], &v[1], &v[2], &v[3]),
        },
        Op {
            name: "update_card_head",
            op: "update_card_head",
            fields: vec![("card_address", B32), ("prev_log_cid", Cid), ("new_log_cid", Cid), ("press_address", B32)],
            honest: vec![b(1), cid(2, 34), cid(3, 35), b(4)],
            call: |p, v| cb::update_card_head(p, &v[0], &v[1], &v[2], &v[3]),
        },
        Op {
            name: "claim_open_offer_with_limits",
            op: "claim_open_offer",
            fields: vec![
                ("offer_id", B32),
                ("max_acceptances", Lit("7")),
                ("expires_at", Lit("1800000000")),
                ("card_address", B32),
                ("initial_log_cid", Cid),
                ("policy_address", B32),
                ("press_address", B32),
            ],
            honest: vec![b(1), vec![], vec![], b(2), cid(3, 36), b(4), b(5)],
            call: |p, v| cb::claim_open_offer_with_limits(p, &v[0], 7, 1_800_000_000, &v[3], &v[4], &v[5], &v[6]),
        },
        Op {
            name: "register_sub_card",
            op: "register_sub_card",
            fields: vec![
                ("sub_card_address", B32),
                ("primary_card_address", B32),
                ("registration_log_head", Cid),
                ("sub_card_doc_cid", Cid),
                ("press_address", B32),
            ],
            honest: vec![b(1), b(2), cid(3, 36), cid(4, 37), b(5)],
            call: |p, v| cb::register_sub_card(p, &v[0], &v[1], &v[2], &v[3], &v[4]),
        },
        Op {
            name: "admin_authorize_sub_card",
            op: "admin_authorize_sub_card",
            fields: vec![("sub_card_address", B32), ("primary_card_address", B32), ("sub_card_doc_cid", Cid)],
            honest: vec![b(1), b(2), cid(3, 37)],
            call: |p, v| cb::admin_authorize_sub_card(p, &v[0], &v[1], &v[2]),
        },
        Op {
            name: "deregister_sub_card",
            op: "deregister_sub_card",
            fields: vec![("sub_card_address", B32), ("press_address", B32)],
            honest: vec![b(1), b(2)],
            call: |p, v| cb::deregister_sub_card(p, &v[0], &v[1]),
        },
        Op {
            name: "register_address_forward",
            op: "register_address_forward",
            fields: vec![("old_address", B32), ("new_address", B32), ("nonce", Unbound("\"bm9uY2U\"")), ("deadline_block", Unbound("123456"))],
            honest: vec![b(1), b(2), vec![], vec![]],
            call: |p, v| cb::register_address_forward(p, &v[0], &v[1]),
        },
        Op {
            name: "set_policy_address",
            op: "set_policy_address",
            fields: vec![
                ("domain", Text),
                ("path", Text),
                ("policy_card_address", B32),
                ("admin_card_address", B32),
                ("sub_card_address", B32),
                ("press_address", B32),
            ],
            honest: vec![b"example.org".to_vec(), b"docs/v1".to_vec(), b(1), b(2), b(3), b(4)],
            call: |p, v| cb::set_policy_address(p, &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]),
        },
        Op {
            name: "remove_policy_address",
            op: "remove_policy_address",
            fields: vec![("domain", Text), ("path", Text), ("card_address", B32), ("press_address", B32)],
            honest: vec![b"example.org".to_vec(), b"docs/v1".to_vec(), b(1), b(2)],
            call: |p, v| cb::remove_policy_address(p, &v[0], &v[1], &v[2], &v[3]),
        },
    ]
}

type Entries = Vec<(String, String)>;

/// The JSON value an honest press writes for field `i` given calldata `vals`.
fn json_value(op: &Op, i: usize, vals: &[Vec<u8>]) -> String {
    match op.fields[i].1 {
        Kind::B32 | Kind::Cid => q(&b64(&vals[i])),
        Kind::Text => q(std::str::from_utf8(&vals[i]).expect("test text is utf-8")),
        Kind::Lit(l) | Kind::Unbound(l) => l.to_string(),
    }
}

fn entries(op: &Op, vals: &[Vec<u8>]) -> Entries {
    let mut e: Entries = vec![("op".into(), q(op.op))];
    for (i, (k, _)) in op.fields.iter().enumerate() {
        e.push((k.to_string(), json_value(op, i, vals)));
    }
    e.push(("sequence".into(), "5".into()));
    e.push(("timestamp".into(), q("2026-12-12T00:00:00Z")));
    e
}

fn render(e: &Entries) -> Vec<u8> {
    let body: Vec<String> = e.iter().map(|(k, v)| format!("{}:{}", q(k), v)).collect();
    format!("{{{}}}", body.join(",")).into_bytes()
}

fn honest_payload(op: &Op) -> Vec<u8> {
    render(&entries(op, &op.honest))
}

/// Indexes of the fields the binding looks at.
fn bound(op: &Op) -> Vec<usize> {
    (0..op.fields.len()).filter(|&i| !matches!(op.fields[i].1, Kind::Unbound(_))).collect()
}

fn pos(e: &Entries, key: &str) -> usize {
    e.iter().position(|(k, _)| k == key).unwrap_or_else(|| panic!("no entry {key}"))
}

fn binds(op: &Op, payload: &[u8]) -> bool {
    (op.call)(payload, &op.honest)
}

fn refuses(op: &Op, payload: &[u8], what: &str) {
    assert!(!binds(op, payload), "{}: {what}\npayload: {}", op.name, String::from_utf8_lossy(payload));
}

/// Different calldata values for field `i`: edits of the honest value and the
/// values of sibling fields (a swap between fields).
fn substitutes(op: &Op, i: usize) -> Vec<(String, Vec<u8>)> {
    let honest = &op.honest[i];
    let kind = op.fields[i].1;
    let mut out: Vec<(String, Vec<u8>)> = vec![];
    let mut push = |label: &str, v: Vec<u8>| {
        if &v != honest && !out.iter().any(|(_, o)| *o == v) {
            out.push((label.to_string(), v));
        }
    };
    let mut flip_first = honest.clone();
    flip_first[0] ^= 1;
    push("first byte changed", flip_first);
    let mut flip_last = honest.clone();
    *flip_last.last_mut().unwrap() ^= 1;
    push("last byte changed", flip_last);
    let mut longer = honest.clone();
    longer.push(0);
    push("one byte longer", longer);
    let mut shorter = honest.clone();
    shorter.pop();
    push("one byte shorter", shorter);
    push("empty", vec![]);
    push("all zero", vec![0; honest.len()]);
    if kind == Kind::Text {
        push("upper case", honest.to_ascii_uppercase());
        let mut slash = honest.clone();
        slash.push(b'/');
        push("trailing slash", slash);
        let mut lead = vec![b'/'];
        lead.extend_from_slice(honest);
        push("leading slash", lead);
        push("backslash", b"\\".to_vec());
        push("quote", b"\"".to_vec());
    }
    for (j, other) in op.honest.iter().enumerate() {
        if j != i && op.fields[j].1 == kind {
            push(&format!("value of {}", op.fields[j].0), other.clone());
        }
    }
    out
}

// ── Honest payloads and calldata substitution ───────────────────────────────

#[test]
fn honest_payload_binds_for_every_operation() {
    for op in ops() {
        assert!(binds(&op, &honest_payload(&op)), "{}: honest payload", op.name);
    }
}

#[test]
fn a_relayed_signature_with_any_one_calldata_value_substituted_does_not_bind() {
    let mut checked = 0;
    for op in ops() {
        let payload = honest_payload(&op);
        for i in bound(&op) {
            if matches!(op.fields[i].1, Kind::Lit(_)) {
                continue; // numbers: see the open-offer limit tests
            }
            for (label, sub) in substitutes(&op, i) {
                let mut vals = op.honest.clone();
                vals[i] = sub;
                assert!(!(op.call)(&payload, &vals), "{}: calldata {} ({label}) still binds", op.name, op.fields[i].0);
                checked += 1;
            }
        }
    }
    assert!(checked > 250, "table too small: {checked}");
}

#[test]
fn a_payload_with_any_one_value_substituted_does_not_bind_the_honest_calldata() {
    // The mirror of the test above: the attacker rewrites the payload instead.
    // (The signature would then fail; this is the binding's own view.)
    for op in ops() {
        for i in bound(&op) {
            if matches!(op.fields[i].1, Kind::Lit(_)) {
                continue;
            }
            for (label, sub) in substitutes(&op, i) {
                let mut vals = op.honest.clone();
                vals[i] = sub;
                refuses(&op, &render(&entries(&op, &vals)), &format!("payload {} ({label})", op.fields[i].0));
            }
        }
    }
}

#[test]
fn two_calldata_values_swapped_with_each_other_do_not_bind() {
    for op in ops() {
        let payload = honest_payload(&op);
        for i in bound(&op) {
            for j in (i + 1)..op.fields.len() {
                let (ki, kj) = (op.fields[i].1, op.fields[j].1);
                if ki != kj || !matches!(ki, Kind::B32 | Kind::Cid | Kind::Text) {
                    continue;
                }
                let mut vals = op.honest.clone();
                vals.swap(i, j);
                assert!(!(op.call)(&payload, &vals), "{}: {} and {} swapped", op.name, op.fields[i].0, op.fields[j].0);
            }
        }
    }
}

// ── Payload-side attacks ────────────────────────────────────────────────────

#[test]
fn a_bound_field_missing_from_the_payload_does_not_bind() {
    for op in ops() {
        let e = entries(&op, &op.honest);
        for i in bound(&op) {
            let mut m = e.clone();
            m.remove(pos(&m, op.fields[i].0));
            refuses(&op, &render(&m), &format!("missing {}", op.fields[i].0));
        }
        // The payload the gate accepted before step 8 existed: only op and sequence.
        let bare: Entries = vec![("op".into(), q(op.op)), ("sequence".into(), "5".into())];
        refuses(&op, &render(&bare), "op and sequence only");
        refuses(&op, b"{}", "empty object");
    }
}

#[test]
fn a_bound_field_written_twice_does_not_bind_even_when_both_copies_are_honest() {
    for op in ops() {
        let e = entries(&op, &op.honest);
        for i in bound(&op) {
            let key = op.fields[i].0;
            let at = pos(&e, key);
            let mut same = e.clone();
            same.push((key.to_string(), e[at].1.clone()));
            refuses(&op, &render(&same), &format!("{key} twice, same value, copy last"));
            let mut first = e.clone();
            first.insert(0, (key.to_string(), e[at].1.clone()));
            refuses(&op, &render(&first), &format!("{key} twice, same value, copy first"));
        }
    }
}

#[test]
fn a_bound_field_written_twice_with_one_wrong_copy_does_not_bind_in_either_order() {
    for op in ops() {
        let e = entries(&op, &op.honest);
        for i in bound(&op) {
            if matches!(op.fields[i].1, Kind::Lit(_)) {
                continue;
            }
            let key = op.fields[i].0;
            let (_, sub) = substitutes(&op, i).remove(0);
            let mut vals = op.honest.clone();
            vals[i] = sub;
            let wrong = json_value(&op, i, &vals);
            let at = pos(&e, key);
            let mut wrong_last = e.clone();
            wrong_last.push((key.to_string(), wrong.clone()));
            refuses(&op, &render(&wrong_last), &format!("{key}: honest then wrong"));
            let mut wrong_first = e.clone();
            wrong_first.insert(at, (key.to_string(), wrong));
            refuses(&op, &render(&wrong_first), &format!("{key}: wrong then honest"));
        }
    }
}

#[test]
fn a_bound_field_present_only_inside_a_nested_object_does_not_bind() {
    for op in ops() {
        let e = entries(&op, &op.honest);
        for i in bound(&op) {
            let key = op.fields[i].0;
            let at = pos(&e, key);
            // Moved: the honest value is nested, no top-level copy.
            let mut moved = e.clone();
            let (k, v) = moved.remove(at);
            moved.push(("meta".into(), format!("{{{}:{}}}", q(&k), v)));
            refuses(&op, &render(&moved), &format!("{key} only inside meta object"));
            // Moved into an array of objects.
            let mut in_array = e.clone();
            let (k, v) = in_array.remove(at);
            in_array.push(("meta".into(), format!("[{{{}:{}}}]", q(&k), v)));
            refuses(&op, &render(&in_array), &format!("{key} only inside an array"));
            // Decoy: honest copy nested before a wrong top-level copy; the top level counts.
            if !matches!(op.fields[i].1, Kind::Lit(_)) {
                let (_, sub) = substitutes(&op, i).remove(0);
                let mut vals = op.honest.clone();
                vals[i] = sub;
                let mut decoy = e.clone();
                decoy[at].1 = json_value(&op, i, &vals);
                decoy.insert(0, ("meta".into(), format!("{{{}:{}}}", q(key), e[at].1)));
                refuses(&op, &render(&decoy), &format!("{key}: honest nested decoy, wrong top level"));
            }
        }
    }
}

#[test]
fn a_bound_field_whose_name_is_written_with_an_escape_is_not_found() {
    for op in ops() {
        let e = entries(&op, &op.honest);
        for i in bound(&op) {
            let key = op.fields[i].0;
            let at = pos(&e, key);
            let mut esc = e.clone();
            // "a" written as \u0061: the same key to a JSON reader, different bytes.
            let c0 = key.chars().next().unwrap();
            esc[at].0 = format!("\\u{:04x}{}", c0 as u32, &key[1..]);
            let body: Vec<String> = esc.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
            refuses(&op, format!("{{{}}}", body.join(",")).as_bytes(), &format!("{key} with escaped name"));
            // And a different-case name.
            let mut cased = e.clone();
            cased[at].0 = key.to_uppercase();
            refuses(&op, &render(&cased), &format!("{key} in upper case"));
        }
    }
}

#[test]
fn a_bound_field_of_the_wrong_json_type_does_not_bind() {
    for op in ops() {
        let e = entries(&op, &op.honest);
        for i in bound(&op) {
            let key = op.fields[i].0;
            let at = pos(&e, key);
            let honest = &e[at].1;
            let inner = honest.trim_matches('"').to_string();
            let wrongs = [
                "null".to_string(),
                "true".to_string(),
                "0".to_string(),
                "[]".to_string(),
                "{}".to_string(),
                format!("[{honest}]"),
                format!("{{\"v\":{honest}}}"),
                // A bare token carrying the honest text, no quotes.
                inner.clone(),
                // Quotes where a literal belongs, and the reverse.
                if honest.starts_with('"') { inner.clone() } else { format!("\"{honest}\"") },
            ];
            for w in wrongs {
                if &w == honest {
                    continue;
                }
                let mut m = e.clone();
                m[at].1 = w.clone();
                refuses(&op, &render(&m), &format!("{key} written as {w}"));
            }
        }
    }
}

#[test]
fn base64url_values_must_be_the_unpadded_url_safe_canonical_encoding() {
    for op in ops() {
        let e = entries(&op, &op.honest);
        for i in bound(&op) {
            if !matches!(op.fields[i].1, Kind::B32 | Kind::Cid) {
                continue;
            }
            let key = op.fields[i].0;
            let at = pos(&e, key);
            let enc = b64(&op.honest[i]);
            let try_value = |s: String, what: &str| {
                let mut m = e.clone();
                m[at].1 = q(&s);
                refuses(&op, &render(&m), &format!("{key}: {what}"));
            };
            let pad = (4 - enc.len() % 4) % 4;
            try_value(format!("{enc}{}", "=".repeat(pad.max(1))), "padded with =");
            try_value(format!("{enc}="), "one extra =");
            try_value(format!("{enc}=="), "two extra =");
            assert!(enc.contains('-') || enc.contains('_'), "test value must use the url-safe characters");
            try_value(enc.replace('-', "+").replace('_', "/"), "standard alphabet (+ and /)");
            try_value(format!(" {enc}"), "leading space");
            try_value(format!("{enc} "), "trailing space");
            try_value(format!("{enc}\\n"), "escaped newline after the value");
            try_value(enc[..enc.len() - 1].to_string(), "last character dropped");
            try_value(format!("{enc}A"), "a character added");
            try_value(enc.to_lowercase(), "lower-cased");
            // Escape: first character written as \uXXXX (same text to a JSON reader).
            let c = enc.chars().next().unwrap();
            try_value(format!("\\u{:04x}{}", c as u32, &enc[1..]), "first character as a \\u escape");
            // Non-canonical final character: same bytes to a lenient decoder.
            if op.honest[i].len() % 3 != 0 {
                let last = enc.as_bytes()[enc.len() - 1];
                let idx = ALPHA.iter().position(|&a| a == last).unwrap();
                let alt = ALPHA[idx ^ 1] as char;
                try_value(format!("{}{alt}", &enc[..enc.len() - 1]), "non-canonical trailing bits");
            }
        }
    }
}

#[test]
fn dns_domain_and_path_must_be_unescaped_and_equal_byte_for_byte() {
    for op in ops() {
        let e = entries(&op, &op.honest);
        for i in bound(&op) {
            if op.fields[i].1 != Kind::Text {
                continue;
            }
            let key = op.fields[i].0;
            let at = pos(&e, key);
            let text = std::str::from_utf8(&op.honest[i]).unwrap().to_string();
            let try_value = |raw_json_string_body: String, what: &str| {
                let mut m = e.clone();
                m[at].1 = q(&raw_json_string_body);
                refuses(&op, &render(&m), &format!("{key}: {what}"));
            };
            let first = text.chars().next().unwrap();
            try_value(format!("\\u{:04x}{}", first as u32, &text[1..]), "first character as \\u escape");
            try_value(format!("{text}\\/"), "escaped slash appended");
            try_value(format!("{text}\\u0000"), "NUL escape appended");
            try_value(format!("{text}\\\""), "escaped quote appended");
            try_value(format!("{text} "), "trailing space");
            try_value(format!(" {text}"), "leading space");
            try_value(text.to_uppercase(), "upper case");
            try_value(text[..text.len() - 1].to_string(), "last character dropped");

            // Calldata that itself needs escaping can never bind: a quote, a
            // backslash or a control character is refused even if the payload
            // spells it as written. (W6: such a path is refused earlier with E-43.)
            for bad in [&b"a\"b"[..], &b"a\\b"[..], &b"a\nb"[..], &b"a\x00b"[..]] {
                let mut vals = op.honest.clone();
                vals[i] = bad.to_vec();
                let mut m = e.clone();
                m[at].1 = format!("\"{}\"", String::from_utf8_lossy(bad));
                // A raw quote or backslash never binds. A raw control character
                // is not valid JSON but `text_field` compares bytes, so it binds
                // when written raw (reported as a note, not a hole: the bytes
                // still equal the calldata, and set_policy_address refuses such
                // a path with E-43 before step 8). Only the escaped spelling is
                // asserted for control characters.
                let control = bad.iter().any(|&c| c < 0x20);
                if !control {
                    assert!(!(op.call)(&render(&m), &vals), "{}: {key} calldata {bad:?} as written", op.name);
                }
                m[at].1 = q(&String::from_utf8_lossy(bad).replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\0', "\\u0000"));
                assert!(!(op.call)(&render(&m), &vals), "{}: {key} calldata {bad:?} escaped", op.name);
            }
        }
    }
}

#[test]
fn multi_byte_text_binds_only_when_written_as_the_same_utf8_bytes() {
    let payload = format!("{{\"domain\":\"bücher.example\",\"path\":\"a/é\",\"policy_card_address\":{},\"admin_card_address\":{},\"sub_card_address\":{},\"press_address\":{}}}",
        q(&b64(&val(1, 32))), q(&b64(&val(2, 32))), q(&b64(&val(3, 32))), q(&b64(&val(4, 32))));
    let (a, b, c, d) = (val(1, 32), val(2, 32), val(3, 32), val(4, 32));
    assert!(cb::set_policy_address(payload.as_bytes(), "bücher.example".as_bytes(), "a/é".as_bytes(), &a, &b, &c, &d));
    // Decomposed form of é (e + combining acute) is different bytes.
    assert!(!cb::set_policy_address(payload.as_bytes(), "bücher.example".as_bytes(), "a/e\u{301}".as_bytes(), &a, &b, &c, &d));
    // The \u-escaped spelling of the same text is refused.
    let escaped = payload.replace("bücher", "b\\u00fccher");
    assert!(!cb::set_policy_address(escaped.as_bytes(), "bücher.example".as_bytes(), "a/é".as_bytes(), &a, &b, &c, &d));
}

#[test]
fn bytes_around_the_json_object_do_not_bind() {
    for op in ops() {
        let p = honest_payload(&op);
        let with = |pre: &[u8], post: &[u8]| [pre, &p, post].concat();
        refuses(&op, &with(b"", b"x"), "trailing letter");
        refuses(&op, &with(b"", b"\0"), "trailing NUL");
        refuses(&op, &with(b"", b"}"), "extra closing brace");
        refuses(&op, &with(b"", b"{}"), "second object");
        refuses(&op, &with(b"", b",\"op\":\"other\""), "trailing member after the object");
        refuses(&op, &with(b"", b"\n{\"op\":\"x\"}"), "second document after a newline");
        refuses(&op, &with(b"x", b""), "leading letter");
        refuses(&op, &with(b"[", b"]"), "wrapped in an array");
        refuses(&op, &with(b"{\"p\":", b"}"), "wrapped in an object");
        refuses(&op, &p[..p.len() - 1], "closing brace dropped");
        refuses(&op, &p[1..], "opening brace dropped");
        refuses(&op, b"", "empty payload");
        refuses(&op, b"null", "null payload");
        refuses(&op, b"[]", "array payload");
        // A trailing comma and a duplicated comma are not objects.
        let s = String::from_utf8(p.clone()).unwrap();
        refuses(&op, s.replacen('}', ",}", 1).as_bytes(), "trailing comma (first brace)");
        refuses(&op, format!("{},}}", &s[..s.len() - 1]).as_bytes(), "trailing comma");
        refuses(&op, s.replacen(',', ",,", 1).as_bytes(), "doubled comma");
    }
}

#[test]
fn empty_calldata_never_matches_a_missing_field_and_never_matches_a_non_empty_value() {
    for op in ops() {
        for i in bound(&op) {
            if !matches!(op.fields[i].1, Kind::Cid | Kind::Text) {
                continue; // fixed-length fields have no empty form
            }
            let key = op.fields[i].0;
            let mut vals = op.honest.clone();
            vals[i] = vec![];
            let e = entries(&op, &op.honest);
            let at = pos(&e, key);

            // Calldata empty, payload carries the honest non-empty value.
            assert!(!(op.call)(&render(&e), &vals), "{}: empty {key} vs non-empty payload value", op.name);
            // Calldata empty, payload field missing: absent is not empty.
            let mut missing = e.clone();
            missing.remove(at);
            assert!(!(op.call)(&render(&missing), &vals), "{}: empty {key} vs missing field", op.name);
            // Calldata empty, payload null / 0 / [] / {}.
            for w in ["null", "0", "[]", "{}", "\" \""] {
                let mut m = e.clone();
                m[at].1 = w.to_string();
                assert!(!(op.call)(&render(&m), &vals), "{}: empty {key} vs {w}", op.name);
            }
            // Calldata non-empty, payload empty string.
            let mut empty_payload = e.clone();
            empty_payload[at].1 = "\"\"".into();
            refuses(&op, &render(&empty_payload), &format!("{key}: empty payload value vs non-empty calldata"));
            // Both empty is the one match: the field is there and equal. (Other
            // checks in the contract refuse an empty CID or path before this.)
            assert!((op.call)(&render(&empty_payload), &vals), "{}: {key} empty on both sides", op.name);
        }
    }
}

// ── SetPolicyAddress: zero sub-card, the direct-admin form ──────────────────

#[test]
fn set_policy_address_zero_sub_card_binds_only_the_zero_sub_card() {
    let (a, b, p, press) = (val(1, 32), val(2, 32), val(3, 32), val(4, 32));
    let zero = vec![0u8; 32];
    let payload = |sub: &[u8]| format!("{{\"op\":\"set_policy_address\",\"domain\":\"example.org\",\"path\":\"p\",\"policy_card_address\":{},\"admin_card_address\":{},\"sub_card_address\":{},\"press_address\":{}}}",
        q(&b64(&a)), q(&b64(&b)), q(&b64(sub)), q(&b64(&press))).into_bytes();
    let call = |payload: &[u8], sub: &[u8]| cb::set_policy_address(payload, b"example.org", b"p", &a, &b, sub, &press);
    assert!(call(&payload(&zero), &zero));
    assert!(!call(&payload(&zero), &p), "zero in the payload, a sub-card in calldata");
    assert!(!call(&payload(&p), &zero), "a sub-card in the payload, zero in calldata");
    // Missing sub_card_address is not the same as zero.
    let missing = String::from_utf8(payload(&zero)).unwrap().replace(&format!("\"sub_card_address\":{},", q(&b64(&zero))), "");
    assert!(!missing.contains("sub_card_address"));
    assert!(!call(missing.as_bytes(), &zero));
}

// ── AdminAuthorizeSubCard: the op, and X reused for Y ───────────────────────

#[test]
fn admin_authorization_for_one_sub_card_cannot_be_reused_for_another() {
    let all = ops();
    let op = all.iter().find(|o| o.name == "admin_authorize_sub_card").unwrap();
    let payload = honest_payload(op);
    let (x, primary, doc) = (op.honest[0].clone(), op.honest[1].clone(), op.honest[2].clone());
    let y = val(77, 32);
    let other_primary = val(78, 32);
    let other_doc = val(79, 37);
    assert!(cb::admin_authorize_sub_card(&payload, &x, &primary, &doc));
    assert!(!cb::admin_authorize_sub_card(&payload, &y, &primary, &doc), "authorized for X, submitted for Y");
    assert!(!cb::admin_authorize_sub_card(&payload, &x, &other_primary, &doc), "another primary card");
    assert!(!cb::admin_authorize_sub_card(&payload, &x, &primary, &other_doc), "another document");
    assert!(!cb::admin_authorize_sub_card(&payload, &primary, &x, &doc), "sub-card and primary swapped");
    assert!(!cb::admin_authorize_sub_card(&payload, &x, &x, &doc), "sub-card used as primary");
}

#[test]
fn admin_authorization_requires_its_own_op_and_refuses_every_other_ops_payload() {
    let all = ops();
    let admin = all.iter().find(|o| o.name == "admin_authorize_sub_card").unwrap();
    let (x, primary, doc) = (admin.honest[0].clone(), admin.honest[1].clone(), admin.honest[2].clone());
    let call = |p: &[u8]| cb::admin_authorize_sub_card(p, &x, &primary, &doc);
    let e = entries(admin, &admin.honest);
    assert!(call(&render(&e)));
    for wrong_op in ["register_sub_card", "deregister_sub_card", "register_card", "Admin_Authorize_Sub_Card", "admin_authorize_sub_card ", "admin_authorize_sub_car", "", "governance_register_domain"] {
        let mut m = e.clone();
        m[0].1 = q(wrong_op);
        assert!(!call(&render(&m)), "op {wrong_op:?}");
    }
    let mut no_op = e.clone();
    no_op.remove(0);
    assert!(!call(&render(&no_op)), "op missing");
    let mut dup_op = e.clone();
    dup_op.push(("op".into(), q("admin_authorize_sub_card")));
    assert!(!call(&render(&dup_op)), "op twice");
    let mut num_op = e.clone();
    num_op[0].1 = "1".into();
    assert!(!call(&render(&num_op)), "op not a string");
    let mut nested = e.clone();
    nested[0] = ("meta".into(), "{\"op\":\"admin_authorize_sub_card\"}".into());
    assert!(!call(&render(&nested)), "op only nested");
    let mut escaped = e.clone();
    escaped[0].1 = q("admin_authorize_sub_\\u0063ard");
    assert!(!call(&render(&escaped)), "op with an escape");

    // A press payload for RegisterSubCard that carries all three fields still
    // is not an admin authorization.
    let press = all.iter().find(|o| o.name == "register_sub_card").unwrap();
    let pp = honest_payload(press);
    let (sub, prim, _head, doc2) = (&press.honest[0], &press.honest[1], &press.honest[2], &press.honest[3]);
    assert!(!cb::admin_authorize_sub_card(&pp, sub, prim, doc2), "press payload used as admin authorization");
    // And the reverse: an admin authorization is not a press payload (it lacks
    // registration_log_head and press_address).
    let ap = honest_payload(admin);
    assert!(!cb::register_sub_card(&ap, sub, prim, &press.honest[2], doc2, &press.honest[4]));
}

// ── Payloads of one operation against another operation's binding ───────────

#[test]
fn a_payload_built_for_one_operation_does_not_bind_a_sibling_operations_calldata() {
    let all = ops();
    let by = |n: &str| all.iter().find(|o| o.name == n).unwrap();
    // register_card payload under update_card_head's field names.
    let rc = honest_payload(by("register_card"));
    let h = &by("update_card_head").honest;
    assert!(!cb::update_card_head(&rc, &h[0], &h[1], &h[2], &h[3]));
    // update_card_head payload as a register_card (lacks initial_log_cid, policy_address).
    let uh = honest_payload(by("update_card_head"));
    let r = &by("register_card").honest;
    assert!(!cb::register_card(&uh, &r[0], &r[1], &r[2], &r[3]));
    // register_card payload as a claim (lacks offer_id and the limits).
    let c = &by("claim_open_offer_with_limits").honest;
    assert!(!cb::claim_open_offer_with_limits(&rc, &c[0], 7, 1_800_000_000, &c[3], &c[4], &c[5], &c[6]));
    assert!(!cb::claim_open_offer(&rc, &c[0], &c[3], &c[4], &c[5], &c[6]));
    // set_policy_address payload as remove_policy_address (no card_address).
    let sp = honest_payload(by("set_policy_address"));
    let rp = &by("remove_policy_address").honest;
    assert!(!cb::remove_policy_address(&sp, &rp[0], &rp[1], &rp[2], &rp[3]));
    // deregister payload as register_sub_card.
    let ds = honest_payload(by("deregister_sub_card"));
    let rs = &by("register_sub_card").honest;
    assert!(!cb::register_sub_card(&ds, &rs[0], &rs[1], &rs[2], &rs[3], &rs[4]));
    // register_sub_card payload as deregister_sub_card still binds: it carries
    // both fields. That is by design (the contract's `op` check separates the
    // two, write_gate::verify_op), and is stated here so a reader knows the
    // separation is NOT in this layer.
    let rsp = honest_payload(by("register_sub_card"));
    assert!(cb::deregister_sub_card(&rsp, &rs[0], &rs[4]));
}

// ── ClaimOpenOffer limits (§4.5, W4) ────────────────────────────────────────

fn claim_payload(max: &str, exp: &str) -> Vec<u8> {
    let h = |n: u8| q(&b64(&val(n, 32)));
    format!("{{\"op\":\"claim_open_offer\",\"offer_id\":{},\"max_acceptances\":{max},\"expires_at\":{exp},\"card_address\":{},\"initial_log_cid\":{},\"policy_address\":{},\"press_address\":{},\"sequence\":5}}",
        h(1), h(2), q(&b64(&val(3, 36))), h(4), h(5)).into_bytes()
}

fn claim(p: &[u8], max: u64, exp: u64) -> bool {
    cb::claim_open_offer_with_limits(p, &val(1, 32), max, exp, &val(2, 32), &val(3, 36), &val(4, 32), &val(5, 32))
}

#[test]
fn open_offer_limits_bind_exact_numbers_and_null_only_for_the_sentinels() {
    const MAX: u64 = u64::MAX;
    assert!(claim(&claim_payload("7", "1800000000"), 7, 1_800_000_000));
    assert!(claim(&claim_payload("null", "null"), MAX, 0), "unconstrained offer");
    assert!(claim(&claim_payload("null", "1800000000"), MAX, 1_800_000_000));
    assert!(claim(&claim_payload("7", "null"), 7, 0));
    assert!(claim(&claim_payload("0", "1"), 0, 1), "zero acceptances is a number, not null");
    assert!(claim(&claim_payload("9007199254740991", "9007199254740991"), 9_007_199_254_740_991, 9_007_199_254_740_991), "2^53-1 is exact");

    // Substituting the calldata limits (the attack W4 closed).
    let p = claim_payload("7", "1800000000");
    for (m, e) in [(MAX, 1_800_000_000), (8, 1_800_000_000), (6, 1_800_000_000), (0, 1_800_000_000), (7, 0), (7, 1_800_000_001), (7, 1_799_999_999), (7, u64::MAX), (MAX, 0)] {
        assert!(!claim(&p, m, e), "calldata ({m}, {e}) against signed (7, 1800000000)");
    }
    // A signed limit cannot be widened to the sentinel by the submitter.
    assert!(!claim(&claim_payload("7", "1800000000"), MAX, 0));
    // null in the payload means the sentinel and nothing else.
    let n = claim_payload("null", "null");
    for (m, e) in [(7, 0), (MAX, 1), (0, 0), (MAX - 1, 0), (MAX, 1_800_000_000)] {
        assert!(!claim(&n, m, e), "calldata ({m}, {e}) against signed (null, null)");
    }
    // A number may not stand for the sentinel.
    assert!(!claim(&claim_payload("18446744073709551615", "null"), MAX, 0), "u64::MAX as a number");
    assert!(!claim(&claim_payload("7", "0"), 7, 0), "0 as a number for expires_at");
    // Above 2^53-1: refused even when equal to the calldata.
    assert!(!claim(&claim_payload("9007199254740992", "null"), 9_007_199_254_740_992, 0));
    assert!(!claim(&claim_payload("7", "9007199254740993"), 7, 9_007_199_254_740_993));
    assert!(!claim(&claim_payload("null", "null"), MAX - 1, 0), "calldata above 2^53-1 but not the sentinel can't be signed");
}

#[test]
fn open_offer_limits_have_exactly_one_accepted_spelling() {
    // Every non-shortest or non-number token is refused for the value it
    // would denote in a lenient parser.
    let tokens_for_7 = ["07", "007", "7.0", "7.", "7e0", "7E0", "0.7e1", "+7", "-7", "0x7", "7_0", "٧", "\"7\"", "[7]", "{\"v\":7}", "7 7", "seven", "NaN", "Infinity", "true", "7.00"];
    for t in tokens_for_7 {
        assert!(!claim(&claim_payload(t, "null"), 7, 0), "max_acceptances written {t}");
        assert!(!claim(&claim_payload("null", t), u64::MAX, 7), "expires_at written {t}");
    }
    for t in ["Null", "NULL", "nul", "nulll", "\"null\"", "None", "undefined", "", "-0", "0.0", "00", "false"] {
        assert!(!claim(&claim_payload(t, "null"), u64::MAX, 0), "max_acceptances written {t:?}");
        assert!(!claim(&claim_payload("null", t), u64::MAX, 0), "expires_at written {t:?}");
    }
    assert!(!claim(&claim_payload("-0", "null"), 0, 0));
    assert!(!claim(&claim_payload("00", "1"), 0, 1));
}

#[test]
fn open_offer_limits_missing_duplicated_or_nested_do_not_bind() {
    let honest = claim_payload("7", "1800000000");
    let s = String::from_utf8(honest.clone()).unwrap();
    assert!(claim(&honest, 7, 1_800_000_000));
    for (key, val_) in [("max_acceptances", "7"), ("expires_at", "1800000000")] {
        let member = format!("\"{key}\":{val_},");
        assert!(s.contains(&member));
        let missing = s.replace(&member, "");
        assert!(!claim(missing.as_bytes(), 7, 1_800_000_000), "{key} missing");
        let dup = s.replacen(&member, &format!("{member}{member}"), 1);
        assert!(!claim(dup.as_bytes(), 7, 1_800_000_000), "{key} twice");
        let dup_null = s.replacen(&member, &format!("{member}\"{key}\":null,"), 1);
        assert!(!claim(dup_null.as_bytes(), 7, 1_800_000_000), "{key} honest then null");
        let nested = s.replace(&member, "").replacen("\"sequence\":5", &format!("\"sequence\":5,\"meta\":{{\"{key}\":{val_}}}"), 1);
        assert!(!claim(nested.as_bytes(), 7, 1_800_000_000), "{key} only nested");
    }
    // Each limit alone is not enough: a payload that kept the pre-6.4b fields.
    let old_style = s.replace("\"max_acceptances\":7,\"expires_at\":1800000000,", "");
    assert!(!claim(old_style.as_bytes(), 7, 1_800_000_000));
    assert!(!claim(old_style.as_bytes(), u64::MAX, 0), "the pre-6.4b payload must not bind even the unconstrained calldata");
}

// ── BatchUpdateCardHeads (§4.15) ────────────────────────────────────────────

struct Batch {
    policy: Vec<u8>,
    press: Vec<u8>,
    cards: Vec<Vec<u8>>,
    prevs: Vec<Vec<u8>>,
    news: Vec<Vec<u8>>,
}

fn batch(n: usize) -> Batch {
    Batch {
        policy: val(1, 32),
        press: val(2, 32),
        cards: (0..n).map(|i| val(10 + i as u8, 32)).collect(),
        prevs: (0..n).map(|i| val(40 + i as u8, 34)).collect(),
        news: (0..n).map(|i| val(70 + i as u8, 36)).collect(),
    }
}

fn item(card: &[u8], prev: &[u8], new: &[u8]) -> String {
    format!("{{\"card_address\":{},\"prev_log_cid\":{},\"new_log_cid\":{}}}", q(&b64(card)), q(&b64(prev)), q(&b64(new)))
}

fn items(b: &Batch) -> Vec<String> {
    (0..b.cards.len()).map(|i| item(&b.cards[i], &b.prevs[i], &b.news[i])).collect()
}

fn batch_payload(b: &Batch, updates_json: &str) -> String {
    format!("{{\"op\":\"batch_update_card_heads\",\"policy_address\":{},\"press_address\":{},\"updates\":{updates_json},\"sequence\":5,\"timestamp\":\"2026-12-12T00:00:00Z\"}}",
        q(&b64(&b.policy)), q(&b64(&b.press)))
}

fn honest_batch(b: &Batch) -> String {
    batch_payload(b, &format!("[{}]", items(b).join(",")))
}

fn bcall(p: &str, b: &Batch) -> bool {
    cb::batch_update_card_heads(p.as_bytes(), &b.policy, &b.press, &b.cards, &b.prevs, &b.news)
}

#[test]
fn batch_honest_payload_binds_for_one_and_several_items() {
    for n in [1, 2, 3, 10] {
        let b = batch(n);
        assert!(bcall(&honest_batch(&b), &b), "{n} items");
    }
}

#[test]
fn batch_calldata_list_must_equal_the_signed_list_in_length_order_and_content() {
    let b = batch(3);
    let p = honest_batch(&b);
    let with = |f: &dyn Fn(&mut Batch)| {
        let mut c = batch(3);
        f(&mut c);
        bcall(&p, &c)
    };
    assert!(with(&|_| {}));
    assert!(!with(&|c| c.cards.swap(0, 1)), "cards reordered (CIDs left in place)");
    assert!(!with(&|c| {
        c.cards.swap(0, 2);
        c.prevs.swap(0, 2);
        c.news.swap(0, 2);
    }), "whole items reordered");
    assert!(!with(&|c| c.news.swap(0, 1)), "new CIDs reordered between items");
    assert!(!with(&|c| c.prevs.swap(1, 2)), "prev CIDs reordered between items");
    assert!(!with(&|c| std::mem::swap(&mut c.prevs, &mut c.news)), "prev and new swapped for every item");
    assert!(!with(&|c| {
        let (p0, n0) = (c.prevs[0].clone(), c.news[0].clone());
        c.prevs[0] = n0;
        c.news[0] = p0;
    }), "prev and new swapped in one item (roll the head back)");
    assert!(!with(&|c| c.cards[2] = c.cards[0].clone()), "a card repeated");
    assert!(!with(&|c| c.news[1] = c.news[0].clone()), "one new CID copied from another item");
    for i in 0..3 {
        assert!(!with(&|c| c.cards[i][31] ^= 1), "card {i} changed");
        assert!(!with(&|c| c.prevs[i][0] ^= 1), "prev {i} changed");
        assert!(!with(&|c| c.news[i][35] ^= 1), "new {i} changed");
        assert!(!with(&|c| c.news[i].push(0)), "new {i} longer");
        assert!(!with(&|c| {
            c.prevs[i].pop();
        }), "prev {i} shorter");
        assert!(!with(&|c| c.news[i].clear()), "new {i} empty");
    }
    assert!(!with(&|c| c.policy[0] ^= 1), "policy changed");
    assert!(!with(&|c| c.press[0] ^= 1), "press changed");
    assert!(!with(&|c| std::mem::swap(&mut c.policy, &mut c.press)), "policy and press swapped");
    // Length: shorter, longer, and arrays of unequal length.
    assert!(!with(&|c| {
        c.cards.pop();
        c.prevs.pop();
        c.news.pop();
    }), "one item fewer in calldata");
    assert!(!with(&|c| {
        c.cards.remove(0);
        c.prevs.remove(0);
        c.news.remove(0);
    }), "first item dropped from calldata");
    assert!(!with(&|c| {
        c.cards.push(val(99, 32));
        c.prevs.push(val(98, 34));
        c.news.push(val(97, 36));
    }), "one item more in calldata");
    assert!(!with(&|c| {
        c.news.pop();
    }), "new_log_cids shorter than card_addresses");
    assert!(!with(&|c| {
        c.prevs.pop();
    }), "prev_log_cids shorter than card_addresses");
    assert!(!with(&|c| {
        c.cards.push(val(99, 32));
    }), "card_addresses longer than the CID lists");
}

#[test]
fn batch_payload_with_reordered_extra_or_missing_items_does_not_bind() {
    let b = batch(3);
    let it = items(&b);
    let join = |v: &[String]| batch_payload(&b, &format!("[{}]", v.join(",")));
    assert!(bcall(&join(&it), &b));
    assert!(!bcall(&join(&[it[1].clone(), it[0].clone(), it[2].clone()]), &b), "reordered");
    assert!(!bcall(&join(&[it[2].clone(), it[1].clone(), it[0].clone()]), &b), "reversed");
    assert!(!bcall(&join(&it[..2]), &b), "last item missing");
    assert!(!bcall(&join(&it[1..]), &b), "first item missing");
    assert!(!bcall(&join(&[it[0].clone(), it[2].clone()]), &b), "middle item missing");
    let mut extra = it.clone();
    extra.push(item(&val(99, 32), &val(98, 34), &val(97, 36)));
    assert!(!bcall(&join(&extra), &b), "extra item appended");
    let mut dup = it.clone();
    dup.push(it[0].clone());
    assert!(!bcall(&join(&dup), &b), "first item repeated at the end");
    let mut dup_mid = it.clone();
    dup_mid.insert(1, it[0].clone());
    assert!(!bcall(&join(&dup_mid), &b), "first item repeated in the middle");
    assert!(!bcall(&join(&[]), &b), "empty updates");
    assert!(!bcall(&join(&[it[0].clone(), it[0].clone(), it[0].clone()]), &b), "one item three times");
}

#[test]
fn batch_item_fields_missing_duplicated_nested_or_mistyped_do_not_bind() {
    let b = batch(2);
    let e = |i: usize| (b64(&b.cards[i]), b64(&b.prevs[i]), b64(&b.news[i]));
    let mk = |first: String| batch_payload(&b, &format!("[{first},{}]", items(&b)[1]));
    let (c, p, n) = e(0);
    assert!(bcall(&mk(items(&b)[0].clone()), &b));
    // Missing field in the first item.
    assert!(!bcall(&mk(format!("{{\"prev_log_cid\":\"{p}\",\"new_log_cid\":\"{n}\"}}")), &b), "card_address missing");
    assert!(!bcall(&mk(format!("{{\"card_address\":\"{c}\",\"new_log_cid\":\"{n}\"}}")), &b), "prev_log_cid missing");
    assert!(!bcall(&mk(format!("{{\"card_address\":\"{c}\",\"prev_log_cid\":\"{p}\"}}")), &b), "new_log_cid missing");
    assert!(!bcall(&mk("{}".into()), &b), "empty item");
    // Duplicated field in an item.
    assert!(!bcall(&mk(format!("{{\"card_address\":\"{c}\",\"card_address\":\"{c}\",\"prev_log_cid\":\"{p}\",\"new_log_cid\":\"{n}\"}}")), &b), "card_address twice");
    assert!(!bcall(&mk(format!("{{\"card_address\":\"{c}\",\"prev_log_cid\":\"{p}\",\"new_log_cid\":\"{n}\",\"new_log_cid\":\"{n}\"}}")), &b), "new_log_cid twice");
    assert!(!bcall(&mk(format!("{{\"card_address\":\"{c}\",\"prev_log_cid\":\"{p}\",\"new_log_cid\":\"{}\",\"new_log_cid\":\"{n}\"}}", b64(&val(5, 36)))), &b), "wrong then honest");
    // Nested inside the item instead of at its top level.
    assert!(!bcall(&mk(format!("{{\"card_address\":\"{c}\",\"prev_log_cid\":\"{p}\",\"x\":{{\"new_log_cid\":\"{n}\"}}}}")), &b), "new_log_cid nested in the item");
    assert!(!bcall(&mk(format!("{{\"x\":{{\"card_address\":\"{c}\",\"prev_log_cid\":\"{p}\",\"new_log_cid\":\"{n}\"}}}}")), &b), "whole item nested one level down");
    // An item that is not an object.
    assert!(!bcall(&mk(format!("[\"{c}\",\"{p}\",\"{n}\"]")), &b), "item as an array");
    assert!(!bcall(&mk(format!("\"{c}\"")), &b), "item as a string");
    assert!(!bcall(&mk("null".into()), &b), "item null");
    // Per-item encoding rules.
    assert!(!bcall(&mk(format!("{{\"card_address\":\"{c}=\",\"prev_log_cid\":\"{p}\",\"new_log_cid\":\"{n}\"}}")), &b), "padded base64");
    assert!(!bcall(&mk(format!("{{\"card_address\":\"{}\",\"prev_log_cid\":\"{p}\",\"new_log_cid\":\"{n}\"}}", c.replace('-', "+").replace('_', "/"))), &b), "standard alphabet");
}

#[test]
fn batch_updates_must_be_an_array_present_once_at_the_top_level() {
    let b = batch(2);
    let it = items(&b);
    let arr = format!("[{}]", it.join(","));
    let honest = honest_batch(&b);
    assert!(bcall(&honest, &b));
    // Missing.
    let no_updates = format!("{{\"op\":\"batch_update_card_heads\",\"policy_address\":{},\"press_address\":{},\"sequence\":5}}", q(&b64(&b.policy)), q(&b64(&b.press)));
    assert!(!bcall(&no_updates, &b));
    // Not an array.
    for w in ["null", "{}", "\"\"", "0", "true", &format!("{{\"0\":{},\"1\":{}}}", it[0], it[1]), &format!("\"{}\"", arr.replace('"', "\\\""))] {
        assert!(!bcall(&batch_payload(&b, w), &b), "updates = {w}");
    }
    // Twice (honest then empty, empty then honest, honest twice).
    for (a, c) in [(&arr[..], "[]"), ("[]", &arr[..]), (&arr[..], &arr[..])] {
        let p = honest.replacen(&format!("\"updates\":{arr}"), &format!("\"updates\":{a},\"updates\":{c}"), 1);
        assert_ne!(p, honest);
        assert!(!bcall(&p, &b), "updates twice");
    }
    // Only nested.
    let nested = format!("{{\"op\":\"batch_update_card_heads\",\"policy_address\":{},\"press_address\":{},\"meta\":{{\"updates\":{arr}}},\"sequence\":5}}", q(&b64(&b.policy)), q(&b64(&b.press)));
    assert!(!bcall(&nested, &b), "updates only nested");
    // Honest nested decoy, wrong top level.
    let decoy = format!("{{\"op\":\"batch_update_card_heads\",\"meta\":{{\"updates\":{arr}}},\"policy_address\":{},\"press_address\":{},\"updates\":[],\"sequence\":5}}", q(&b64(&b.policy)), q(&b64(&b.press)));
    assert!(!bcall(&decoy, &b), "decoy");
    // Trailing comma, doubled comma, garbage inside and after the array.
    assert!(!bcall(&batch_payload(&b, &format!("[{},]", it.join(","))), &b), "trailing comma in array");
    assert!(!bcall(&batch_payload(&b, &format!("[{},,{}]", it[0], it[1])), &b), "doubled comma in array");
    assert!(!bcall(&batch_payload(&b, &format!("[{} {}]", it[0], it[1])), &b), "missing comma in array");
    assert!(!bcall(&batch_payload(&b, &format!("[{}x]", it.join(","))), &b), "garbage before ]");
    assert!(!bcall(&format!("{honest}x"), &b), "trailing bytes after the payload");
    // Policy and press: missing, duplicated, nested, mistyped.
    for key in ["policy_address", "press_address"] {
        let member = format!("\"{key}\":{},", q(&b64(if key == "policy_address" { &b.policy } else { &b.press })));
        assert!(honest.contains(&member));
        assert!(!bcall(&honest.replace(&member, ""), &b), "{key} missing");
        assert!(!bcall(&honest.replacen(&member, &format!("{member}{member}"), 1), &b), "{key} twice");
        assert!(!bcall(&honest.replacen(&member, &format!("\"{key}\":null,"), 1), &b), "{key} null");
        assert!(!bcall(&honest.replace(&member, "").replacen("\"sequence\":5", &format!("\"sequence\":5,\"meta\":{{{}}}", member.trim_end_matches(',')), 1), &b), "{key} nested");
    }
}

#[test]
fn batch_with_no_items_binds_only_an_empty_updates_array() {
    // The contract refuses an empty batch before this layer (1..=100 items);
    // this layer must still not let a non-empty calldata through an empty payload.
    let empty = batch(0);
    assert!(bcall(&batch_payload(&empty, "[]"), &empty));
    let one = batch(1);
    assert!(!bcall(&batch_payload(&one, "[]"), &one), "empty payload list, one calldata item");
    assert!(!bcall(&honest_batch(&one), &empty), "one payload item, empty calldata");
}

#[test]
fn batch_of_the_maximum_size_binds_and_one_changed_item_does_not() {
    let n = protocol_types::MAX_BATCH_SIZE as usize;
    let b = batch(n);
    let p = honest_batch(&b);
    assert!(bcall(&p, &b));
    let mut c = batch(n);
    c.news[n - 1][0] ^= 1;
    assert!(!bcall(&p, &c), "only the last item differs");
    let mut c = batch(n);
    c.cards.swap(n - 2, n - 1);
    assert!(!bcall(&p, &c), "the last two cards swapped");
}
