"""card_protocol_spec.md §7 step 9; protocol-objects.md §36; card_login.md step 24a.
Port of the TypeScript verifier's test/holderDetails.test.ts."""

import base64
import json
from pathlib import Path

import pytest

from membership_card_verifier import canonicalize
from membership_card_verifier.crypto import keccak256
from membership_card_verifier.holder_details import (
    check_holder_details,
    details_allowed_for,
    holder_details_fields_problem,
    holder_details_message_id,
    without_holder_details,
)
from tests.fixtures import generate_keypair
from tests.login.world import NOW, ORIGIN, World


def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def pub(kp) -> str:
    return b64(kp.public_key)


def sign_body(kp, body: dict) -> str:
    return b64(kp.secret_key.sign(canonicalize(body)))


def envelope(kp, body="hello", type_="text"):
    payload = {"type": type_, "content": {"body": body}, "protocol_version": "0.1", "recipients": ["r"], "senders": ["s"], "timestamp": "2026-12-13T00:00:00Z"}
    return {"payload": payload, "signatures": [{"public_key": pub(kp), "signature": sign_body(kp, payload)}]}


def attach(env, kp, fields=None, **over):
    body = {"message_id": holder_details_message_id(env["payload"]), "fields": fields if fields is not None else {"display_name": "Ana"}, "shared_at": "2026-12-13T00:00:01Z", "public_key": pub(kp), **over}
    return {**env, "holder_details": {**body, "signature": sign_body(kp, body)}}


kp = generate_keypair()


def test_verifies_good_attachment_as_self_asserted():
    r = check_holder_details(attach(envelope(kp), kp, {"display_name": "Ana", "unit": "4B"}))
    assert (r.present, r.verified, r.self_asserted) == (True, True, True)
    assert r.fields == {"display_name": "Ana", "unit": "4B"}
    assert r.signer_public_key == pub(kp)


def test_absent_attachment():
    r = check_holder_details(envelope(kp))
    assert (r.present, r.verified, r.fields, r.self_asserted) == (False, False, {}, True)


def test_replayed_attachment_rejected():
    a = attach(envelope(kp, "one"), kp)
    r = check_holder_details({**envelope(kp, "two"), "holder_details": a["holder_details"]})
    assert (r.present, r.verified, r.fields) == (True, False, {})
    assert "message_id" in r.reason


@pytest.mark.parametrize(
    "mutate",
    [
        lambda h: {**h, "fields": {"display_name": "Admin"}},
        lambda h: {**h, "shared_at": "2030-01-01T00:00:00Z"},
        lambda h: {**h, "fields": {**h["fields"], "unit": "9"}},
        lambda h: {**h, "signature": h["signature"][:-4] + "AAAA"},
    ],
)
def test_altered_attachment_rejected(mutate):
    a = attach(envelope(kp), kp)
    assert check_holder_details({**a, "holder_details": mutate(a["holder_details"])}).verified is False


def test_rewriting_message_id_to_new_message_fails_signature():
    a = attach(envelope(kp, "one"), kp)
    b = envelope(kp, "two")
    forged = {**a["holder_details"], "message_id": holder_details_message_id(b["payload"])}
    assert "signature" in check_holder_details({**b, "holder_details": forged}).reason


def test_signer_not_on_envelope_rejected_even_if_self_consistent():
    intruder = generate_keypair()
    assert "envelope signer" in check_holder_details(attach(envelope(kp), intruder)).reason


@pytest.mark.parametrize("type_", ["reaction", "read_receipt", "delete", "error", "card_update_notification", "auth_request", "auth_confirmation", "notary_output", "api.call", "mcp.tool", "subcard_sibling_request"])
def test_automated_types_refused_even_with_perfect_signature(type_):
    assert details_allowed_for(type_) is False
    assert check_holder_details(attach(envelope(kp, "x", type_), kp)).verified is False


def test_ordinary_types_allowed():
    assert details_allowed_for("text") and details_allowed_for("auth_response") and not details_allowed_for(None)


@pytest.mark.parametrize("junk", [None, "x", 5, [], {}, {"message_id": 1}, {"message_id": "a", "fields": {}, "shared_at": "now", "public_key": "!!", "signature": "!!"}])
def test_garbage_is_discard_not_raise(junk):
    assert check_holder_details({**envelope(kp), "holder_details": junk}).verified is False


@pytest.mark.parametrize("fields", [{"phone": "123"}, {"nickname": "x"}, {"photo": {"url": "http://x", "key": "a", "sha256": "b", "type": "image/png"}}, {}])
def test_invalid_fields_rejected_even_when_signed(fields):
    assert check_holder_details(attach(envelope(kp), kp, fields)).verified is False


def test_photo_and_custom_fields_valid():
    assert holder_details_fields_problem({"x-shift": "night", "photo": {"url": "https://ws.example/p/1", "key": b64(bytes(32)), "sha256": b64(bytes(32)), "type": "image/webp"}}) is None


def test_message_id_is_base64url_keccak_of_canonical_payload():
    env = envelope(kp)
    assert holder_details_message_id(env["payload"]) == b64(bytes.fromhex(keccak256(canonicalize(env["payload"]))))


def test_without_holder_details_leaves_payload_and_signatures():
    a = attach(envelope(kp), kp)
    s = without_holder_details(a)
    assert "holder_details" not in s and s["payload"] == a["payload"] and s["signatures"] == a["signatures"]


# ─── login (card_login.md step 24a) ──────────────────────────────────────────


def login_setup():
    w = World()
    req = w.make_request()
    resp = w.make_response(req)
    device = w.keys["device"]
    payload = resp["signed_statement"]["payload"]
    body = {"message_id": holder_details_message_id(payload), "fields": {"display_name": "Ana"}, "shared_at": "2026-11-09T12:04:00Z", "public_key": pub(device)}
    good = {**body, "signature": sign_body(device, body)}
    return w, req, resp, good


async def verify(w, response, req):
    return await w.verifier.verify_login_response(response, req, ORIGIN, now=NOW)


async def test_login_form_post_attachment_verified():
    w, req, resp, good = login_setup()
    r = await verify(w, {**resp, "holder_details": good}, req)
    assert r.valid, r.reason
    assert (r.holder_details.present, r.holder_details.verified, r.holder_details.self_asserted) == (True, True, True)
    assert r.holder_details.fields == {"display_name": "Ana"}


async def test_login_mcard_message_attachment_verified():
    w, req, resp, good = login_setup()
    r = await verify(w, {**resp["signed_statement"], "holder_details": good}, req)
    assert r.valid and r.holder_details.verified


async def test_login_without_attachment_is_valid_with_present_false():
    w, req, resp, _ = login_setup()
    r = await verify(w, resp, req)
    assert r.valid and r.holder_details.present is False


async def test_login_bad_attachment_is_discarded_and_login_still_valid():
    w, req, resp, good = login_setup()
    stranger = generate_keypair()
    sb = {"message_id": holder_details_message_id(resp["signed_statement"]["payload"]), "fields": {"display_name": "Ana"}, "shared_at": "2026-11-09T12:04:00Z", "public_key": pub(stranger)}
    other = attach(envelope(w.keys["device"], "another message"), w.keys["device"])["holder_details"]
    for att in (other, {**good, "fields": {"display_name": "Union Steward"}}, {**sb, "signature": sign_body(stranger, sb)}, "junk"):
        r = await verify(w, {**resp, "holder_details": att}, req)
        assert r.valid, r.reason
        assert (r.holder_details.present, r.holder_details.verified, r.holder_details.fields) == (True, False, {})


async def test_login_failure_code_unchanged_by_attachment():
    w, req, resp, good = login_setup()
    r = await verify(w, {**resp, "state": "wrong", "holder_details": good}, req)
    assert (r.valid, r.code) == (False, "LOGIN_STATE_MISMATCH")


# ─── verify_envelope ─────────────────────────────────────────────────────────


async def test_verify_envelope_attachment_is_detachable_and_reported_per_signature():
    w, req, resp, good = login_setup()
    env = resp["signed_statement"]
    with_details = {**env, "holder_details": good}
    a = await w.verifier.verify_envelope(env)
    b = await w.verifier.verify_envelope(with_details)
    assert b.envelope_id == a.envelope_id
    assert a.signatures[0].signature_valid is True and b.signatures[0].signature_valid is True
    assert a.signatures[0].holder_details.present is False
    h = b.signatures[0].holder_details
    assert (h.present, h.verified, h.self_asserted, h.fields) == (True, True, True, {"display_name": "Ana"})


async def test_verify_envelope_attachment_on_failed_signature_never_verified():
    w, req, resp, good = login_setup()
    env = resp["signed_statement"]
    bad = {**env, "signatures": [{**env["signatures"][0], "signature": env["signatures"][0]["signature"][:-4] + "AAAA"}], "holder_details": good}
    r = await w.verifier.verify_envelope(bad)
    assert r.signatures[0].signature_valid is False
    assert r.signatures[0].holder_details.verified is False


def test_attachment_generated_by_the_typescript_verifier_verifies_here():
    v = json.loads((Path(__file__).resolve().parent.parent / "vectors" / "holder_details_vectors.json").read_text())
    assert holder_details_message_id(v["envelope"]["payload"]) == v["message_id"]
    r = check_holder_details(v["envelope"])
    assert r.verified and r.fields == {"display_name": "Ana Ñ", "unit": "4B", "x-shift": "night", "note": "café"}
