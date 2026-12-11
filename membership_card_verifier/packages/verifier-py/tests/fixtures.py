"""Shared crypto fixtures for stage tests."""

import base64
import json
import os
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from membership_card_verifier.canonicalize import canonicalize
from membership_card_verifier.crypto import hkdf_sha3_256, keccak256


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


@dataclass
class Keypair:
    secret_key: mldsa.MLDSA44PrivateKey
    public_key: bytes
    address: str


def generate_keypair() -> Keypair:
    priv = mldsa.MLDSA44PrivateKey.generate()
    pub = priv.public_key()
    public_key = pub.public_bytes_raw()
    address = keccak256(public_key)
    return Keypair(secret_key=priv, public_key=public_key, address=address)


def sign(secret_key: mldsa.MLDSA44PrivateKey, data: Any) -> str:
    data_bytes = canonicalize(data)
    signature = secret_key.sign(data_bytes)
    return _b64url_encode(signature)


def encrypt_for_card(pubkey: bytes, plaintext: bytes) -> bytes:
    content_key = hkdf_sha3_256(pubkey, "card-content-v1")
    nonce = os.urandom(12)
    ciphertext_and_tag = AESGCM(content_key).encrypt(nonce, plaintext, None)
    return nonce + ciphertext_and_tag


# The press every fixture card is signed by (D24). Mocks authorize it with
# TEST_PRESS_AUTH; make_card_doc's `press_sk` argument is kept for call-site
# compatibility but ignored, so one authorization covers every fixture card.
TEST_PRESS = generate_keypair()
TEST_PRESS_ADDRESS = "00" * 31 + "aa"
TEST_PRESS_PUBKEY_B64 = _b64url_encode(TEST_PRESS.public_key)


def _press_auth() -> Any:
    from membership_card_verifier.types import PressAuthEntry

    return PressAuthEntry(
        press_public_key="",
        mldsa44_key_hash="0x" + TEST_PRESS.address,
        active=True,
        authorized_at="2026-01-01T00:00:00Z",
        revoked_at=None,
    )


TEST_PRESS_AUTH = _press_auth()

_SIGNERS: dict[int, tuple[dict[str, Any], mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PrivateKey]] = {}
_SIGNATURE_FIELDS = (
    "issuer_signature",
    "holder_signature",
    "press_signature",
    "protocol_version",
    "press_pubkey",
    "recipient_pubkey",
)


def make_card_doc(
    recipient_pubkey: bytes,
    issuer_sk: mldsa.MLDSA44PrivateKey,
    holder_sk: mldsa.MLDSA44PrivateKey,
    press_sk: mldsa.MLDSA44PrivateKey | None = None,
    ancestry_pubkeys: list[str] | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """A spec-shaped targeted CardDocument (protocol-objects.md §1, §1.0a): the
    issuer signs the offer (its card is keccak256(ancestry[0]) when an ancestry
    is given), the holder countersigns, and TEST_PRESS signs last over the
    document including `press_pubkey`."""
    if ancestry_pubkeys is None:
        ancestry_pubkeys = []
    if ancestry_pubkeys:
        issuer_card = keccak256(_b64url_decode(ancestry_pubkeys[0]))
    else:
        issuer_card = keccak256(mldsa.MLDSA44PrivateKey.generate().public_key().public_bytes_raw())

    offer: dict[str, Any] = {
        "policy_id": "QmFakePolicyCID",
        "issuer_card": issuer_card,
        "press_card": "QmFakePressCardCID",
        "issued_at": "2026-06-20T00:00:00Z",
        "ancestry_pubkeys": ancestry_pubkeys,
        **(extra or {}),
    }
    issuer_sig = sign(issuer_sk, offer)
    countersigned = {**offer, "issuer_signature": issuer_sig, "recipient_pubkey": _b64url_encode(recipient_pubkey)}
    pressed = {
        **countersigned,
        "holder_signature": sign(holder_sk, countersigned),
        "protocol_version": "0.1",
        "press_pubkey": TEST_PRESS_PUBKEY_B64,
    }
    doc = {**pressed, "press_signature": sign(TEST_PRESS.secret_key, pressed)}
    _SIGNERS[id(doc)] = (doc, issuer_sk, holder_sk)
    return doc


def resign_card_doc(doc: dict[str, Any]) -> dict[str, Any]:
    """Re-signs a make_card_doc document in place after a test changed its
    fields, so the change reads as issued rather than tampered with."""
    held = _SIGNERS.get(id(doc))
    if held is None or held[0] is not doc:
        raise ValueError("resign_card_doc: not a make_card_doc document")
    _, issuer_sk, holder_sk = held
    offer = {k: v for k, v in doc.items() if k not in _SIGNATURE_FIELDS}
    countersigned = {**offer, "issuer_signature": sign(issuer_sk, offer), "recipient_pubkey": doc["recipient_pubkey"]}
    pressed = {
        **countersigned,
        "holder_signature": sign(holder_sk, countersigned),
        "protocol_version": doc["protocol_version"],
        "press_pubkey": doc["press_pubkey"],
    }
    doc.update(pressed)
    doc["press_signature"] = sign(TEST_PRESS.secret_key, pressed)
    return doc


def make_open_offer_card_doc(
    issuer: Keypair, recipient: Keypair, proposed_fields: dict[str, Any] | None = None
) -> dict[str, Any]:
    """A spec-shaped open-offer CardDocument (protocol-objects.md §1.0b), signed
    by TEST_PRESS. `issuer` is the offer's signer; `recipient` claims it."""
    if proposed_fields is None:
        proposed_fields = {"role": "member"}
    issuer_pubkey = _b64url_encode(issuer.public_key)
    recipient_pubkey = _b64url_encode(recipient.public_key)
    unsigned_offer = {
        "offer_type": "open",
        "policy_id": "QmFakePolicyCID",
        "press_card": "QmFakePressCardCID",
        "issuer_card": issuer.address,
        "issuer_pubkey": issuer_pubkey,
        "proposed_fields": proposed_fields,
    }
    offer = {**unsigned_offer, "issuer_signature": sign(issuer.secret_key, unsigned_offer)}
    pressed = {
        **proposed_fields,
        "policy_id": offer["policy_id"],
        "issuer_card": offer["issuer_card"],
        "press_card": "QmFakePressCardCID",
        "issued_at": "2026-06-20T00:00:00Z",
        "ancestry_pubkeys": [issuer_pubkey],
        "recipient_pubkey": recipient_pubkey,
        "protocol_version": "0.1",
        "press_pubkey": TEST_PRESS_PUBKEY_B64,
        "open_offer": offer,
        "claim_signature": sign(recipient.secret_key, {"offer": offer, "recipient_pubkey": recipient_pubkey}),
    }
    return {**pressed, "press_signature": sign(TEST_PRESS.secret_key, pressed)}


def make_sub_card_doc(
    holder_pubkey: bytes,
    holder_sk: mldsa.MLDSA44PrivateKey,
    app_pubkey: bytes,
    app_sk: mldsa.MLDSA44PrivateKey,
    recipient_pubkey: bytes,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    holder_address = keccak256(holder_pubkey)
    app_address = keccak256(app_pubkey)

    base: dict[str, Any] = {
        "holder_primary_card": holder_address,
        "holder_primary_card_pubkey": _b64url_encode(holder_pubkey),
        "app_card": app_address,
        "app_card_pubkey": _b64url_encode(app_pubkey),
        "capabilities": ["note"],
        "recipient_pubkey": _b64url_encode(recipient_pubkey),
        "issued_at": "2026-06-20T00:00:00Z",
        "attestation_level": "T2",
        **(extra or {}),
    }

    app_sig = sign(app_sk, base)
    holder_sig_input = {**base, "app_signature": app_sig}
    holder_sig = sign(holder_sk, holder_sig_input)

    return {**holder_sig_input, "holder_signature": holder_sig}


# D25: the primary card's policy snapshot, served by mock IPFS so that Stage 2
# step 13a can read `subcard_capabilities` (absent here, so no scope limit).
FIXTURE_POLICY_CID = "QmFakePolicyCID"
FIXTURE_POLICY_BYTES = json.dumps({"field_definitions": {}}).encode("utf-8")
