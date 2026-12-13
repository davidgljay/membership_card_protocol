"""Holder details attachment check (card_protocol_spec.md §7 step 9; protocol-objects.md §36;
holder_details.md §9). Port of the TypeScript verifier's `holderDetails.ts`.

Runs after an envelope's own signatures are checked. A bad attachment is discarded and
reported as `verified: False`; it never invalidates the message. Details are self-asserted.
"""

import base64
import re
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlparse

from .canonicalize import canonicalize
from .crypto import keccak256, ml_dsa44_verify


@dataclass
class HolderDetailsResult:
    present: bool
    verified: bool
    fields: dict[str, Any] = field(default_factory=dict)
    # Always True: show as provided by the holder, never as issuer-attested.
    self_asserted: bool = True
    # Why an attachment was discarded. None when verified or not present.
    reason: Optional[str] = None
    # base64url ML-DSA-44 key that signed the attachment (when verified).
    signer_public_key: Optional[str] = None


_NO_DETAILS_EXACT = {
    "reaction", "read_receipt", "delete", "error", "card_update_notification",
    "auth_request", "auth_confirmation", "notary_output",
}
_NO_DETAILS_PREFIXES = ("api.", "mcp.", "subcard_sibling_")


def details_allowed_for(message_type: Any) -> bool:
    """Message types that MUST NOT carry details (messaging_protocol.md Common Envelope)."""
    if not isinstance(message_type, str):
        return False
    return message_type not in _NO_DETAILS_EXACT and not message_type.startswith(_NO_DETAILS_PREFIXES)


_TEXT_LIMITS = {
    "display_name": re.compile(r"^[\s\S]{1,100}$"),
    "pronouns": re.compile(r"^[\s\S]{1,40}$"),
    "unit": re.compile(r"^[\s\S]{1,40}$"),
    "note": re.compile(r"^[\s\S]{0,500}$"),
}
_E164 = re.compile(r"^\+[1-9]\d{1,14}$")
_EMAIL = re.compile(r"^[^\s@]{1,64}@[^\s@]+\.[^\s@]+$")
_CUSTOM = re.compile(r"^x-[a-z0-9][a-z0-9-]{0,62}$")
_B64URL = re.compile(r"^[A-Za-z0-9_-]+$")
_MAX_CUSTOM_STRING = 500


def _b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _b64url_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def _is_b64_len(s: Any, length: int) -> bool:
    if not isinstance(s, str) or not _B64URL.match(s):
        return False
    try:
        return len(_b64url_decode(s)) == length
    except Exception:
        return False


def _is_https_url(s: Any) -> bool:
    if not isinstance(s, str):
        return False
    try:
        return urlparse(s).scheme == "https" and bool(urlparse(s).netloc)
    except ValueError:
        return False


def holder_details_fields_problem(fields: Any) -> Optional[str]:
    """A problem with `fields` per holder_details.md §1, or None."""
    if not isinstance(fields, dict):
        return "fields must be an object"
    if not fields:
        return "fields must not be empty"
    for name, value in fields.items():
        if name in _TEXT_LIMITS:
            if not isinstance(value, str) or not _TEXT_LIMITS[name].match(value):
                return f"{name} is not valid text"
        elif name == "phone":
            if not isinstance(value, str) or not _E164.match(value):
                return "phone must be E.164"
        elif name == "email":
            if not isinstance(value, str) or not _EMAIL.match(value):
                return "email is not an email address"
        elif name == "photo":
            if not isinstance(value, dict):
                return "photo must be an object"
            if any(k not in ("url", "key", "sha256", "type") for k in value):
                return "photo has unknown fields"
            if not _is_https_url(value.get("url")):
                return "photo.url must be https"
            if not _is_b64_len(value.get("key"), 32):
                return "photo.key must be a 256-bit key"
            if not _is_b64_len(value.get("sha256"), 32):
                return "photo.sha256 must be a SHA-256 digest"
            if value.get("type") not in ("image/jpeg", "image/webp"):
                return "photo.type must be image/jpeg or image/webp"
        elif isinstance(name, str) and _CUSTOM.match(name):
            ok = (
                isinstance(value, bool)
                or (isinstance(value, (int, float)) and not isinstance(value, bool) and value == value and abs(value) != float("inf"))
                or (isinstance(value, str) and len(value) <= _MAX_CUSTOM_STRING)
            )
            if not ok:
                return f"{name} must be a short scalar value"
        else:
            return f"unknown field {name} (custom fields must start with x-)"
    return None


_ABSENT = HolderDetailsResult(present=False, verified=False)


def _discarded(reason: str) -> HolderDetailsResult:
    return HolderDetailsResult(present=True, verified=False, reason=reason)


def holder_details_message_id(payload: Any) -> str:
    """`message_id`: keccak256 of the canonical payload, base64url (protocol-objects.md §36)."""
    return _b64url_encode(bytes.fromhex(keccak256(canonicalize(payload))))


def check_holder_details(envelope: dict[str, Any]) -> HolderDetailsResult:
    """Checks `envelope["holder_details"]` against the envelope it arrived with. The caller must
    already have verified the envelope's own signatures."""
    if "holder_details" not in envelope:
        return HolderDetailsResult(present=False, verified=False)
    att = envelope["holder_details"]
    payload = envelope.get("payload") or {}
    if not details_allowed_for(payload.get("type")):
        return _discarded("this message type must not carry holder details")
    if not isinstance(att, dict):
        return _discarded("malformed attachment")
    if any(k not in ("message_id", "fields", "shared_at", "public_key", "signature") for k in att):
        return _discarded("attachment has unknown fields")
    for k in ("message_id", "shared_at", "public_key", "signature"):
        if not isinstance(att.get(k), str):
            return _discarded("attachment is missing a required field")
    if not _parses_as_timestamp(att["shared_at"]):
        return _discarded("shared_at is not a timestamp")
    try:
        if att["message_id"] != holder_details_message_id(payload):
            return _discarded("message_id does not match this envelope")
    except Exception:
        return _discarded("message_id does not match this envelope")
    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or not any(isinstance(s, dict) and s.get("public_key") == att["public_key"] for s in signatures):
        return _discarded("not signed by an envelope signer")
    try:
        body = {k: v for k, v in att.items() if k != "signature"}
        sig_ok = ml_dsa44_verify(_b64url_decode(att["public_key"]), canonicalize(body), _b64url_decode(att["signature"]))
    except Exception:
        sig_ok = False
    if not sig_ok:
        return _discarded("signature does not verify")
    problem = holder_details_fields_problem(att.get("fields"))
    if problem:
        return _discarded(problem)
    return HolderDetailsResult(present=True, verified=True, fields=att["fields"], signer_public_key=att["public_key"])


def _parses_as_timestamp(s: str) -> bool:
    from datetime import datetime

    try:
        datetime.fromisoformat(s.replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


def holder_details_for_signature(
    attachment: HolderDetailsResult, signature_public_key: str, signature_valid: Optional[bool]
) -> HolderDetailsResult:
    """The per-signature entry (card_protocol_spec.md §7). A verified attachment belongs to the signer
    whose key signed it; other signers' entries show none. A discarded attachment is reported on every
    entry. An attachment on an envelope whose own signature failed is never reported verified."""
    if not attachment.present or not attachment.verified:
        return attachment
    if signature_valid is not True:
        return _discarded("the envelope signature did not verify")
    return attachment if attachment.signer_public_key == signature_public_key else HolderDetailsResult(present=False, verified=False)


def holder_details_for_rejected_envelope(envelope: dict[str, Any]) -> HolderDetailsResult:
    """For an envelope rejected before signature checks: any attachment is simply not trusted."""
    return _discarded("the envelope was rejected") if "holder_details" in envelope else HolderDetailsResult(present=False, verified=False)


def without_holder_details(envelope: dict[str, Any]) -> dict[str, Any]:
    """The envelope without its details attachment: what its envelope_id and signatures cover."""
    return {k: v for k, v in envelope.items() if k != "holder_details"}
