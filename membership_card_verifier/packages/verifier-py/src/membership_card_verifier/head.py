"""Reads a card's current head (protocol-objects.md §1, §3). Mirrors head.ts."""

import json
from dataclasses import dataclass
from typing import Any, Optional

from .crypto import aes256gcm_decrypt
from .types import IpfsProvider

_ENTRY_META = ("entry_type", "code", "revocation", "history", "version", "prev_log_root")


@dataclass
class CardHeadParts:
    """`genesis` is the genesis CardDocument (history[0] for an updated card,
    else the head itself); `entry` is the head LogEntry, or None."""

    genesis: dict[str, Any]
    entry: Optional[dict[str, Any]]


async def read_card_head(cid: str, content_key: bytes, ipfs: IpfsProvider) -> CardHeadParts:
    """Decrypts a card's head and, for a LogEntry head, its genesis document."""
    head = json.loads(aes256gcm_decrypt(content_key, await ipfs.fetch(cid)).decode("utf-8"))
    if head.get("entry_type") not in ("field_update", "revocation"):
        return CardHeadParts(genesis=head, entry=None)
    history = head.get("history")
    genesis: dict[str, Any] = {}
    if isinstance(history, list) and history:
        genesis = json.loads(aes256gcm_decrypt(content_key, await ipfs.fetch(history[0])).decode("utf-8"))
    return CardHeadParts(genesis=genesis, entry=head)


def merge_card_head(parts: CardHeadParts) -> dict[str, Any]:
    """The current field state from `read_card_head`'s parts."""
    if parts.entry is None:
        return parts.genesis
    state = parts.entry.get("card_state") or {}
    meta = {k: parts.entry[k] for k in _ENTRY_META if k in parts.entry}
    return {**parts.genesis, **state, **meta}


async def decrypt_card_head(cid: str, content_key: bytes, ipfs: IpfsProvider) -> dict[str, Any]:
    """Decrypts a card's head. When the head is a LogEntry, returns the card's
    current field state: the genesis CardDocument (history[0]) overlaid with the
    entry's card_state, plus the entry's own metadata (entry_type, code,
    revocation, history, version, prev_log_root) so Stage 4 still sees
    revocations and update codes."""
    return merge_card_head(await read_card_head(cid, content_key, ipfs))
