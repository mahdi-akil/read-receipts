# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Mahdi Akil
"""A public, append-only log of read receipts, with witness cosigning.

The log signs tree heads. Independent witnesses cosign a head only if it is
consistent with the last head they cosigned, so a log that shows two
different histories to two parties (a split view), or rewrites its past,
cannot get both histories cosigned by a quorum of honest witnesses.

Log entries are opaque bytes here; `protocol.py` defines what is inside.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from .crypto import SigningKey, canon, hx, verify_sig
from .merkle import MerkleTree, verify_consistency


@dataclass(frozen=True)
class TreeHead:
    size: int
    root: bytes
    timestamp: int
    log_sig: bytes = b""
    cosigs: tuple[tuple[str, bytes], ...] = field(default_factory=tuple)

    def body(self) -> bytes:
        return canon({"v": 1, "size": self.size, "root": hx(self.root), "ts": self.timestamp})


def verify_head(head: TreeHead, log_pub: bytes, witness_pubs: dict[str, bytes], quorum: int) -> bool:
    """Log signature valid and at least `quorum` distinct known witnesses cosigned."""
    body = head.body()
    if not verify_sig(log_pub, body, head.log_sig):
        return False
    good = {
        wid
        for wid, sig in head.cosigs
        if wid in witness_pubs and verify_sig(witness_pubs[wid], body, sig)
    }
    return len(good) >= quorum


class TransparencyLog:
    """An honest log. Attack code subclasses or forks it."""

    def __init__(self, signer: SigningKey | None = None) -> None:
        self.signer = signer or SigningKey()
        self.pub = self.signer.pub
        self.tree = MerkleTree()
        self.entries: list[bytes] = []
        self.latest: TreeHead | None = None

    def append(self, entry: bytes) -> int:
        self.entries.append(entry)
        return self.tree.append(entry)

    def sign_head(self, now: int) -> TreeHead:
        size = len(self.tree)
        head = TreeHead(size=size, root=self.tree.root(size), timestamp=now)
        return replace(head, log_sig=self.signer.sign(head.body()))

    def publish(self, now: int, witnesses: list["Witness"]) -> TreeHead:
        """Sign a new head and collect cosignatures from the given witnesses."""
        head = self.sign_head(now)
        cosigs = []
        for w in witnesses:
            prev = w.last_size(self.pub)
            proof = self.tree.consistency_proof(prev, head.size) if prev is not None and prev <= head.size else []
            sig = w.cosign(self.pub, head, proof)
            if sig is not None:
                cosigs.append((w.wid, sig))
        head = replace(head, cosigs=tuple(cosigs))
        self.latest = head
        return head

    def latest_head(self) -> TreeHead | None:
        return self.latest

    def inclusion(self, index: int, size: int) -> list[bytes]:
        return self.tree.inclusion_proof(index, size)

    def consistency(self, first: int, second: int) -> list[bytes]:
        return self.tree.consistency_proof(first, second)

    def get_entries(self, lo: int, hi: int) -> list[bytes]:
        return self.entries[lo:hi]


class Witness:
    """Cosigns a head only if it is a consistent, not-older extension of what it saw."""

    def __init__(self, wid: str, signer: SigningKey | None = None, honest: bool = True) -> None:
        self.wid = wid
        self.signer = signer or SigningKey()
        self.pub = self.signer.pub
        self.honest = honest
        self._last: dict[bytes, TreeHead] = {}

    def last_size(self, log_pub: bytes) -> int | None:
        h = self._last.get(log_pub)
        return None if h is None else h.size

    def cosign(self, log_pub: bytes, head: TreeHead, proof: list[bytes]) -> bytes | None:
        if not self.honest:  # a colluding witness signs anything the log hands it
            return self.signer.sign(head.body())
        if not verify_sig(log_pub, head.body(), head.log_sig):
            return None
        prev = self._last.get(log_pub)
        if prev is not None:
            if head.timestamp < prev.timestamp:
                return None
            if not verify_consistency(prev.size, head.size, prev.root, head.root, proof):
                return None
        self._last[log_pub] = head
        return self.signer.sign(head.body())
