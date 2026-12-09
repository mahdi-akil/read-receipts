# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Mahdi Akil
"""The patient's monitor: keeps its own copy of the log and finds its receipts.

The monitor trusts nobody but the witness quorum. It accepts a head only if a
quorum of witnesses cosigned it, checks that each new head extends the last
one, recomputes the root from the entries it downloads, and then reads every
entry tagged for its patient. Anything it cannot reconcile becomes a flag.

It is meant to run online and check every minute. An honest log publishes a
cosigned head at least that often. If the monitor has not verified a fresh,
complete log for more than ten minutes, for whatever reason (no answer, an
error, an old or uncosigned head, entries that do not match), it raises one
LOG_UNVERIFIABLE warning per outage. That warning says the log cannot be
verified right now; it does not say which receipt, if any, is missing.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from .crypto import InvalidTag, canon, tag, unhx
from .log import TreeHead, verify_head
from .merkle import MerkleTree, verify_consistency
from .protocol import (
    LABEL_PATIENT_COPY,
    PatientRecord,
    Refusal,
    check_request,
    hx,
    request_digest,
)


@dataclass
class Receipt:
    index: int
    reader_id: str
    reader_role: str
    category: str
    case_id: str
    ts: int
    nonce: str
    request: dict


# Flags that mean "I cannot verify a fresh, complete log". The others are about
# a receipt the monitor could read but that is wrong.
LOG_WARNINGS = frozenset(
    {"LOG_UNVERIFIABLE", "LOG_ERROR", "HEAD_NOT_COSIGNED", "HEAD_STALE", "LOG_ROLLED_BACK", "LOG_INCONSISTENT", "ENTRIES_DO_NOT_MATCH_HEAD"}
)


@dataclass
class Flag:
    code: str
    detail: str = ""


@dataclass
class MonitorState:
    receipts: list[Receipt] = field(default_factory=list)
    flags: list[Flag] = field(default_factory=list)


class PatientMonitor:
    def __init__(
        self,
        patient: PatientRecord,
        *,
        log_pub: bytes,
        witness_pubs: dict[str, bytes],
        quorum: int,
        ci_pub: bytes,
        pdp_pubs: dict[str, bytes],
        max_head_age: int = 600,
        require_cosigned: bool = True,
        deadline: bool = True,
    ) -> None:
        self.patient = patient
        self.log_pub = log_pub
        self.witness_pubs = witness_pubs
        self.quorum = quorum
        self.ci_pub = ci_pub
        self.pdp_pubs = pdp_pubs
        self.max_head_age = max_head_age
        self.require_cosigned = require_cosigned
        self.deadline = deadline
        self.started_at: int | None = None
        self.verified_at: int | None = None  # when a fresh, complete log was last verified
        self._outage_reported = False
        self.mirror = MerkleTree()
        self.mirror_entries: list[bytes] = []
        self.last: TreeHead | None = None
        self.state = MonitorState()
        self._tags: dict[int, str] = {}

    def my_tag(self, epoch: int) -> str:
        if epoch not in self._tags:
            self._tags[epoch] = hx(tag(self.patient.tag_key, b"rr-tag-v1", epoch.to_bytes(8, "big")))
        return self._tags[epoch]

    def _flag(self, code: str, detail: str = "") -> None:
        self.state.flags.append(Flag(code, detail))

    def check(self, source, now: int) -> MonitorState:
        """Pull the latest head and new entries from `source` (the log, or what poses as it)."""
        if self.started_at is None:
            self.started_at = now
        try:
            fresh = self._sync(source, now)
        except Exception as exc:  # no answer, a timeout or garbage counts as "not verified"
            self._flag("LOG_ERROR", type(exc).__name__)
            fresh = False
        if fresh:
            self.verified_at, self._outage_reported = now, False
        elif self.deadline and not self._outage_reported:
            since = self.verified_at if self.verified_at is not None else self.started_at
            if now - since > self.max_head_age:
                self._flag("LOG_UNVERIFIABLE", f"no fresh, complete log verified for {now - since}s")
                self._outage_reported = True
        return self.state

    def _sync(self, source, now: int) -> bool:
        """Verify and mirror the log; True only if a fresh, complete head was verified."""
        head = source.latest_head()
        if head is None:
            return False
        if not verify_head(head, self.log_pub, self.witness_pubs, self.quorum if self.require_cosigned else 0):
            self._flag("HEAD_NOT_COSIGNED", f"size={head.size}")
            return False
        fresh = now - head.timestamp <= self.max_head_age
        if not fresh:
            self._flag("HEAD_STALE", f"age={now - head.timestamp}s")
        if self.last is not None:
            if head.size < self.last.size:
                self._flag("LOG_ROLLED_BACK", f"{self.last.size}->{head.size}")
                return False
            proof = source.consistency(self.last.size, head.size)
            if not verify_consistency(self.last.size, head.size, self.last.root, head.root, proof):
                self._flag("LOG_INCONSISTENT", f"{self.last.size}->{head.size}")
                return False
        start = len(self.mirror)
        new = source.get_entries(start, head.size)
        for e in new:
            self.mirror.append(e)
        if len(self.mirror) != head.size or self.mirror.root(head.size) != head.root:
            self.mirror.truncate(start)
            self._flag("ENTRIES_DO_NOT_MATCH_HEAD", f"size={head.size}")
            return False
        self.mirror_entries.extend(new)
        for i, raw in enumerate(new, start=start):
            self._read_entry(i, raw)
        self.last = head
        return fresh

    def _read_entry(self, index: int, raw: bytes) -> None:
        try:
            e = json.loads(raw)
            epoch, etag = int(e["epoch"]), e["tag"]
        except (ValueError, KeyError, TypeError):
            return  # not a receipt format we know; not ours to judge
        if etag != self.my_tag(epoch):
            return
        try:
            body = json.loads(self.patient.enc.open(unhx(e["patient_copy"]), LABEL_PATIENT_COPY))
            request, pi = body["R"], unhx(body["pi"])
        except (InvalidTag, ValueError, KeyError, TypeError):
            self._flag("UNREADABLE_RECEIPT", f"index={index}")
            return
        if e.get("req_hash") != hx(request_digest(request)):
            self._flag("RECEIPT_HASH_MISMATCH", f"index={index}")
            return
        try:
            check_request(request, pi, self.ci_pub, self.pdp_pubs)
        except Refusal as r:
            self._flag("INVALID_RECEIPT", f"index={index} {r.code}")
            return
        self.state.receipts.append(
            Receipt(
                index=index,
                reader_id=request["reader_cert"]["id"],
                reader_role=request["reader_cert"]["role"],
                category=request["category"],
                case_id=request["case_id"],
                ts=request["ts"],
                nonce=request["nonce"],
                request=request,
            )
        )


__all__ = ["PatientMonitor", "Receipt", "Flag", "MonitorState", "LOG_WARNINGS", "canon"]
