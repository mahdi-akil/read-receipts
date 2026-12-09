# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Mahdi Akil
"""The read path: credentials, consult authorisation, requests, receipts and key release.

STAND-IN CREDENTIALS. The consult-scoped delegatable anonymous credentials
of Akil and Pallas (DPM 2026) prove possession of a credential chain in zero
knowledge and escrow the reader's identity with a verifiable-encryption
proof. This demo replaces them with plain Ed25519 certificates and
signatures, and checks the escrow by re-encryption. The *checks* are the same
(case binding, scope, delegation integrity, faithful escrow); what is lost is
the reader's pseudonymity towards trustees and patient, because certificates
travel in the clear. See README, "What this demo does not do".
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any

from .crypto import (
    H,
    EncKey,
    SigningKey,
    aead_encrypt,
    canon,
    hx,
    reseal_matches,
    seal,
    shamir_split,
    tag,
    unhx,
    verify_sig,
)
from .log import TreeHead, verify_head
from .merkle import leaf_hash, verify_inclusion

EPOCH_SECONDS = 30 * 24 * 3600  # patient tags rotate every 30 days

LABEL_PATIENT_COPY = b"rr-patient-copy-v1"
LABEL_SHARE = b"rr-key-share-v1"


def epoch_of(ts: int) -> int:
    return ts // EPOCH_SECONDS


def patient_tag(tag_key: bytes, epoch: int) -> str:
    """The blinded tag that marks a patient's receipts in one epoch."""
    return hx(tag(tag_key, b"rr-tag-v1", epoch.to_bytes(8, "big")))


def escrow_label(nonce_hex: str) -> bytes:
    return b"rr-escrow-v1|" + unhx(nonce_hex)


# --- Scope ---------------------------------------------------------------------


def scope_hash(scope: list[str]) -> str:
    return hx(H(b"rr-scope-v1", canon(sorted(scope))))


def in_scope(category: str, scope: list[str]) -> bool:
    """Exact-node selectors ("observation/laboratory") or subtree selectors ("observation/*")."""
    for sel in scope:
        if sel.endswith("/*"):
            if category.startswith(sel[:-1]):
                return True
        elif sel == category:
            return True
    return False


# --- Certificates (stand-in for Level-1 credentials) ----------------------------


@dataclass(frozen=True)
class Cert:
    id: str
    role: str  # "clinician" or "agent"
    pk: bytes
    sig: bytes

    def body(self) -> bytes:
        return canon({"v": 1, "id": self.id, "role": self.role, "pk": hx(self.pk)})

    def to_json(self) -> dict[str, Any]:
        return {"id": self.id, "role": self.role, "pk": hx(self.pk), "sig": hx(self.sig)}

    @staticmethod
    def from_json(d: dict[str, Any]) -> "Cert":
        return Cert(d["id"], d["role"], unhx(d["pk"]), unhx(d["sig"]))


class CredentialIssuer:
    def __init__(self) -> None:
        self.signer = SigningKey()
        self.pub = self.signer.pub

    def issue(self, pid: str, role: str, pk: bytes) -> Cert:
        c = Cert(pid, role, pk, b"")
        return Cert(pid, role, pk, self.signer.sign(c.body()))


def verify_cert(cert: Cert, ci_pub: bytes) -> bool:
    return verify_sig(ci_pub, cert.body(), cert.sig)


class Principal:
    """A clinician or an agent: an id, a signing key and a CI certificate."""

    def __init__(self, pid: str, role: str, ci: CredentialIssuer) -> None:
        self.id = pid
        self.role = role
        self.key = SigningKey()
        self.cert = ci.issue(pid, role, self.key.pub)


# --- Consult authorisation (the hospital's policy decision point) ---------------


class Refusal(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass
class PatientRecord:
    ref: str  # stable pseudonymous reference used by the host, PDP and trustees
    tag_key: bytes  # the patient shares it with their hospital and registers it with the trustees at enrolment
    enc: EncKey  # the patient's own key (held by the patient's monitor)


@dataclass(frozen=True)
class PatientEnrolment:
    """What the hospital's policy service knows about a patient: no private key."""

    ref: str
    pub: bytes
    tag_key: bytes


class PolicyDecisionPoint:
    """Authorises a treating clinician to open a consult on a case under the hospital's custody."""

    def __init__(self, host_id: str) -> None:
        self.host_id = host_id
        self.signer = SigningKey()
        self.pub = self.signer.pub
        self.patients: dict[str, PatientEnrolment] = {}
        self.cases: dict[str, tuple[str, str]] = {}  # case_id -> (responsible clinician id, patient_ref)
        self.shareable = {"specialist-consult", "second-opinion", "agent-summary"}

    def register_patient(self, patient_ref: str, patient_pub: bytes, tag_key: bytes) -> None:
        self.patients[patient_ref] = PatientEnrolment(patient_ref, patient_pub, tag_key)

    def open_case(self, case_id: str, clinician_id: str, patient_ref: str) -> None:
        self.cases[case_id] = (clinician_id, patient_ref)

    def authorise(self, delegator: Principal, case_id: str, scope: list[str], t_exp: int, purpose: str, now: int) -> dict:
        if case_id not in self.cases:
            raise Refusal("UNKNOWN_CASE")
        responsible, patient_ref = self.cases[case_id]
        if responsible != delegator.id:
            raise Refusal("NOT_RESPONSIBLE")
        if purpose not in self.shareable:
            raise Refusal("PURPOSE_NOT_ALLOWED")
        p = self.patients[patient_ref]
        tags = {str(e): patient_tag(p.tag_key, e) for e in range(epoch_of(now), epoch_of(t_exp) + 1)}
        body = {
            "v": 1,
            "host_id": self.host_id,
            "pk_A": hx(delegator.key.pub),
            "case_id": case_id,
            "patient_ref": patient_ref,
            "patient_pub": hx(p.pub),
            "tags": tags,
            "scope": sorted(scope),
            "scope_hash": scope_hash(scope),
            "t_exp": t_exp,
            "purpose": purpose,
            "nonce": hx(os.urandom(16)),
            "not_before": now,
        }
        return {"body": body, "sig": hx(self.signer.sign(canon(body)))}


def delegate(delegator: Principal, auth: dict, reader_cert: Cert) -> dict:
    """The treating clinician delegates a consult-scoped credential to a reader (clinician or agent)."""
    b = auth["body"]
    body = {
        "v": 1,
        "pk_B": hx(reader_cert.pk),
        "id_B": reader_cert.id,
        "case_id": b["case_id"],
        "scope_hash": b["scope_hash"],
        "t_exp": b["t_exp"],
        "auth_hash": hx(H(b"rr-auth-v1", canon(auth))),
    }
    return {"body": body, "sig": hx(delegator.key.sign(canon(body)))}


@dataclass
class ConsultBundle:
    """What a reader holds after a consult was opened for them."""

    auth: dict
    delegation: dict
    delegator_cert: Cert


# --- Requests and log entries ----------------------------------------------------


@dataclass
class PreparedRead:
    request: dict
    pi: bytes
    r_patient: bytes
    r_psi: bytes
    eph: EncKey
    entry: bytes


def make_entry(request: dict, patient_copy: bytes) -> bytes:
    return canon(
        {
            "v": 1,
            "tag": request["patient_tag"],
            "epoch": request["epoch"],
            "req_hash": hx(H(b"rr-request-v1", canon(request))),
            "patient_copy": hx(patient_copy),
        }
    )


def request_digest(request: dict) -> bytes:
    return H(b"rr-request-v1", canon(request))


def patient_copy_plaintext(request: dict, pi: bytes) -> bytes:
    return canon({"R": request, "pi": hx(pi)})


def prepare_read(
    reader: Principal,
    bundle: ConsultBundle,
    category: str,
    now: int,
    auditor_pub: bytes,
    *,
    escrow_id: str | None = None,
    patient_pub_override: bytes | None = None,
) -> PreparedRead:
    """Build the request R, the proof pi (here: a signature), the escrow psi and the log entry."""
    ab = bundle.auth["body"]
    e = epoch_of(now)
    nonce = hx(os.urandom(16))
    psi, r_psi = seal(auditor_pub, (escrow_id or reader.id).encode(), escrow_label(nonce))
    eph = EncKey()
    request = {
        "v": 1,
        "host_id": ab["host_id"],
        "patient_ref": ab["patient_ref"],
        "patient_tag": ab["tags"].get(str(e), ""),
        "epoch": e,
        "case_id": ab["case_id"],
        "category": category,
        "scope_hash": ab["scope_hash"],
        "t_exp": ab["t_exp"],
        "ts": now,
        "nonce": nonce,
        "auth": bundle.auth,
        "delegation": bundle.delegation,
        "delegator_cert": bundle.delegator_cert.to_json(),
        "reader_cert": reader.cert.to_json(),
        "psi": hx(psi),
        "reader_eph": hx(eph.pub),
    }
    pi = reader.key.sign(request_digest(request))
    patient_pub = patient_pub_override or unhx(ab["patient_pub"])
    copy, r_patient = seal(patient_pub, patient_copy_plaintext(request, pi), LABEL_PATIENT_COPY)
    return PreparedRead(request, pi, r_patient, r_psi, eph, make_entry(request, copy))


def check_request(request: dict, pi: bytes, ci_pub: bytes, pdp_pubs: dict[str, bytes], *, check_scope: bool = True) -> None:
    """Every check that does not depend on the log. Shared by trustees and the patient monitor."""
    try:
        reader_cert = Cert.from_json(request["reader_cert"])
        delegator_cert = Cert.from_json(request["delegator_cert"])
        auth, dele = request["auth"], request["delegation"]
        ab, db = auth["body"], dele["body"]
    except (KeyError, ValueError, TypeError):
        raise Refusal("MALFORMED")
    if not verify_cert(reader_cert, ci_pub):
        raise Refusal("READER_CERT_INVALID")
    if not verify_sig(reader_cert.pk, request_digest(request), pi):
        raise Refusal("PROOF_INVALID")
    if not verify_cert(delegator_cert, ci_pub) or delegator_cert.role != "clinician":
        raise Refusal("DELEGATOR_CERT_INVALID")
    pdp_pub = pdp_pubs.get(ab.get("host_id", ""))
    if pdp_pub is None or not verify_sig(pdp_pub, canon(ab), unhx(auth["sig"])):
        raise Refusal("AUTH_INVALID")
    if ab["pk_A"] != hx(delegator_cert.pk):
        raise Refusal("AUTH_NOT_FOR_DELEGATOR")
    if not verify_sig(delegator_cert.pk, canon(db), unhx(dele["sig"])):
        raise Refusal("DELEGATION_INVALID")
    if db["auth_hash"] != hx(H(b"rr-auth-v1", canon(auth))):
        raise Refusal("DELEGATION_NOT_BOUND_TO_AUTH")
    # Faithful attribution: the delegation names exactly the reader who signs the request.
    if db["pk_B"] != hx(reader_cert.pk) or db["id_B"] != reader_cert.id:
        raise Refusal("DELEGATION_NOT_FOR_READER")
    if request["host_id"] != ab["host_id"] or request["patient_ref"] != ab["patient_ref"]:
        raise Refusal("WRONG_PATIENT_OR_HOST")
    if request["patient_tag"] != ab["tags"].get(str(request["epoch"])) or request["epoch"] != epoch_of(request["ts"]):
        raise Refusal("TAG_MISMATCH")
    if check_scope:
        if not (request["case_id"] == ab["case_id"] == db["case_id"]):
            raise Refusal("CASE_MISMATCH")
        if not (request["scope_hash"] == ab["scope_hash"] == db["scope_hash"] == scope_hash(ab["scope"])):
            raise Refusal("SCOPE_HASH_MISMATCH")
        if not (request["t_exp"] == ab["t_exp"] == db["t_exp"]):
            raise Refusal("EXPIRY_MISMATCH")
        if not in_scope(request["category"], ab["scope"]):
            raise Refusal("OUT_OF_SCOPE")
        if not (ab["not_before"] <= request["ts"] < request["t_exp"]):
            raise Refusal("OUTSIDE_CONSULT_WINDOW")


# --- Trustees ---------------------------------------------------------------------


@dataclass
class TrusteeChecks:
    """Switches for ablation runs. All True in the real experiment."""

    inclusion: bool = True
    patient_copy: bool = True
    escrow: bool = True
    replay: bool = True
    scope: bool = True
    patient_binding: bool = True


class Trustee:
    """Holds one share of each record key and releases it only for a logged, in-scope request.

    The patient's key and tag key come from the patient's own enrolment with
    the trustee, not from the hospital's consult token. Otherwise the hospital
    could sign a consult with a key and tag of its own: every other check would
    pass, and the receipt would go to the hospital instead of the patient.
    Trustees already see the patient reference in each request, so holding the
    tag key tells them nothing new about who the patient is.
    """

    def __init__(
        self,
        tid: str,
        *,
        ci_pub: bytes,
        pdp_pubs: dict[str, bytes],
        log_pub: bytes,
        witness_pubs: dict[str, bytes],
        quorum: int,
        auditor_pub: bytes,
        max_skew: int = 120,
        max_head_age: int = 120,
        checks: TrusteeChecks | None = None,
    ) -> None:
        self.tid = tid
        self.ci_pub = ci_pub
        self.pdp_pubs = pdp_pubs
        self.log_pub = log_pub
        self.witness_pubs = witness_pubs
        self.quorum = quorum
        self.auditor_pub = auditor_pub
        self.max_skew = max_skew
        self.max_head_age = max_head_age
        self.checks = checks or TrusteeChecks()
        self.shares: dict[str, tuple[int, int]] = {}
        self.patients: dict[tuple[str, str], tuple[bytes, bytes]] = {}
        self.served: set[bytes] = set()
        self.released = 0
        self.release_log: list[str] = []  # request digests, so releases can be counted without the log

    def store(self, record_id: str, share: tuple[int, int]) -> None:
        self.shares[record_id] = share

    def register_patient(self, host_id: str, patient_ref: str, patient_pub: bytes, tag_key: bytes) -> None:
        """Called by the patient's app at enrolment, not by the hospital."""
        self.patients[(host_id, patient_ref)] = (patient_pub, tag_key)

    def release(self, msg: dict, now: int) -> bytes:
        """Check a read request and return this trustee's key share, sealed to the reader."""
        try:
            request, pi = msg["request"], msg["pi"]
            entry, index, head, proof = msg["entry"], msg["index"], msg["head"], msg["proof"]
        except (KeyError, TypeError):
            raise Refusal("MALFORMED")
        c = self.checks
        if c.inclusion:
            if not isinstance(head, TreeHead) or not verify_head(head, self.log_pub, self.witness_pubs, self.quorum):
                raise Refusal("HEAD_NOT_COSIGNED")
            if now - head.timestamp > self.max_head_age:
                raise Refusal("HEAD_STALE")
            if not verify_inclusion(leaf_hash(entry), index, head.size, proof, head.root):
                raise Refusal("NOT_IN_LOG")
        try:
            e = json.loads(entry)
        except ValueError:
            raise Refusal("MALFORMED")
        if e.get("req_hash") != hx(request_digest(request)) or e.get("tag") != request.get("patient_tag") or e.get("epoch") != request.get("epoch"):
            raise Refusal("ENTRY_DOES_NOT_MATCH_REQUEST")
        check_request(request, pi, self.ci_pub, self.pdp_pubs, check_scope=c.scope)
        if abs(now - request["ts"]) > self.max_skew:
            raise Refusal("NOT_FRESH")
        patient_pub = unhx(request["auth"]["body"]["patient_pub"])
        if c.patient_binding:
            bound = self.patients.get((request["host_id"], request["patient_ref"]))
            if bound is None:
                raise Refusal("PATIENT_NOT_ENROLLED")
            if patient_pub != bound[0]:
                raise Refusal("PATIENT_KEY_MISMATCH")
            if request["patient_tag"] != patient_tag(bound[1], request["epoch"]):
                raise Refusal("PATIENT_TAG_MISMATCH")
        if c.patient_copy:
            if not reseal_matches(patient_pub, patient_copy_plaintext(request, pi), LABEL_PATIENT_COPY, msg.get("r_patient", b""), unhx(e["patient_copy"])):
                raise Refusal("PATIENT_COPY_INVALID")
        if c.escrow:
            reader_id = request["reader_cert"]["id"].encode()
            if not reseal_matches(self.auditor_pub, reader_id, escrow_label(request["nonce"]), msg.get("r_psi", b""), unhx(request["psi"])):
                raise Refusal("ESCROW_INVALID")
        key = leaf_hash(entry)
        if c.replay and key in self.served:
            raise Refusal("REPLAY")
        rid = record_id(request["host_id"], request["patient_ref"], request["category"])
        if rid not in self.shares:
            raise Refusal("NO_SUCH_RECORD")
        self.served.add(key)
        self.released += 1
        self.release_log.append(hx(request_digest(request)))
        x, y = self.shares[rid]
        label = LABEL_SHARE + request_digest(request)
        sealed, _ = seal(unhx(request["reader_eph"]), canon({"x": x, "y": str(y)}), label)
        return sealed


def record_id(host_id: str, patient_ref: str, category: str) -> str:
    return hx(H(b"rr-record-v1", host_id.encode(), patient_ref.encode(), category.encode()))[:32]


# --- Twin host and auditor ---------------------------------------------------------


class TwinHost:
    """Stores a patient's twin as encrypted records. After enrolment it holds no record key."""

    def __init__(self, host_id: str) -> None:
        self.host_id = host_id
        self.records: dict[str, bytes] = {}

    def enrol(self, patient_ref: str, records: dict[str, Any], trustees: list[Trustee], t: int) -> None:
        for category, content in records.items():
            rid = record_id(self.host_id, patient_ref, category)
            k = os.urandom(32)
            self.records[rid] = aead_encrypt(k, canon(content), rid.encode())
            for tr, share in zip(trustees, shamir_split(k, t, len(trustees))):
                tr.store(rid, share)
            del k

    def fetch(self, rid: str) -> bytes:
        return self.records[rid]


class Auditor:
    """Resolves the sealed reader identity in a receipt, when policy requires it."""

    def __init__(self) -> None:
        self.enc = EncKey()
        self.pub = self.enc.pub
        self.resolutions = 0

    def resolve(self, request: dict) -> str:
        self.resolutions += 1
        return self.enc.open(unhx(request["psi"]), escrow_label(request["nonce"])).decode()
