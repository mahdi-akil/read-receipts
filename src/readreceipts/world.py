# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Mahdi Akil
"""Wires every party together on a simulated clock, and runs honest reads."""

from __future__ import annotations

import json
import os
import random
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from .crypto import aead_decrypt, shamir_combine
from .log import TransparencyLog, Witness
from .protocol import (
    LABEL_SHARE,
    Auditor,
    ConsultBundle,
    CredentialIssuer,
    PatientRecord,
    PolicyDecisionPoint,
    PreparedRead,
    Principal,
    Refusal,
    Trustee,
    TrusteeChecks,
    TwinHost,
    delegate,
    prepare_read,
    record_id,
    request_digest,
)
from .crypto import EncKey
from .synthetic import CATEGORIES, generate_cohort

if TYPE_CHECKING:
    from .monitor import PatientMonitor

START_TS = 1_801_526_400  # 2027-02-01 00:00:00 UTC
HOST_ID = "hospital-1"


@dataclass
class Config:
    n_trustees: int = 5
    threshold: int = 3
    # Any two quorums of 3 out of 4 witnesses share 2 witnesses, so one dishonest
    # witness cannot get two conflicting histories cosigned (2q - n > 1). With
    # 2 of 3, it can: the log asks a different honest witness for each history.
    n_witnesses: int = 4
    quorum: int = 3
    n_patients: int = 12
    n_clinicians: int = 4
    n_agents: int = 2
    seed: int = 1
    trustee_checks: TrusteeChecks = field(default_factory=TrusteeChecks)
    monitor_require_cosigned: bool = True
    monitor_max_head_age: int = 600  # seconds; the monitor checks every minute
    monitor_deadline: bool = True  # warn when no fresh, complete log was verified for max_head_age
    cohort: dict[str, Any] | None = None  # e.g. from load_synthea_dir


@dataclass
class ReadResult:
    plaintext: bytes | None
    index: int
    prep: PreparedRead
    timings_ms: dict[str, float]
    refusals: list[str]


class World:
    def __init__(self, cfg: Config | None = None) -> None:
        self.cfg = cfg = cfg or Config()
        self.rng = random.Random(cfg.seed)
        self.now = START_TS
        self.ci = CredentialIssuer()
        self.pdp = PolicyDecisionPoint(HOST_ID)
        self.auditor = Auditor()
        self.log = TransparencyLog()
        self.witnesses = [Witness(f"w{i}") for i in range(cfg.n_witnesses)]
        self.witness_pubs = {w.wid: w.pub for w in self.witnesses}
        self.pdp_pubs = {HOST_ID: self.pdp.pub}
        self.trustees = [
            Trustee(
                f"t{i}",
                ci_pub=self.ci.pub,
                pdp_pubs=self.pdp_pubs,
                log_pub=self.log.pub,
                witness_pubs=self.witness_pubs,
                quorum=cfg.quorum,
                auditor_pub=self.auditor.pub,
                checks=cfg.trustee_checks,
            )
            for i in range(cfg.n_trustees)
        ]
        self.host = TwinHost(HOST_ID)
        cohort = cfg.cohort or generate_cohort(cfg.n_patients, seed=cfg.seed)
        self.patients: dict[str, PatientRecord] = {}
        self.contents: dict[str, dict[str, Any]] = {}
        for ref, p in cohort.items():
            rec = PatientRecord(ref=ref, tag_key=os.urandom(32), enc=EncKey())
            self.patients[ref] = rec
            self.contents[ref] = p["records"]
            self.pdp.register_patient(ref, rec.enc.pub, rec.tag_key)  # public key and tag key only
            for tr in self.trustees:  # the patient's app registers its key and tag key with each trustee
                tr.register_patient(HOST_ID, ref, rec.enc.pub, rec.tag_key)
            self.host.enrol(ref, p["records"], self.trustees, cfg.threshold)
        self.clinicians = [Principal(f"dr-{i:02d}", "clinician", self.ci) for i in range(cfg.n_clinicians)]
        self.agents = [Principal(f"agent-{i:02d}", "agent", self.ci) for i in range(cfg.n_agents)]
        self._monitors: dict[str, PatientMonitor] = {}
        self._case = 0
        self.log.publish(self.now, self.witnesses)

    # --- time ---------------------------------------------------------------------

    def advance(self, seconds: int) -> None:
        self.now += seconds

    # --- consults -----------------------------------------------------------------

    def open_consult(
        self,
        patient_ref: str,
        delegator: Principal,
        reader: Principal,
        scope: list[str],
        duration: int = 7 * 24 * 3600,
        purpose: str = "specialist-consult",
    ) -> ConsultBundle:
        self._case += 1
        case_id = f"case-{self._case:06d}"
        self.pdp.open_case(case_id, delegator.id, patient_ref)
        auth = self.pdp.authorise(delegator, case_id, scope, self.now + duration, purpose, self.now)
        return ConsultBundle(auth=auth, delegation=delegate(delegator, auth, reader.cert), delegator_cert=delegator.cert)

    def random_consult(self, reader: Principal | None = None) -> tuple[str, Principal, Principal, ConsultBundle, str]:
        """A random patient, delegator, reader and scope; returns a category inside the scope."""
        ref = self.rng.choice(sorted(self.patients))
        delegator, specialist = self.rng.sample(self.clinicians, 2)
        reader = reader or self.rng.choice([specialist] + self.agents)
        if self.rng.random() < 0.5:
            scope = ["observation/*"]
            category = self.rng.choice([c for c in CATEGORIES if c.startswith("observation/")])
        else:
            category = self.rng.choice(CATEGORIES)
            scope = [category]
        purpose = "agent-summary" if reader.role == "agent" else "specialist-consult"
        return ref, delegator, reader, self.open_consult(ref, delegator, reader, scope, purpose=purpose), category

    # --- the honest read path -----------------------------------------------------

    def trustee_message(self, prep: PreparedRead, index: int, head, proof) -> dict:
        return {"request": prep.request, "pi": prep.pi, "r_patient": prep.r_patient, "r_psi": prep.r_psi, "entry": prep.entry, "index": index, "head": head, "proof": proof}

    def collect_and_open(self, prep: PreparedRead, msg: dict, trustees: list[Trustee]) -> tuple[bytes | None, list[str], float]:
        """Ask trustees for shares; if enough arrive, rebuild the key and decrypt. Returns (plaintext, refusals, trustee_ms)."""
        shares, refusals, t_ms = [], [], 0.0
        for tr in trustees:
            t0 = time.perf_counter()
            try:
                sealed = tr.release(msg, self.now)
                t_ms += (time.perf_counter() - t0) * 1e3
                s = json.loads(prep.eph.open(sealed, LABEL_SHARE + request_digest(prep.request)))
                shares.append((int(s["x"]), int(s["y"])))
            except Refusal as r:
                t_ms += (time.perf_counter() - t0) * 1e3
                refusals.append(f"{tr.tid}:{r.code}")
        return self.open_with_shares(prep.request, shares), refusals, t_ms

    def open_with_shares(self, request: dict, shares: list[tuple[int, int]]) -> bytes | None:
        rid = record_id(request["host_id"], request["patient_ref"], request["category"])
        if rid not in self.host.records or not shares:
            return None
        try:
            return aead_decrypt(shamir_combine(shares), self.host.fetch(rid), rid.encode())
        except Exception:
            return None

    def honest_read(self, reader: Principal, bundle: ConsultBundle, category: str, trustee_ids: list[int] | None = None) -> ReadResult:
        tm: dict[str, float] = {}
        t0 = time.perf_counter()
        prep = prepare_read(reader, bundle, category, self.now, self.auditor.pub)
        tm["prepare"] = (time.perf_counter() - t0) * 1e3
        t0 = time.perf_counter()
        index = self.log.append(prep.entry)
        head = self.log.publish(self.now, self.witnesses)
        proof = self.log.inclusion(index, head.size)
        tm["log_and_cosign"] = (time.perf_counter() - t0) * 1e3
        ids = trustee_ids if trustee_ids is not None else self.rng.sample(range(self.cfg.n_trustees), self.cfg.threshold)
        msg = self.trustee_message(prep, index, head, proof)
        t0 = time.perf_counter()
        pt, refusals, tms = self.collect_and_open(prep, msg, [self.trustees[i] for i in ids])
        tm["trustees"] = tms
        tm["rebuild_and_decrypt"] = (time.perf_counter() - t0) * 1e3 - tms
        tm["total"] = sum(tm.values())
        return ReadResult(pt, index, prep, tm, refusals)

    # --- patient side -------------------------------------------------------------

    def monitor(self, patient_ref: str) -> "PatientMonitor":
        from .monitor import PatientMonitor  # added in a later step; imported here so world.py stands alone

        if patient_ref not in self._monitors:
            self._monitors[patient_ref] = PatientMonitor(
                self.patients[patient_ref],
                log_pub=self.log.pub,
                witness_pubs=self.witness_pubs,
                quorum=self.cfg.quorum,
                ci_pub=self.ci.pub,
                pdp_pubs=self.pdp_pubs,
                max_head_age=self.cfg.monitor_max_head_age,
                require_cosigned=self.cfg.monitor_require_cosigned,
                deadline=self.cfg.monitor_deadline,
            )
        return self._monitors[patient_ref]
