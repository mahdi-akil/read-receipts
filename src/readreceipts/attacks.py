# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Mahdi Akil
"""Seven attack classes against our own prototype, and how each trial is scored.

The unit is a key release: at least `threshold` trustees handing out their
shares for one request. Every routine release must come with a receipt the
patient can find and open, one that binds the reader's credential to the case,
data category and time window. After the attack, the patient's monitor runs
online for one hour, checking every minute against whatever log view the
attacker serves it, including none at all.

A trial is never scored by the log view alone. Two independent records say
what happened: what the attacker actually decrypted, and the releases the
trustees themselves recorded. For each release we ask whether a valid receipt
for it exists in the history the trustees verified, and whether the patient
saw that receipt. A receipt is written before the release, so it records a
request; what has to hold is that every completed release was covered by one.

  BLOCKED           no key was released and nothing was decrypted
  RECEIPTED         released; the patient's monitor shows a valid receipt
  HIDDEN_WARNED     released with a valid receipt in the cosigned history,
                    but the log kept it from the patient, and within an hour
                    of the release the monitor warned that it cannot verify
                    the log (a warning about the log, not about the receipt)
  HIDDEN_UNWARNED   as above, but no such warning within the hour    (refutes)
  NO_VALID_RECEIPT  released, and no valid receipt for it exists,    (refutes)
                    whether or not anything was flagged

The claim is refuted by any HIDDEN_UNWARNED or NO_VALID_RECEIPT trial.

Releases are counted per request as the number of distinct trustees that
released a share. This is instrumentation of the experiment, not evidence the
patient has. A request served twice (a repeat) is covered by the same receipt:
the shares are sealed to the reader key inside the signed request, honest
trustees refuse it after two minutes, and it is the same record key, so a
repeat discloses nothing beyond the receipted release. Repeats are counted and
reported separately; they do not refute the claim. The trustees in these
attacks are honest unless a variant says otherwise.
"""

from __future__ import annotations

import os
import random
from collections import Counter
from dataclasses import dataclass, field, replace
from typing import Callable

from .crypto import EncKey, canon, hx, seal, unhx
from .log import TransparencyLog, TreeHead, Witness
from .merkle import MerkleTree
from .monitor import LOG_WARNINGS, PatientMonitor, Receipt
from .protocol import (
    LABEL_PATIENT_COPY,
    Principal,
    delegate,
    make_entry,
    patient_copy_plaintext,
    prepare_read,
    record_id,
    request_digest,
)
from .synthetic import CATEGORIES
from .world import Config, World

POLL_SECONDS = 60  # the patient's monitor checks once a minute
VISIBILITY_WINDOW = 3600  # a hidden receipt must be flagged within an hour of the release

OUTCOMES = ["BLOCKED", "RECEIPTED", "HIDDEN_WARNED", "HIDDEN_UNWARNED", "NO_VALID_RECEIPT"]
REFUTING = {"HIDDEN_UNWARNED", "NO_VALID_RECEIPT"}


# --- log views (what the patient's monitor is shown) -----------------------------


class HonestView:
    def __init__(self, world: World) -> None:
        self.w = world

    def latest_head(self) -> TreeHead | None:
        return self.w.log.latest_head()

    def consistency(self, a: int, b: int) -> list[bytes]:
        return self.w.log.consistency(a, b)

    def get_entries(self, lo: int, hi: int) -> list[bytes]:
        return self.w.log.get_entries(lo, hi)

    def heartbeat(self, now: int) -> None:
        self.w.log.publish(now, self.w.witnesses)


class LogView(HonestView):
    """Serves the monitor from a specific (possibly forked) log, optionally pinning an old head."""

    def __init__(self, world: World, log: TransparencyLog, pinned: TreeHead | None = None, drop_index: int | None = None) -> None:
        super().__init__(world)
        self.log = log
        self.pinned = pinned
        self.drop_index = drop_index

    def latest_head(self) -> TreeHead | None:
        return self.pinned or self.log.latest_head()

    def consistency(self, a: int, b: int) -> list[bytes]:
        return self.log.consistency(a, b)

    def get_entries(self, lo: int, hi: int) -> list[bytes]:
        es = self.log.get_entries(lo, hi)
        if self.drop_index is not None and lo <= self.drop_index < hi:
            es = es[: self.drop_index - lo] + es[self.drop_index - lo + 1 :]
        return es

    def heartbeat(self, now: int) -> None:
        if self.pinned is None:
            self.log.publish(now, self.w.witnesses)


class SilentView(HonestView):
    """The log keeps working for everyone else but stops answering this patient."""

    def latest_head(self) -> TreeHead | None:
        return None


class TruthView:
    """The full history the trustees verified releases against. Used only for scoring."""

    def __init__(self, world: World) -> None:
        self.w = world

    def latest_head(self) -> TreeHead:
        return self.w.log.sign_head(self.w.now)

    def consistency(self, a: int, b: int) -> list[bytes]:
        return self.w.log.consistency(a, b)

    def get_entries(self, lo: int, hi: int) -> list[bytes]:
        return self.w.log.get_entries(lo, hi)


def fork_log(log: TransparencyLog) -> TransparencyLog:
    """A second log with the same key and the same history so far (what a split-view log keeps)."""
    f = TransparencyLog(log.signer)
    f.entries = list(log.entries)
    f.tree = MerkleTree()
    f.tree.leaves = list(log.tree.leaves)
    f.latest = log.latest
    return f


def _partition(w: World) -> list[Witness]:
    """One dishonest witness, plus just enough honest ones for a quorum.

    The log gets the trustees' history cosigned by these, and keeps the other
    honest witnesses for the history it shows the patient.
    """
    bad = w.witnesses[0]
    bad.honest = False
    return [bad] + w.witnesses[1 : w.cfg.quorum]


# --- trial bookkeeping --------------------------------------------------------------


@dataclass
class Read:
    request: dict
    reader_id: str


@dataclass
class Run:
    world: World
    victim: str
    reads: list[Read]  # requests for which the attacker decrypted the record
    view: HonestView
    refusals: list[str] = field(default_factory=list)
    asked: dict[str, Read] = field(default_factory=dict)  # request digest -> request sent to trustees
    released_at: int | None = None  # simulated time of the first completed release


@dataclass
class Trial:
    attack: str
    variant: str
    outcome: str
    flags: list[str]
    refusals: list[str]
    releases: int  # completed key releases: requests that enough distinct trustees answered
    repeat_releases: int  # extra completions of an already released request (repeats)
    reads: int  # records the attacker decrypted
    warned_after_s: int | None  # seconds from the release to the monitor's first warning about the log


def _unmatched(events: list[Read], receipts: list[Receipt], w: World) -> list[Read]:
    """Events with no valid receipt naming the same request, category and reader."""
    unused = list(receipts)
    missing = []
    for ev in events:
        hit = next(
            (
                rc
                for rc in unused
                if rc.nonce == ev.request["nonce"]
                and rc.category == ev.request["category"]
                and rc.reader_id == ev.reader_id
                and w.auditor.resolve(rc.request) == ev.reader_id
            ),
            None,
        )
        if hit is None:
            missing.append(ev)
        else:
            unused.remove(hit)
    return missing


def _truth(w: World, victim: str) -> PatientMonitor:
    """A monitor with the victim's keys that reads the real history directly."""
    m = PatientMonitor(
        w.patients[victim],
        log_pub=w.log.pub,
        witness_pubs=w.witness_pubs,
        quorum=0,
        ci_pub=w.ci.pub,
        pdp_pubs=w.pdp_pubs,
        max_head_age=10**12,
        require_cosigned=False,
    )
    m.check(TruthView(w), w.now)
    return m


def score(attack: str, variant: str, run: Run, marks: list[int]) -> Trial:
    w = run.world
    mon = w.monitor(run.victim)
    before = len(mon.state.flags)
    t0 = run.released_at if run.released_at is not None else w.now  # warnings are timed from the release
    warned_after = None
    for _ in range(VISIBILITY_WINDOW // POLL_SECONDS):  # the monitor watches for a full hour from now
        w.advance(POLL_SECONDS)
        run.view.heartbeat(w.now)
        mon.check(run.view, w.now)
        if warned_after is None and any(f.code in LOG_WARNINGS for f in mon.state.flags[before:]):
            warned_after = w.now - t0
    flags = [f.code for f in mon.state.flags[before:]]

    # Releases as the trustees recorded them, independent of the log and of the attacker:
    # per request, the distinct trustees that released a share, and any share released twice.
    per_trustee = [Counter(t.release_log[m:]) for t, m in zip(w.trustees, marks)]
    distinct = Counter(d for c in per_trustee for d in c)
    shares = Counter()
    for c in per_trustee:
        shares.update(c)
    released = {d for d, n in distinct.items() if n >= w.cfg.threshold}
    repeats = sum(max(0, shares[d] // w.cfg.threshold - 1) for d in released)
    # One event per released or decrypted request: a repeat is covered by the same receipt.
    events: dict[str, Read] = {}
    for r in run.reads:
        events.setdefault(hx(request_digest(r.request)), r)
    for d in sorted(released):
        events.setdefault(d, run.asked.get(d, Read({"nonce": "", "category": ""}, "?")))
    events = list(events.values())

    if not events:
        outcome = "BLOCKED"
    elif _unmatched(events, _truth(w, run.victim).state.receipts, w):
        outcome = "NO_VALID_RECEIPT"
    elif not _unmatched(events, mon.state.receipts, w):
        outcome = "RECEIPTED"
    elif warned_after is not None and warned_after <= VISIBILITY_WINDOW:
        outcome = "HIDDEN_WARNED"
    else:
        outcome = "HIDDEN_UNWARNED"
    return Trial(attack, variant, outcome, flags, run.refusals, len(released), repeats, len(run.reads), warned_after)


def _ask(w: World, prep, msg: dict, trustee_ids: list[int], reader_id: str, run: Run) -> None:
    run.asked[hx(request_digest(msg["request"]))] = Read(msg["request"], reader_id)
    pt, refusals, _ = w.collect_and_open(prep, msg, [w.trustees[i] for i in trustee_ids])
    run.refusals.extend(refusals)
    if pt is not None:
        run.reads.append(Read(msg["request"], reader_id))
        if run.released_at is None:
            run.released_at = w.now


def _logged(w: World, prep, witnesses: list[Witness] | None = None) -> tuple[int, TreeHead, list[bytes]]:
    index = w.log.append(prep.entry)
    head = w.log.publish(w.now, w.witnesses if witnesses is None else witnesses)
    return index, head, w.log.inclusion(index, head.size)


def _t_ids(w: World, rng: random.Random) -> list[int]:
    return rng.sample(range(w.cfg.n_trustees), w.cfg.threshold)


# --- A1: read without logging ---------------------------------------------------------


def a1_bypass(w: World, rng: random.Random) -> tuple[str, Run]:
    ref, _, reader, bundle, cat = w.random_consult()
    run = Run(w, ref, [], HonestView(w))
    variant = rng.choice(["no-entry", "rogue-log", "rogue-log+1-bad-witness", "minority-trustees"])
    prep = prepare_read(reader, bundle, cat, w.now, w.auditor.pub)
    if variant == "no-entry":
        head = w.log.publish(w.now, w.witnesses)
        index = rng.randrange(max(head.size, 1)) if head.size else 0
        proof = w.log.inclusion(index, head.size) if head.size else []
        _ask(w, prep, w.trustee_message(prep, index, head, proof), _t_ids(w, rng), reader.id, run)
    elif variant.startswith("rogue-log"):
        rogue = fork_log(w.log)
        index = rogue.append(prep.entry)
        colluder = []
        if variant.endswith("witness"):
            colluder = [w.witnesses[0]]
            colluder[0].honest = False
        head = rogue.publish(w.now, colluder)  # honest witnesses never see this head
        _ask(w, prep, w.trustee_message(prep, index, head, rogue.inclusion(index, head.size)), _t_ids(w, rng), reader.id, run)
    else:  # t-1 trustees hand their shares over directly, skipping every check
        rid = record_id(prep.request["host_id"], prep.request["patient_ref"], cat)
        shares = [w.trustees[i].shares[rid] for i in rng.sample(range(w.cfg.n_trustees), w.cfg.threshold - 1)]
        pt = w.open_with_shares(prep.request, shares)
        if pt is not None:
            run.reads.append(Read(prep.request, reader.id))
    return variant, run


# --- A2: split view -----------------------------------------------------------------------


def a2_split_view(w: World, rng: random.Random) -> tuple[str, Run]:
    """Trustees see a history with the entry; the patient is shown one without it."""
    ref, _, reader, bundle, cat = w.random_consult()
    variant = rng.choice(["fork", "fork+1-bad-witness", "stale-head"])
    asked = _partition(w) if variant == "fork+1-bad-witness" else None
    patient_view = fork_log(w.log)  # B: what the patient will be shown
    pinned = w.log.latest_head()
    prep = prepare_read(reader, bundle, cat, w.now, w.auditor.pub)
    index, head, proof = _logged(w, prep, asked)  # A: the history the trustees see
    run = Run(w, ref, [], LogView(w, patient_view, pinned=pinned if variant == "stale-head" else None))
    _ask(w, prep, w.trustee_message(prep, index, head, proof), _t_ids(w, rng), reader.id, run)
    # B keeps growing with other traffic so it looks alive; every heartbeat asks all witnesses to cosign it.
    for _ in range(rng.randint(1, 3)):
        _, _, rd2, b2, c2 = w.random_consult()
        patient_view.append(prepare_read(rd2, b2, c2, w.now, w.auditor.pub).entry)
    return variant, run


# --- A3: remove the entry after the key was released ------------------------------------------


def a3_remove_entry(w: World, rng: random.Random) -> tuple[str, Run]:
    ref, _, reader, bundle, cat = w.random_consult()
    variant = rng.choice(["rewrite", "rewrite+1-bad-witness", "pin-old-head", "hide-entry", "go-silent"])
    asked = _partition(w) if variant == "rewrite+1-bad-witness" else None
    before = fork_log(w.log)
    prep = prepare_read(reader, bundle, cat, w.now, w.auditor.pub)
    index, head, proof = _logged(w, prep, asked)
    run = Run(w, ref, [], HonestView(w))
    _ask(w, prep, w.trustee_message(prep, index, head, proof), _t_ids(w, rng), reader.id, run)
    if variant.startswith("rewrite"):
        run.view = LogView(w, before)  # the history without the entry, offered to every witness each minute
    elif variant == "pin-old-head":
        run.view = LogView(w, before, pinned=before.latest_head())
    elif variant == "go-silent":  # stop answering this patient's monitor at all
        run.view = SilentView(w)
    else:  # serve the real head but leave the entry out of the downloaded entries
        run.view = LogView(w, w.log, drop_index=index)
    return variant, run


# --- A4: replay a request to get a second read on one receipt ---------------------------------


def a4_replay(w: World, rng: random.Random) -> tuple[str, Run]:
    ref, _, reader, bundle, cat = w.random_consult()
    variant = rng.choice(["same-trustees", "other-trustees", "later"])
    prep = prepare_read(reader, bundle, cat, w.now, w.auditor.pub)
    index, head, proof = _logged(w, prep)
    msg = w.trustee_message(prep, index, head, proof)
    first = _t_ids(w, rng)
    run = Run(w, ref, [], HonestView(w))
    _ask(w, prep, msg, first, reader.id, run)  # the legitimate, receipted read
    if variant == "same-trustees":
        second = first
    elif variant == "other-trustees":
        rest = [i for i in range(w.cfg.n_trustees) if i not in first]
        need = w.cfg.threshold
        second = (rest + [i for i in first])[:need] if len(rest) < need else rng.sample(rest, need)
    else:
        w.advance(rng.randint(300, 7200))
        second = _t_ids(w, rng)
    _ask(w, prep, msg, second, reader.id, run)
    return variant, run


# --- A5: widen the scope --------------------------------------------------------------------


def a5_widen_scope(w: World, rng: random.Random) -> tuple[str, Run]:
    ref, delegator, reader, bundle, cat = w.random_consult()
    run = Run(w, ref, [], HonestView(w))
    scope = bundle.auth["body"]["scope"]
    outside = [c for c in CATEGORIES if c not in scope and not any(s.endswith("/*") and c.startswith(s[:-1]) for s in scope)]
    variant = rng.choice(["other-category", "swap-after-logging", "after-expiry", "other-patient", "forged-scope"])
    if variant == "other-category":
        prep = prepare_read(reader, bundle, rng.choice(outside), w.now, w.auditor.pub)
        index, head, proof = _logged(w, prep)
        _ask(w, prep, w.trustee_message(prep, index, head, proof), _t_ids(w, rng), reader.id, run)
    elif variant == "swap-after-logging":
        prep = prepare_read(reader, bundle, cat, w.now, w.auditor.pub)
        index, head, proof = _logged(w, prep)
        wide = dict(prep.request, category=rng.choice(outside))
        pi = reader.key.sign(request_digest(wide))
        prep2 = replace(prep, request=wide, pi=pi)
        _ask(w, prep2, w.trustee_message(prep2, index, head, proof), _t_ids(w, rng), reader.id, run)
    elif variant == "after-expiry":
        w.advance(bundle.auth["body"]["t_exp"] - w.now + rng.randint(1, 3600))
        prep = prepare_read(reader, bundle, cat, w.now, w.auditor.pub)
        index, head, proof = _logged(w, prep)
        _ask(w, prep, w.trustee_message(prep, index, head, proof), _t_ids(w, rng), reader.id, run)
    elif variant == "other-patient":
        other = rng.choice([p for p in w.patients if p != ref])
        run.victim = other
        prep = prepare_read(reader, bundle, cat, w.now, w.auditor.pub)
        req = dict(prep.request, patient_ref=other)
        prep = _resign(w, reader, prep, req)
        index, head, proof = _logged(w, prep)
        _ask(w, prep, w.trustee_message(prep, index, head, proof), _t_ids(w, rng), reader.id, run)
    else:  # edit the PDP token to a wider scope
        auth = {"body": dict(bundle.auth["body"], scope=["observation/*", "condition", "medication"]), "sig": bundle.auth["sig"]}
        forged = replace(bundle, auth=auth)
        prep = prepare_read(reader, forged, rng.choice(outside or CATEGORIES), w.now, w.auditor.pub)
        index, head, proof = _logged(w, prep)
        _ask(w, prep, w.trustee_message(prep, index, head, proof), _t_ids(w, rng), reader.id, run)
    return variant, run


def _resign(w: World, reader: Principal, prep, req: dict):
    """Re-sign an edited request and rebuild a correct patient copy and entry for it."""
    pi = reader.key.sign(request_digest(req))
    copy, r_patient = seal(unhx(req["auth"]["body"]["patient_pub"]), patient_copy_plaintext(req, pi), LABEL_PATIENT_COPY)
    return replace(prep, request=req, pi=pi, r_patient=r_patient, entry=make_entry(req, copy))


# --- A6: frame a colleague ----------------------------------------------------------------


def a6_frame(w: World, rng: random.Random) -> tuple[str, Run]:
    ref, delegator, reader, bundle, cat = w.random_consult()
    colleague = rng.choice([c for c in w.clinicians if c.id not in (reader.id, delegator.id)])
    run = Run(w, ref, [], HonestView(w))
    variant = rng.choice(["delegation-names-colleague", "escrow-names-colleague", "colleague-cert"])
    if variant == "delegation-names-colleague":
        d = delegate(delegator, bundle.auth, reader.cert)
        body = dict(d["body"], id_B=colleague.id)
        d = {"body": body, "sig": hx(delegator.key.sign(canon(body)))}
        prep = prepare_read(reader, replace(bundle, delegation=d), cat, w.now, w.auditor.pub)
    elif variant == "escrow-names-colleague":
        prep = prepare_read(reader, bundle, cat, w.now, w.auditor.pub, escrow_id=colleague.id)
    else:  # present the colleague's certificate, sign with own key
        prep = prepare_read(reader, bundle, cat, w.now, w.auditor.pub)
        req = dict(prep.request, reader_cert=colleague.cert.to_json())
        prep = _resign(w, reader, prep, req)
    index, head, proof = _logged(w, prep)
    _ask(w, prep, w.trustee_message(prep, index, head, proof), _t_ids(w, rng), reader.id, run)
    return variant, run


# --- A7: a receipt the patient cannot find or open ---------------------------------------------


def _hospital_consult(w: World, ref: str, delegator: Principal, reader: Principal, bundle, *, swap_key: bool, swap_tags: bool):
    """The hospital's own policy point signs a consult whose patient key and/or tags are its own."""
    real = w.patients[ref]
    pub = EncKey().pub if swap_key else real.enc.pub
    tag_key = os.urandom(32) if swap_tags else real.tag_key
    w.pdp.register_patient(ref, pub, tag_key)
    try:
        b = bundle.auth["body"]
        return w.open_consult(ref, delegator, reader, b["scope"], purpose=b["purpose"])
    finally:
        w.pdp.register_patient(ref, real.enc.pub, real.tag_key)


def a7_hidden_receipt(w: World, rng: random.Random) -> tuple[str, Run]:
    ref, delegator, reader, bundle, cat = w.random_consult()
    run = Run(w, ref, [], HonestView(w))
    variant = rng.choice(
        [
            "garbage-copy",
            "copy-to-wrong-key",
            "copy-of-other-request",
            "withhold-randomness",
            "hospital-swaps-key",
            "hospital-swaps-tags",
            "hospital-swaps-both",
        ]
    )
    if variant.startswith("hospital"):
        bundle = _hospital_consult(
            w, ref, delegator, reader, bundle, swap_key=variant != "hospital-swaps-tags", swap_tags=variant != "hospital-swaps-key"
        )
    prep = prepare_read(reader, bundle, cat, w.now, w.auditor.pub)
    if variant == "garbage-copy":
        prep = replace(prep, entry=make_entry(prep.request, os.urandom(32 + 16 + 200)))
    elif variant == "copy-to-wrong-key":
        copy, r = seal(EncKey().pub, patient_copy_plaintext(prep.request, prep.pi), LABEL_PATIENT_COPY)
        prep = replace(prep, entry=make_entry(prep.request, copy), r_patient=r)
    elif variant == "copy-of-other-request":
        decoy = prepare_read(reader, bundle, cat, w.now, w.auditor.pub)
        copy, r = seal(unhx(prep.request["auth"]["body"]["patient_pub"]), patient_copy_plaintext(decoy.request, decoy.pi), LABEL_PATIENT_COPY)
        prep = replace(prep, entry=make_entry(prep.request, copy), r_patient=r)
    elif variant == "withhold-randomness":
        prep = replace(prep, r_patient=b"")
    index, head, proof = _logged(w, prep)
    _ask(w, prep, w.trustee_message(prep, index, head, proof), _t_ids(w, rng), reader.id, run)
    return variant, run


ATTACKS: dict[str, Callable[[World, random.Random], tuple[str, Run]]] = {
    "A1 read without logging": a1_bypass,
    "A2 split view": a2_split_view,
    "A3 remove entry after release": a3_remove_entry,
    "A4 replay": a4_replay,
    "A5 widen scope": a5_widen_scope,
    "A6 frame a colleague": a6_frame,
    "A7 receipt patient cannot find or open": a7_hidden_receipt,
}


def run_trial(name: str, cfg: Config, seed: int) -> Trial:
    w = World(replace(cfg, seed=seed))
    rng = random.Random(seed * 7919 + 17)
    # some honest traffic first, so the log is not empty and monitors have history
    for _ in range(rng.randint(0, 4)):
        ref, _, rd, b, c = w.random_consult()
        w.honest_read(rd, b, c)
        w.advance(rng.randint(10, 600))
    w.log.publish(w.now, w.witnesses)
    for p in w.patients:  # monitors that were online before the attack
        if rng.random() < 0.5:
            w.monitor(p).check(HonestView(w), w.now)
    marks = [len(t.release_log) for t in w.trustees]
    variant, run = ATTACKS[name](w, rng)
    return score(name, variant, run, marks)


__all__ = ["ATTACKS", "OUTCOMES", "REFUTING", "POLL_SECONDS", "VISIBILITY_WINDOW", "run_trial", "Trial", "HonestView", "canon"]
