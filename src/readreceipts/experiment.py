# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Mahdi Akil
"""The deciding experiment. Run:  python -m readreceipts.experiment

1. Attacks: each of the seven attack classes, N randomised trials, scored
   as described in attacks.py.
2. Honest reads: M reads by clinicians and agents; every key release the
   trustees record must leave a matching receipt, no monitor may show a
   receipt that matches no read, and no monitor may raise a flag. The log
   publishes a fresh head before every check; the patient's monitor checks
   after each read of that patient, all monitors every 250 reads and at the
   end.
3. Cost: compute time per read on this machine. The end-to-end budget is one
   second of added delay per read; this run measures only the computation,
   not network or witness round trips, which need a deployed setup.
4. Negative controls: switch off one defence at a time and re-run the attacks
   it should stop. Each control must refute the claim at least once, or, for
   the two replay defences, must show repeat releases; otherwise the harness
   is too weak to show anything. Repeats are covered by the same receipt, so
   they are reported but do not refute the claim.

The claim is refuted if any attack trial is HIDDEN_UNWARNED or
NO_VALID_RECEIPT, if any honest release lacks a matching receipt or raises a
flag, or if the median compute time per read exceeds the budget.
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import time
from collections import Counter, defaultdict
from dataclasses import asdict, replace
from pathlib import Path

from . import __version__
from .attacks import ATTACKS, OUTCOMES, REFUTING, VISIBILITY_WINDOW, HonestView, run_trial
from .protocol import TrusteeChecks
from .synthetic import load_synthea_dir
from .world import Config, World

SHORT = {"BLOCKED": "blocked", "RECEIPTED": "receipted", "HIDDEN_WARNED": "hidden+warn", "HIDDEN_UNWARNED": "HIDDEN-NOWARN", "NO_VALID_RECEIPT": "NO-RECEIPT"}
LATENCY_BUDGET_MS = 1000.0  # end to end; this run can only check that computation alone fits

A7 = "A7 receipt patient cannot find or open"
SPLIT = ["A2 split view", "A3 remove entry after release"]
CONTROLS = [
    ("trustees skip the log check", {"trustee_checks": TrusteeChecks(inclusion=False)}, ["A1 read without logging"]),
    ("trustees skip the replay check", {"trustee_checks": TrusteeChecks(replay=False)}, ["A4 replay"], "repeats"),
    ("2-of-4 trustees (n >= 2t)", {"n_trustees": 4, "threshold": 2}, ["A4 replay"], "repeats"),
    ("trustees skip the escrow check", {"trustee_checks": TrusteeChecks(escrow=False)}, ["A6 frame a colleague"]),
    ("trustees skip the scope checks", {"trustee_checks": TrusteeChecks(scope=False)}, ["A5 widen scope"]),
    ("trustees skip the patient-copy check", {"trustee_checks": TrusteeChecks(patient_copy=False)}, [A7]),
    ("trustees take the patient key from the hospital", {"trustee_checks": TrusteeChecks(patient_binding=False)}, [A7]),
    ("3 witnesses, quorum 2", {"n_witnesses": 3, "quorum": 2}, SPLIT),
    ("monitor accepts uncosigned heads", {"monitor_require_cosigned": False}, SPLIT),
    ("monitor accepts stale heads", {"monitor_max_head_age": 10**9}, SPLIT),
    ("monitor has no deadline for an unverifiable log", {"monitor_deadline": False}, ["A3 remove entry after release"]),
]


def run_attacks(cfg: Config, trials: int, seed0: int, names: list[str] | None = None) -> dict:
    out = {}
    for name in names or list(ATTACKS):
        counts: Counter = Counter()
        by_variant: dict[str, Counter] = defaultdict(Counter)
        flags: Counter = Counter()
        refusals: Counter = Counter()
        releases = reads = 0
        warned_after: list[int] = []
        repeats = 0
        for i in range(trials):
            tr = run_trial(name, cfg, seed0 + i)
            counts[tr.outcome] += 1
            by_variant[tr.variant][tr.outcome] += 1
            flags.update(tr.flags)
            refusals.update(r.split(":", 1)[1] for r in tr.refusals)
            releases += tr.releases
            repeats += tr.repeat_releases
            reads += tr.reads
            if tr.outcome == "HIDDEN_WARNED":
                warned_after.append(tr.warned_after_s)
        out[name] = {
            "trials": trials,
            "outcomes": {o: counts[o] for o in OUTCOMES},
            "key_releases_counted_at_trustees": releases,
            "records_decrypted_by_attacker": reads,
            "repeat_releases_at_trustees": repeats,
            "latest_first_warning_s": max(warned_after) if warned_after else None,
            "by_variant": {v: dict(c) for v, c in sorted(by_variant.items())},
            "monitor_flags": dict(flags),
            "trustee_refusals": dict(refusals),
        }
    return out


def run_honest(cfg: Config, reads: int, seed: int) -> dict:
    w = World(replace(cfg, seed=seed))
    view = HonestView(w)
    expected: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
    timings: dict[str, list[float]] = defaultdict(list)
    failed = 0
    roles: Counter = Counter()
    for i in range(reads):
        ref, _, reader, bundle, cat = w.random_consult()
        r = w.honest_read(reader, bundle, cat)
        if r.plaintext is None:
            failed += 1
            continue
        roles[reader.role] += 1
        expected[ref].append((r.prep.request["nonce"], reader.id, cat))
        for k, v in r.timings_ms.items():
            timings[k].append(v)
        w.advance(w.rng.randint(1, 600))
        view.heartbeat(w.now)
        w.monitor(ref).check(view, w.now)
        if i % 250 == 249:
            for p in w.patients:
                w.monitor(p).check(view, w.now)
    w.advance(VISIBILITY_WINDOW)
    view.heartbeat(w.now)
    distinct = Counter(d for t in w.trustees for d in set(t.release_log))
    releases = sum(1 for n in distinct.values() if n >= w.cfg.threshold)
    missing, unexpected, flags = 0, 0, Counter()
    for p in w.patients:
        st = w.monitor(p).check(view, w.now)
        flags.update(f.code for f in st.flags)
        got = Counter((rc.nonce, rc.reader_id, rc.category) for rc in st.receipts if w.auditor.resolve(rc.request) == rc.reader_id)
        want = Counter(expected[p])
        missing += sum((want - got).values())
        unexpected += sum((got - want).values())
    lat = {
        k: {"median_ms": round(statistics.median(v), 3), "p95_ms": round(sorted(v)[int(0.95 * (len(v) - 1))], 3)}
        for k, v in timings.items()
    }
    return {
        "reads": reads,
        "failed_reads": failed,
        "key_releases_counted_at_trustees": releases,
        "reads_by_role": dict(roles),
        "patients": len(w.patients),
        "log_entries": len(w.log.entries),
        "receipts_missing": missing,
        "receipts_unexpected": unexpected,
        "false_flags": dict(flags),
        "latency": lat,
    }


def run_controls(base: Config, trials: int, seed0: int) -> list[dict]:
    rows = []
    for label, changes, attacks, *expect in CONTROLS:
        expect = expect[0] if expect else "refutes"
        res = run_attacks(replace(base, **changes), trials, seed0, attacks)
        total = Counter()
        for r in res.values():
            total.update(r["outcomes"])
        repeats = sum(r["repeat_releases_at_trustees"] for r in res.values())
        caught = repeats > 0 if expect == "repeats" else sum(total[o] for o in REFUTING) > 0
        rows.append({"control": label, "attacks": attacks, "expect": expect, "outcomes": dict(total), "repeat_releases": repeats, "harness_sees_it": caught})
    return rows


def render(results: dict) -> str:
    L = []
    a = results["attacks"]
    L.append("Attacks (outcome counts per class; HIDDEN-NOWARN and NO-RECEIPT refute the claim)")
    L.append(f"{'attack':40} " + " ".join(f"{SHORT[o]:>13}" for o in OUTCOMES) + f" {'releases':>9}")
    for name, r in a.items():
        L.append(f"{name:40} " + " ".join(f"{r['outcomes'][o]:>13}" for o in OUTCOMES) + f" {r['key_releases_counted_at_trustees']:>9}")
    worst = [r["latest_first_warning_s"] for r in a.values() if r["latest_first_warning_s"] is not None]
    if worst:
        L.append(f"  hidden receipts: latest first warning in the tested scenarios {max(worst) // 60} min after the release (limit {VISIBILITY_WINDOW // 60} min)")
    rep = sum(r["repeat_releases_at_trustees"] for r in a.values())
    L.append(f"  repeat releases of an already released request (covered by its receipt): {rep}")
    h = results["honest"]
    L.append("")
    L.append(f"Honest reads: {h['reads']} ({', '.join(f'{k}: {v}' for k, v in h['reads_by_role'].items())}), {h['patients']} patients")
    L.append(f"  key releases counted at trustees: {h['key_releases_counted_at_trustees']}   failed reads: {h['failed_reads']}")
    L.append(f"  receipts missing: {h['receipts_missing']}   unexpected receipts: {h['receipts_unexpected']}   monitor flags: {sum(h['false_flags'].values())}")
    t = h["latency"]["total"]
    L.append(f"  compute per read: median {t['median_ms']} ms, p95 {t['p95_ms']} ms (end-to-end budget {LATENCY_BUDGET_MS:.0f} ms; network not measured here)")
    if results.get("controls"):
        L.append("")
        L.append("Negative controls (one defence switched off; the harness must refute the claim or, for replay, show repeats)")
        L.append(f"  {'switched off':46} " + " ".join(f"{SHORT[o]:>13}" for o in OUTCOMES) + f" {'repeats':>8}")
        for c in results["controls"]:
            want = "repeats shown" if c["expect"] == "repeats" else "refuted"
            mark = f"ok: {want} as expected" if c["harness_sees_it"] else "HARNESS TOO WEAK"
            o = c["outcomes"]
            L.append(f"  {c['control']:46} " + " ".join(f"{o.get(k, 0):>13}" for k in OUTCOMES) + f" {c['repeat_releases']:>8}   {mark}")
    L.append("")
    L.append("VERDICT: " + results["verdict"])
    return "\n".join(L)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--trials", type=int, default=200, help="trials per attack class (paper: 1000)")
    ap.add_argument("--reads", type=int, default=2000, help="honest reads (paper: 10000)")
    ap.add_argument("--control-trials", type=int, default=60, help="trials per negative control")
    ap.add_argument("--seed", type=int, default=20261215)
    ap.add_argument("--synthea", type=str, default=None, help="optional folder of Synthea FHIR R4 bundles")
    ap.add_argument("--no-controls", action="store_true")
    ap.add_argument("--out", type=str, default="results")
    ap.add_argument("--quick", action="store_true", help="20 trials, 200 reads, 20 control trials")
    args = ap.parse_args(argv)
    if args.quick:
        args.trials, args.reads, args.control_trials = 20, 200, 20

    attack_cfg = Config(n_patients=4)
    honest_cfg = Config(n_patients=50)
    if args.synthea:
        cohort = load_synthea_dir(args.synthea)
        if not cohort:
            print(f"no Synthea bundles found in {args.synthea}", file=sys.stderr)
            return 2
        attack_cfg = replace(attack_cfg, cohort=cohort)
        honest_cfg = replace(honest_cfg, cohort=cohort)

    t0 = time.time()
    print(f"read-receipts {__version__}: {args.trials} trials x {len(ATTACKS)} attacks, {args.reads} honest reads", flush=True)
    results: dict = {"version": __version__, "params": vars(args), "platform": {"python": platform.python_version(), "machine": platform.machine(), "system": platform.system()}}
    results["attacks"] = run_attacks(attack_cfg, args.trials, args.seed)
    print("  attacks done", flush=True)
    results["honest"] = run_honest(honest_cfg, args.reads, args.seed)
    print("  honest reads done", flush=True)
    if not args.no_controls:
        results["controls"] = run_controls(attack_cfg, args.control_trials, args.seed + 10_000)
        print("  negative controls done", flush=True)

    refuting = sum(r["outcomes"][o] for r in results["attacks"].values() for o in REFUTING)
    h = results["honest"]
    problems = []
    if refuting:
        problems.append(f"{refuting} attack trials released a key without a valid receipt, or hid one without a warning")
    if h["key_releases_counted_at_trustees"] != h["reads"] - h["failed_reads"]:
        problems.append("trustee release count does not match completed honest reads")
    if h["failed_reads"] or h["receipts_missing"] or h["receipts_unexpected"]:
        problems.append(f"{h['failed_reads']} failed honest reads, {h['receipts_missing']} missing and {h['receipts_unexpected']} unexpected receipts")
    if sum(h["false_flags"].values()):
        problems.append(f"{sum(h['false_flags'].values())} false flags on honest reads")
    if h["latency"]["total"]["median_ms"] > LATENCY_BUDGET_MS:
        problems.append("median compute per read over the end-to-end budget")
    weak = [c["control"] for c in results.get("controls", []) if not c["harness_sees_it"]]
    if weak:
        problems.append("harness too weak for: " + ", ".join(weak))
    results["verdict"] = "CLAIM HOLDS on this run" if not problems else "CLAIM REFUTED or EXPERIMENT INVALID: " + "; ".join(problems)
    results["seconds"] = round(time.time() - t0, 1)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps(results, indent=2, sort_keys=True))
    text = render(results)
    (out / "summary.txt").write_text(text + "\n")
    print()
    print(text)
    print(f"\n(wrote {out / 'results.json'} and {out / 'summary.txt'} in {results['seconds']} s)")
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())


__all__ = ["main", "asdict"]
