# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Mahdi Akil
"""Synthetic health twins. No real person, no real record.

`generate_cohort` makes small FHIR-shaped records with a seeded random
generator, grouped by the category hierarchy the consult scopes refer to.
`load_synthea_dir` reads Synthea FHIR R4 bundles instead (for example the
cohorts TwinLLM generates), mapped to the same categories.
"""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any

CATEGORIES = [
    "observation/vital-signs",
    "observation/laboratory",
    "observation/survey",
    "condition",
    "medication",
]

_VITALS = [("8480-6", "Systolic blood pressure", "mm[Hg]", 105, 160), ("8462-4", "Diastolic blood pressure", "mm[Hg]", 60, 100), ("8867-4", "Heart rate", "/min", 50, 100)]
_LABS = [("4548-4", "Hemoglobin A1c", "%", 4.8, 9.0), ("2093-3", "Cholesterol total", "mg/dL", 140, 280), ("2160-0", "Creatinine", "mg/dL", 0.6, 1.5)]
_SURVEYS = [("72514-3", "Pain severity 0-10", "{score}", 0, 8)]
_CONDITIONS = [("44054006", "Diabetes mellitus type 2"), ("38341003", "Hypertensive disorder"), ("49436004", "Atrial fibrillation"), ("195967001", "Asthma"), ("35489007", "Depressive disorder")]
_MEDS = [("860975", "Metformin 500 mg"), ("314076", "Lisinopril 10 mg"), ("855332", "Warfarin 5 mg"), ("745679", "Salbutamol inhaler"), ("312938", "Sertraline 50 mg")]


def _obs(rng: random.Random, code: tuple, year: int) -> dict[str, Any]:
    c, display, unit, lo, hi = code
    v = round(rng.uniform(lo, hi), 1)
    return {"resourceType": "Observation", "code": c, "display": display, "value": v, "unit": unit, "date": f"{year}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}"}


def generate_patient(rng: random.Random, years: int = 10, end_year: int = 2026) -> dict[str, Any]:
    recs: dict[str, list] = {c: [] for c in CATEGORIES}
    for y in range(end_year - years + 1, end_year + 1):
        for _ in range(rng.randint(1, 4)):
            recs["observation/vital-signs"].append(_obs(rng, rng.choice(_VITALS), y))
        for _ in range(rng.randint(0, 2)):
            recs["observation/laboratory"].append(_obs(rng, rng.choice(_LABS), y))
        if rng.random() < 0.3:
            recs["observation/survey"].append(_obs(rng, rng.choice(_SURVEYS), y))
    for i in rng.sample(range(len(_CONDITIONS)), rng.randint(0, 3)):
        recs["condition"].append({"resourceType": "Condition", "code": _CONDITIONS[i][0], "display": _CONDITIONS[i][1], "onset": f"{rng.randint(end_year - years, end_year)}"})
        recs["medication"].append({"resourceType": "MedicationRequest", "code": _MEDS[i][0], "display": _MEDS[i][1]})
    return {"birth_year": rng.randint(1940, 2000), "sex": rng.choice(["female", "male"]), "records": recs}


def generate_cohort(n: int, seed: int = 1) -> dict[str, dict[str, Any]]:
    rng = random.Random(seed)
    return {f"syn-{seed}-{i:05d}": generate_patient(rng) for i in range(n)}


def load_synthea_dir(path: str | Path) -> dict[str, dict[str, Any]]:
    """Read Synthea FHIR R4 bundles (*.json) into the same shape as `generate_cohort`."""
    out: dict[str, dict[str, Any]] = {}
    for f in sorted(Path(path).glob("*.json")):
        try:
            bundle = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        if bundle.get("resourceType") != "Bundle":
            continue
        pid, info, recs = None, {}, {c: [] for c in CATEGORIES}
        for entry in bundle.get("entry", []):
            r = entry.get("resource", {})
            rt = r.get("resourceType")
            if rt == "Patient":
                pid = r.get("id")
                info = {"birth_year": int(str(r.get("birthDate", "0"))[:4] or 0), "sex": r.get("gender", "")}
            elif rt == "Observation":
                cat = ((r.get("category") or [{}])[0].get("coding") or [{}])[0].get("code", "other")
                coding = (r.get("code", {}).get("coding") or [{}])[0]
                vq = r.get("valueQuantity", {})
                key = f"observation/{cat}"
                recs.setdefault(key, []).append({"resourceType": "Observation", "code": coding.get("code"), "display": coding.get("display"), "value": vq.get("value"), "unit": vq.get("unit"), "date": str(r.get("effectiveDateTime", ""))[:10]})
            elif rt == "Condition":
                coding = (r.get("code", {}).get("coding") or [{}])[0]
                recs["condition"].append({"resourceType": "Condition", "code": coding.get("code"), "display": coding.get("display")})
            elif rt == "MedicationRequest":
                coding = (r.get("medicationCodeableConcept", {}).get("coding") or [{}])[0]
                recs["medication"].append({"resourceType": "MedicationRequest", "code": coding.get("code"), "display": coding.get("display")})
        if pid:
            out[f"synthea-{pid}"] = {**info, "records": {k: v for k, v in recs.items() if v or k in CATEGORIES}}
    return out
