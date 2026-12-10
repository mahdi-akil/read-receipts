# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Mahdi Akil
import unittest

from readreceipts.attacks import ATTACKS, REFUTING, run_trial
from readreceipts.protocol import TrusteeChecks
from readreceipts.world import Config

A7 = "A7 receipt patient cannot find or open"


def outcomes(name, cfg, seeds=range(16)):
    return {(t.variant, t.outcome) for t in (run_trial(name, cfg, s) for s in seeds)}


class TestAttacks(unittest.TestCase):
    def test_no_attack_class_refutes_the_claim(self):
        for name in ATTACKS:
            for variant, outcome in outcomes(name, Config(n_patients=3), range(12)):
                self.assertNotIn(outcome, REFUTING, f"{name} / {variant}")

    def test_harness_sees_a_missing_defence(self):
        cfg = Config(n_patients=3, trustee_checks=TrusteeChecks(inclusion=False))
        self.assertIn("NO_VALID_RECEIPT", {o for _, o in outcomes("A1 read without logging", cfg)})

    def test_trusting_the_hospital_for_the_patient_key_refutes_the_claim(self):
        cfg = Config(n_patients=3, trustee_checks=TrusteeChecks(patient_binding=False))
        hits = {v for v, o in outcomes(A7, cfg, range(40)) if o == "NO_VALID_RECEIPT"}
        self.assertTrue(hits and all(v.startswith("hospital") for v in hits), hits)

    def test_two_of_three_witnesses_let_one_bad_witness_hide_a_receipt(self):
        cfg = Config(n_patients=3, n_witnesses=3, quorum=2)
        hits = {v for v, o in outcomes("A2 split view", cfg, range(24)) if o == "HIDDEN_UNWARNED"}
        self.assertEqual(hits, {"fork+1-bad-witness"})

    def test_without_a_deadline_a_silent_log_hides_a_receipt(self):
        cfg = Config(n_patients=3, monitor_deadline=False)
        hits = {v for v, o in outcomes("A3 remove entry after release", cfg, range(30)) if o == "HIDDEN_UNWARNED"}
        self.assertEqual(hits, {"go-silent"})


if __name__ == "__main__":
    unittest.main()
