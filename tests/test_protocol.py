# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Mahdi Akil
import json
import unittest

from readreceipts.protocol import Refusal, in_scope, prepare_read
from readreceipts.world import Config, World


class TestProtocol(unittest.TestCase):
    def test_scope_selectors(self):
        self.assertTrue(in_scope("observation/laboratory", ["observation/*"]))
        self.assertFalse(in_scope("condition", ["observation/*"]))
        self.assertTrue(in_scope("condition", ["condition"]))
        self.assertFalse(in_scope("observation/laboratory", ["observation/vital-signs"]))

    def test_honest_read_returns_the_record_and_the_auditor_names_the_reader(self):
        w = World(Config(n_patients=3, seed=5))
        ref, _, reader, bundle, cat = w.random_consult()
        r = w.honest_read(reader, bundle, cat)
        self.assertEqual(r.refusals, [])
        self.assertEqual(json.loads(r.plaintext), json.loads(json.dumps(w.contents[ref][cat])))
        self.assertEqual(w.auditor.resolve(r.prep.request), reader.id)

    def test_trustee_refuses_without_log_entry(self):
        w = World(Config(n_patients=2, seed=6))
        _, _, reader, bundle, cat = w.random_consult()
        prep = prepare_read(reader, bundle, cat, w.now, w.auditor.pub)
        head = w.log.publish(w.now, w.witnesses)
        with self.assertRaises(Refusal):
            w.trustees[0].release(w.trustee_message(prep, 0, head, []), w.now)

    def test_only_the_responsible_clinician_can_open_a_consult(self):
        w = World(Config(n_patients=2, seed=7))
        ref = sorted(w.patients)[0]
        a, b = w.clinicians[0], w.clinicians[1]
        w.pdp.open_case("case-x", a.id, ref)
        with self.assertRaises(Refusal):
            w.pdp.authorise(b, "case-x", ["condition"], w.now + 3600, "specialist-consult", w.now)


if __name__ == "__main__":
    unittest.main()
