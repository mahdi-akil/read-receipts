# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Mahdi Akil
import json
import os
import unittest

from readreceipts.crypto import EncKey
from readreceipts.log import verify_head
from readreceipts.merkle import MerkleTree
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

    def test_hospital_cannot_send_the_receipt_to_a_key_or_tag_of_its_own(self):
        for swap_key, swap_tags, code in [(True, False, "PATIENT_KEY_MISMATCH"), (False, True, "PATIENT_TAG_MISMATCH"), (True, True, "PATIENT_KEY_MISMATCH")]:
            w = World(Config(n_patients=2, seed=9))
            ref, delegator, reader, _, cat = w.random_consult()
            real = w.patients[ref]
            pub = EncKey().pub if swap_key else real.enc.pub
            tag_key = os.urandom(32) if swap_tags else real.tag_key
            w.pdp.register_patient(ref, pub, tag_key)  # the hospital's policy point signs the consult with these
            bundle = w.open_consult(ref, delegator, reader, [cat])
            w.pdp.register_patient(ref, real.enc.pub, real.tag_key)
            r = w.honest_read(reader, bundle, cat)
            self.assertIsNone(r.plaintext)
            self.assertTrue(all(x.endswith(code) for x in r.refusals), r.refusals)

    def test_one_dishonest_witness_cannot_get_two_histories_cosigned(self):
        for n, q, split_possible in [(4, 3, False), (3, 2, True)]:
            w = World(Config(n_patients=2, seed=10, n_witnesses=n, quorum=q))
            bad, honest = w.witnesses[0], w.witnesses[1:]
            bad.honest = False
            fork = type(w.log)(w.log.signer)  # same log key, same history so far
            fork.entries, fork.tree = list(w.log.entries), MerkleTree()
            fork.tree.leaves = list(w.log.tree.leaves)
            w.log.append(b"entry shown to the trustees")
            a = w.log.publish(w.now, [bad] + honest[: q - 1])  # the log asks just enough witnesses
            fork.append(b"history shown to the patient")
            b = fork.publish(w.now, w.witnesses)  # then asks everyone for the other history
            self.assertTrue(verify_head(a, w.log.pub, w.witness_pubs, q))
            self.assertEqual(verify_head(b, w.log.pub, w.witness_pubs, q), split_possible, (n, q))


if __name__ == "__main__":
    unittest.main()
