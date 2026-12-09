# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Mahdi Akil
import unittest
from dataclasses import replace

from readreceipts.world import Config, World


class TestMonitor(unittest.TestCase):
    def test_receipt_reaches_the_right_patient_only(self):
        w = World(Config(n_patients=3, seed=5))
        ref, _, reader, bundle, cat = w.random_consult()
        self.assertIsNotNone(w.honest_read(reader, bundle, cat).plaintext)
        w.advance(60)
        w.log.publish(w.now, w.witnesses)
        st = w.monitor(ref).check(w.log, w.now)
        self.assertEqual([(x.reader_id, x.category) for x in st.receipts], [(reader.id, cat)])
        self.assertEqual(st.flags, [])
        for other in w.patients:
            if other != ref:
                self.assertEqual(w.monitor(other).check(w.log, w.now).receipts, [])

    def test_stale_and_uncosigned_heads_are_flagged(self):
        w = World(Config(n_patients=2, seed=8))
        ref = sorted(w.patients)[0]
        w.advance(2 * 3600)
        self.assertIn("HEAD_STALE", [f.code for f in w.monitor(ref).check(w.log, w.now).flags])
        head = w.log.publish(w.now, [])  # no witnesses
        w.log.latest = replace(head, cosigs=())
        self.assertIn("HEAD_NOT_COSIGNED", [f.code for f in w.monitor(ref).check(w.log, w.now).flags])

    def test_a_log_that_goes_silent_is_reported_within_eleven_minutes(self):
        class Silent:
            def latest_head(self):
                return None

        w = World(Config(n_patients=2, seed=11))
        ref = sorted(w.patients)[0]
        mon = w.monitor(ref)
        w.log.publish(w.now, w.witnesses)
        mon.check(w.log, w.now)  # one good check, then silence
        warned_at = None
        for minute in range(1, 61):
            w.advance(60)
            mon.check(Silent(), w.now)
            if warned_at is None and any(f.code == "LOG_UNVERIFIABLE" for f in mon.state.flags):
                warned_at = minute
        self.assertEqual(warned_at, 11)
        self.assertEqual([f.code for f in mon.state.flags], ["LOG_UNVERIFIABLE"])  # one warning per outage


if __name__ == "__main__":
    unittest.main()
