# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Mahdi Akil
import unittest

from readreceipts.log import TransparencyLog, Witness, verify_head


def _fork(log: TransparencyLog) -> TransparencyLog:
    f = TransparencyLog(log.signer)
    for e in log.entries:
        f.append(e)
    return f


class TestLog(unittest.TestCase):
    def setUp(self):
        self.log = TransparencyLog()
        self.ws = [Witness(f"w{i}") for i in range(3)]
        self.pubs = {w.wid: w.pub for w in self.ws}

    def test_honest_extension_is_cosigned(self):
        for i in range(5):
            self.log.append(bytes([i]))
            head = self.log.publish(100 + i, self.ws)
            self.assertTrue(verify_head(head, self.log.pub, self.pubs, 3))

    def test_split_view_cannot_get_a_quorum(self):
        for i in range(4):
            self.log.append(bytes([i]))
        self.log.publish(100, self.ws)
        other = _fork(self.log)
        self.log.append(b"read by insider")
        self.assertTrue(verify_head(self.log.publish(101, self.ws), self.log.pub, self.pubs, 2))
        other.append(b"something else")
        self.assertFalse(verify_head(other.publish(102, self.ws), self.log.pub, self.pubs, 1))

    def test_one_colluding_witness_is_not_enough(self):
        for i in range(4):
            self.log.append(bytes([i]))
        self.log.publish(100, self.ws)
        rewritten = TransparencyLog(self.log.signer)
        for i in range(3):
            rewritten.append(bytes([i]))
        rewritten.append(b"rewritten")
        self.ws[0].honest = False
        head = rewritten.publish(101, self.ws)
        self.assertTrue(verify_head(head, self.log.pub, self.pubs, 1))
        self.assertFalse(verify_head(head, self.log.pub, self.pubs, 2))

    def test_head_signed_by_another_log_is_rejected(self):
        rogue = TransparencyLog()
        rogue.append(b"x")
        head = rogue.publish(100, self.ws)
        self.assertFalse(verify_head(head, self.log.pub, self.pubs, 0))


if __name__ == "__main__":
    unittest.main()
