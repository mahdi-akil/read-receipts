# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Mahdi Akil
import itertools
import os
import unittest

from readreceipts.crypto import EncKey, SigningKey, reseal_matches, seal, shamir_combine, shamir_split, verify_sig


class TestCrypto(unittest.TestCase):
    def test_shamir_3_of_5(self):
        s = os.urandom(32)
        sh = shamir_split(s, 3, 5)
        for c in itertools.combinations(sh, 3):
            self.assertEqual(shamir_combine(list(c)), s)
        for c in itertools.combinations(sh, 2):
            self.assertNotEqual(shamir_combine(list(c)), s)

    def test_seal_is_checkable_by_reencryption(self):
        k = EncKey()
        ct, r = seal(k.pub, b"receipt", b"label")
        self.assertEqual(k.open(ct, b"label"), b"receipt")
        self.assertTrue(reseal_matches(k.pub, b"receipt", b"label", r, ct))
        self.assertFalse(reseal_matches(k.pub, b"receipT", b"label", r, ct))
        self.assertFalse(reseal_matches(EncKey().pub, b"receipt", b"label", r, ct))
        self.assertFalse(reseal_matches(k.pub, b"receipt", b"other", r, ct))

    def test_signatures(self):
        sk = SigningKey()
        sig = sk.sign(b"m")
        self.assertTrue(verify_sig(sk.pub, b"m", sig))
        self.assertFalse(verify_sig(sk.pub, b"n", sig))
        self.assertFalse(verify_sig(SigningKey().pub, b"m", sig))


if __name__ == "__main__":
    unittest.main()
