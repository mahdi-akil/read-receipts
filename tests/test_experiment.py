# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Mahdi Akil
import json
import tempfile
import unittest
from pathlib import Path

from readreceipts.experiment import main


class TestExperiment(unittest.TestCase):
    def test_small_run_writes_results_and_holds(self):
        with tempfile.TemporaryDirectory() as d:
            code = main(["--trials", "3", "--reads", "30", "--control-trials", "4", "--out", d])
            res = json.loads((Path(d) / "results.json").read_text())
        self.assertEqual(code, 0, res["verdict"])
        self.assertTrue(res["verdict"].startswith("CLAIM HOLDS"))


if __name__ == "__main__":
    unittest.main()
