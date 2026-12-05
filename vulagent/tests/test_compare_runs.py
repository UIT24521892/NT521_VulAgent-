#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Test offline cho scripts/compare_runs.py bằng dữ liệu giả 2 cặp. Không gọi API."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "compare_runs.py"
DEC = {0: "benign", 1: "vulnerable", None: "unknown"}


def write_run(d: Path, preds: dict, cands: dict, reason: str = ""):
    (d / "traces").mkdir(parents=True)
    with (d / "predictions.jsonl").open("w", encoding="utf-8", newline="\n") as f:
        for idx, p in preds.items():
            f.write(json.dumps({"id": str(idx), "idx": idx, "pred": p, "decision": DEC[p],
                                "stage_counts": {"candidates": cands[idx]},
                                "provenance": {"variant": "validator_rule_v3"}}) + "\n")
    tr = {"trace": [{"agent": "FinalValidatorAgent", "output": reason}]}
    (d / "traces" / "1_L1.json").write_text(json.dumps(tr), encoding="utf-8")


class TestCompareRuns(unittest.TestCase):
    def test_counts_transitions_mcnemar(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            gt = t / "gt.jsonl"
            gt.write_text("".join(json.dumps({"idx": i, "target": y}) + "\n"
                                  for i, y in [(1, 1), (2, 0), (3, 1), (4, 0)]), encoding="utf-8")
            cands = {1: 2, 2: 1, 3: 0, 4: 1}
            # đối chứng: cặp 1 cả hai benign (FN idx1 có candidate), cặp 2 cả hai benign (FN idx3 không candidate)
            write_run(t / "base", {1: 0, 2: 0, 3: 0, 4: 0}, cands)
            # lượt mới: cặp 1 thành P-C, cặp 2 thành P-R; idx 4 unknown
            write_run(t / "run", {1: 1, 2: 0, 3: 0, 4: None}, cands,
                      reason="The contradicted assumption is not necessary for triggering.")
            out = t / "cmp.json"
            subprocess.run([sys.executable, str(SCRIPT), "--gt", str(gt), "--base", str(t / "base"),
                            "--run", str(t / "run"), "--out", str(out)],
                           check=True, capture_output=True, env={"PYTHONIOENCODING": "utf-8", **_env()})
            r = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(r["base_summary"]["FN_candidates_rejected"], 1)
            self.assertEqual(r["run_summary"]["FN_candidates_rejected"], 0)
            self.assertEqual(r["run_summary"]["P_C"], 1)
            self.assertEqual(r["run_summary"]["P_C_minus_P_R"], 1)
            self.assertEqual(r["run_summary"]["unknown"], 1)
            self.assertEqual(r["run_summary"]["pairs_missing"], 1)
            self.assertEqual(r["pair_transitions"], {"cả hai benign -> P-C": 1, "cả hai benign -> thiếu": 1})
            self.assertEqual(r["mcnemar"]["only_run_correct"], 1)
            self.assertEqual(r["mcnemar"]["only_base_correct"], 0)
            self.assertEqual(r["mcnemar"]["excluded_unknown"], 1)
            self.assertEqual(r["not_necessary_mentions"]["samples"], 1)


def _env():
    import os
    return {k: v for k, v in os.environ.items() if k != "PYTHONIOENCODING"}


if __name__ == "__main__":
    unittest.main()
