#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Test offline cho scripts/combine_predictions.py bằng dữ liệu giả (2 cặp). Không gọi API."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

import combine_predictions as cp  # noqa: E402
import metrics  # noqa: E402

DEC = {0: "benign", 1: "vulnerable", None: "unknown"}


def write_preds(path, d):
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for idx, v in d.items():
            f.write(json.dumps({"id": str(idx), "idx": idx, "decision": DEC[v], "pred": v}) + "\n")


def write_gt(path):
    # cặp (1,2) và (3,4): vuln trước, fixed sau
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for idx, t in [(1, 1), (2, 0), (3, 1), (4, 0)]:
            f.write(json.dumps({"idx": idx, "target": t}) + "\n")


class TestCombine(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.d = Path(self._t.name)
        self.addCleanup(self._t.cleanup)

    def run_combine(self, A, B, rule="or", policy="fallback"):
        a, b = self.d / "a.jsonl", self.d / "b.jsonl"
        write_preds(a, A)
        write_preds(b, B)
        out = self.d / "out"
        rows, meta = cp.combine(a, b, rule, policy, out)
        return rows, meta, out

    def test_rejects_malformed_rows(self):
        """Dòng không thuộc ba dạng hợp lệ (0/benign, 1/vulnerable, null/unknown) hoặc thiếu idx số → dừng."""
        bad_rows = [
            {"idx": 1, "decision": "vulnerable", "pred": "1"},
            {"idx": 1, "decision": "vulnerable", "pred": None},
            {"idx": 1, "decision": "benign", "pred": 1},
            {"id": "1", "decision": "benign", "pred": 0},
        ]
        for row in bad_rows:
            path = self.d / "bad.jsonl"
            path.write_text(json.dumps(row) + "\n", encoding="utf-8")
            with self.assertRaises(SystemExit, msg=str(row)):
                cp.load(path)

    def test_truth_table(self):
        A = {1: 0, 2: 0, 3: 1, 4: 1}
        B = {1: 0, 2: 1, 3: 0, 4: 1}
        r_or, _, _ = self.run_combine(A, B, "or")
        r_and, _, _ = self.run_combine(A, B, "and")
        self.assertEqual([r["pred"] for r in r_or], [0, 1, 1, 1])
        self.assertEqual([r["pred"] for r in r_and], [0, 0, 0, 1])
        self.assertEqual(r_or[1]["provenance"]["sources"], {"A": "benign", "B": "vulnerable"})
        self.assertEqual(r_or[1]["decision"], "vulnerable")

    def test_fallback_and_unknown(self):
        A = {1: None, 2: 0, 3: None, 4: 1}
        B = {1: 1, 2: None, 3: None, 4: 0}
        rows, meta, out = self.run_combine(A, B, "or", "fallback")
        self.assertEqual([r["pred"] for r in rows], [1, 0, None, 1])
        self.assertEqual(rows[2]["decision"], "unknown")
        self.assertEqual(meta["fallback_idx"], [1, 2])
        self.assertEqual(json.loads((out / "combine_meta.json").read_text(encoding="utf-8"))["n_fallback"], 2)
        rows, meta, _ = self.run_combine(A, B, "or", "unknown")
        self.assertEqual([r["pred"] for r in rows], [None, None, None, 1])
        self.assertEqual(meta["n_fallback"], 0)

    def test_idx_mismatch_errors(self):
        with self.assertRaises(SystemExit):
            self.run_combine({1: 0, 2: 0}, {1: 0, 3: 0})

    def test_metrics_reads_output(self):
        gt = self.d / "gt.jsonl"
        write_gt(gt)
        # A: TP, TN | FN, TN ; B: FN, FP | TP, TN -> OR: TP, FP | TP, TN
        rows, _, out = self.run_combine({1: 1, 2: 0, 3: 0, 4: 0}, {1: 0, 2: 1, 3: 1, 4: 0}, "or")
        p = out / "predictions.jsonl"
        preds, bad, dups, unk = metrics.read_predictions_file(p)
        self.assertEqual((preds, bad, dups, unk), ({1: 1, 2: 1, 3: 1, 4: 0}, 0, [], []))
        g, order, _ = metrics.read_ground_truth(gt)
        sm = metrics.sample_metrics(preds, g)
        self.assertEqual((sm["TP"], sm["FP"], sm["FN"], sm["TN"]), (2, 1, 0, 1))
        pm = metrics.pair_metrics(metrics.build_pairs(order, g)[0], preds, g)
        self.assertEqual((pm["skip"]["P_C"], pm["skip"]["P_R"]), (1, 0))  # cặp 3-4 đúng cả hai; cặp 1-2: vuln đúng, fixed sai
        # subprocess + stdout cp1252 (Windows-like)
        r = subprocess.run([sys.executable, str(ROOT / "scripts" / "metrics.py"), "--gt", str(gt), "--pred", str(p),
                            "--out", str(self.d / "tab")], capture_output=True, env={**__import__("os").environ,
                            "PYTHONIOENCODING": "cp1252"})
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))

    def test_mcnemar(self):
        gt = self.d / "gt.jsonl"
        write_gt(gt)
        p1, p2 = self.d / "p1.jsonl", self.d / "p2.jsonl"
        write_preds(p1, {1: 1, 2: 0, 3: 1, 4: 0})  # tất cả đúng
        write_preds(p2, {1: 0, 2: 1, 3: 1, 4: None})  # sai, sai, đúng, unknown(loại)
        res = cp.mcnemar_files(gt, p1, p2)
        self.assertEqual((res["n"], res["excluded"], res["only_first_correct"], res["only_second_correct"]),
                         (3, 1, 2, 0))
        self.assertAlmostEqual(res["p_value"], 0.5)  # 2*P[X<=0], n=2 -> 2*0.25


if __name__ == "__main__":
    unittest.main()
