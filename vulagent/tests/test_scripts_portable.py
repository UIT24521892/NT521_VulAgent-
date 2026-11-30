#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Test tính khả chuyển (Windows) của các script và `src/`, chạy được trên macOS/Linux.

Không có Windows thật nên mô phỏng ba khác biệt chính:
  1. stdout/stderr không phải UTF-8 khi redirect/pipe (cp1252): chạy subprocess với
     PYTHONIOENCODING=cp1252.
  2. Ghi text đổi "\\n" → "\\r\\n": thay `Path.write_text`, `Path.open`, `open` bằng bản dịch
     newline=None thành "\\r\\n", đúng như chế độ text trên Windows.
  3. Git `core.autocrlf=true` đổi file thành CRLF, và trình soạn thảo thêm BOM: tạo bản sao
     CRLF/BOM trong thư mục tạm.
Không gọi mạng, không gọi API, không ghi vào results/ hay configs/.
"""
import builtins
import contextlib
import hashlib
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

import analyze_errors  # noqa: E402
import compare_verification  # noqa: E402
import make_subset  # noqa: E402
import metrics  # noqa: E402
from pipeline import PromptStore  # noqa: E402


# ───────── Mô phỏng chế độ text của Windows khi ghi ─────────
_real_open = builtins.open
_real_path_open = pathlib.Path.open


def _win_newline(mode, newline):
    """Trên Windows, ghi text với newline=None dịch "\\n" → os.linesep = "\\r\\n"."""
    if "b" not in mode and any(c in mode for c in "wax+") and newline is None:
        return "\r\n"
    return newline


def _fake_open(file, mode="r", buffering=-1, encoding=None, errors=None, newline=None, *a, **k):
    return _real_open(file, mode, buffering, encoding, errors, _win_newline(mode, newline), *a, **k)


def _fake_path_open(self, mode="r", buffering=-1, encoding=None, errors=None, newline=None):
    return _real_path_open(self, mode, buffering, encoding, errors, _win_newline(mode, newline))


def _fake_write_text(self, data, encoding=None, errors=None, newline=None):
    with _fake_path_open(self, "w", encoding=encoding, errors=errors, newline=newline) as f:
        return f.write(data)


@contextlib.contextmanager
def windows_text_writes():
    with mock.patch.object(builtins, "open", _fake_open), \
         mock.patch.object(pathlib.Path, "open", _fake_path_open), \
         mock.patch.object(pathlib.Path, "write_text", _fake_write_text):
        yield


def run_main(module, argv):
    """Gọi main() của script trong tiến trình, giữ stdout/stderr; trả (mã thoát, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    code = 0
    with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(out), \
         contextlib.redirect_stderr(err):
        try:
            code = module.main() or 0
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


class EmulationSanityTest(unittest.TestCase):
    def test_emulation_really_translates(self):
        """Đối chứng: không truyền newline thì bản mô phỏng ghi CRLF (như Windows)."""
        with tempfile.TemporaryDirectory() as d, windows_text_writes():
            p = Path(d) / "x.txt"
            p.write_text("a\nb\n", encoding="utf-8")
            self.assertEqual(p.read_bytes(), b"a\r\nb\r\n")
            p.write_text("a\nb\n", encoding="utf-8", newline="\n")
            self.assertEqual(p.read_bytes(), b"a\nb\n")


# ───────── 1. stdout cp1252 ─────────
class Cp1252StdoutTest(unittest.TestCase):
    """Mỗi điểm vào CLI phải chạy xong khi stdout/stderr là cp1252 (Windows redirect/pipe)."""

    def run_cp1252(self, *args):
        env = dict(os.environ, PYTHONIOENCODING="cp1252")
        env.pop("PYTHONUTF8", None)
        return subprocess.run([sys.executable, *args], cwd=ROOT, env=env,
                              capture_output=True, timeout=120)

    def check(self, *args, expect_code=0, must_contain="", stream="stdout"):
        r = self.run_cp1252(*args)
        self.assertEqual(r.returncode, expect_code, r.stderr.decode("utf-8", "replace"))
        self.assertNotIn(b"UnicodeEncodeError", r.stderr)
        text = getattr(r, stream).decode("utf-8")   # setup_stdio → UTF-8, không phải cp1252
        self.assertIn(must_contain, text)

    def test_metrics_selftest(self):
        self.check("scripts/metrics.py", "--selftest", must_contain="✅ self-test PASS")

    def test_metrics_help(self):
        self.check("scripts/metrics.py", "--help", must_contain="Tính metric")

    def test_schema_selftest(self):
        self.check("src/schema.py", "--selftest", must_contain="✅ self-test PASS")

    def test_make_subset_help(self):
        self.check("scripts/make_subset.py", "--help", must_contain="Chọn tập con")

    def test_analyze_errors_help(self):
        self.check("scripts/analyze_errors.py", "--help", must_contain="Phân loại mẫu")

    def test_compare_verification_help(self):
        self.check("scripts/compare_verification.py", "--help", must_contain="Chấm pilot")

    def test_compare_verification_error_message(self):
        # parser.error() in tiếng Việt ra stderr rồi thoát mã 2.
        self.check("scripts/compare_verification.py", "--gt", "khong_co.jsonl", "--baseline", "x",
                   "--run", "khong_co_thu_muc", expect_code=2, must_contain="error", stream="stderr")

    def test_show_trace_usage(self):
        self.check("scripts/show_trace.py", expect_code=1, must_contain="lần ngược", stream="stderr")

    def test_show_trace_file(self):
        trace = {
            "idx": 7, "line": 7, "decision": "vulnerable",
            "provenance": {"backend": "scripted", "model": "m"},
            "stage_counts": {"detection_agents": 1, "candidates": 1, "retained": 1},
            "active_agents": ["AnalyzerAgent"],
            "candidates": [{"cwe": "CWE-787", "code_line": "3", "description": "ghi vượt → tràn"}],
            "issues": [{"cwe": "CWE-787", "verdict": "yes", "trigger_path": "đầu vào → a[i]",
                        "reason": "không kiểm biên"}],
            "warnings": [], "trace": [],
            "cost": {"llm_calls": 1, "prompt_chars": 1, "output_chars": 1,
                     "prompt_tokens": None, "completion_tokens": None},
        }
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "7_L7.json"
            p.write_text(json.dumps(trace, ensure_ascii=False), encoding="utf-8")
            self.check("scripts/show_trace.py", str(p), must_contain="QUYẾT ĐỊNH: VULNERABLE")


# ───────── 2. Kiểu xuống dòng khi ghi ─────────
class WriteNewlineTest(unittest.TestCase):
    def test_metrics_json_lf_csv_crlf(self):
        gt = {1: 1, 2: 0}
        pairs = [(1, 2)]
        preds = {1: 1, 2: 0}
        sm = metrics.sample_metrics(preds, gt)
        pm = metrics.pair_metrics(pairs, preds, gt)
        with tempfile.TemporaryDirectory() as d:
            prefix = Path(d) / "sub" / "t"
            out = io.StringIO()
            with windows_text_writes(), contextlib.redirect_stdout(out):
                metrics.write_outputs(prefix, sm, pm, 1.0, pairs, preds, gt, ["cảnh báo"], [], {})
            js = prefix.with_suffix(".json").read_bytes()
            self.assertNotIn(b"\r", js)
            self.assertIn("cảnh báo".encode("utf-8"), js)
            csv_bytes = prefix.with_suffix(".pairs.csv").read_bytes()
            # module csv ghi "\r\n" trên mọi hệ điều hành; các .pairs.csv đã commit là CRLF.
            self.assertEqual(csv_bytes.count(b"\r\n"), 2)
            self.assertNotIn(b"\r\r", csv_bytes)

    def test_compare_verification_out_lf(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "r.json"
            with windows_text_writes(), \
                 mock.patch.object(compare_verification, "compare", return_value={"a": [1, 2], "b": "đ"}):
                code, stdout, _ = run_main(compare_verification, [
                    "compare_verification.py", "--gt", "g", "--baseline", "b", "--run", "r",
                    "--out", str(out)])
            self.assertEqual(code, 0)
            data = out.read_bytes()
            self.assertNotIn(b"\r", data)
            self.assertTrue(data.endswith(b"}\n"))

    def test_make_subset_pairs_out_lf(self):
        lines = []
        for k in range(5):
            lines.append(json.dumps({"idx": 10 * k, "func": "f", "target": 1}) + "\n")
            lines.append(json.dumps({"idx": 10 * k + 1, "func": "g", "target": 0}) + "\n")
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "src.jsonl"
            src.write_bytes("".join(lines).encode("utf-8"))
            sub, pairs_out = Path(d) / "s.jsonl", Path(d) / "p.txt"
            with windows_text_writes():
                code, stdout, err = run_main(make_subset, [
                    "make_subset.py", "--src", str(src), "--out", str(sub), "--pairs-out", str(pairs_out),
                    "--n", "3", "--allow-other-source"])
            self.assertEqual(code, 0, err)
            self.assertNotIn(b"\r", pairs_out.read_bytes())
            self.assertNotIn(b"\r", sub.read_bytes())
            self.assertIn(hashlib.sha256(sub.read_bytes()).hexdigest(), stdout)
            # dòng "# nguồn:" luôn dùng dấu "/" (as_posix), kể cả khi đường dẫn ngoài ROOT.
            src_line = next(l for l in pairs_out.read_text(encoding="utf-8").splitlines()
                            if l.startswith("# nguồn:"))
            self.assertNotIn("\\", src_line)


# ───────── 3. Nguồn CRLF / BOM ─────────
def _fake_analyze_run(d: Path, gt_bytes: bytes):
    gt = d / "gt.jsonl"
    gt.write_bytes(gt_bytes)
    run = d / "run"
    (run / "traces").mkdir(parents=True)
    rec = {"idx": 1, "pred": 0, "stage_counts": {"candidates": 0}, "candidates": [], "issues": [],
           "trace": []}
    (run / "traces" / "1_L1.json").write_text(json.dumps(rec), encoding="utf-8")
    rec2 = dict(rec, idx=2)
    (run / "traces" / "2_L2.json").write_text(json.dumps(rec2), encoding="utf-8")
    return gt, run


class CrlfBomInputTest(unittest.TestCase):
    def test_prompt_hash_ignores_crlf(self):
        with tempfile.TemporaryDirectory() as d:
            lf, crlf = Path(d) / "lf", Path(d) / "crlf"
            lf.mkdir(), crlf.mkdir()
            body = "Phân tích hàm:\n{function_code}\n\nTrả JSON.\n".encode("utf-8")
            (lf / "MetaAgent.txt").write_bytes(body)
            (crlf / "MetaAgent.txt").write_bytes(body.replace(b"\n", b"\r\n"))
            h_lf, h_crlf = PromptStore(lf).sha256_all(), PromptStore(crlf).sha256_all()
            # File LF: đúng giá trị băm byte thô như trước khi sửa.
            self.assertEqual(h_lf, {"MetaAgent": hashlib.sha256(body).hexdigest()})
            self.assertEqual(h_crlf, h_lf)
            # Nội dung gửi model vốn đã giống nhau (read_text bỏ "\r").
            self.assertEqual(PromptStore(lf).get("MetaAgent"), PromptStore(crlf).get("MetaAgent"))

    def test_prompt_hash_key_order_case_sensitive(self):
        # Windows so sánh Path không phân biệt hoa thường → sẽ xếp "alpha" trước "Zeta".
        with tempfile.TemporaryDirectory() as d:
            for name in ("alpha.txt", "Zeta.txt"):
                (Path(d) / name).write_bytes(b"x\n")
            self.assertEqual(list(PromptStore(d).sha256_all()), ["Zeta", "alpha"])

    def test_real_prompt_hash_matches_manifest(self):
        up = ROOT / "upstream" / "VulAgent" / "Quickly reproduce the experiment" / "prompt_template"
        if not up.is_dir():
            self.skipTest("chưa có upstream/")
        h = PromptStore(up).sha256_all()
        agg = hashlib.sha256("\n".join(f"{k}:{v}" for k, v in sorted(h.items())).encode()).hexdigest()
        # experiment_manifest.yaml → prompt_hash (15 file, đo 2026-11-15)
        self.assertEqual(agg, "2763aca80df1362565a309211d5b32f6ab5e5d6863be67aa7ce8d6b94e67f9bf")

    def test_make_subset_refuses_crlf_source(self):
        lines = [json.dumps({"idx": 1, "target": 1}), json.dumps({"idx": 2, "target": 0})]
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "src.jsonl"
            src.write_bytes(("\r\n".join(lines) + "\r\n").encode())
            sub = Path(d) / "s.jsonl"
            # shasum lệch (không --allow-other-source): thông báo gợi ý autocrlf.
            code, _, err = run_main(make_subset, ["make_subset.py", "--src", str(src), "--out", str(sub),
                                                  "--pairs-out", str(Path(d) / "p.txt"), "--n", "1"])
            self.assertEqual(code, 2)
            self.assertIn("core.autocrlf=false", err)
            # Kể cả --allow-other-source cũng không âm thầm tạo tập con từ nguồn CRLF.
            code, _, err = run_main(make_subset, ["make_subset.py", "--src", str(src), "--out", str(sub),
                                                  "--pairs-out", str(Path(d) / "p.txt"), "--n", "1",
                                                  "--allow-other-source"])
            self.assertEqual(code, 2)
            self.assertIn("CRLF", err)
            self.assertFalse(sub.exists())

    def test_make_subset_lf_mismatch_has_no_crlf_hint(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "src.jsonl"
            src.write_bytes(b'{"idx": 1, "target": 1}\n{"idx": 2, "target": 0}\n')
            code, _, err = run_main(make_subset, ["make_subset.py", "--src", str(src),
                                                  "--out", str(Path(d) / "s.jsonl"),
                                                  "--pairs-out", str(Path(d) / "p.txt")])
            self.assertEqual(code, 2)
            self.assertIn("khác bản đã kiểm toán", err)
            self.assertNotIn("autocrlf", err)

    def test_compare_verification_hash_mismatch_hint(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            base, run = d / "base", d / "run"
            base.mkdir(), run.mkdir()
            preds = b'{"idx": 1, "pred": 1}\n'
            (base / "predictions.jsonl").write_bytes(preds)
            gt_lf = b'{"idx": 1, "target": 1}\n{"idx": 2, "target": 0}\n'
            config = {"variant": "verification_v2",
                      "baseline_predictions_sha256": hashlib.sha256(preds).hexdigest(),
                      "data_sha256": hashlib.sha256(gt_lf).hexdigest()}
            (run / "verification_config.json").write_text(json.dumps(config), encoding="utf-8")
            gt = d / "gt.jsonl"
            gt.write_bytes(gt_lf.replace(b"\n", b"\r\n"))
            with self.assertRaises(ValueError) as cm:
                compare_verification.compare(gt, base, run, pilot=False)
            self.assertIn("ground truth khác dữ liệu", str(cm.exception))
            self.assertIn("core.autocrlf=false", str(cm.exception))
            # Đối chứng CRLF cũng được gợi ý.
            (base / "predictions.jsonl").write_bytes(preds.replace(b"\n", b"\r\n"))
            with self.assertRaises(ValueError) as cm:
                compare_verification.compare(gt, base, run, pilot=False)
            self.assertIn("file đối chứng khác", str(cm.exception))
            self.assertIn("CRLF", str(cm.exception))
            # File LF lệch: không gợi ý CRLF (tránh chẩn đoán sai).
            self.assertEqual(compare_verification.crlf_hint(gt_lf), "")

    def test_metrics_reads_bom_crlf_inputs(self):
        gt_lines = [{"idx": 1, "target": 1, "cwe": "CWE-787"}, {"idx": 2, "target": 0, "cwe": "CWE-787"}]
        with tempfile.TemporaryDirectory() as d:
            gt = Path(d) / "gt.jsonl"
            gt.write_bytes(b"\xef\xbb\xbf" + "\r\n".join(json.dumps(o) for o in gt_lines).encode() + b"\r\n")
            g, order, dups = metrics.read_ground_truth(gt)
            self.assertEqual((g, order, dups), ({1: 1, 2: 0}, [1, 2], []))
            self.assertEqual(metrics.read_cwe(gt), {1: ["CWE-787"], 2: ["CWE-787"]})
            pred = Path(d) / "results.txt"
            pred.write_bytes(b"\xef\xbb\xbf1,1\r\n2,0\r\n")
            preds, bad, pdups, unknown = metrics.read_predictions_file(pred)
            self.assertEqual((preds, bad), ({1: 1, 2: 0}, 0))

    def test_analyze_errors_bom_gt_and_posix_run(self):
        gt_bytes = b"\xef\xbb\xbf" + b'{"idx": 1, "target": 1, "cwe": "CWE-787"}\r\n' \
                   b'{"idx": 2, "target": 0, "cwe": "CWE-787"}\r\n'
        with tempfile.TemporaryDirectory() as d:
            gt, run = _fake_analyze_run(Path(d), gt_bytes)
            prefix = Path(d) / "out.v1"
            with windows_text_writes():
                code, stdout, _ = run_main(analyze_errors, ["analyze_errors.py", "--gt", str(gt),
                                                            "--run", str(run), "--out", str(prefix)])
            self.assertEqual(code, 0)
            data = Path(str(prefix) + ".json").read_bytes()
            self.assertNotIn(b"\r", data)
            res = json.loads(data)
            # Mẫu idx=1 ở dòng đầu (có BOM) vẫn được đọc: FN thuộc nhóm 0.
            self.assertEqual(res["confusion"], {"FN": 1, "TN": 1})
            self.assertEqual(res["run"], run.as_posix())


class ShowTraceCliTest(unittest.TestCase):
    def run_show(self, *args):
        return subprocess.run([sys.executable, "scripts/show_trace.py", *args], cwd=ROOT,
                              env=dict(os.environ, PYTHONIOENCODING="cp1252"),
                              capture_output=True, timeout=60)

    def test_help_exit_zero(self):
        for flag in ("-h", "--help"):
            r = self.run_show(flag)
            self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))
            self.assertIn("lần ngược".encode("utf-8"), r.stdout)

    def test_missing_file_one_line_error(self):
        r = self.run_show("khong_co_trace.json")
        self.assertNotEqual(r.returncode, 0)
        err = r.stderr.decode("utf-8")
        self.assertNotIn("Traceback", err)
        self.assertEqual(len(err.strip().splitlines()), 1, err)
        self.assertIn("khong_co_trace.json", err)


class RunPipelineResumeTest(unittest.TestCase):
    """Chạy tiếp (resume) khi predictions.jsonl có ký tự U+2028 trong chuỗi: str.splitlines()
    tách ở ký tự này, nên trước khi sửa lần chạy thứ hai chết với JSONDecodeError."""

    PROMPTS = {
        "MetaAgent": "META {function_code}",
        "AnalyzerAgent": "ANALYZE {function_code}",
        "AggregatorAgent": "AGG {function_code} {all_agent_outputs}",
        "TriggerPlannerAgent": "PLAN {function_code} {report_text}",
        "UnifiedPrunerAgent": "PRUNE {function_code} {report_text} {code_context}",
        "FinalValidatorAgent": "FINAL {function_code} {full_report_text}",
    }

    def test_resume_with_u2028_in_record(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            prompts, replay, out = d / "prompts", d / "replay", d / "out"
            prompts.mkdir(), replay.mkdir()
            for name, text in self.PROMPTS.items():
                (prompts / f"{name}.txt").write_text(text, encoding="utf-8")
            agg = {"vulnerability_reported": True,
                   "confirmed_issues": [{"cwe": "CWE-78", "code_line": "2", "description": "d"}]}
            final = json.dumps({"reported_issues": [{
                "cwe": "CWE-78", "code_line": "2", "trigger_path": "A1 -> L2",
                "Is it valid?": "Yes", "Reason for judgment": "dòng 1 dòng 2\u0085hết"}]},
                ensure_ascii=False)
            for idx in (11, 12):
                fx = {"MetaAgent": '{"activated_agents":["AnalyzerAgent"]}',
                      "AnalyzerAgent": json.dumps(agg), "AggregatorAgent": agg,
                      "TriggerPlannerAgent": '{"confirmed_issues":[{"cwe":"CWE-78"}]}',
                      "FinalValidatorAgent": {"vulnerability_reported": True, "per_issue_reports": [{
                          "ProtectionAgent_output": '{"confirmed_issues":[{"cwe":"CWE-78"}]}',
                          "FinalValidatorAgent_raw": final}]},
                      "final_vulnerability_reported": True}
                (replay / f"sub_{idx}_full.json").write_text(json.dumps(fx, ensure_ascii=False),
                                                             encoding="utf-8")
            data = d / "data.jsonl"
            data.write_text("".join(json.dumps({"idx": i, "func": "void f(char *c) {\n  system(c);\n}",
                                                "target": 1}) + "\n" for i in (11, 12)),
                            encoding="utf-8")

            def run(*extra):
                return subprocess.run([sys.executable, str(ROOT / "scripts" / "run_pipeline.py"),
                                       "--data", str(data), "--replay-dir", str(replay),
                                       "--prompts", str(prompts), "--out", str(out), *extra],
                                      capture_output=True, timeout=120)

            r = run("--ids", "11")
            self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))
            pred = out / "predictions.jsonl"
            first = pred.read_bytes()
            self.assertIn(" ".encode("utf-8"), first)      # ensure_ascii=False giữ nguyên ký tự
            self.assertGreater(len(first.decode("utf-8").splitlines()), 1)   # str.splitlines tách đôi

            r = run()
            self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))
            self.assertIn("Đã chạy 1 mẫu".encode("utf-8"), r.stdout)
            body = pred.read_bytes()
            self.assertTrue(body.startswith(first))             # dòng đã xong không bị ghi lại
            rows = [json.loads(l) for l in body.split(b"\n") if l.strip()]
            self.assertEqual([(x["idx"], x["line"]) for x in rows], [(11, 1), (12, 2)])

            # File CRLF (vd đã qua Git autocrlf) vẫn nhận đúng dòng đã xong.
            pred.write_bytes(body.replace(b"\n", b"\r\n"))
            r = run()
            self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))
            self.assertIn("Đã chạy 0 mẫu".encode("utf-8"), r.stdout)


if __name__ == "__main__":
    unittest.main()
