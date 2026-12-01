#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Test chạy đa nền tảng (task W1): src/portable.py và các điểm Windows của scripts/run_pipeline.py.
Không cần mạng, không gọi API, không cần repo gốc; mọi file ghi ra nằm trong thư mục tạm.
Nhánh Windows được giả lập (module `msvcrt` giả, `fcntl` bị chặn); chưa thay cho chạy trên Windows thật.
Chạy: python3 -m unittest discover -s tests -v   (từ thư mục vulagent/)
"""
import ast
import hashlib
import importlib
import io
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

import portable  # noqa: E402

SCRIPT = ROOT / "scripts" / "run_pipeline.py"
TEXT = "✅ Đã chạy — tiếng Việt"


def import_run_pipeline_without_fcntl():
    """Import lại run_pipeline khi `import fcntl` bị chặn (giống Windows)."""
    saved = sys.modules.pop("run_pipeline", None)
    try:
        with mock.patch.dict(sys.modules, {"fcntl": None}):
            return importlib.import_module("run_pipeline")
    finally:
        if saved is not None:
            sys.modules["run_pipeline"] = saved


class SetupStdioTest(unittest.TestCase):
    def test_cp1252_stdout_becomes_utf8(self):
        out_buf, err_buf = io.BytesIO(), io.BytesIO()
        out = io.TextIOWrapper(out_buf, encoding="cp1252")
        err = io.TextIOWrapper(err_buf, encoding="cp1252")
        with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
            with self.assertRaises(UnicodeEncodeError):
                print(TEXT, flush=True)               # trạng thái lỗi trước khi sửa
            portable.setup_stdio()
            portable.setup_stdio()                    # gọi lần hai vẫn an toàn
            print(TEXT, flush=True)
            print(TEXT, file=sys.stderr, flush=True)
        self.assertEqual(out.encoding.lower().replace("_", "-"), "utf-8")
        self.assertIn(TEXT.encode("utf-8"), out_buf.getvalue())
        self.assertIn(TEXT.encode("utf-8"), err_buf.getvalue())

    def test_streams_without_reconfigure(self):
        class WriteOnly:
            def write(self, s):
                return len(s)

        for stream in (io.StringIO(), WriteOnly(), None):
            with self.subTest(stream=type(stream).__name__):
                with mock.patch.object(sys, "stdout", stream), mock.patch.object(sys, "stderr", stream):
                    portable.setup_stdio()
                    portable.setup_stdio()

    def test_reconfigure_error_is_swallowed(self):
        stream = mock.Mock()
        stream.reconfigure.side_effect = io.UnsupportedOperation("detached")
        with mock.patch.object(sys, "stdout", stream), mock.patch.object(sys, "stderr", stream):
            portable.setup_stdio()
        stream.reconfigure.assert_called_with(encoding="utf-8")


class FakeMsvcrt(types.ModuleType):
    """Giả lập `msvcrt.locking`: khóa vùng byte tính từ con trỏ hiện tại của fd, lỗi → OSError."""
    LK_UNLCK, LK_LOCK, LK_NBLCK = 0, 1, 2

    def __init__(self):
        super().__init__("msvcrt")
        self.held = {}      # (dev, ino, offset) -> fd đang giữ
        self.calls = []

    def locking(self, fd, mode, nbytes):
        st = os.fstat(fd)
        offset = os.lseek(fd, 0, os.SEEK_CUR)
        self.calls.append((mode, offset, nbytes))
        key = (st.st_dev, st.st_ino, offset)
        if mode == self.LK_NBLCK:
            if key in self.held and self.held[key] != fd:
                raise PermissionError(13, "Permission denied")
            self.held[key] = fd
        elif mode == self.LK_UNLCK:
            if self.held.get(key) != fd:
                raise PermissionError(13, "Permission denied")
            del self.held[key]
        else:
            raise AssertionError("chỉ dùng chế độ không chặn")


class LockTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.lock_path = Path(self.tmp.name) / ".verification.lock"

    def tearDown(self):
        self.tmp.cleanup()

    def _second_handle_refused(self):
        with self.lock_path.open("a") as a, self.lock_path.open("a") as b:
            portable.lock_exclusive_nonblocking(a)
            with self.assertRaises(BlockingIOError):
                portable.lock_exclusive_nonblocking(b)
            portable.unlock(a)
            portable.lock_exclusive_nonblocking(b)       # đã mở khóa → handle khác khóa được
            portable.unlock(b)
        portable.unlock(a)                               # file đã đóng: không lỗi

    @unittest.skipIf(os.name == "nt", "nhánh fcntl chỉ có trên POSIX")
    def test_posix_flock_second_handle_refused(self):
        self.assertFalse(portable.IS_WINDOWS)
        self._second_handle_refused()

    def test_windows_branch_with_fake_msvcrt(self):
        self.lock_path.write_text("dữ liệu cũ\n", encoding="utf-8")   # con trỏ "a" nằm ở cuối file
        fake = FakeMsvcrt()
        with mock.patch.object(portable, "IS_WINDOWS", True), \
                mock.patch.dict(sys.modules, {"msvcrt": fake, "fcntl": None}):
            self._second_handle_refused()
        self.assertTrue(fake.calls)
        self.assertTrue(all(off == 0 and n == 1 for _, off, n in fake.calls), fake.calls)
        self.assertEqual(fake.held, {})

    @unittest.skipIf(os.name == "nt", "nhánh fcntl chỉ có trên POSIX")
    def test_posix_oserror_is_normalised(self):
        fake_fcntl = types.SimpleNamespace(LOCK_EX=2, LOCK_NB=4, LOCK_UN=8,
                                           flock=mock.Mock(side_effect=PermissionError(13, "x")))
        with mock.patch.dict(sys.modules, {"fcntl": fake_fcntl}), self.lock_path.open("a") as f:
            with self.assertRaises(BlockingIOError):
                portable.lock_exclusive_nonblocking(f)


class PathTest(unittest.TestCase):
    def test_posix_str_keeps_posix_value(self):
        for s in ("upstream/VulAgent/Dataset/x.jsonl", "/abs/With contetxt/Qwen3", "results/raw/a"):
            self.assertEqual(portable.posix_str(Path(s)), str(Path(s)) if os.name != "nt" else s)

    def test_path_from_meta_accepts_both_separators(self):
        self.assertEqual(portable.path_from_meta("data\\sub\\x.jsonl"), Path("data/sub/x.jsonl"))
        self.assertEqual(portable.path_from_meta("data/sub/x.jsonl"), Path("data/sub/x.jsonl"))
        with mock.patch.object(portable, "IS_WINDOWS", True):
            self.assertEqual(portable.path_from_meta("a/b").as_posix(), "a/b")


class RunPipelineWindowsTest(unittest.TestCase):
    def test_import_without_fcntl(self):
        rp = import_run_pipeline_without_fcntl()
        self.assertTrue(callable(rp.main))
        self.assertNotIn("fcntl", vars(rp))

    def test_env_file_with_bom_and_crlf(self):
        rp = import_run_pipeline_without_fcntl()
        with tempfile.TemporaryDirectory() as d:
            env = Path(d) / ".env"
            env.write_bytes(b'\xef\xbb\xbfW1_TEST_FIRST=abc\r\n# chu thich\r\nW1_TEST_SECOND="x y"\r\n')
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("W1_TEST_FIRST", None)
                os.environ.pop("W1_TEST_SECOND", None)
                rp.load_env_file(env)
                self.assertEqual(os.environ.get("W1_TEST_FIRST"), "abc")
                self.assertEqual(os.environ.get("W1_TEST_SECOND"), "x y")
                self.assertFalse(any(k.startswith("﻿") for k in os.environ))

    def test_baseline_meta_written_on_windows(self):
        """run_meta.json do Windows ghi (dấu \\, predictions CRLF) vẫn đọc được."""
        rp = import_run_pipeline_without_fcntl()
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            (base / "data" / "sub").mkdir(parents=True)
            (base / "data" / "sub" / "x.jsonl").write_text("{}\n", encoding="utf-8")
            run = base / "baseline"
            run.mkdir()
            (run / "run_meta.json").write_text(json.dumps({
                "backend": "api", "provider": "anthropic", "model": "m", "skip": [],
                "data": "data\\sub\\x.jsonl"}), encoding="utf-8")
            rec = {"line": 1, "idx": 5, "pred": 1, "error": None,
                   "provenance": {"model": "m"}, "candidates": []}
            raw = (json.dumps(rec) + "\r\n").encode("utf-8")
            (run / "predictions.jsonl").write_bytes(raw)
            cwd = os.getcwd()
            os.chdir(base)
            try:
                baseline, digest = rp.load_verification_baseline(
                    run, Path("data/sub/x.jsonl"), "anthropic", "m")
            finally:
                os.chdir(cwd)
        self.assertEqual(list(baseline), [1])
        self.assertEqual(digest, hashlib.sha256(raw).hexdigest())

    def test_text_writes_force_lf(self):
        """Mọi lệnh ghi text trong run_pipeline.py phải có newline="\\n" (tránh \\r\\n trên Windows)."""
        tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
        checked = 0
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            kw = {k.arg: k.value for k in node.keywords}
            is_write = node.func.attr == "write_text"
            if node.func.attr == "open":
                mode = node.args[0].value if node.args and isinstance(node.args[0], ast.Constant) else "r"
                is_write = any(c in mode for c in "wax") and "b" not in mode and "encoding" in kw
            if is_write:
                checked += 1
                nl = kw.get("newline")
                self.assertTrue(isinstance(nl, ast.Constant) and nl.value == "\n",
                                f"dòng {node.lineno}: thiếu newline='\\n'")
        self.assertGreaterEqual(checked, 4)


class RunPipelineEndToEndTest(unittest.TestCase):
    """Chạy run_pipeline.py --backend replay trên dữ liệu giả, giả lập điều kiện Windows:
    stdout cp1252, không có fcntl, file ID và data có BOM + CRLF."""

    PROMPTS = {
        "MetaAgent": "META {function_code}",
        "AnalyzerAgent": "ANALYZE {function_code}",
        "AggregatorAgent": "AGG {function_code} {all_agent_outputs}",
        "TriggerPlannerAgent": "PLAN {function_code} {report_text}",
        "UnifiedPrunerAgent": "PRUNE {function_code} proj={proj} name={name} {report_text} ctx={code_context}",
        "FinalValidatorAgent": "FINAL {function_code} proj={proj} {full_report_text}",
    }

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.prompts = d / "prompts"
        self.prompts.mkdir()
        for name, text in self.PROMPTS.items():
            (self.prompts / f"{name}.txt").write_text(text, encoding="utf-8")
        self.replay = d / "replay"
        self.replay.mkdir()
        agg = {"vulnerability_reported": True,
               "confirmed_issues": [{"cwe": "CWE-78", "code_line": "2", "description": "d"}]}
        final = json.dumps({"reported_issues": [{
            "cwe": "CWE-78", "code_line": "2", "trigger_path": "A1 -> L2: system(cmd)",
            "Is it valid?": "Yes", "Reason for judgment": "không có guard — ✅"}]}, ensure_ascii=False)
        for idx in (11, 12):
            fx = {"MetaAgent": '{"activated_agents":["AnalyzerAgent"]}',
                  "AnalyzerAgent": json.dumps(agg), "AggregatorAgent": agg,
                  "TriggerPlannerAgent": '{"confirmed_issues":[{"cwe":"CWE-78","trigger_path":"A1 -> L2"}]}',
                  "FinalValidatorAgent": {"vulnerability_reported": True, "per_issue_reports": [{
                      "ProtectionAgent_output": '{"confirmed_issues":[{"cwe":"CWE-78"}]}',
                      "FinalValidatorAgent_raw": final}]},
                  "final_vulnerability_reported": True}
            (self.replay / f"sub_{idx}_full.json").write_text(json.dumps(fx, ensure_ascii=False),
                                                              encoding="utf-8")
        self.data = d / "data.jsonl"
        lines = [json.dumps({"idx": i, "func": "def f(cmd):\n    os.system(cmd)", "target": 1})
                 for i in (11, 12, 13)]
        self.data.write_bytes(b"\xef\xbb\xbf" + "\r\n".join(lines).encode("utf-8") + b"\r\n")
        self.ids = d / "ids.txt"
        # BOM dính vào ID đầu tiên: nếu không bỏ BOM thì mẫu 11 bị loại
        self.ids.write_bytes(b"\xef\xbb\xbf11\r\n# danh s\xc3\xa1ch\r\n12\r\n")
        self.out = d / "out"

    def tearDown(self):
        self.tmp.cleanup()

    def run_script(self, *extra):
        code = ("import runpy, sys; sys.modules['fcntl'] = None; sys.argv = sys.argv[1:]; "
                "runpy.run_path(sys.argv[0], run_name='__main__')")
        env = dict(os.environ, PYTHONIOENCODING="cp1252")
        return subprocess.run([sys.executable, "-c", code, str(SCRIPT), *extra],
                              capture_output=True, env=env, timeout=120)

    def test_help_under_cp1252(self):
        p = self.run_script("--help")
        self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))
        self.assertIn("Chạy pipeline".encode("utf-8"), p.stdout)

    def test_replay_run_without_fcntl_cp1252_bom_crlf(self):
        p = self.run_script("--data", str(self.data), "--replay-dir", str(self.replay),
                            "--prompts", str(self.prompts), "--ids-file", str(self.ids),
                            "--out", str(self.out))
        self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))
        self.assertIn("Đã chạy 2 mẫu".encode("utf-8"), p.stdout)
        preds = [json.loads(l) for l in (self.out / "predictions.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertEqual([(r["idx"], r["line"], r["decision"]) for r in preds],
                         [(11, 1, "vulnerable"), (12, 2, "vulnerable")])
        self.assertEqual(preds[0]["provenance"]["fixture"], "sub_11_full.json")
        written = [self.out / "predictions.jsonl", self.out / "run_meta.json",
                   *sorted((self.out / "traces").iterdir())]
        self.assertEqual(len(written), 4)
        for f in written:
            self.assertNotIn(b"\r", f.read_bytes(), f.name)
        meta = json.loads((self.out / "run_meta.json").read_text(encoding="utf-8"))
        for key in ("data", "replay_dir", "prompt_dir"):
            self.assertNotIn("\\", meta[key])
            self.assertEqual(Path(meta[key]).resolve(), Path(getattr(self, {
                "data": "data", "replay_dir": "replay", "prompt_dir": "prompts"}[key])).resolve())


class RealLockAcrossProcessesTest(unittest.TestCase):
    """Khóa THẬT của hệ điều hành đang chạy (fcntl trên POSIX, msvcrt trên Windows), giữa hai tiến trình.

    Không giả lập gì: trên job `windows-latest` của CI, đây là test duy nhất đi qua `msvcrt.locking` thật."""

    CHILD = (
        "import sys\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "import portable\n"
        "f = open(sys.argv[2], 'a')\n"
        "try:\n"
        "    portable.lock_exclusive_nonblocking(f)\n"
        "    print('LOCKED')\n"
        "except BlockingIOError:\n"
        "    print('BLOCKED')\n"
    )

    def _child(self, lock_path: Path) -> str:
        out = subprocess.run([sys.executable, "-c", self.CHILD, str(ROOT / "src"), str(lock_path)],
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout.strip()

    def test_second_process_blocked_until_unlock(self):
        with tempfile.TemporaryDirectory() as d:
            lock_path = Path(d) / ".verification.lock"
            with lock_path.open("a") as f:
                portable.lock_exclusive_nonblocking(f)
                self.assertEqual(self._child(lock_path), "BLOCKED")
                portable.unlock(f)
                self.assertEqual(self._child(lock_path), "LOCKED")
            # tiến trình con đã thoát thì khóa của nó phải được nhả
            with lock_path.open("a") as f:
                portable.lock_exclusive_nonblocking(f)
                portable.unlock(f)


if __name__ == "__main__":
    unittest.main()
