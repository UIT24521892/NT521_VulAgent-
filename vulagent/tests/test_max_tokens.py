#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Test cờ `--max-tokens` của scripts/run_pipeline.py.

Không gọi mạng, không cần gói `anthropic`/`openai`: hai gói được thay bằng module giả trong
`sys.modules`, ghi lại tham số `max_tokens` mà backend thật (AnthropicBackend,
OpenAICompatBackend) gửi đi. Không đọc vulagent/.env (load_env_file bị thay bằng no-op),
không ghi vào results/ hay configs/.
"""
import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

import run_pipeline  # noqa: E402
from llm import DEFAULT_MAX_TOKENS, AnthropicBackend  # noqa: E402
from pipeline import V2_PRUNER_MAX_TOKENS  # noqa: E402

PROMPTS = {
    "MetaAgent": "META {function_code}",
    "AnalyzerAgent": "ANALYZE {function_code}",
    "AggregatorAgent": "AGG {function_code} {all_agent_outputs}",
    "TriggerPlannerAgent": "PLAN {function_code} {report_text}",
    "UnifiedPrunerAgent": "PRUNE {function_code} proj={proj} name={name} {report_text} ctx={code_context}",
    "FinalValidatorAgent": "FINAL {function_code} proj={proj} {full_report_text}",
}
AGG = {"vulnerability_reported": True,
       "confirmed_issues": [{"cwe": "CWE-78", "code_line": "2", "description": "d"}]}
FINAL = json.dumps({"reported_issues": [{
    "cwe": "CWE-78", "code_line": "2", "trigger_path": "A1 -> L2: system(cmd)",
    "Is it valid?": "Yes", "Reason for judgment": "không có guard — ✅"}]}, ensure_ascii=False)
OUTPUTS = {
    "META": '{"activated_agents":["AnalyzerAgent"]}',
    "ANALYZE": json.dumps(AGG),
    "AGG": json.dumps(AGG),
    "PLAN": '{"confirmed_issues":[{"cwe":"CWE-78","trigger_path":"A1 -> L2"}]}',
    "PRUNE": '{"confirmed_issues":[{"cwe":"CWE-78"}]}',
    "FINAL": FINAL,
}
# sha256 của predictions.jsonl khi phát lại 2 mẫu giả bên dưới, đo bằng run_pipeline.py
# TRƯỚC khi thêm --max-tokens (2026-11-30). Lượt không dùng cờ phải giữ nguyên từng byte.
REPLAY_PREDICTIONS_SHA256 = "5d93b0ca0eea074c2ae1ac1f7b939e4712c86f66773dc23625b8928ea688a6e2"


def _answer(prompt: str) -> str:
    return OUTPUTS[prompt.split(" ", 1)[0]]


def fake_anthropic_module(calls: list):
    class Messages:
        def create(self, **kw):
            calls.append(kw["max_tokens"])
            return types.SimpleNamespace(
                stop_reason="end_turn",
                content=[types.SimpleNamespace(type="text", text=_answer(kw["messages"][0]["content"]))],
                usage=types.SimpleNamespace(input_tokens=1, output_tokens=1))

    class Anthropic:
        def __init__(self, **kw):
            self.messages = Messages()

    return types.SimpleNamespace(Anthropic=Anthropic)


def fake_openai_module(calls: list):
    class Completions:
        def create(self, **kw):
            calls.append(kw["max_tokens"])
            msg = types.SimpleNamespace(content=_answer(kw["messages"][1]["content"]))
            return types.SimpleNamespace(
                choices=[types.SimpleNamespace(message=msg, finish_reason="stop")],
                usage=types.SimpleNamespace(prompt_tokens=1, completion_tokens=1))

    class OpenAI:
        def __init__(self, **kw):
            self.chat = types.SimpleNamespace(completions=Completions())

    return types.SimpleNamespace(OpenAI=OpenAI)


FAKE_ENV = {"ANTHROPIC_API_KEY": "dummy-not-a-key", "DASHSCOPE_API_KEY": "dummy-not-a-key",
            "DASHSCOPE_BASE_URL": "http://127.0.0.1:9", "VULAGENT_MODEL": "fake-model"}


class MaxTokensTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.prompts = d / "prompts"
        self.prompts.mkdir()
        for name, text in PROMPTS.items():
            (self.prompts / f"{name}.txt").write_text(text, encoding="utf-8", newline="\n")
        self.replay = d / "replay"
        self.replay.mkdir()
        for idx in (11, 12):
            fx = {"MetaAgent": OUTPUTS["META"], "AnalyzerAgent": OUTPUTS["ANALYZE"],
                  "AggregatorAgent": AGG, "TriggerPlannerAgent": OUTPUTS["PLAN"],
                  "FinalValidatorAgent": {"vulnerability_reported": True, "per_issue_reports": [{
                      "ProtectionAgent_output": OUTPUTS["PRUNE"], "FinalValidatorAgent_raw": FINAL}]},
                  "final_vulnerability_reported": True}
            (self.replay / f"sub_{idx}_full.json").write_text(
                json.dumps(fx, ensure_ascii=False), encoding="utf-8", newline="\n")
        self.data = d / "data.jsonl"
        self.data.write_text("".join(
            json.dumps({"idx": i, "func": "def f(cmd):\n    os.system(cmd)", "target": 1}) + "\n"
            for i in (11, 12)), encoding="utf-8", newline="\n")
        self.out = d / "out"

    def tearDown(self):
        self.tmp.cleanup()

    def run_main(self, *argv, modules=None):
        """Gọi run_pipeline.main() trong tiến trình; trả (mã thoát, stderr)."""
        err = io.StringIO()
        argv = ["run_pipeline.py", "--data", str(self.data), "--prompts", str(self.prompts),
                "--out", str(self.out), *argv]
        with contextlib.ExitStack() as st:
            st.enter_context(mock.patch.object(sys, "argv", argv))
            st.enter_context(mock.patch.object(run_pipeline, "load_env_file", lambda p: None))
            st.enter_context(mock.patch.dict(os.environ, FAKE_ENV))
            st.enter_context(mock.patch.dict(sys.modules, modules or {}))
            st.enter_context(contextlib.redirect_stdout(io.StringIO()))
            st.enter_context(contextlib.redirect_stderr(err))
            try:
                code = run_pipeline.main()
            except SystemExit as e:
                code = e.code
        return code, err.getvalue()

    def api(self, provider, *extra):
        calls = []
        modules = ({"anthropic": fake_anthropic_module(calls)} if provider == "anthropic"
                   else {"openai": fake_openai_module(calls)})
        code, err = self.run_main("--backend", "api", "--provider", provider, "--confirm-paid",
                                  "--limit", "1", *extra, modules=modules)
        self.assertEqual(code, 0, err)
        preds = [json.loads(l) for l in (self.out / "predictions.jsonl").read_text(encoding="utf-8").splitlines()]
        meta = json.loads((self.out / "run_meta.json").read_text(encoding="utf-8"))
        return calls, preds, meta

    # ── truyền xuống backend ──
    def test_flag_reaches_anthropic_backend(self):
        calls, preds, meta = self.api("anthropic", "--max-tokens", "16000")
        self.assertEqual(preds[0]["decision"], "vulnerable")
        self.assertTrue(calls)
        self.assertEqual(set(calls), {16000})
        self.assertEqual(meta["max_tokens"], 16000)
        self.assertEqual(preds[0]["provenance"]["max_tokens"], 16000)

    def test_flag_reaches_openai_compat_backend(self):
        calls, preds, meta = self.api("dashscope", "--max-tokens", "6000")
        self.assertTrue(calls)
        self.assertEqual(set(calls), {6000})
        self.assertEqual(meta["max_tokens"], 6000)
        self.assertEqual(preds[0]["provenance"]["max_tokens"], 6000)

    def test_without_flag_api_keeps_default(self):
        calls, preds, meta = self.api("anthropic")
        self.assertEqual(set(calls), {DEFAULT_MAX_TOKENS})
        self.assertEqual(DEFAULT_MAX_TOKENS, 4096)
        self.assertEqual(meta["max_tokens"], 4096)
        self.assertNotIn("max_tokens", preds[0]["provenance"])

    def test_flag_equal_to_default_not_in_provenance(self):
        calls, preds, meta = self.api("anthropic", "--max-tokens", "4096")
        self.assertEqual(set(calls), {4096})
        self.assertEqual(meta["max_tokens"], 4096)
        self.assertNotIn("max_tokens", preds[0]["provenance"])

    def test_per_call_value_still_wins(self):
        """Giá trị pipeline truyền riêng (vd Pruner v2 = 8192) ưu tiên hơn trần của backend."""
        calls = []
        with mock.patch.dict(sys.modules, {"anthropic": fake_anthropic_module(calls)}), \
                mock.patch.dict(os.environ, FAKE_ENV):
            be = AnthropicBackend(max_tokens=16000)
            be.complete("UnifiedPrunerAgent", "PRUNE x", max_tokens=V2_PRUNER_MAX_TOKENS)
            be.complete("FinalValidatorAgent", "FINAL x")
        self.assertEqual(calls, [V2_PRUNER_MAX_TOKENS, 16000])

    # ── từ chối tham số sai ──
    def test_rejected_with_replay(self):
        code, err = self.run_main("--replay-dir", str(self.replay), "--max-tokens", "8000")
        self.assertEqual(code, 2)
        self.assertIn("--max-tokens", err)
        self.assertFalse((self.out / "predictions.jsonl").exists())

    def test_rejects_non_positive(self):
        for bad in ("0", "-5", "abc", "1.5"):
            with self.subTest(bad=bad):
                code, err = self.run_main("--backend", "api", "--confirm-paid", "--limit", "1",
                                          "--max-tokens", bad)
                self.assertEqual(code, 2)
                self.assertIn("--max-tokens", err)
                self.assertFalse(self.out.exists())

    # ── lượt không dùng cờ giữ nguyên từng byte ──
    def test_replay_without_flag_byte_identical(self):
        code, err = self.run_main("--replay-dir", str(self.replay))
        self.assertEqual(code, 0, err)
        raw = (self.out / "predictions.jsonl").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), REPLAY_PREDICTIONS_SHA256)
        meta = json.loads((self.out / "run_meta.json").read_text(encoding="utf-8"))
        self.assertIsNone(meta["max_tokens"])


if __name__ == "__main__":
    unittest.main()
