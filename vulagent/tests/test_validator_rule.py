#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Test biến thể Validator v3 (`--validator-rule v3`): không gọi mạng.

Phần prompt thật của repo gốc (upstream/, gitignore) được `skipUnless` vì CI không clone
upstream; phần còn lại dùng prompt giả nhỏ trong thư mục tạm.
"""
import contextlib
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
sys.path.insert(0, str(Path(__file__).resolve().parent))

import run_pipeline  # noqa: E402
from pipeline import (VALIDATOR, PromptStore, ValidatorRuleError,  # noqa: E402
                      ValidatorRulePromptStore)
from test_max_tokens import FAKE_ENV, OUTPUTS, PROMPTS, _answer  # noqa: E402

RULE_DIR = ROOT / "prompts_v3"
OLD = (RULE_DIR / "special_cases_old.txt").read_text(encoding="utf-8").strip("\r\n")
NEW = (RULE_DIR / "special_cases_v3.txt").read_text(encoding="utf-8").strip("\r\n")
UPSTREAM_PROMPTS = (ROOT / "upstream" / "VulAgent" / "Quickly reproduce the experiment"
                    / "prompt_template")
VALIDATOR_TEXT = PROMPTS[VALIDATOR] + "\n\n### Special Cases\n\n" + OLD + "\n\n### Output\n"


def write_prompts(d: Path, validator: str = VALIDATOR_TEXT, newline: str = "\n") -> Path:
    d.mkdir(parents=True, exist_ok=True)
    for name, text in {**PROMPTS, VALIDATOR: validator}.items():
        (d / f"{name}.txt").write_text(text, encoding="utf-8", newline=newline)
    return d


V3_ONLY_MSG = "chỉ dùng với --mode vulagent"


class RuleFilesTest(unittest.TestCase):
    def test_new_rule_is_one_bullet_and_differs(self):
        self.assertTrue(OLD.startswith("- ") and NEW.startswith("- "))
        self.assertNotIn("\n", OLD)
        self.assertNotIn("\n", NEW)
        self.assertNotEqual(OLD, NEW)
        self.assertIn("**only if**", NEW)


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = write_prompts(Path(self.tmp.name) / "p")
        self.base = PromptStore(self.dir)

    def tearDown(self):
        self.tmp.cleanup()

    def test_only_rule_differs(self):
        v3 = ValidatorRulePromptStore(self.base, OLD + "\n", NEW + "\n")
        a, b = self.base.get(VALIDATOR), v3.get(VALIDATOR)
        i = a.index(OLD)
        self.assertEqual(b[:i], a[:i])
        self.assertEqual(b[i:i + len(NEW)], NEW)
        self.assertEqual(b[i + len(NEW):], a[i + len(OLD):])
        self.assertNotIn(OLD, b)
        for agent in PROMPTS:
            if agent != VALIDATOR:
                self.assertEqual(v3.get(agent), self.base.get(agent))
                self.assertEqual(v3.has(agent), self.base.has(agent))

    def test_sha256_all_differs_only_for_validator(self):
        v3 = ValidatorRulePromptStore(self.base, OLD, NEW)
        h0, h3 = self.base.sha256_all(), v3.sha256_all()
        self.assertEqual(set(h0), set(h3))
        self.assertEqual({k for k in h0 if h0[k] != h3[k]}, {VALIDATOR})

    def test_crlf_source_prompt_is_replaced_without_cr(self):
        d = write_prompts(Path(self.tmp.name) / "crlf", newline="\r\n")
        self.assertIn(b"\r\n", (d / f"{VALIDATOR}.txt").read_bytes())
        v3 = ValidatorRulePromptStore(PromptStore(d), OLD, NEW)
        text = v3.get(VALIDATOR)
        self.assertNotIn("\r", text)
        self.assertEqual(text.count(NEW), 1)
        self.assertNotIn(OLD, text)
        self.assertEqual(v3.sha256_all()[VALIDATOR], ValidatorRulePromptStore(
            self.base, OLD, NEW).sha256_all()[VALIDATOR])

    def test_missing_or_duplicate_rule_raises(self):
        for text in (PROMPTS[VALIDATOR], VALIDATOR_TEXT + OLD + "\n"):
            with self.subTest(n=text.count(OLD)):
                d = write_prompts(Path(self.tmp.name) / f"q{text.count(OLD)}", text)
                with self.assertRaises(ValidatorRuleError):
                    ValidatorRulePromptStore(PromptStore(d), OLD, NEW)

    @unittest.skipUnless(UPSTREAM_PROMPTS.is_dir(), "chưa có upstream/")
    def test_real_upstream_prompt_has_rule_once(self):
        base = PromptStore(UPSTREAM_PROMPTS)
        v3 = ValidatorRulePromptStore(base, OLD, NEW)
        self.assertEqual(base.get(VALIDATOR).count(OLD), 1)
        self.assertEqual(v3.get(VALIDATOR).count(NEW), 1)
        self.assertEqual({k for k, v in base.sha256_all().items() if v != v3.sha256_all()[k]},
                         {VALIDATOR})


def recording_anthropic(prompts: list):
    class Messages:
        def create(self, **kw):
            prompt = kw["messages"][0]["content"]
            prompts.append(prompt)
            return types.SimpleNamespace(
                stop_reason="end_turn",
                content=[types.SimpleNamespace(type="text", text=_answer(prompt))],
                usage=types.SimpleNamespace(input_tokens=1, output_tokens=1))

    class Anthropic:
        def __init__(self, **kw):
            self.messages = Messages()

    return types.SimpleNamespace(Anthropic=Anthropic)


class EndToEndTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.prompts = write_prompts(d / "prompts")
        self.data = d / "data.jsonl"
        self.data.write_text(
            json.dumps({"idx": 11, "func": "def f(cmd):\n    os.system(cmd)", "target": 1}) + "\n",
            encoding="utf-8", newline="\n")
        self.base_out, self.out = d / "base", d / "v3"

    def tearDown(self):
        self.tmp.cleanup()

    def run_main(self, out, *extra, with_prompts=True):
        prompts = []
        argv = ["run_pipeline.py", "--data", str(self.data),
                *(["--prompts", str(self.prompts)] if with_prompts else []),
                "--out", str(out), "--backend", "api", "--provider", "anthropic",
                "--confirm-paid", "--limit", "1", *extra]
        err = io.StringIO()
        with contextlib.ExitStack() as st:
            st.enter_context(mock.patch.object(sys, "argv", argv))
            st.enter_context(mock.patch.object(run_pipeline, "load_env_file", lambda p: None))
            st.enter_context(mock.patch.dict(os.environ, FAKE_ENV))
            st.enter_context(mock.patch.dict(sys.modules, {"anthropic": recording_anthropic(prompts)}))
            st.enter_context(contextlib.redirect_stdout(io.StringIO()))
            st.enter_context(contextlib.redirect_stderr(err))
            try:
                code = run_pipeline.main()
            except SystemExit as e:
                code = e.code
        return code, err.getvalue(), prompts

    def test_v3_with_prefix_replay(self):
        code, err, base_prompts = self.run_main(self.base_out)
        self.assertEqual(code, 0, err)
        code, err, prompts = self.run_main(self.out, "--reuse-prefix-from", str(self.base_out),
                                           "--validator-rule", "v3")
        self.assertEqual(code, 0, err)
        # chỉ Pruner + Validator gọi API thật
        self.assertEqual([p.split(" ", 1)[0] for p in prompts], ["PRUNE", "FINAL"])
        base_prune = [p for p in base_prompts if p.startswith("PRUNE")][0]
        self.assertEqual(prompts[0], base_prune)
        final = prompts[1]
        self.assertIn(NEW, final)
        self.assertNotIn(OLD, final)
        base_final = [p for p in base_prompts if p.startswith("FINAL")][0]
        self.assertEqual(final.replace(NEW, OLD), base_final)
        meta = json.loads((self.out / "run_meta.json").read_text(encoding="utf-8"))
        vr = meta["validator_rule"]
        self.assertEqual(vr["variant"], "v3")
        self.assertNotEqual(vr["old_sha256"], vr["new_sha256"])
        self.assertEqual(meta["prompt_sha256"][VALIDATOR], vr["new_sha256"])
        base_meta = json.loads((self.base_out / "run_meta.json").read_text(encoding="utf-8"))
        self.assertEqual(base_meta["prompt_sha256"][VALIDATOR], vr["old_sha256"])
        self.assertNotIn("validator_rule", base_meta)
        pred = json.loads((self.out / "predictions.jsonl").read_text(encoding="utf-8").splitlines()[0])
        self.assertEqual(pred["provenance"]["variant"], "validator_rule_v3")
        self.assertEqual(pred["decision"], "vulnerable")

    def test_rule_missing_in_prompt_stops_before_any_call(self):
        write_prompts(self.prompts, PROMPTS[VALIDATOR])
        code, err, prompts = self.run_main(self.out, "--validator-rule", "v3")
        self.assertEqual(code, 2)
        self.assertIn("1 lần", err)
        self.assertEqual(prompts, [])

    def test_flag_combinations_rejected(self):
        for extra, kw in ((["--mode", "cot"], {}), (["--mode", "direct-oracle"], {}),
                          (["--verification-v2-from", str(self.base_out)], {"with_prompts": False})):
            with self.subTest(extra=extra):
                code, err, prompts = self.run_main(self.out, "--validator-rule", "v3", *extra, **kw)
                self.assertEqual(code, 2)
                self.assertIn(V3_ONLY_MSG, err)
                self.assertEqual(prompts, [])

    def test_guard_blocks_mixing_variants_in_out(self):
        # v3 vào thư mục đối chứng (không có validator_rule) -> dừng, run_meta không bị ghi đè
        code, err, _ = self.run_main(self.base_out)
        self.assertEqual(code, 0, err)
        meta_before = (self.base_out / "run_meta.json").read_bytes()
        code, err, prompts = self.run_main(self.base_out, "--validator-rule", "v3")
        self.assertEqual(code, 2)
        self.assertIn("lượt --validator-rule v3 phải dùng thư mục --out riêng", err)
        self.assertEqual(prompts, [])
        self.assertEqual((self.base_out / "run_meta.json").read_bytes(), meta_before)
        # chỉ có predictions (không run_meta) từ lượt thường -> v3 cũng dừng
        (self.base_out / "run_meta.json").unlink()
        code, err, prompts = self.run_main(self.base_out, "--validator-rule", "v3")
        self.assertEqual(code, 2)
        self.assertEqual(prompts, [])
        # lượt thường vào thư mục v3 -> dừng
        code, err, _ = self.run_main(self.out, "--validator-rule", "v3")
        self.assertEqual(code, 0, err)
        meta_before = (self.out / "run_meta.json").read_bytes()
        code, err, prompts = self.run_main(self.out)
        self.assertEqual(code, 2)
        self.assertIn("lượt --validator-rule upstream phải dùng thư mục --out riêng", err)
        self.assertEqual(prompts, [])
        self.assertEqual((self.out / "run_meta.json").read_bytes(), meta_before)
        # chỉ còn predictions v3 (mất run_meta) -> lượt thường vẫn dừng
        (self.out / "run_meta.json").unlink()
        code, err, prompts = self.run_main(self.out)
        self.assertEqual(code, 2)
        self.assertEqual(prompts, [])

    def test_resume_same_variant_still_works(self):
        for extra in (["--validator-rule", "v3"], []):
            with self.subTest(extra=extra):
                out = self.out if extra else self.base_out
                code, err, first = self.run_main(out, *extra)
                self.assertEqual(code, 0, err)
                self.assertTrue(first)
                code, err, again = self.run_main(out, *extra)
                self.assertEqual(code, 0, err)
                self.assertEqual(again, [])   # mẫu đã có kết quả, không gọi API lại

    def test_rejected_with_replay_backend(self):
        err = io.StringIO()
        argv = ["run_pipeline.py", "--data", str(self.data), "--prompts", str(self.prompts),
                "--out", str(self.out), "--replay-dir", str(self.prompts), "--validator-rule", "v3"]
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stderr(err), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                run_pipeline.main()
        self.assertEqual(cm.exception.code, 2)
        self.assertIn(V3_ONLY_MSG, err.getvalue())


if __name__ == "__main__":
    unittest.main()
