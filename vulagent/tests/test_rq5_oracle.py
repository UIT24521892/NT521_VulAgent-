#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Test ba chế độ RQ5 (oracle-CWE): vulagent-oracle, direct-oracle, vultrial-oracle.

Không mạng, không cần gói `anthropic`/`openai` (dùng module giả). Phần cần repo gốc
(`upstream/VulAgent/Ablation_study_RQ5/`) được `skipUnless` vì CI không clone upstream; phần còn
lại dùng file nguồn GIẢ do nhóm tự viết (cùng cấu trúc hàm, prompt khác hẳn) và vá giá trị ghim.
Chạy: python3 -m unittest discover -s tests -v   (từ thư mục vulagent/)
"""
import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import textwrap
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

import rq5  # noqa: E402
import run_pipeline  # noqa: E402
from llm import LLMError, LLMResult, ScriptedBackend  # noqa: E402
from pipeline import (AUTHOR, BOARD, DIRECT, MODERATOR, PLANNER, PRUNER, VALIDATOR,  # noqa: E402
                      PromptStore, Sample, analyse_direct_oracle, analyse_vulagent_oracle,
                      analyse_vultrial_oracle, oracle_cwe_from_record)
from schema import validate_prototype_output  # noqa: E402

RQ5_DIR = ROOT / "upstream" / "VulAgent" / "Ablation_study_RQ5"
HAS_UPSTREAM = (RQ5_DIR / "VulAgent-GPT4O.py").is_file()

# ───────────── File nguồn GIẢ (nhóm tự viết, cùng cấu trúc với script gốc) ─────────────
FAKE_SOURCES = {
    "VulAgent-GPT4O.py": r'''
        import json
        def call_llm(prompt, agent_name):
            messages = [{"role": "system", "content": "FAKE-SYS-VULAGENT"}, {"role": "user", "content": prompt}]
            return messages
        def analyse(src_code, proj, name, context, cwe):
            report_text = {
                "vulnerability_reported": True,
                "confirmed_issues": [
                    {"cwe": cwe, "code_line": "", "description": ""}
                ]
            }
            return report_text
        ''',
    "Direct_Evaluation.py": r'''
        def call_llm(prompt):
            return dict(messages=[{"role": "system", "content": ""}, {"role": "user", "content": prompt}])
        def build_li_prompt(func_code, cwe, context, cwe_desc=""):
            numbered = "\n".join(f"{i+1}: {l}" for i,l in enumerate(func_code.splitlines()))
            return f"""DIRECT {{literal}} cwe={cwe}
        ctx={context}
        {numbered}
        END"""
        ''',
    "vultrial_oracle_full.py": r'''
        import json
        def call_llm(prompt):
            return dict(messages=[{"role": "system", "content": "FAKE-SYS-VULTRIAL"}, {"role": "user", "content": prompt}])
        def prompt_researcher_oracle(cwe):
            """oracle"""
            return json.dumps([{"vulnerability": f"{cwe}"}], indent=2, ensure_ascii=False)
        def prompt_author(code, researcher_json):
            return f"""AUTHOR <code>{code}</code> <a>{researcher_json}</a> {{"k": 1}}"""
        def prompt_moderator(code, researcher_json, author_json):
            return f"""MODERATOR {code} | {researcher_json} | {author_json}"""
        def prompt_board(code, researcher_json, author_json, moderator_json):
            return f"""BOARD {code} | {researcher_json} | {author_json} | {moderator_json}"""
        ''',
}
FAKE_TXT = {
    "TriggerPlannerAgent": "PLAN {function_code} {report_text}",
    "UnifiedPrunerAgent": "PRUNE {function_code} {report_text} ctx={code_context} proj={proj} name={name}",
    "FinalValidatorAgent": "FINAL {function_code} {full_report_text} proj={proj} ctx={code_context}",
    # Prompt của pipeline thường + CoT (cho test an toàn nhãn ở chế độ không-oracle).
    "MetaAgent": "META {function_code}",
    "AnalyzerAgent": "ANALYZE {function_code}",
    "AggregatorAgent": "AGG {function_code} {all_agent_outputs}",
    "CoTAgent": "COT {function_code} ctx={code_context}",
}

CWE_MARK = "cwe-MARK-4242"
TARGET_MARK = "TARGET-MARK-7777"
OTHER_MARKS = {"commit_url": "COMMIT-MARK-1", "cve": "CVE-MARK-2", "commit_message": "MSG-MARK-3",
               "func_name": "FUNCNAME-MARK-4"}


def final_out(verdict="Yes"):
    return json.dumps({"reported_issues": [{
        "cwe": "CWE-78", "code_line": "2", "trigger_path": "A1 -> L2",
        "Is it valid?": verdict, "Reason for judgment": "không có guard"}]})


def board_out(*decisions):
    return json.dumps([{"vulnerability": "cwe-x", "decision": d, "severity": "high",
                        "recommended_action": "fix", "justification": f"lý do {d}"} for d in decisions])


AGG = json.dumps({"vulnerability_reported": True,
                  "confirmed_issues": [{"cwe": "CWE-78", "code_line": "2", "description": "d"}]})
ANSWERS = {
    "PLAN": '{"confirmed_issues":[{"cwe":"CWE-78","trigger_path":"A1 -> L2"}]}',
    "PRUNE": '```json\n{"confirmed_issues":[{"cwe":"CWE-78"}]}\n```',
    "FINAL": final_out("Yes"),
    "DIRECT": "Phân tích từng bước...\nHAS_VUL",
    "AUTHOR": '[{"vulnerability":"cwe-x","response-type":"mitigation","reason":"r"}]',
    "MODERATOR": '{"researcher_summary":"a","author_summary":"b"}',
    "BOARD": board_out("valid"),
    "META": '{"activated_agents":["AnalyzerAgent"]}',
    "ANALYZE": AGG, "AGG": AGG,
    "COT": '{"decision":"benign","reason":"r"}',
}


def write_fake_sources(root: Path) -> dict:
    """Ghi file nguồn giả + prompt_template giả; trả bảng ghim sha256 tương ứng."""
    pins = {}
    for mode, (name, _) in rq5.PINNED_SOURCES.items():
        text = textwrap.dedent(FAKE_SOURCES[name]).lstrip("\n")
        (root / name).write_text(text, encoding="utf-8", newline="\n")
        pins[mode] = (name, hashlib.sha256(text.encode("utf-8")).hexdigest())
    (root / "prompt_template").mkdir(exist_ok=True)
    for agent, text in FAKE_TXT.items():
        (root / "prompt_template" / f"{agent}.txt").write_text(text, encoding="utf-8", newline="\n")
    return pins


def fake_anthropic_module(calls: list):
    class Messages:
        def create(self, **kw):
            calls.append(kw)
            prompt = kw["messages"][0]["content"]
            return types.SimpleNamespace(
                stop_reason="end_turn",
                content=[types.SimpleNamespace(type="text", text=ANSWERS[prompt.split(" ", 1)[0]])],
                usage=types.SimpleNamespace(input_tokens=1, output_tokens=1))

    class Anthropic:
        def __init__(self, **kw):
            self.messages = Messages()

    return types.SimpleNamespace(Anthropic=Anthropic)


FAKE_ENV = {"ANTHROPIC_API_KEY": "dummy-not-a-key", "VULAGENT_MODEL": "fake-model"}


class FakeSourceCase(unittest.TestCase):
    """Thư mục tạm có file nguồn RQ5 giả, giá trị ghim đã vá theo file giả."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.src = self.dir / "rq5src"
        self.src.mkdir()
        self.pins = write_fake_sources(self.src)
        patcher = mock.patch.dict(rq5.PINNED_SOURCES, self.pins)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)

    def load(self, mode):
        return rq5.load_oracle_prompts(mode, self.src)


# ───────────────────────── Trích prompt bằng ast ─────────────────────────
class ExtractionTest(FakeSourceCase):
    def test_templates_and_system(self):
        d = self.load(rq5.DIRECT_ORACLE)
        self.assertEqual(d.system, "")
        self.assertEqual(list(d.templates), [DIRECT])
        self.assertEqual(d.templates[DIRECT],
                         "DIRECT {{literal}} cwe={cwe}\nctx={context}\n{numbered}\nEND")
        v = self.load(rq5.VULTRIAL_ORACLE)
        self.assertEqual(v.system, "FAKE-SYS-VULTRIAL")
        self.assertEqual(sorted(v.templates), sorted([AUTHOR, MODERATOR, BOARD]))
        self.assertIn('{{"k": 1}}', v.templates[AUTHOR])
        a = self.load(rq5.VULAGENT_ORACLE)
        self.assertEqual(a.system, "FAKE-SYS-VULAGENT")
        self.assertEqual(set(a.prompt_sha256()), {PLANNER, PRUNER, VALIDATOR, "system"})

    def test_stable(self):
        for mode in rq5.ORACLE_MODES:
            self.assertEqual(self.load(mode).prompt_sha256(), self.load(mode).prompt_sha256())

    def test_source_sha_mismatch(self):
        p = self.src / "Direct_Evaluation.py"
        p.write_text(p.read_text(encoding="utf-8") + "# sửa\n", encoding="utf-8", newline="\n")
        with self.assertRaisesRegex(rq5.RQ5SourceError, "khác giá trị ghim"):
            self.load(rq5.DIRECT_ORACLE)

    def test_crlf_checkout_same_sha(self):
        """Windows (core.autocrlf) checkout ra CRLF: sha256 chuẩn hóa vẫn trùng giá trị ghim."""
        p = self.src / "vultrial_oracle_full.py"
        p.write_bytes(p.read_bytes().replace(b"\n", b"\r\n"))
        self.assertEqual(self.load(rq5.VULTRIAL_ORACLE).templates[MODERATOR],
                         "MODERATOR {code} | {researcher_json} | {author_json}")

    def _repin(self, mode, name, text):
        (self.src / name).write_text(text, encoding="utf-8", newline="\n")
        rq5.PINNED_SOURCES[mode] = (name, hashlib.sha256(text.encode("utf-8")).hexdigest())

    def test_unsupported_expression_rejected(self):
        text = (self.src / "vultrial_oracle_full.py").read_text(encoding="utf-8")
        self._repin(rq5.VULTRIAL_ORACLE, "vultrial_oracle_full.py",
                    text.replace("<code>{code}</code>", "<code>{code.upper()}</code>"))
        with self.assertRaisesRegex(rq5.RQ5SourceError, "không trích được"):
            self.load(rq5.VULTRIAL_ORACLE)

    def test_rewritten_code_must_match(self):
        text = (self.src / "Direct_Evaluation.py").read_text(encoding="utf-8")
        self._repin(rq5.DIRECT_ORACLE, "Direct_Evaluation.py", text.replace("i+1", "i"))
        with self.assertRaisesRegex(rq5.RQ5SourceError, "phần nhóm viết lại"):
            self.load(rq5.DIRECT_ORACLE)

    def test_missing_source(self):
        (self.src / "VulAgent-GPT4O.py").unlink()
        with self.assertRaisesRegex(rq5.RQ5SourceError, "không đọc được"):
            self.load(rq5.VULAGENT_ORACLE)


# ───────────────────────── Hàm phân tích từng chế độ ─────────────────────────
SAMPLE = Sample(id="5", code="def f(cmd):\n    os.system(cmd)", context="{'callers': '{x}'}")


class OracleFunctionTest(FakeSourceCase):
    def run_mode(self, mode, **override):
        script = dict(override)
        p = self.load(mode)
        if mode == rq5.VULAGENT_ORACLE:
            be = ScriptedBackend({**{PLANNER: ANSWERS["PLAN"], PRUNER: ANSWERS["PRUNE"],
                                     VALIDATOR: ANSWERS["FINAL"]}, **script})
            rec = analyse_vulagent_oracle(SAMPLE, "cwe-078", be, p.store, system=p.system)
        elif mode == rq5.DIRECT_ORACLE:
            be = ScriptedBackend({DIRECT: ANSWERS["DIRECT"], **script})
            rec = analyse_direct_oracle(SAMPLE, "cwe-078", be, p.templates[DIRECT], system=p.system)
        else:
            be = ScriptedBackend({AUTHOR: ANSWERS["AUTHOR"], MODERATOR: ANSWERS["MODERATOR"],
                                  BOARD: ANSWERS["BOARD"], **script})
            rec = analyse_vultrial_oracle(SAMPLE, "cwe-078", be, p.templates, system=p.system)
        ok, errs, _ = validate_prototype_output(rec)
        self.assertTrue(ok, errs)
        return rec, be

    def test_call_counts_and_order(self):
        for mode, agents in ((rq5.VULAGENT_ORACLE, [PLANNER, PRUNER, VALIDATOR]),
                             (rq5.DIRECT_ORACLE, [DIRECT]),
                             (rq5.VULTRIAL_ORACLE, [AUTHOR, MODERATOR, BOARD])):
            rec, be = self.run_mode(mode)
            self.assertEqual([a for a, _ in be.calls], agents, mode)
            self.assertEqual(rec["cost"]["llm_calls"], len(agents))
            self.assertEqual(rec["decision"], "vulnerable", mode)
            self.assertTrue(all(s == self.load(mode).system for s in be.systems))
            self.assertTrue(all("system_sha256" in t for t in rec["trace"]))

    def test_vulagent_prompts_follow_upstream(self):
        rec, be = self.run_mode(rq5.VULAGENT_ORACLE)
        plan, prune, final = (p for _, p in be.calls)
        seed = json.dumps({"vulnerability_reported": True, "confirmed_issues": [
            {"cwe": "cwe-078", "code_line": "", "description": ""}]}, ensure_ascii=False)
        self.assertEqual(plan, "PLAN    1: def f(cmd):\n   2:     os.system(cmd) " + seed)
        # Giống mã gốc: Pruner không thay {proj}/{name}; Validator không thay {proj}/{code_context}.
        self.assertTrue(prune.endswith(" ctx={'callers': '{x}'} proj={proj} name={name}"))
        self.assertTrue(final.endswith(" proj={proj} ctx={code_context}"))
        self.assertIn(ANSWERS["PRUNE"], final)

    def test_direct_prompt(self):
        rec, be = self.run_mode(rq5.DIRECT_ORACLE)
        self.assertEqual(be.calls[0][1], "DIRECT {literal} cwe=cwe-078\nctx={'callers': '{x}'}\n"
                                         "1: def f(cmd):\n2:     os.system(cmd)\nEND")

    def test_vultrial_prompts_chain_raw_outputs(self):
        rec, be = self.run_mode(rq5.VULTRIAL_ORACLE)
        researcher = json.dumps([{"vulnerability": "cwe-078"}], indent=2, ensure_ascii=False)
        author, moderator, board = (p for _, p in be.calls)
        self.assertEqual(author, f'AUTHOR <code>{SAMPLE.code}</code> <a>{researcher}</a> {{"k": 1}}')
        self.assertEqual(moderator, f"MODERATOR {SAMPLE.code} | {researcher} | {ANSWERS['AUTHOR']}")
        self.assertEqual(board, f"BOARD {SAMPLE.code} | {researcher} | {ANSWERS['AUTHOR']} | "
                                f"{ANSWERS['MODERATOR']}")
        self.assertNotIn("1:", author)            # VulTrial gốc: mã thô, không đánh số, không context

    def test_llm_error_unknown(self):
        for mode, agent in ((rq5.VULAGENT_ORACLE, PRUNER), (rq5.DIRECT_ORACLE, DIRECT),
                            (rq5.VULTRIAL_ORACLE, MODERATOR)):
            rec, be = self.run_mode(mode, **{agent: LLMError("timeout")})
            self.assertEqual((rec["decision"], rec["pred"]), ("unknown", None), mode)
            self.assertEqual(rec["error"]["stage"], agent)
            self.assertEqual(rec["error"]["kind"], "llm_error")

    def test_truncated_unknown(self):
        cut = {"max_tokens", "length"}
        for mode, agent, text in ((rq5.VULAGENT_ORACLE, PLANNER, ANSWERS["PLAN"]),
                                  (rq5.VULAGENT_ORACLE, VALIDATOR, final_out("No")),
                                  (rq5.DIRECT_ORACLE, DIRECT, "...NO_VUL"),
                                  (rq5.VULTRIAL_ORACLE, BOARD, board_out("invalid"))):
            for reason in cut:
                rec, be = self.run_mode(mode, **{agent: LLMResult(text=text, stop_reason=reason)})
                self.assertEqual(rec["decision"], "unknown", (mode, agent, reason))
                self.assertIn("bị cắt", rec["error"]["message"])
                self.assertLessEqual(len(be.calls), 3)

    def test_broken_json_unknown(self):
        rec, _ = self.run_mode(rq5.VULAGENT_ORACLE, **{VALIDATOR: "không phải JSON"})
        self.assertEqual((rec["decision"], rec["error"]["kind"]), ("unknown", "parse_error"))
        rec, _ = self.run_mode(rq5.VULAGENT_ORACLE, **{VALIDATOR: final_out("Maybe")})
        self.assertEqual((rec["decision"], rec["error"]["kind"]), ("unknown", "schema_error"))
        for bad, kind in (("không phải JSON", "parse_error"), ('{"decision": "valid"}', "schema_error"),
                          ("[]", "schema_error"), ('[{"vulnerability": "x"}]', "schema_error"),
                          ('["valid"]', "schema_error")):
            rec, _ = self.run_mode(rq5.VULTRIAL_ORACLE, **{BOARD: bad})
            self.assertEqual((rec["decision"], rec["error"]["kind"]), ("unknown", kind), bad)
        rec, _ = self.run_mode(rq5.DIRECT_ORACLE, **{DIRECT: "Không rõ, cần thêm thông tin."})
        self.assertEqual((rec["decision"], rec["error"]["kind"]), ("unknown", "schema_error"))
        rec, be = self.run_mode(rq5.DIRECT_ORACLE, **{DIRECT: "ERROR"})
        self.assertEqual(rec["decision"], "unknown")   # sentinel gốc không bao giờ thành benign

    def test_decisions_like_upstream(self):
        rec, _ = self.run_mode(rq5.VULAGENT_ORACLE, **{VALIDATOR: final_out("No")})
        self.assertEqual(rec["decision"], "benign")
        rec, _ = self.run_mode(rq5.VULAGENT_ORACLE,
                               **{VALIDATOR: '{"confirmed_issues": [], "vulnerability_reported": false}'})
        self.assertEqual(rec["decision"], "benign")    # như analyse(): Pruner/Validator loại hết issue
        rec, _ = self.run_mode(rq5.DIRECT_ORACLE, **{DIRECT: "NO_VUL ... cuối cùng: HAS_VUL"})
        self.assertEqual(rec["decision"], "vulnerable")   # mã gốc: có HAS_VUL là 1
        rec, _ = self.run_mode(rq5.DIRECT_ORACLE, **{DIRECT: "Kết luận: NO_VUL"})
        self.assertEqual(rec["decision"], "benign")
        rec, _ = self.run_mode(rq5.VULTRIAL_ORACLE, **{BOARD: board_out("partially valid")})
        self.assertEqual(rec["decision"], "benign")       # mã gốc: chỉ "valid" mới tính
        rec, _ = self.run_mode(rq5.VULTRIAL_ORACLE, **{BOARD: board_out("invalid", "valid")})
        self.assertEqual((rec["decision"], rec["cwe_suspected"]), ("vulnerable", ["cwe-x"]))
        rec, _ = self.run_mode(rq5.VULTRIAL_ORACLE, **{BOARD: "Kết luận:\n" + board_out("valid")})
        self.assertEqual(rec["decision"], "vulnerable")   # safe_parse gốc hỏng, parse_json đọc được
        self.assertTrue(any("safe_parse" in w for w in rec["warnings"]))
        rec, _ = self.run_mode(rq5.VULTRIAL_ORACLE, **{BOARD: board_out("Valid")})
        self.assertEqual(rec["decision"], "vulnerable")
        self.assertTrue(any("repo gốc" in w for w in rec["warnings"]))
        rec, _ = self.run_mode(rq5.VULAGENT_ORACLE, **{VALIDATOR: final_out("yes")})
        self.assertEqual(rec["decision"], "vulnerable")
        self.assertTrue(any("repo gốc" in w for w in rec["warnings"]))

    def test_oracle_cwe_channel(self):
        self.assertEqual(oracle_cwe_from_record({"idx": 1, "cwe": "cwe-089", "target": 1}), "cwe-089")
        for bad in ({"idx": 1}, {"idx": 1, "cwe": ""}, {"idx": 1, "cwe": ["cwe-089"]}):
            with self.assertRaises(ValueError):
                oracle_cwe_from_record(bad)
        s = Sample.from_record({"idx": 1, "func": "x", "cwe": "cwe-089", "target": 1})
        self.assertFalse(hasattr(s, "cwe") or hasattr(s, "target"))


# ───────────────────────── run_pipeline đầu–cuối ─────────────────────────
class RunPipelineOracleTest(FakeSourceCase):
    def setUp(self):
        super().setUp()
        self.data = self.dir / "data.jsonl"
        rows = []
        for i in (11, 12, 13):
            rows.append({"idx": i, "func": "def f(cmd):\n    os.system(cmd)", "file_name": "a.py",
                         "proj": "p", "context": {"callers": "g"}, "cwe": CWE_MARK,
                         "target": TARGET_MARK, **OTHER_MARKS})
        self.data.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8", newline="\n")
        self.out = self.dir / "out"
        patcher = mock.patch.object(run_pipeline, "RQ5_DIR", self.src)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_main(self, *argv, out=None, modules=None):
        err = io.StringIO()
        argv = ["run_pipeline.py", "--data", str(self.data), "--out", str(out or self.out), *argv]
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

    def api(self, mode, *extra, out=None):
        calls = []
        args = ["--backend", "api", "--provider", "anthropic", "--confirm-paid", "--limit", "2"]
        if mode in ("vulagent", "cot"):
            args += ["--prompts", str(self.src / "prompt_template")]
        code, err = self.run_main("--mode", mode, *args, *extra, out=out,
                                  modules={"anthropic": fake_anthropic_module(calls)})
        self.assertEqual(code, 0, err)
        out = out or self.out
        preds = [json.loads(l) for l in (out / "predictions.jsonl").read_text(encoding="utf-8").splitlines()]
        meta = json.loads((out / "run_meta.json").read_text(encoding="utf-8"))
        return calls, preds, meta

    def test_label_safety_normal_modes(self):
        for mode in ("vulagent", "cot"):
            calls, preds, _ = self.api(mode, out=self.dir / f"out_{mode}")
            self.assertTrue(calls)
            for kw in calls:
                text = kw["messages"][0]["content"] + kw.get("system", "")
                for mark in (CWE_MARK, TARGET_MARK, *OTHER_MARKS.values()):
                    self.assertNotIn(mark, text, mode)

    def test_label_safety_oracle_modes(self):
        for mode in rq5.ORACLE_MODES:
            calls, preds, _ = self.api(mode, out=self.dir / f"out_{mode}")
            first = [kw["messages"][0]["content"] for kw in calls]
            self.assertTrue(all(CWE_MARK in p for p in first[:1]), mode)   # khâu đầu nhận CWE oracle
            for kw in calls:
                text = kw["messages"][0]["content"] + kw.get("system", "")
                for mark in (TARGET_MARK, *OTHER_MARKS.values()):
                    self.assertNotIn(mark, text, mode)

    def test_calls_per_sample_and_meta(self):
        expect = {rq5.VULAGENT_ORACLE: 3, rq5.DIRECT_ORACLE: 1, rq5.VULTRIAL_ORACLE: 3}
        for mode, n in expect.items():
            calls, preds, meta = self.api(mode, "--max-tokens", "1234", out=self.dir / f"m_{mode}")
            self.assertEqual(len(preds), 2)
            self.assertEqual(len(calls), 2 * n, mode)
            self.assertTrue(all(kw["max_tokens"] == 1234 for kw in calls))
            for p in preds:
                self.assertEqual(p["cost"]["llm_calls"], n)
                self.assertEqual(p["provenance"]["variant"], mode)
                self.assertIs(p["provenance"]["oracle_cwe"], True)
                self.assertEqual(p["provenance"]["max_tokens"], 1234)
                self.assertEqual(p["decision"], "vulnerable")
            self.assertEqual(meta["mode"], mode)
            self.assertEqual(meta["avg_llm_calls_per_sample"], n)
            self.assertEqual(meta["prompt_sha256"], self.load(mode).prompt_sha256())
            self.assertEqual(meta["rq5_oracle"]["source_sha256"], self.pins[mode][1])
            system = self.load(mode).system
            for kw in calls:   # system rỗng (Direct gốc gửi "") → không gửi tham số system
                self.assertEqual(kw.get("system"), system or None)

    def test_ids_and_resume(self):
        calls, preds, _ = self.api(rq5.DIRECT_ORACLE, "--ids", "12")
        self.assertEqual([p["idx"] for p in preds], [12])
        calls, preds, _ = self.api(rq5.DIRECT_ORACLE, "--ids", "12,13")
        self.assertEqual([p["idx"] for p in preds], [12, 13])
        self.assertEqual(len(calls), 1)            # chạy tiếp: chỉ gọi cho idx 13

    def test_no_mixing_modes(self):
        self.api(rq5.DIRECT_ORACLE)
        code, err = self.run_main("--mode", rq5.VULTRIAL_ORACLE, "--backend", "api", "--provider",
                                  "anthropic", "--confirm-paid", "--limit", "3",
                                  modules={"anthropic": fake_anthropic_module([])})
        self.assertEqual(code, 2)
        self.assertIn("thư mục --out riêng", err)
        code, err = self.run_main("--backend", "api", "--provider", "anthropic", "--confirm-paid",
                                  "--limit", "3", "--prompts", str(self.src / "prompt_template"),
                                  modules={"anthropic": fake_anthropic_module([])})
        self.assertEqual(code, 2)                  # lượt thường không ghi vào thư mục oracle
        normal = self.dir / "normal"
        self.api("vulagent", out=normal)
        code, err = self.run_main("--mode", rq5.VULAGENT_ORACLE, "--backend", "api", "--provider",
                                  "anthropic", "--confirm-paid", "--limit", "3", out=normal,
                                  modules={"anthropic": fake_anthropic_module([])})
        self.assertEqual(code, 2)                  # lượt oracle không ghi vào thư mục lượt thường
        self.assertEqual(len((normal / "predictions.jsonl").read_text(encoding="utf-8").splitlines()), 2)

    def test_rejected_combinations(self):
        for extra in (["--skip", "context"], ["--no-upstream-quirks"],
                      ["--prompts", str(self.src / "prompt_template")]):
            code, err = self.run_main("--mode", rq5.DIRECT_ORACLE, "--backend", "api", "--provider",
                                      "anthropic", "--confirm-paid", "--limit", "1", *extra,
                                      modules={"anthropic": fake_anthropic_module([])})
            self.assertEqual(code, 2, extra)
        rq5.PINNED_SOURCES[rq5.VULTRIAL_ORACLE] = ("vultrial_oracle_full.py", "0" * 64)
        code, err = self.run_main("--mode", rq5.VULTRIAL_ORACLE, "--backend", "api", "--provider",
                                  "anthropic", "--confirm-paid", "--limit", "1",
                                  modules={"anthropic": fake_anthropic_module([])})
        self.assertEqual(code, 2)
        self.assertIn("khác giá trị ghim", err)

    def test_replay_published_layout(self):
        """Phát lại output dạng công bố (fixture giả) cho từng chế độ, đối chiếu cờ tác giả."""
        layouts = {
            rq5.DIRECT_ORACLE: ({"11_full.json": {"raw": "x HAS_VUL", "parsed": "x HAS_VUL"},
                                 "12_full.json": {"raw": "ERROR", "parsed": "ERROR"},
                                 "13_full.json": {"raw": "NO_VUL", "parsed": "NO_VUL"}},
                                "11\t1\n12\t0\n13\t1\n13\t0\n"),
            rq5.VULTRIAL_ORACLE: ({"11_full.json": {"author": [], "moderator": {}, "board": json.loads(
                                      board_out("valid")), "final_pred": 1},
                                   "12_full.json": {"author": None, "moderator": {}, "board": [], "final_pred": 0},
                                   "13_full.json": {"author": [], "moderator": {}, "board": [], "final_pred": 0}},
                                  None),
            rq5.VULAGENT_ORACLE: ({f"sub/a.py_{i}_full.json": {
                "TriggerPlannerAgent": ANSWERS["PLAN"], "final_vulnerability_reported": i != 12,
                "FinalValidatorAgent": {"per_issue_reports": [{
                    "ProtectionAgent_output": ANSWERS["PRUNE"],
                    "FinalValidatorAgent_raw": final_out("No" if i == 12 else "Yes")}]}}
                for i in (11, 12, 13)}, None),
        }
        expect = {rq5.DIRECT_ORACLE: (["vulnerable", "unknown", "benign"], [12]),
                  rq5.VULTRIAL_ORACLE: (["vulnerable", "unknown", "unknown"], [12, 13]),
                  rq5.VULAGENT_ORACLE: (["vulnerable", "benign", "vulnerable"], [])}
        for mode, (files, results_txt) in layouts.items():
            rdir = self.dir / f"pub_{mode}"
            for name, obj in files.items():
                (rdir / name).parent.mkdir(parents=True, exist_ok=True)
                (rdir / name).write_text(json.dumps(obj), encoding="utf-8", newline="\n")
            if results_txt:
                (rdir / "results.txt").write_text(results_txt, encoding="utf-8", newline="\n")
            out = self.dir / f"rp_{mode}"
            code, err = self.run_main("--mode", mode, "--replay-dir", str(rdir), out=out)
            self.assertEqual(code, 0, err)
            preds = [json.loads(l) for l in (out / "predictions.jsonl").read_text(encoding="utf-8").splitlines()]
            self.assertEqual([p["decision"] for p in preds], expect[mode][0], mode)
            meta = json.loads((out / "run_meta.json").read_text(encoding="utf-8"))
            self.assertEqual([d["idx"] for d in meta["replay"]["differs_from_upstream"]], expect[mode][1])
            if mode == rq5.DIRECT_ORACLE:   # results.txt: dòng sau thắng
                self.assertEqual(preds[2]["provenance"]["upstream_flag"], 0)


# ───────────────────────── Cần repo gốc ─────────────────────────
# sha256 chuỗi mẫu trích từ script gốc ở commit 065467c (đo 2026-12-01); đổi là prompt đã đổi.
UPSTREAM_PROMPT_SHA256 = {
    rq5.VULAGENT_ORACLE: {
        "TriggerPlannerAgent": "7309c1788c0527b36cdb1ce6e9c7e504acdcf3940ec0707389b110578975786f",
        "UnifiedPrunerAgent": "3455bded65f8624afaeedf5b4843e36820b8047cba4d3c6a8b8d5ffbdc61bd36",
        "FinalValidatorAgent": "74c2fc0e55d59113564feb9c7872a5a65e0958b1def79d36f68f37087eed06b0",
        "system": "3b359ec9b1d9e9b16b634f57d86cb41b758ead7aec11dd035b15d7f8c3117da7"},
    rq5.DIRECT_ORACLE: {
        "DirectAgent": "ceffd96a8b4806520a4a80769fcdc8915a44e584c2bd66d71751f6ffc7e02c12",
        "system": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    rq5.VULTRIAL_ORACLE: {
        "CodeAuthor": "b6ad4cf090087ad20e30e6ffa1fc29b42dc855e5635d7d74f36d5bc96a3abeb9",
        "Moderator": "e6224a211ceeb7e3c2fceaa8284b8e9690346bbb5217725294aad4a2025167e8",
        "ReviewBoard": "f0a1ae3078913b90695c300c906e73ce5975da9e347115d0f4001207caa81519",
        "system": "2e79e4400b02f3d3a745fc7e2e559a1b8589109b5c5be75381607d3fc5cbe455"},
}
# Kết quả phép kiểm offline: phát lại output công bố qua phần parse/quyết định của nhóm.
PUBLISHED_DIR = {rq5.VULAGENT_ORACLE: "result_vulagent", rq5.DIRECT_ORACLE: "Direct_Evaluation_results",
                 rq5.VULTRIAL_ORACLE: "vultrial_oracle_results"}
# idx 58: FinalValidator viết phân tích kèm khối ```python trước khối ```json; parse_json của nhóm
# (như analyse) không đọc được → unknown; repo gốc parse hỏng → {} → benign.
PUBLISHED_DIFFS = {rq5.VULAGENT_ORACLE: {58: "unknown"}, rq5.DIRECT_ORACLE: {}, rq5.VULTRIAL_ORACLE: {}}


@unittest.skipUnless(HAS_UPSTREAM, "cần upstream/VulAgent (commit 065467c); CI không clone")
class UpstreamTest(unittest.TestCase):
    def test_pinned_sources_and_prompt_hashes(self):
        for mode in rq5.ORACLE_MODES:
            p = rq5.load_oracle_prompts(mode, RQ5_DIR)
            self.assertEqual(p.source_sha256, rq5.PINNED_SOURCES[mode][1])
            self.assertEqual(p.prompt_sha256(), UPSTREAM_PROMPT_SHA256[mode], mode)

    def test_published_replay(self):
        data = RQ5_DIR / "test_with_idx_context_cleaned.jsonl"
        with tempfile.TemporaryDirectory() as tmp:
            for mode in rq5.ORACLE_MODES:
                out = Path(tmp) / mode
                argv = ["run_pipeline.py", "--mode", mode, "--data", str(data),
                        "--replay-dir", str(RQ5_DIR / PUBLISHED_DIR[mode]), "--out", str(out)]
                with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(run_pipeline.main(), 0)
                meta = json.loads((out / "run_meta.json").read_text(encoding="utf-8"))
                self.assertEqual(meta["samples_this_invocation"], 166)
                self.assertEqual(meta["avg_llm_calls_per_sample"], 1 if mode == rq5.DIRECT_ORACLE else 3)
                self.assertEqual(meta["replay"]["no_fixture"], [])
                diffs = {d["idx"]: d["ours"] for d in meta["replay"]["differs_from_upstream"]}
                self.assertEqual(diffs, PUBLISHED_DIFFS[mode], mode)


if __name__ == "__main__":
    unittest.main()
