#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pipeline.py — Pipeline VulAgent do nhóm viết lại (Giai đoạn B).

Luồng (theo `analyse()` của repo gốc, commit 065467c, và mô tả paper ACL):
  MetaAgent → các agent phát hiện → AggregatorAgent → TriggerPlannerAgent
  → UnifiedPrunerAgent (AssumptionPruner, có context) → FinalValidatorAgent → bản ghi JSON

Phần nhóm tự viết: điều phối, parse, luật quyết định, trace, bản ghi output.
Phần dùng lại: 15 prompt template của repo gốc, NẠP LÚC CHẠY từ `upstream/` (repo gốc
không có LICENSE nên không chép prompt vào repo nhóm).

Khác repo gốc (có chủ đích, phải khai báo khi báo cáo):
  1. Lỗi LLM hoặc output không parse được → `decision = "unknown"` kèm `error`,
     KHÔNG rơi về benign (source_audit §7.2).
  2. Nhãn thật không đi vào module này: `Sample` không có trường target/cwe.
  3. Mỗi lời gọi được ghi trace (agent, hash prompt, output) và đếm chi phí.
`analyse_cot()` là baseline CoT 1 lời gọi/mẫu (RQ1, PLAN §0.4 T2), prompt ở `prompts_cot/`.
`analyse_vulagent_oracle()`, `analyse_direct_oracle()`, `analyse_vultrial_oracle()` là ba cách của
RQ5 (oracle-CWE, `Ablation_study_RQ5/` của repo gốc); CWE thật CHỈ vào qua tham số `oracle_cwe`
(lấy bằng `oracle_cwe_from_record`), không qua `Sample`. Prompt nạp bằng `src/rq5.py`.

Giữ nguyên để tái hiện (bật bằng `upstream_quirks=True`): repo gốc gọi
`analyse(code, name, proj, context)` trong khi chữ ký là `(src_code, proj, name, context)`
nên `{proj}` nhận tên file còn `{name}` nhận chuỗi proj.
"""
from __future__ import annotations

import hashlib
import json
import re
import string
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from llm import Backend, LLMError

SCHEMA_VERSION = "vulagent-nhom13/0.1"

META = "MetaAgent"
AGGREGATOR = "AggregatorAgent"
PLANNER = "TriggerPlannerAgent"
PRUNER = "UnifiedPrunerAgent"
VALIDATOR = "FinalValidatorAgent"
# Repo gốc dùng 2 agent này khi không parse được output MetaAgent.
META_FALLBACK = ["AnalyzerAgent", "BehaviorAnalyzerAgent"]
PIPELINE_STAGES = (META, AGGREGATOR, PLANNER, PRUNER, VALIDATOR)
V2_PRUNER_MAX_TOKENS = 8192
_TRUNCATED = {"length", "max_tokens"}
_REJECTION_BASES = {"necessary_condition_contradicted", "all_paths_guarded"}


# ───────────────────────── Dữ liệu vào ─────────────────────────
@dataclass
class Sample:
    """Một hàm cần phân tích. Cố ý KHÔNG có nhãn (target) hay CWE thật."""
    id: str
    code: str
    file_name: str = "name"
    proj: str = "{}"
    context: str = "{}"

    @classmethod
    def from_record(cls, rec: dict) -> "Sample":
        """Chỉ lấy các trường mà repo gốc đưa vào prompt; bỏ target/cwe/cve/commit_message."""
        return cls(
            id=str(rec["idx"]),
            code=rec["func"],
            file_name=rec.get("file_name", "name"),
            proj=str(rec.get("proj", {})),          # PrimeVul không có 'proj' → "{}" như repo gốc
            context=str(rec.get("context", {})),
        )


# ───────────────────────── Prompt ─────────────────────────
class PromptStore:
    def __init__(self, root: str | Path):
        self.root = Path(root)
        self._cache: dict[str, str] = {}

    def has(self, agent: str) -> bool:
        return (self.root / f"{agent}.txt").is_file()

    def get(self, agent: str) -> str:
        if agent not in self._cache:
            self._cache[agent] = (self.root / f"{agent}.txt").read_text(encoding="utf-8")
        return self._cache[agent]

    def sha256_all(self) -> dict[str, str]:
        """sha256 từng file prompt, băm trên byte đã đổi `\\r\\n` → `\\n`.

        Lý do: Git for Windows mặc định `core.autocrlf=true` nên prompt `.txt` khi checkout
        thành CRLF; băm byte thô sẽ ra `prompt_sha256` khác các lượt đã chạy trên macOS/Linux
        dù nội dung gửi model vẫn như nhau (`get()` đọc text, universal newlines đã bỏ `\\r`).
        File LF không đổi byte khi chuẩn hóa, nên hash của file LF trùng đúng giá trị cũ trong
        `results/raw/*/run_meta.json` và `experiment_manifest.yaml`. `\\r` đứng riêng không
        thay (khác `get()` một chút, nhưng không file prompt nào có ký tự này).
        Xếp theo tên file phân biệt hoa thường: trên Windows, so sánh `Path` bỏ qua hoa thường
        nên thứ tự khóa (và byte `run_meta.json`) có thể khác macOS/Linux."""
        return {p.stem: hashlib.sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
                for p in sorted(self.root.glob("*.txt"), key=lambda p: p.name)}


class ValidatorRuleError(ValueError):
    """Chuỗi luật cũ không xuất hiện đúng một lần trong prompt FinalValidatorAgent."""


class ValidatorRulePromptStore:
    """PromptStore bọc: thay đúng một lần luật cũ bằng luật mới trong prompt FinalValidatorAgent
    (biến thể v3); các agent khác giữ nguyên byte. `old`/`new` đã strip dấu xuống dòng cuối."""

    def __init__(self, inner: PromptStore, old: str, new: str):
        self._inner = inner
        self.root = inner.root
        self.old, self.new = old.strip("\r\n"), new.strip("\r\n")
        if not self.old or not self.new:
            raise ValidatorRuleError("file luật cũ/mới rỗng")
        self._validator = self._replace(inner.get(VALIDATOR))

    def _replace(self, text: str) -> str:
        n = text.count(self.old)
        if n != 1:
            raise ValidatorRuleError(
                f"luật cũ phải xuất hiện đúng 1 lần trong prompt {VALIDATOR}, thấy {n} lần")
        return text.replace(self.old, self.new)

    def has(self, agent: str) -> bool:
        return self._inner.has(agent)

    def get(self, agent: str) -> str:
        return self._validator if agent == VALIDATOR else self._inner.get(agent)

    def sha256_all(self) -> dict[str, str]:
        """Như PromptStore.sha256_all, riêng FinalValidatorAgent băm trên prompt đã thay
        (xuống dòng đã chuẩn hóa về LF như bản gốc)."""
        h = self._inner.sha256_all()
        h[VALIDATOR] = hashlib.sha256(self._validator.replace("\r\n", "\n").encode("utf-8")).hexdigest()
        return h


# ───────────────────────── Parse ─────────────────────────
_FENCE = re.compile(r"```(?:json|[a-zA-Z]+)?\s*([\s\S]*?)\s*```", re.I)


def parse_json(text: str) -> Any:
    """Lấy JSON từ output model: thử nguyên văn, khối ```...```, rồi cắt từ ngoặc mở đầu
    tới ngoặc đóng cuối. Trả None nếu không được (KHÔNG trả {} — để bước gọi biết là lỗi)."""
    s = (text or "").strip()
    candidates = [s]
    m = _FENCE.search(s)
    if m:
        candidates.append(m.group(1).strip())
    starts = [i for i in (s.find("{"), s.find("[")) if i != -1]
    end = max(s.rfind("}"), s.rfind("]"))
    if starts and end > min(starts):
        candidates.append(s[min(starts):end + 1])
    for c in candidates:
        try:
            return json.loads(c)
        except (json.JSONDecodeError, ValueError):
            continue
    return None


_LINE_PREFIX = re.compile(r"\s*\d+:\s")


def number_code(src: str) -> str:
    """Bỏ số dòng sẵn có (nếu có) rồi đánh lại số dòng, giống repo gốc."""
    clean = "\n".join(l.split(":", 1)[-1] if _LINE_PREFIX.match(l) else l
                      for l in src.splitlines()).rstrip("\n")
    return "\n".join(f"{i:>4d}: {l}" for i, l in enumerate(clean.splitlines(), 1))


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


# ───────────────────────── Chạy một mẫu ─────────────────────────
@dataclass
class _Run:
    backend: Backend
    trace: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    calls: int = 0
    prompt_chars: int = 0
    output_chars: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    tokens_measured: bool = True
    latency_s: float = 0.0

    def call(self, agent: str, prompt: str, *, max_tokens: int | None = None,
             system: str | None = None) -> str:
        """`system=None`: backend dùng system prompt mặc định của nó (mọi chế độ cũ). Chế độ RQ5
        truyền system prompt của script gốc tương ứng; trace ghi thêm `system_sha256`."""
        self.calls += 1
        self.prompt_chars += len(prompt)
        entry = {"agent": agent, "prompt_sha256": _sha(prompt), "prompt_chars": len(prompt)}
        if system is not None:
            entry["system_sha256"] = _sha(system)
        self.trace.append(entry)
        kwargs = {}
        if max_tokens is not None:
            kwargs["max_tokens"] = max_tokens
        if system is not None:
            kwargs["system"] = system
        try:
            res = self.backend.complete(agent, prompt, **kwargs)
        except LLMError as e:
            entry["error"] = str(e)
            entry["stop_reason"] = e.stop_reason
            raise
        entry["output"] = res.text
        entry["stop_reason"] = res.stop_reason
        self.output_chars += len(res.text)
        self.latency_s += res.latency_s
        if res.prompt_tokens is None or res.completion_tokens is None:
            self.tokens_measured = False
        else:
            self.prompt_tokens += res.prompt_tokens
            self.completion_tokens += res.completion_tokens
        return res.text

    def cost(self) -> dict:
        return {
            "llm_calls": self.calls,
            "prompt_chars": self.prompt_chars,
            "output_chars": self.output_chars,
            "prompt_tokens": self.prompt_tokens if self.tokens_measured else None,
            "completion_tokens": self.completion_tokens if self.tokens_measured else None,
            "latency_s": round(self.latency_s, 3),
        }


class _Stop(Exception):
    """Dừng pipeline với quyết định unknown."""
    def __init__(self, stage: str, kind: str, message: str):
        self.info = {"stage": stage, "kind": kind, "message": message}


def _issues_of(obj: Any) -> list | None:
    """Danh sách issue trong output agent; None nếu output sai cấu trúc."""
    if isinstance(obj, list):
        return obj
    if isinstance(obj, dict):
        lists = [obj[k] for k in ("confirmed_issues", "reported_issues") if isinstance(obj.get(k), list)]
        if lists:
            return next((l for l in lists if l), [])   # ưu tiên danh sách không rỗng, như repo gốc
    return None


def _new_record(sample: Sample) -> dict:
    return {
        "schema_version": SCHEMA_VERSION, "id": sample.id,
        "decision": "unknown", "cwe_suspected": [], "sink": None,
        "hypothesis_condition": None, "trigger_path": None, "evidence_or_guard": None,
        "active_agents": [], "candidates": [], "issues": [],
        "stage_counts": {"detection_agents": 0, "candidates": 0, "retained": 0},
        "error": None,
    }


def analyse(sample: Sample, backend: Backend, prompts: PromptStore,
            upstream_quirks: bool = True, skip: tuple = ()) -> dict:
    """Chạy pipeline cho một mẫu. Luôn trả bản ghi (không ném lỗi LLM ra ngoài).

    `skip`: bỏ một thành phần cho ablation — "pruner" (bỏ UnifiedPruner, báo cáo của
    TriggerPlanner đi thẳng vào FinalValidator) hoặc "context" (đưa context rỗng).
    """
    unknown_skip = set(skip) - {"pruner", "context"}
    if unknown_skip:
        raise ValueError(f"skip không hỗ trợ: {sorted(unknown_skip)}")

    run = _Run(backend)
    code = number_code(sample.code)
    proj_slot, name_slot = ((sample.file_name, sample.proj) if upstream_quirks
                            else (sample.proj, sample.file_name))
    context = "{}" if "context" in skip else sample.context

    rec = _new_record(sample)

    def step(stage: str, prompt: str) -> str:
        try:
            return run.call(stage, prompt)
        except LLMError as e:
            raise _Stop(stage, "llm_error", str(e))

    try:
        # 1) MetaAgent chọn agent phát hiện
        meta = parse_json(step(META, prompts.get(META).replace("{function_code}", code)))
        agents = meta.get("activated_agents") if isinstance(meta, dict) else None
        if not isinstance(agents, list) or not agents:
            run.warnings.append("MetaAgent: không đọc được activated_agents → dùng bộ mặc định của repo gốc")
            agents = META_FALLBACK
        agents = list(dict.fromkeys(a for a in agents if isinstance(a, str)))
        for a in [a for a in agents if a in PIPELINE_STAGES or not prompts.has(a)]:
            run.warnings.append(f"MetaAgent chọn '{a}' không phải agent phát hiện hợp lệ → bỏ qua")
            agents.remove(a)
        if not agents:
            raise _Stop(META, "schema_error", "không còn agent phát hiện hợp lệ nào")
        rec["active_agents"] = agents
        rec["stage_counts"]["detection_agents"] = len(agents)

        # 2) Agent phát hiện (ưu tiên không bỏ sót; lọc ở các bước sau)
        outputs = {a: step(a, prompts.get(a).replace("{function_code}", code)) for a in agents}
        payload = {}
        for a, raw in outputs.items():
            parsed = parse_json(raw)
            payload[a] = {"raw": raw, "parsed": parsed if isinstance(parsed, (dict, list)) else None}

        # 3) Aggregator gộp candidate
        agg_raw = step(AGGREGATOR, prompts.get(AGGREGATOR)
                       .replace("{function_code}", code)
                       .replace("{all_agent_outputs}",
                                json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))))
        candidates = _issues_of(parse_json(agg_raw))
        if candidates is None:
            raise _Stop(AGGREGATOR, "parse_error", "output không có danh sách confirmed_issues")
        rec["candidates"] = candidates
        rec["stage_counts"]["candidates"] = len(candidates)
        if not candidates:
            # Model kết luận không có candidate: đây là benign thật, không phải lỗi.
            rec["decision"] = "benign"
            rec["evidence_or_guard"] = "Aggregator không giữ candidate nào"
            return _finish(rec, run)

        # 4) TriggerPlanner lập giả thuyết + đường kích hoạt (chuyển nguyên văn)
        report = step(PLANNER, prompts.get(PLANNER)
                      .replace("{function_code}", code)
                      .replace("{report_text}",
                               json.dumps({"confirmed_issues": candidates}, ensure_ascii=False,
                                          sort_keys=True, separators=(",", ":")))).strip()

        # 5) UnifiedPruner kiểm giả định bằng context
        if "pruner" not in skip:
            report = step(PRUNER, prompts.get(PRUNER)
                          .replace("{function_code}", code)
                          .replace("{proj}", proj_slot).replace("{name}", name_slot)
                          .replace("{report_text}", report)
                          .replace("{code_context}", context)).strip()

        # 6) FinalValidator quyết định từng issue
        final_raw = step(VALIDATOR, prompts.get(VALIDATOR)
                         .replace("{function_code}", code)
                         .replace("{proj}", proj_slot)
                         .replace("{full_report_text}", report))
        _apply_validator(rec, final_raw)
    except _Stop as stop:
        rec["decision"] = "unknown"
        rec["error"] = stop.info
    return _finish(rec, run)


def _apply_validator(rec: dict, final_raw: str, warnings: list | None = None) -> None:
    """Luật quyết định từ output FinalValidator (dùng chung cho `analyse` và VulAgent-oracle).

    Có issue "Is it valid?" = yes → vulnerable; không issue nào yes và có issue thiếu phán quyết
    → `_Stop` (unknown); còn lại → benign. So khớp yes/no bỏ khoảng trắng, không phân biệt hoa
    thường (repo gốc so đúng chuỗi "Yes"). `warnings` khác None thì ghi chú mỗi phán quyết mà
    cách so của repo gốc sẽ hiểu khác (để đếm được các mẫu lệch vì điểm này)."""
    issues = _issues_of(parse_json(final_raw))
    if issues is None:
        raise _Stop(VALIDATOR, "parse_error", "output không có confirmed_issues/reported_issues")

    valid, undecided = [], 0
    for it in issues:
        if not isinstance(it, dict):
            undecided += 1
            continue
        raw_verdict = it.get("Is it valid?", "")
        verdict = str(raw_verdict).strip().lower()
        verdict = verdict if verdict in ("yes", "no") else "undecided"
        if warnings is not None and verdict == "yes" and raw_verdict != "Yes":
            warnings.append(f"FinalValidator ghi {raw_verdict!r}: nhóm hiểu là Yes, repo gốc (== 'Yes') thì không")
        undecided += verdict == "undecided"
        entry = {"cwe": it.get("cwe"), "verdict": verdict, "code_line": it.get("code_line"),
                 "trigger_path": it.get("trigger_path"), "reason": it.get("Reason for judgment")}
        rec["issues"].append(entry)
        if verdict == "yes":
            valid.append(entry)
    rec["stage_counts"]["retained"] = len(valid)

    if valid:
        rec["decision"] = "vulnerable"
        rec["cwe_suspected"] = [v["cwe"] for v in valid if v["cwe"]]
        rec["sink"] = "; ".join(f"{v['cwe']} @ dòng {v['code_line']}" for v in valid if v["code_line"]) or None
        rec["trigger_path"] = " | ".join(v["trigger_path"] for v in valid if v["trigger_path"]) or None
        rec["hypothesis_condition"] = rec["trigger_path"]
        rec["evidence_or_guard"] = " | ".join(v["reason"] for v in valid if v["reason"]) or None
    elif undecided:
        raise _Stop(VALIDATOR, "schema_error",
                    f"{undecided} issue thiếu phán quyết Yes/No và không issue nào được giữ")
    else:
        rec["decision"] = "benign"
        rec["evidence_or_guard"] = " | ".join(i["reason"] for i in rec["issues"] if i["reason"]) or \
                                   "FinalValidator bác bỏ mọi candidate"


# ───────────────────────── Baseline CoT (RQ1, PLAN §0.4 T2) ─────────────────────────
COT = "CoTAgent"
_COT_DECISIONS = ("vulnerable", "benign")
_COT_SLOT = re.compile(r"\{(function_code|code_context)\}")
_COT_JSON_START = re.compile(r'\{\s*"decision"\s*:')


def _cot_json(text: str) -> dict | None:
    """Lấy object JSON có khóa `decision` ở cuối output CoT.

    Phần suy luận phía trước có thể chứa khối mã hay dấu ngoặc nhọn của C, nên không dùng
    `parse_json` (vốn lấy khối ``` đầu tiên hoặc cắt từ ngoặc mở đầu tiên). Duyệt các
    khối ``` từ cuối lên, rồi các vị trí `{"decision":` từ cuối lên."""
    s = text or ""
    for block in reversed(_FENCE.findall(s)):
        obj = parse_json(block)
        if isinstance(obj, dict) and "decision" in obj:
            return obj
    decoder = json.JSONDecoder()
    for m in reversed(list(_COT_JSON_START.finditer(s))):
        try:
            obj, _ = decoder.raw_decode(s, m.start())
        except ValueError:
            continue
        if isinstance(obj, dict):
            return obj
    return None


def analyse_cot(sample: Sample, backend: Backend, prompts: PromptStore, skip: tuple = ()) -> dict:
    """Baseline CoT: đúng 1 lời gọi mỗi mẫu, cùng mã hàm đánh số dòng và context như VulAgent.

    Prompt chỉ nhận `{function_code}` và `{code_context}`; `Sample` không có nhãn/CWE/CVE nên
    không thể lọt vào prompt. Lỗi LLM, JSON hỏng hoặc `decision` ngoài {vulnerable, benign}
    → `unknown` kèm `error`, KHÔNG quy về benign.
    """
    unknown_skip = set(skip) - {"context"}
    if unknown_skip:
        raise ValueError(f"skip không hỗ trợ cho CoT: {sorted(unknown_skip)}")

    run = _Run(backend)
    rec = _new_record(sample)
    slots = {"function_code": number_code(sample.code),
             "code_context": "{}" if "context" in skip else sample.context}
    # Thay một lượt để mã hàm/context có chứa "{code_context}" không bị thay tiếp.
    prompt = _COT_SLOT.sub(lambda m: slots[m.group(1)], prompts.get(COT))
    try:
        raw = run.call(COT, prompt)
    except LLMError as e:
        rec["error"] = {"stage": COT, "kind": "llm_error", "message": str(e)}
        return _finish(rec, run)

    # Output bị cắt thì JSON tìm được (nếu có) có thể chỉ là ví dụ trong phần suy luận → unknown.
    if run.trace[-1].get("stop_reason") in _TRUNCATED:
        rec["error"] = {"stage": COT, "kind": "parse_error", "message": "output bị cắt do max_tokens"}
        return _finish(rec, run)
    obj = _cot_json(raw)
    if obj is None:
        rec["error"] = {"stage": COT, "kind": "parse_error",
                        "message": "output không có JSON chứa 'decision'"}
        return _finish(rec, run)
    decision = str(obj.get("decision", "")).strip().lower()
    if decision not in _COT_DECISIONS:
        rec["error"] = {"stage": COT, "kind": "schema_error",
                        "message": f"decision={obj.get('decision')!r} không thuộc {_COT_DECISIONS}"}
        return _finish(rec, run)

    reason = obj.get("reason")
    reason = reason.strip() if isinstance(reason, str) and reason.strip() else None
    rec["decision"] = decision
    rec["evidence_or_guard"] = reason
    if decision == "vulnerable":
        cwe = obj.get("cwe")
        if isinstance(cwe, str) and cwe.strip() and cwe.strip().lower() not in ("none", "n/a", "null"):
            rec["cwe_suspected"] = [cwe.strip()]
        rec["hypothesis_condition"] = reason
    return _finish(rec, run)


# ───────────────────────── RQ5: oracle-CWE ─────────────────────────
# Agent trong trace của hai baseline (tên vai trong vultrial_oracle_full.py / Direct_Evaluation.py).
DIRECT = "DirectAgent"
AUTHOR = "CodeAuthor"
MODERATOR = "Moderator"
BOARD = "ReviewBoard"
_VULTRIAL_DECISIONS = ("valid", "invalid", "partially valid")
# Regex `strip_codeblock` của hai script baseline (khác `_FENCE`: không có `\s*` trước ``` đóng).
_BASELINE_FENCE = re.compile(r"```(?:json|[a-zA-Z]+)?\s*([\s\S]*?)```", re.I)


def oracle_cwe_from_record(rec: dict) -> str:
    """Kênh RIÊNG, tường minh để lấy CWE oracle cho RQ5 — chỉ gọi khi đã chọn chế độ oracle.

    Lấy đúng trường `cwe` như mã gốc (`rec.get("cwe", ...)`), không đụng `target`. Khác mã gốc:
    thiếu `cwe` thì báo lỗi thay vì dùng giá trị mặc định ("CWE-000" hay "0")."""
    cwe = rec.get("cwe")
    if not isinstance(cwe, str) or not cwe.strip():
        raise ValueError(f"bản ghi idx={rec.get('idx')} không có trường 'cwe' dạng chuỗi cho chế độ oracle")
    return cwe


def template_fields(template: str) -> list[str]:
    """Tên các chỗ trống `{tên}` trong chuỗi mẫu kiểu `str.format`."""
    return [f for _, f, _, _ in string.Formatter().parse(template) if f is not None]


def fill_template(template: str, **slots: str) -> str:
    """Điền chuỗi mẫu một lượt (như f-string gốc): giá trị chứa `{...}` không bị thay tiếp."""
    if set(template_fields(template)) != set(slots):
        raise ValueError(f"chỗ trống {sorted(set(template_fields(template)))} khác {sorted(slots)}")
    return template.format_map(slots)


def number_lines_direct(code: str) -> str:
    """Đánh số dòng như `build_li_prompt` gốc: `"<i+1>: <dòng>"`, không đệm, không bỏ số cũ."""
    return "\n".join(f"{i + 1}: {l}" for i, l in enumerate(code.splitlines()))


def _oracle_step(run: _Run, agent: str, prompt: str, system: str | None) -> str:
    """Một lời gọi trong chế độ oracle: lỗi LLM hoặc output bị cắt ở max_tokens → `_Stop` (unknown)."""
    try:
        text = run.call(agent, prompt, system=system)
    except LLMError as e:
        raise _Stop(agent, "llm_error", str(e))
    stop_reason = run.trace[-1].get("stop_reason")
    if stop_reason in _TRUNCATED:
        raise _Stop(agent, "parse_error", f"output bị cắt do max_tokens (stop_reason={stop_reason})")
    return text


def analyse_vulagent_oracle(sample: Sample, oracle_cwe: str, backend: Backend, prompts: PromptStore,
                            system: str | None = None) -> dict:
    """VulAgent khi biết sẵn CWE (RQ5), theo `analyse(..., cwe)` của `VulAgent-GPT4O.py`.

    Không gọi MetaAgent/agent phát hiện/Aggregator: gieo sẵn report
    `{"vulnerability_reported": true, "confirmed_issues": [{"cwe": cwe, "code_line": "", "description": ""}]}`
    rồi TriggerPlanner → UnifiedPruner → FinalValidator (3 lời gọi). Giống mã gốc: Pruner chỉ thay
    `{function_code}`, `{report_text}`, `{code_context}`; Validator chỉ thay `{function_code}`,
    `{full_report_text}` (các chỗ `{proj}`, `{name}`, `{url}`, `{code_context}` còn lại giữ nguyên
    chữ như mã gốc gửi đi). Phán quyết: có issue "Is it valid?" = Yes → vulnerable.

    Khác mã gốc (có chủ đích): lỗi LLM, output bị cắt ở max_tokens (ở bất kỳ khâu nào), JSON
    Validator hỏng, hoặc không issue nào Yes mà có issue thiếu phán quyết → `unknown` kèm `error`
    (mã gốc: sentinel lỗi đi tiếp vào prompt sau, parse hỏng → `{}` → benign); so "Yes" không phân
    biệt hoa thường như `analyse` (có cảnh báo khi điều này đổi kết quả); issue không phải object
    → thiếu phán quyết (mã gốc ném AttributeError và bỏ mẫu).
    """
    run = _Run(backend)
    rec = _new_record(sample)
    code = number_code(sample.code)
    seed = {"vulnerability_reported": True,
            "confirmed_issues": [{"cwe": oracle_cwe, "code_line": "", "description": ""}]}
    rec["candidates"] = [dict(seed["confirmed_issues"][0])]
    rec["stage_counts"]["candidates"] = 1
    try:
        report = _oracle_step(run, PLANNER, prompts.get(PLANNER)
                              .replace("{function_code}", code)
                              .replace("{report_text}", json.dumps(seed, ensure_ascii=False)),
                              system).strip()
        pruned = _oracle_step(run, PRUNER, prompts.get(PRUNER)
                              .replace("{function_code}", code)
                              .replace("{report_text}", report)
                              .replace("{code_context}", sample.context), system).strip()
        final_raw = _oracle_step(run, VALIDATOR, prompts.get(VALIDATOR)
                                 .replace("{function_code}", code)
                                 .replace("{full_report_text}", pruned), system)
        _apply_validator(rec, final_raw, warnings=run.warnings)
    except _Stop as stop:
        rec["decision"] = "unknown"
        rec["error"] = stop.info
    return _finish(rec, run)


def analyse_direct_oracle(sample: Sample, oracle_cwe: str, backend: Backend, template: str,
                          system: str | None = None) -> dict:
    """Direct khi biết sẵn CWE (RQ5), theo `process_one` của `Direct_Evaluation.py`: 1 lời gọi.

    Prompt = chuỗi mẫu trích từ `build_li_prompt` với `cwe`, `context` (str của dict context) và mã
    hàm thô đánh số `"<n>: "`. Phán quyết như mã gốc: output có "HAS_VUL" → vulnerable; ngoài ra
    có "NO_VUL" → benign.

    Khác mã gốc (có chủ đích): lỗi LLM, output bị cắt ở max_tokens, hoặc output không có cả
    "HAS_VUL" lẫn "NO_VUL" → `unknown` kèm `error` (mã gốc: mọi trường hợp này → 0 = benign).
    """
    run = _Run(backend)
    rec = _new_record(sample)
    rec["candidates"] = [{"cwe": oracle_cwe}]
    rec["stage_counts"]["candidates"] = 1
    prompt = fill_template(template, cwe=oracle_cwe, context=sample.context,
                           numbered=number_lines_direct(sample.code))
    try:
        raw = _oracle_step(run, DIRECT, prompt, system).strip()
        if "HAS_VUL" in raw:
            rec["decision"] = "vulnerable"
            rec["stage_counts"]["retained"] = 1
        elif "NO_VUL" in raw:
            rec["decision"] = "benign"
        else:
            raise _Stop(DIRECT, "schema_error", "output không có HAS_VUL hay NO_VUL")
    except _Stop as stop:
        rec["decision"] = "unknown"
        rec["error"] = stop.info
    return _finish(rec, run)


def _parse_board(raw: str, warnings: list) -> Any:
    """Parse output Review Board: trước hết đúng cách `safe_parse` gốc (khối ``` đầu tiên hoặc
    nguyên văn, rồi json.loads); không được thì thử `parse_json` của nhóm và ghi cảnh báo."""
    s = (raw or "").strip()
    m = _BASELINE_FENCE.search(s)
    try:
        return json.loads(m.group(1).strip() if m else s)
    except (json.JSONDecodeError, ValueError):
        pass
    obj = parse_json(raw)
    if obj is not None:
        warnings.append(f"{BOARD}: safe_parse của repo gốc không đọc được; parse_json của nhóm đọc được")
    return obj


def analyse_vultrial_oracle(sample: Sample, oracle_cwe: str, backend: Backend, templates: dict,
                            system: str | None = None) -> dict:
    """VulTrial khi biết sẵn CWE (RQ5), theo `process_one` của `vultrial_oracle_full.py`.

    Security Researcher không gọi LLM: `json.dumps([{"vulnerability": cwe}], indent=2)`. Rồi Code
    Author → Moderator → Review Board (3 lời gọi), mỗi vai nhận output THÔ của vai trước; mã hàm
    thô, không đánh số, không context (như mã gốc). Phán quyết như mã gốc: có phần tử của mảng
    Review Board với `decision` = "valid" → vulnerable ("partially valid" không tính).

    Khác mã gốc (có chủ đích): lỗi LLM hoặc output bị cắt ở bất kỳ vai nào, output Board không
    parse được, không phải mảng, mảng rỗng, hoặc không phần tử nào "valid" mà có phần tử thiếu
    `decision` hợp lệ → `unknown` kèm `error` (mã gốc: `safe_parse(...) or []` → 0 = benign; phần tử
    không phải object hay Board trả object thay vì mảng → ném lỗi và bỏ mẫu). Parse thử `parse_json`
    của nhóm khi `safe_parse` gốc thất bại (có cảnh báo); so "valid" bỏ khoảng trắng, không phân
    biệt hoa thường (có cảnh báo khi điều này đổi kết quả).
    """
    run = _Run(backend)
    rec = _new_record(sample)
    rec["candidates"] = [{"cwe": oracle_cwe}]
    rec["stage_counts"]["candidates"] = 1
    code = sample.code
    researcher_json = json.dumps([{"vulnerability": f"{oracle_cwe}"}], indent=2, ensure_ascii=False)
    try:
        author_raw = _oracle_step(run, AUTHOR, fill_template(
            templates[AUTHOR], code=code, researcher_json=researcher_json), system)
        moderator_raw = _oracle_step(run, MODERATOR, fill_template(
            templates[MODERATOR], code=code, researcher_json=researcher_json,
            author_json=author_raw), system)
        board_raw = _oracle_step(run, BOARD, fill_template(
            templates[BOARD], code=code, researcher_json=researcher_json,
            author_json=author_raw, moderator_json=moderator_raw), system)

        board = _parse_board(board_raw, run.warnings)
        if board is None:
            raise _Stop(BOARD, "parse_error", "output Review Board không phải JSON")
        if not isinstance(board, list):
            raise _Stop(BOARD, "schema_error", "output Review Board không phải mảng JSON")
        if not board:
            raise _Stop(BOARD, "schema_error", "Review Board trả mảng rỗng (không có phán quyết)")

        valid, undecided = [], 0
        for item in board:
            if not isinstance(item, dict):
                undecided += 1
                continue
            raw_decision = item.get("decision")
            decision = str(raw_decision).strip().lower() if isinstance(raw_decision, str) else ""
            if decision not in _VULTRIAL_DECISIONS:
                undecided += 1
                decision = "undecided"
            elif decision == "valid" and raw_decision != "valid":
                run.warnings.append(f"{BOARD} ghi {raw_decision!r}: nhóm hiểu là valid, repo gốc (== 'valid') thì không")
            entry = {"cwe": item.get("vulnerability"),
                     "verdict": {"valid": "yes", "undecided": "undecided"}.get(decision, "no"),
                     "decision": decision, "severity": item.get("severity"),
                     "code_line": None, "trigger_path": None, "reason": item.get("justification")}
            rec["issues"].append(entry)
            if decision == "valid":
                valid.append(entry)
        rec["stage_counts"]["retained"] = len(valid)
        if valid:
            rec["decision"] = "vulnerable"
            rec["cwe_suspected"] = [str(v["cwe"]) for v in valid if v["cwe"]]
            rec["evidence_or_guard"] = " | ".join(str(v["reason"]) for v in valid if v["reason"]) or None
            rec["hypothesis_condition"] = rec["evidence_or_guard"]
        elif undecided:
            raise _Stop(BOARD, "schema_error", f"{undecided} phần tử thiếu decision hợp lệ và không có 'valid'")
        else:
            rec["decision"] = "benign"
            rec["evidence_or_guard"] = " | ".join(str(i["reason"]) for i in rec["issues"] if i["reason"]) or None
    except _Stop as stop:
        rec["decision"] = "unknown"
        rec["error"] = stop.info
    return _finish(rec, run)


def _assessments(raw: str) -> list | None:
    obj = parse_json(raw)
    if isinstance(obj, dict) and isinstance(obj.get("assessments"), list):
        return obj["assessments"]
    return None


def _has_line_evidence(evidence: Any, source_lines: list[str]) -> bool:
    if not isinstance(evidence, dict):
        return False
    line, quote = evidence.get("line"), evidence.get("quote")
    return (type(line) is int and 1 <= line <= len(source_lines)
            and isinstance(quote, str) and bool(quote.strip())
            and quote.strip() == source_lines[line - 1].strip())


def verify_candidates(sample: Sample, backend: Backend, prompts: PromptStore,
                      candidates: list[dict]) -> dict:
    """Kiểm chứng tĩnh v2 trên danh sách candidate cố định từ lượt đối chứng."""
    run = _Run(backend)
    rec = _new_record(sample)
    refs = [{"issue_id": i, "cwe": issue.get("cwe"), "code_line": issue.get("code_line")}
            for i, issue in enumerate(candidates, 1)]
    rec["candidates"] = refs
    rec["stage_counts"]["candidates"] = len(refs)
    if not refs:
        rec["decision"] = "benign"
        rec["evidence_or_guard"] = "Aggregator không giữ candidate nào"
        return _finish(rec, run)

    code = number_code(sample.code)
    source_lines = [line.partition(": ")[2] for line in code.split("\n")]
    ref_text = json.dumps(refs, ensure_ascii=False)
    stage = PRUNER
    try:
        # Thay placeholder một lượt để giữ nguyên dữ liệu có dấu ngoặc nhọn.
        prune_prompt = prompts.get(PRUNER).format(
            function_code=code, candidates=ref_text, code_context=sample.context)
        prune_raw = run.call(PRUNER, prune_prompt, max_tokens=V2_PRUNER_MAX_TOKENS)
        annotations = _assessments(prune_raw)
        if annotations is None or run.trace[-1]["stop_reason"] in _TRUNCATED:
            run.warnings.append(f"{PRUNER}: thiếu annotation đầy đủ, giữ toàn bộ candidate")
            annotations = []

        stage = VALIDATOR
        final_prompt = prompts.get(VALIDATOR).format(
            function_code=code, candidates=ref_text,
            annotations=json.dumps(annotations, ensure_ascii=False))
        final_raw = run.call(VALIDATOR, final_prompt)
        judgments = _assessments(final_raw)
        if judgments is None or run.trace[-1]["stop_reason"] in _TRUNCATED:
            raise _Stop(VALIDATOR, "parse_error", "output kiểm chứng thiếu assessments đầy đủ")

        by_id = {}
        duplicate_ids = set()
        for item in judgments:
            issue_id = item.get("issue_id") if isinstance(item, dict) else None
            if type(issue_id) is int:
                if issue_id in by_id:
                    duplicate_ids.add(issue_id)
                by_id[issue_id] = item

        kept, undecided = [], 0
        for ref in refs:
            issue_id = ref["issue_id"]
            item = by_id.get(issue_id, {}) if issue_id not in duplicate_ids else {}
            verdict, reason = item.get("verdict"), item.get("reason")
            evidence, basis = item.get("evidence"), item.get("rejection_basis")
            reason = reason.strip() if isinstance(reason, str) else ""
            if verdict == "reject" and not (isinstance(basis, str) and basis in _REJECTION_BASES
                                           and reason and _has_line_evidence(evidence, source_lines)):
                verdict = "keep"
                reason = "Thiếu bằng chứng mã nguồn để bác candidate"
            if verdict not in ("keep", "reject"):
                verdict = "undecided"
                undecided += 1
            entry = {**ref, "verdict": {"keep": "yes", "reject": "no"}.get(verdict, verdict),
                     "reason": reason, "trigger_path": None,
                     "rejection_basis": basis if verdict == "reject" else None,
                     "evidence": evidence if verdict == "reject" else None}
            rec["issues"].append(entry)
            if verdict == "keep":
                kept.append(entry)

        rec["stage_counts"]["retained"] = len(kept)
        if kept:
            rec["decision"] = "vulnerable"
            rec["cwe_suspected"] = [item["cwe"] for item in kept if item["cwe"]]
            rec["sink"] = " | ".join(f"{item['cwe']} @ dòng {item['code_line']}"
                                     for item in kept if item["code_line"]) or None
        elif undecided:
            raise _Stop(VALIDATOR, "schema_error", f"{undecided} issue thiếu phán quyết duy nhất")
        else:
            rec["decision"] = "benign"
        rec["evidence_or_guard"] = " | ".join(item["reason"] for item in (kept or rec["issues"])
                                              if item["reason"]) or None
    except LLMError as error:
        rec["error"] = {"stage": stage, "kind": "llm_error", "message": str(error)}
    except _Stop as stop:
        rec["error"] = stop.info
    return _finish(rec, run)


def _finish(rec: dict, run: _Run) -> dict:
    rec["pred"] = {"vulnerable": 1, "benign": 0}.get(rec["decision"])
    rec["warnings"] = run.warnings
    rec["cost"] = run.cost()
    rec["trace"] = run.trace
    return rec
