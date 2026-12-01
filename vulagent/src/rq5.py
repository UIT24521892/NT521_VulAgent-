#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
rq5.py — Nạp prompt và phát lại output công bố cho thí nghiệm RQ5 (oracle-CWE).

RQ5 của bài báo (thư mục `Ablation_study_RQ5/` của repo gốc, commit 065467c): cho model biết
sẵn CWE đúng rồi so ba cách. Ba script gốc:
  - `VulAgent-GPT4O.py`        : VulAgent bỏ khâu phát hiện, prompt ở `prompt_template/*.txt`.
  - `Direct_Evaluation.py`     : hỏi một lần, prompt viết thẳng trong `build_li_prompt`.
  - `vultrial_oracle_full.py`  : VulTrial nhiều vai, prompt viết thẳng trong `prompt_author`,
                                 `prompt_moderator`, `prompt_board` (KHÔNG dùng `baseline_template/`).

Repo gốc không có LICENSE nên nhóm KHÔNG chép prompt vào repo. Module này đọc prompt lúc chạy:
  - prompt `.txt` đọc bằng `PromptStore`;
  - prompt viết thẳng trong `.py` trích bằng `ast` (chỉ đọc cây cú pháp; KHÔNG import, KHÔNG exec),
    sau khi kiểm sha256 file nguồn với giá trị ghim dưới đây. Lệch → `RQ5SourceError`.
Phần mã không phải prompt mà nhóm viết lại (đánh số dòng của Direct, JSON Researcher của VulTrial,
issue gieo sẵn của VulAgent) cũng được so `ast.dump` với biểu thức gốc để chắc viết lại đúng.

Hai backend phát lại output công bố (0 đồng, không mạng) dùng cho phép kiểm offline:
  - `PublishedDirectReplay`  : `Direct_Evaluation_results/<idx>_full.json` lưu output THÔ (`raw`).
  - `PublishedVulTrialReplay`: `vultrial_oracle_results/<idx>_full.json` chỉ lưu bản ĐÃ PARSE của
    từng vai (`author`, `moderator`, `board`); phát lại bằng cách dump lại JSON.
  VulAgent-oracle dùng `llm.ReplayBackend` sẵn có (khóa giống pipeline chính).
"""
from __future__ import annotations

import ast
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

from llm import Backend, LLMError, LLMResult
from pipeline import (AUTHOR, BOARD, DIRECT, MODERATOR, PLANNER, PRUNER, VALIDATOR,
                      PromptStore, template_fields)

VULAGENT_ORACLE = "vulagent-oracle"
DIRECT_ORACLE = "direct-oracle"
VULTRIAL_ORACLE = "vultrial-oracle"
ORACLE_MODES = (VULAGENT_ORACLE, DIRECT_ORACLE, VULTRIAL_ORACLE)

# sha256 file nguồn (byte đã đổi `\r\n` → `\n`, như PromptStore.sha256_all) tại commit 065467c.
PINNED_SOURCES = {
    VULAGENT_ORACLE: ("VulAgent-GPT4O.py",
                      "421642263f12d1aa41ae53e9df02b3bb4483da61ad2d8d10e0c76a8b5a64837c"),
    DIRECT_ORACLE: ("Direct_Evaluation.py",
                    "d3080ad5bf26690a8c60b55fcdcc2ea2b2000c11e2ca5fba82aaca0d7f023edc"),
    VULTRIAL_ORACLE: ("vultrial_oracle_full.py",
                      "997adf8ab36cfe32269b43ed5e784a30e247e46b7cfe01f9ace591959489829b"),
}

# Hàm nguồn → (agent trong trace, tham số được phép làm chỗ trống).
_FSTRING_PROMPTS = {
    DIRECT_ORACLE: {"build_li_prompt": (DIRECT, ("cwe", "context", "numbered"))},
    VULTRIAL_ORACLE: {
        "prompt_author": (AUTHOR, ("code", "researcher_json")),
        "prompt_moderator": (MODERATOR, ("code", "researcher_json", "author_json")),
        "prompt_board": (BOARD, ("code", "researcher_json", "author_json", "moderator_json")),
    },
}
VULAGENT_ORACLE_AGENTS = (PLANNER, PRUNER, VALIDATOR)

# Mã KHÔNG phải prompt mà nhóm viết lại trong pipeline.py; so ast.dump để chắc khớp mã gốc.
_EXPECTED_CODE = {
    DIRECT_ORACLE: ("build_li_prompt", "numbered",
                    '"\\n".join(f"{i+1}: {l}" for i,l in enumerate(func_code.splitlines()))'),
    VULTRIAL_ORACLE: ("prompt_researcher_oracle", None,
                      'json.dumps([{"vulnerability": f"{cwe}"}], indent=2, ensure_ascii=False)'),
    VULAGENT_ORACLE: ("analyse", "report_text",
                      '{"vulnerability_reported": True, "confirmed_issues": '
                      '[{"cwe": cwe, "code_line": "", "description": ""}]}'),
}


class RQ5SourceError(RuntimeError):
    """File nguồn RQ5 của repo gốc thiếu, lệch sha256 hoặc có cấu trúc không trích được."""


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def read_pinned_source(mode: str, source_dir: Path) -> tuple[Path, str, str]:
    """Đọc file nguồn của `mode`, kiểm sha256 với giá trị ghim. Trả (đường dẫn, sha256, mã nguồn)."""
    name, pinned = PINNED_SOURCES[mode]
    path = Path(source_dir) / name
    try:
        raw = path.read_bytes().replace(b"\r\n", b"\n")
    except OSError as e:
        raise RQ5SourceError(f"không đọc được file nguồn RQ5 {path}: {e.strerror or e}") from None
    digest = hashlib.sha256(raw).hexdigest()
    if digest != pinned:
        raise RQ5SourceError(
            f"sha256 của {path} là {digest}, khác giá trị ghim {pinned} (commit 065467c). "
            "Repo gốc đã đổi: kiểm lại prompt rồi mới cập nhật giá trị ghim trong src/rq5.py.")
    return path, digest, raw.decode("utf-8")


def _function(tree: ast.Module, name: str, path: Path) -> ast.FunctionDef:
    found = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name]
    if len(found) != 1:
        raise RQ5SourceError(f"{path.name}: cần đúng một hàm cấp module tên {name}, thấy {len(found)}")
    return found[0]


def _fstring_template(node: ast.AST, allowed: tuple, where: str) -> str:
    """Đổi một f-string (ast.JoinedStr) thành chuỗi mẫu kiểu `str.format`.

    Phần chữ giữ nguyên (ngoặc nhọn được nhân đôi để `format` hiểu là chữ); mỗi `{tên}` của
    f-string thành chỗ trống `{tên}`. Chỉ chấp nhận chỗ trống là tên tham số trong `allowed`,
    không có `!r`/`:spec`; gặp biểu thức khác thì báo lỗi, không đoán."""
    if not isinstance(node, ast.JoinedStr):
        raise RQ5SourceError(f"{where}: giá trị trả về không phải f-string")
    parts = []
    for v in node.values:
        if isinstance(v, ast.Constant) and isinstance(v.value, str):
            parts.append(v.value.replace("{", "{{").replace("}", "}}"))
        elif (isinstance(v, ast.FormattedValue) and isinstance(v.value, ast.Name)
              and v.value.id in allowed and v.conversion == -1 and v.format_spec is None):
            parts.append("{" + v.value.id + "}")
        else:
            raise RQ5SourceError(f"{where}: không trích được phần {ast.dump(v)[:120]} "
                                 "(chỉ hỗ trợ chữ và {tên_tham_số})")
    return "".join(parts)


def _system_prompt(tree: ast.Module, path: Path) -> str:
    """Lấy chuỗi system trong `call_llm`: dict {"role": "system", "content": <chuỗi hằng>}."""
    fn = _function(tree, "call_llm", path)
    found = []
    for node in ast.walk(fn):
        if not isinstance(node, ast.Dict):
            continue
        items = {k.value: v for k, v in zip(node.keys, node.values)
                 if isinstance(k, ast.Constant) and isinstance(k.value, str)}
        role = items.get("role")
        if isinstance(role, ast.Constant) and role.value == "system":
            content = items.get("content")
            if not (isinstance(content, ast.Constant) and isinstance(content.value, str)):
                raise RQ5SourceError(f"{path.name}: system prompt trong call_llm không phải chuỗi hằng")
            found.append(content.value)
    if len(found) != 1:
        raise RQ5SourceError(f"{path.name}: cần đúng một system prompt trong call_llm, thấy {len(found)}")
    return found[0]


def _check_rewritten_code(mode: str, tree: ast.Module, path: Path) -> None:
    fn_name, target, expected = _EXPECTED_CODE[mode]
    fn = _function(tree, fn_name, path)
    if target is None:          # biểu thức của lệnh return
        values = [s.value for s in fn.body if isinstance(s, ast.Return)]
    else:
        values = [s.value for s in fn.body if isinstance(s, ast.Assign) and len(s.targets) == 1
                  and isinstance(s.targets[0], ast.Name) and s.targets[0].id == target]
    want = ast.dump(ast.parse(expected, mode="eval").body)
    if len(values) != 1 or ast.dump(values[0]) != want:
        raise RQ5SourceError(f"{path.name}:{fn_name}: mã gốc khác phần nhóm viết lại ({target or 'return'})")


@dataclass
class OraclePrompts:
    """Prompt của một chế độ oracle, kèm hash để ghi vào run_meta.json."""
    mode: str
    source_file: Path
    source_sha256: str
    system: str
    templates: dict = field(default_factory=dict)   # agent → chuỗi mẫu `str.format` (Direct/VulTrial)
    store: PromptStore | None = None                 # prompt `.txt` (VulAgent-oracle)

    def prompt_sha256(self) -> dict:
        """sha256 mọi prompt dùng trong chế độ này (+ khóa `system`)."""
        if self.store is not None:
            all_txt = self.store.sha256_all()
            out = {a: all_txt[a] for a in VULAGENT_ORACLE_AGENTS}
        else:
            out = {a: _sha(t) for a, t in sorted(self.templates.items())}
        out["system"] = _sha(self.system)
        return out

    def meta(self, source_dir_display) -> dict:
        return {"source_file": source_dir_display, "source_sha256": self.source_sha256,
                "source_sha256_pinned": PINNED_SOURCES[self.mode][1],
                "prompt_sha256": self.prompt_sha256(), "oracle_field": "cwe"}


def load_oracle_prompts(mode: str, source_dir: Path, prompt_dir: Path | None = None) -> OraclePrompts:
    """Kiểm sha256 file nguồn rồi trích prompt của `mode` bằng ast (không import, không exec)."""
    if mode not in ORACLE_MODES:
        raise ValueError(f"không phải chế độ oracle: {mode}")
    path, digest, source = read_pinned_source(mode, source_dir)
    try:
        tree = ast.parse(source, filename=path.name)
    except SyntaxError as e:
        raise RQ5SourceError(f"{path.name}: không phân tích cú pháp được ({e.msg})") from None
    _check_rewritten_code(mode, tree, path)
    system = _system_prompt(tree, path)

    if mode == VULAGENT_ORACLE:
        store = PromptStore(prompt_dir or Path(source_dir) / "prompt_template")
        missing = [a for a in VULAGENT_ORACLE_AGENTS if not store.has(a)]
        if missing:
            raise RQ5SourceError(f"thiếu prompt {missing} trong {store.root}")
        return OraclePrompts(mode, path, digest, system, store=store)

    templates = {}
    for fn_name, (agent, allowed) in _FSTRING_PROMPTS[mode].items():
        fn = _function(tree, fn_name, path)
        returns = [s for s in fn.body if isinstance(s, ast.Return)]
        if len(returns) != 1 or fn.body[-1] is not returns[0]:
            raise RQ5SourceError(f"{path.name}:{fn_name}: cần đúng một lệnh return ở cuối hàm")
        others = [s for s in fn.body[:-1]
                  if not (mode == DIRECT_ORACLE and isinstance(s, ast.Assign))]
        if others:
            raise RQ5SourceError(f"{path.name}:{fn_name}: có lệnh ngoài dự kiến trước return")
        template = _fstring_template(returns[0].value, allowed, f"{path.name}:{fn_name}")
        if set(template_fields(template)) != set(allowed):
            raise RQ5SourceError(f"{path.name}:{fn_name}: chỗ trống {sorted(template_fields(template))} "
                                 f"khác dự kiến {sorted(allowed)}")
        templates[agent] = template
    return OraclePrompts(mode, path, digest, system, templates=templates)


# ───────────────────────── Phát lại output công bố ─────────────────────────
# Sentinel lỗi của hai script baseline: `call_llm` trả đúng chuỗi "ERROR" khi lời gọi thất bại.
BASELINE_ERROR_SENTINEL = "ERROR"


class PublishedDirectReplay(Backend):
    """Phát lại `Direct_Evaluation_results/<idx>_full.json` = {"raw": ..., "parsed": raw.strip()}."""
    name = "replay-rq5-direct"

    def __init__(self, fixture: dict, model: str = "upstream-published-output"):
        self.fixture = fixture
        self.model = model

    def complete(self, agent, prompt, *, max_tokens=None, system=None) -> LLMResult:
        out = self.fixture.get("raw") if agent == DIRECT else None
        if not isinstance(out, str):
            raise LLMError(f"fixture không lưu output của {agent}")
        if out.strip() == BASELINE_ERROR_SENTINEL:
            raise LLMError(f"fixture ghi nhận lỗi LLM ở {agent} (sentinel 'ERROR' của repo gốc)")
        return LLMResult(text=out)


class PublishedVulTrialReplay(Backend):
    """Phát lại `vultrial_oracle_results/<idx>_full.json`.

    File công bố chỉ lưu bản đã parse (`safe_parse(raw)`) của từng vai, không lưu output thô; ở đây
    dump lại thành JSON. Bản parse là None (output thô không parse được) thì không phát lại được →
    LLMError. Khóa `board` lưu `safe_parse(board_raw) or []` nên `[]` có thể là model trả mảng rỗng
    HOẶC output không parse được — file công bố không phân biệt hai trường hợp này."""
    name = "replay-rq5-vultrial"
    KEYS = {AUTHOR: "author", MODERATOR: "moderator", BOARD: "board"}

    def __init__(self, fixture: dict, model: str = "upstream-published-output"):
        self.fixture = fixture
        self.model = model

    def complete(self, agent, prompt, *, max_tokens=None, system=None) -> LLMResult:
        key = self.KEYS.get(agent)
        if key is None or key not in self.fixture:
            raise LLMError(f"fixture không lưu output của {agent}")
        value = self.fixture[key]
        if value is None:
            raise LLMError(f"fixture chỉ lưu bản parse của {agent} và bản đó rỗng (output thô không parse được)")
        return LLMResult(text=json.dumps(value, ensure_ascii=False, indent=2))


def published_flag(mode: str, fixture: dict, results_txt: dict, sid: str):
    """Phán quyết tác giả ghi cho một mẫu: VulAgent → `final_vulnerability_reported`,
    VulTrial → `final_pred` (file mẫu), Direct → `results.txt` (file mẫu không lưu phán quyết)."""
    if mode == VULAGENT_ORACLE:
        return fixture.get("final_vulnerability_reported")
    if mode == VULTRIAL_ORACLE:
        return fixture.get("final_pred")
    return results_txt.get(sid)


def read_results_txt(path: Path) -> dict:
    """`results.txt` của repo gốc: mỗi dòng `idx<TAB>pred`, ghi nối thêm qua các lượt → lượt sau thắng."""
    out = {}
    if path.is_file():
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            parts = line.strip().split("\t")
            if len(parts) == 2 and parts[1] in ("0", "1"):
                out[parts[0]] = int(parts[1])
    return out


def make_replay_backend(mode: str, fixture: dict) -> Backend:
    from llm import ReplayBackend
    return {VULAGENT_ORACLE: ReplayBackend, DIRECT_ORACLE: PublishedDirectReplay,
            VULTRIAL_ORACLE: PublishedVulTrialReplay}[mode](fixture)
