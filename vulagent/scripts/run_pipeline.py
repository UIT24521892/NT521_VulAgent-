#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
run_pipeline.py — Chạy pipeline của nhóm (src/pipeline.py) trên một file dữ liệu .jsonl.

Hai chế độ:
  --backend replay   (mặc định, 0 đồng) phát lại output đã công bố của repo gốc:
      python3 scripts/run_pipeline.py --data <file.jsonl> --replay-dir <thư mục *_full.json> \
          --out results/raw/<tên_lượt>
  --backend api      gọi model thật, TỐN PHÍ. Bắt buộc --confirm-paid và --limit/--ids;
      key đọc từ vulagent/.env hoặc biến môi trường (xem .env.example).
  --mode cot         baseline CoT 1 lời gọi/mẫu (prompt prompts_cot/CoTAgent.txt), cần --backend api.
  --mode vulagent-oracle | direct-oracle | vultrial-oracle
                     RQ5 (oracle-CWE): đưa CWE thật (trường `cwe`) vào prompt, theo các script trong
                     upstream/VulAgent/Ablation_study_RQ5/. Với --backend replay, --replay-dir trỏ tới
                     output công bố tương ứng (result_vulagent/, Direct_Evaluation_results/,
                     vultrial_oracle_results/) để kiểm phần parse/quyết định của nhóm (0 đồng).

Đầu ra trong --out:
  predictions.jsonl  mỗi dòng một bản ghi (không kèm trace) — đưa thẳng vào metrics.py --pred
  traces/<id>.json   bản ghi đầy đủ kèm trace từng agent
  run_meta.json      cấu hình, hash prompt, tổng chi phí, thống kê quyết định

Script KHÔNG đọc nhãn: `Sample.from_record` bỏ target/cwe; riêng chế độ oracle đọc thêm `cwe`
qua `oracle_cwe_from_record` (không bao giờ đọc `target`). Chấm điểm là bước riêng
(`scripts/metrics.py --gt ... --pred <out>/predictions.jsonl`).
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import Counter
from contextlib import ExitStack
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from llm import (DEFAULT_MAX_TOKENS, AnthropicBackend, LLMError, OpenAICompatBackend,  # noqa: E402
                 PrefixReplayBackend, ReplayBackend)
from pipeline import (DIRECT, PRUNER, V2_PRUNER_MAX_TOKENS,  # noqa: E402
                      VALIDATOR, PromptStore, Sample, ValidatorRuleError,
                      ValidatorRulePromptStore, analyse,
                      analyse_cot, analyse_direct_oracle, analyse_vulagent_oracle,
                      analyse_vultrial_oracle, oracle_cwe_from_record, verify_candidates)
from rq5 import (DIRECT_ORACLE, ORACLE_MODES, VULAGENT_ORACLE,  # noqa: E402
                 RQ5SourceError, load_oracle_prompts, make_replay_backend, published_flag,
                 read_results_txt)
from schema import validate_prototype_output                   # noqa: E402
from portable import (lock_exclusive_nonblocking, path_from_meta, posix_str,  # noqa: E402
                      setup_stdio, unlock)

UPSTREAM = ROOT / "upstream" / "VulAgent"
DEFAULT_PROMPTS = UPSTREAM / "Quickly reproduce the experiment" / "prompt_template"
VERIFICATION_PROMPTS = ROOT / "prompts_v2"
VALIDATOR_RULE_DIR = ROOT / "prompts_v3"
COT_PROMPTS = ROOT / "prompts_cot"
FIXTURE_IDX = re.compile(r"_(\d+)_full\.json$")
RQ5_DIR = UPSTREAM / "Ablation_study_RQ5"
# Output công bố của RQ5: Direct/VulTrial đặt tên "<idx>_full.json", VulAgent "<file>_<idx>_full.json".
RQ5_FIXTURE_IDX = re.compile(r"(?:^|_)(\d+)_full\.json$")


def load_env_file(path: Path) -> None:
    """Nạp KEY=VALUE từ .env vào os.environ (không ghi đè biến đã có, không in giá trị).

    `utf-8-sig` bỏ BOM mà Notepad trên Windows hay chèn; `splitlines` nhận cả CRLF.
    """
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def read_records(path: Path):
    """Trả (số dòng 1-based, record) cho mỗi dòng JSON hợp lệ có idx và func."""
    with path.open(encoding="utf-8-sig") as f:   # -sig: chấp nhận BOM, file không BOM đọc như utf-8
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            if "idx" in rec and "func" in rec:
                yield n, rec


def index_fixtures(root: Path, pattern: re.Pattern = FIXTURE_IDX) -> dict[str, list[Path]]:
    idx: dict[str, list[Path]] = {}
    # Sắp theo các thành phần dạng "/" (phân biệt hoa thường): trên POSIX trùng thứ tự sorted(Path)
    # cũ; trên Windows tránh so sánh không phân biệt hoa thường làm đổi fixture được chọn.
    for p in sorted(root.rglob("*_full.json"), key=lambda p: p.as_posix().split("/")):
        m = pattern.search(p.name)
        if m:
            idx.setdefault(m.group(1), []).append(p)
    return idx


def upstream_commit() -> str | None:
    try:
        return subprocess.run(["git", "-C", str(UPSTREAM), "rev-parse", "HEAD"],
                              capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return None


def load_verification_baseline(path: Path, data: Path, provider: str, model: str) -> tuple[dict, str]:
    meta = json.loads((path / "run_meta.json").read_text(encoding="utf-8"))
    if (meta.get("backend"), meta.get("provider"), meta.get("model"), meta.get("skip")) != (
            "api", provider, model, []):
        raise ValueError("đối chứng phải dùng cùng provider/model và có context")
    baseline_data = path_from_meta(meta["data"])   # meta có thể do Windows ghi (dấu \)
    if data.resolve() not in (baseline_data.resolve(), (ROOT / baseline_data).resolve()):
        raise ValueError("--data phải trỏ tới file dữ liệu của lượt đối chứng")

    raw = (path / "predictions.jsonl").read_bytes()
    baseline = {}
    for line in raw.splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        if rec["line"] in baseline or rec["pred"] not in (0, 1) or rec.get("error"):
            raise ValueError("đối chứng có dòng trùng hoặc phán quyết chưa xác định")
        if rec["provenance"].get("model") != model:
            raise ValueError("đối chứng có mẫu dùng model khác")
        candidates = rec["candidates"]
        if not isinstance(candidates, list) or any(not isinstance(c, dict) for c in candidates):
            raise ValueError("đối chứng có danh sách candidate sai cấu trúc")
        baseline[rec["line"]] = rec
    return baseline, hashlib.sha256(raw).hexdigest()


def modes_in_out_dir(out: Path) -> set[str]:
    """Chế độ của các lượt đã ghi vào `out`: `provenance.variant` từng dòng dự đoán (không có →
    "vulagent") và `mode` trong run_meta.json. Dùng để không ghi lẫn lượt oracle với lượt khác."""
    modes = set()
    pred = out / "predictions.jsonl"
    if pred.exists():
        for line in pred.read_bytes().split(b"\n"):
            if line.strip():
                modes.add(json.loads(line).get("provenance", {}).get("variant") or "vulagent")
    meta = out / "run_meta.json"
    if meta.exists():
        modes.add(json.loads(meta.read_text(encoding="utf-8")).get("mode") or "vulagent")
    return modes


def positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"phải là số nguyên dương: {text!r}") from None
    if value <= 0:
        raise argparse.ArgumentTypeError(f"phải là số nguyên dương: {text!r}")
    return value


def main() -> int:
    setup_stdio()
    with ExitStack() as stack:
        return run_pipeline(stack)


def run_pipeline(stack: ExitStack) -> int:
    ap = argparse.ArgumentParser(description="Chạy pipeline VulAgent của nhóm.")
    ap.add_argument("--data", type=Path, required=True, help="File .jsonl (idx, func, ...)")
    ap.add_argument("--out", type=Path, required=True, help="Thư mục kết quả (vd results/raw/<tên>)")
    ap.add_argument("--mode", choices=["vulagent", "cot", *ORACLE_MODES], default="vulagent",
                    help="vulagent: pipeline đầy đủ; cot: baseline CoT 1 lời gọi/mẫu "
                         "(prompt ở prompts_cot/, chỉ dùng với --backend api); "
                         "vulagent-oracle | direct-oracle | vultrial-oracle: RQ5 oracle-CWE "
                         "(CWE thật vào prompt; thư mục --out riêng)")
    ap.add_argument("--backend", choices=["replay", "api"], default="replay")
    ap.add_argument("--provider", choices=["dashscope", "anthropic"], default="dashscope",
                    help="Nhà cung cấp cho --backend api: dashscope (Qwen, đúng paper) hoặc "
                         "anthropic (Claude, thí nghiệm backend khác)")
    ap.add_argument("--replay-dir", type=Path, help="Thư mục chứa *_full.json của repo gốc")
    ap.add_argument("--prompts", type=Path, help="Thư mục prompt template")
    ap.add_argument("--verification-v2-from", type=Path, metavar="BASELINE_DIR",
                    help="Kiểm chứng tĩnh v2 trên candidate đã lưu của lượt đối chứng")
    ap.add_argument("--reuse-prefix-from", type=Path, metavar="BASELINE_DIR",
                    help="Phát lại output MetaAgent → TriggerPlanner từ trace của lượt này; "
                         "chỉ gọi API cho UnifiedPruner + FinalValidator (RQ3 tách biến)")
    ap.add_argument("--validator-rule", choices=["upstream", "v3"], default="upstream",
                    help="upstream: prompt FinalValidatorAgent nguyên bản; v3: chỉ đổi luật "
                         "'contradicted' (thay prompts_v3/special_cases_old.txt bằng "
                         "special_cases_v3.txt, đúng 1 lần; xem prompts_v3/README.md). "
                         "Chỉ dùng với --mode vulagent --backend api")
    ap.add_argument("--ids", help="Chỉ chạy các idx này (phân tách bằng dấu phẩy)")
    ap.add_argument("--ids-file", type=Path, help="File chứa idx, mỗi dòng một idx")
    ap.add_argument("--limit", type=int, help="Chỉ chạy N mẫu đầu (sau khi lọc --ids)")
    ap.add_argument("--skip", action="append", default=[], choices=["pruner", "context"],
                    help="Ablation: bỏ một thành phần (chỉ có nghĩa với --backend api)")
    ap.add_argument("--no-upstream-quirks", action="store_true",
                    help="Sửa lỗi hoán đổi proj/name của repo gốc (mặc định giữ để tái hiện)")
    ap.add_argument("--confirm-paid", action="store_true", help="Xác nhận gọi API tốn phí")
    ap.add_argument("--max-tokens", type=positive_int, metavar="N",
                    help=f"Trần token output cho mỗi lời gọi API (mặc định {DEFAULT_MAX_TOKENS} như "
                         "paper; với Claude gồm cả token suy nghĩ). Chỉ dùng với --backend api. "
                         "Thứ tự ưu tiên: giá trị pipeline đặt riêng cho một lời gọi (UnifiedPruner "
                         f"của --verification-v2-from: {V2_PRUNER_MAX_TOKENS}) > --max-tokens > "
                         f"mặc định. Đặt khác {DEFAULT_MAX_TOKENS} là LỆCH GIAO THỨC; được ghi vào run_meta.json và "
                         "provenance của từng mẫu")
    args = ap.parse_args()

    if args.verification_v2_from and (
            args.backend != "api" or args.skip or args.prompts or args.no_upstream_quirks):
        ap.error("--verification-v2-from cần --backend api và cấu hình v2 mặc định có context")
    if args.reuse_prefix_from and (args.backend != "api" or args.verification_v2_from
                                   or "pruner" in args.skip):
        ap.error("--reuse-prefix-from cần --backend api, không dùng cùng v2 hay --skip pruner")
    if args.mode == "cot" and (args.backend != "api" or args.verification_v2_from
                               or args.reuse_prefix_from or "pruner" in args.skip):
        ap.error("--mode cot cần --backend api, không dùng cùng v2, --reuse-prefix-from hay --skip pruner")
    if args.validator_rule != "upstream" and (
            args.mode != "vulagent" or args.backend != "api" or args.verification_v2_from):
        ap.error(f"--validator-rule {args.validator_rule} chỉ dùng với --mode vulagent "
                 "--backend api, không dùng cùng --verification-v2-from")
    oracle = None
    if args.mode in ORACLE_MODES:
        if (args.verification_v2_from or args.reuse_prefix_from or args.skip
                or args.no_upstream_quirks):
            ap.error(f"--mode {args.mode} không dùng cùng v2, --reuse-prefix-from, --skip "
                     "hay --no-upstream-quirks")
        if args.prompts and args.mode != VULAGENT_ORACLE:
            ap.error(f"--mode {args.mode} trích prompt từ script gốc; không nhận --prompts")
        try:
            oracle = load_oracle_prompts(args.mode, RQ5_DIR, args.prompts)
        except RQ5SourceError as e:
            ap.error(str(e))
        prompt_dir = oracle.store.root if oracle.store is not None else oracle.source_file
    else:
        prompt_dir = (VERIFICATION_PROMPTS if args.verification_v2_from
                      else args.prompts or (COT_PROMPTS if args.mode == "cot" else DEFAULT_PROMPTS))
        if not prompt_dir.is_dir():
            ap.error(f"không thấy thư mục prompt: {prompt_dir}")

    wanted = None
    if args.ids:
        wanted = {s.strip() for s in args.ids.split(",") if s.strip()}
    if args.ids_file:
        wanted = (wanted or set()) | {l.strip() for l in args.ids_file.read_text(encoding="utf-8-sig").splitlines()
                                   if l.strip() and not l.lstrip().startswith("#")}

    if args.max_tokens is not None and args.backend != "api":
        ap.error("--max-tokens chỉ có nghĩa với --backend api")

    fixtures = {}
    published_results = {}
    if args.backend == "replay":
        if not args.replay_dir or not args.replay_dir.is_dir():
            ap.error("--backend replay cần --replay-dir trỏ tới thư mục *_full.json")
        if args.skip:
            ap.error("--skip vô nghĩa khi phát lại output đã có; chỉ dùng với --backend api")
        if oracle is not None:
            fixtures = index_fixtures(args.replay_dir, RQ5_FIXTURE_IDX)
            published_results = read_results_txt(args.replay_dir / "results.txt")
        else:
            fixtures = index_fixtures(args.replay_dir)
        api_backend = None
    else:
        if not args.confirm_paid:
            ap.error("--backend api TỐN PHÍ: thêm --confirm-paid sau khi nhóm đã chốt key và ngân sách")
        if not (args.limit or wanted):
            ap.error("--backend api cần --limit hoặc --ids để giới hạn số mẫu")
        load_env_file(ROOT / ".env")
        try:
            backend_kwargs = {} if args.max_tokens is None else {"max_tokens": args.max_tokens}
            api_backend = (AnthropicBackend(**backend_kwargs) if args.provider == "anthropic"
                           else OpenAICompatBackend(**backend_kwargs))
        except LLMError as e:
            print(f"Không khởi tạo được backend API ({args.provider}): {e}", file=sys.stderr)
            return 2

    prompts = oracle.store if oracle is not None else PromptStore(prompt_dir)
    validator_rule = None
    if args.validator_rule == "v3":
        rule_files = [VALIDATOR_RULE_DIR / "special_cases_old.txt", VALIDATOR_RULE_DIR / "special_cases_v3.txt"]
        try:
            old_text, new_text = (f.read_text(encoding="utf-8") for f in rule_files)
            base_sha = prompts.sha256_all()[VALIDATOR]
            prompts = ValidatorRulePromptStore(prompts, old_text, new_text)
        except (OSError, KeyError, UnicodeDecodeError, ValidatorRuleError) as e:
            ap.error(f"không dựng được prompt Validator v3: {e}")
        validator_rule = {
            "variant": "v3", "old_sha256": base_sha, "new_sha256": prompts.sha256_all()[VALIDATOR],
            "files": [posix_str(f.relative_to(ROOT)) for f in rule_files],
            "rule_sha256": [hashlib.sha256(t.strip("\r\n").encode("utf-8")).hexdigest()
                            for t in (old_text, new_text)],
        }
    verification = None
    baseline = {}
    records = read_records(args.data)
    if args.verification_v2_from:
        try:
            baseline, baseline_hash = load_verification_baseline(
                args.verification_v2_from, args.data, args.provider, api_backend.model)
            selected = [(line, rec) for line, rec in records
                        if wanted is None or str(rec["idx"]) in wanted]
            if wanted is not None and wanted != {str(rec["idx"]) for _, rec in selected}:
                raise ValueError("danh sách ID có mẫu ngoài tập dữ liệu")
            if args.limit is not None and args.limit <= 0:
                raise ValueError("--limit phải dương")
            records = selected[:args.limit]
            if not records or any(
                    line not in baseline or str(rec["idx"]) != str(baseline[line]["idx"])
                    for line, rec in records):
                raise ValueError("có mẫu thiếu đối chứng cùng ID và dòng dữ liệu")
        except (OSError, KeyError, TypeError, ValueError) as e:
            ap.error(f"không đọc được đối chứng v2: {e}")
        verification = {
            "variant": "verification_v2", "baseline_predictions_sha256": baseline_hash,
            "data_sha256": hashlib.sha256(args.data.read_bytes()).hexdigest(),
            "selection": [[line, str(rec["idx"])] for line, rec in records],
            "provider": args.provider, "model": api_backend.model,
            "effort": getattr(api_backend, "effort", None),
            "pruner_max_tokens": V2_PRUNER_MAX_TOKENS,
            "validator_max_tokens": api_backend.max_tokens,
            "prompt_sha256": prompts.sha256_all(),
        }

    prefix = None
    if args.reuse_prefix_from:
        try:
            pmeta = json.loads((args.reuse_prefix_from / "run_meta.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            ap.error(f"không đọc được run_meta của lượt gốc: {e}")
        if (pmeta.get("provider"), pmeta.get("model")) != (args.provider, api_backend.model):
            ap.error("lượt gốc phải cùng provider/model với lượt này")
        prefix = {"from": posix_str(args.reuse_prefix_from), "baseline_skip": pmeta.get("skip"),
                  "live_agents": [PRUNER, VALIDATOR]}

    if oracle is not None:
        records = list(records)
        no_cwe = []
        for _, rec in records:
            if wanted is None or str(rec["idx"]) in wanted:
                try:
                    oracle_cwe_from_record(rec)
                except ValueError:
                    no_cwe.append(str(rec["idx"]))
        if no_cwe:
            ap.error(f"--mode {args.mode} cần trường 'cwe' (chuỗi) ở mọi mẫu; thiếu ở idx {no_cwe[:10]}")
    try:
        previous_modes = modes_in_out_dir(args.out)
    except (OSError, ValueError, AttributeError) as e:
        if oracle is not None:
            ap.error(f"không đọc được kết quả cũ trong --out: {e}")
        previous_modes = set()   # chế độ cũ: giữ hành vi trước đây (không kiểm)
    if (args.mode in ORACLE_MODES or previous_modes & set(ORACLE_MODES)) and previous_modes - {args.mode}:
        ap.error(f"thư mục --out đã có kết quả chế độ {sorted(previous_modes)}; lượt --mode {args.mode} "
                 "phải dùng thư mục --out riêng (không ghi lẫn chế độ oracle với chế độ khác)")

    out_variants, out_meta = set(), None
    try:
        if (args.out / "predictions.jsonl").exists():
            for line in (args.out / "predictions.jsonl").read_bytes().split(b"\n"):
                if line.strip():
                    out_variants.add(json.loads(line).get("provenance", {}).get("variant"))
        if (args.out / "run_meta.json").exists():
            out_meta = json.loads((args.out / "run_meta.json").read_text(encoding="utf-8"))
        out_meta_v3 = isinstance(out_meta, dict) and \
            (out_meta.get("validator_rule") or {}).get("variant") == "v3"
    except (OSError, ValueError, AttributeError) as e:
        ap.error(f"không đọc được kết quả cũ trong --out để kiểm biến thể validator: {e}")
    if validator_rule is not None:
        if out_variants - {"validator_rule_v3"} or (out_meta is not None and not out_meta_v3):
            ap.error("--out đã có kết quả không phải biến thể validator_rule_v3 "
                     "(dự đoán khác biến thể hoặc run_meta không có khóa validator_rule); "
                     "lượt --validator-rule v3 phải dùng thư mục --out riêng")
    elif "validator_rule_v3" in out_variants or out_meta_v3:
        ap.error("--out đã có kết quả biến thể validator_rule_v3; "
                 "lượt --validator-rule upstream phải dùng thư mục --out riêng")

    (args.out / "traces").mkdir(parents=True, exist_ok=True)
    pred_path = args.out / "predictions.jsonl"
    config_path = args.out / "verification_config.json"
    if verification is not None:
        lock = stack.enter_context((args.out / ".verification.lock").open("a"))
        try:
            lock_exclusive_nonblocking(lock)
        except BlockingIOError:
            ap.error("lượt v2 này đang chạy trong một tiến trình khác")
        stack.callback(unlock, lock)   # mở khóa trước khi đóng file (LIFO trong ExitStack)
        if config_path.exists():
            if json.loads(config_path.read_text(encoding="utf-8")) != verification:
                ap.error("cấu hình v2 khác lượt trước, hãy dùng thư mục --out mới")
        elif pred_path.exists():
            ap.error("thư mục --out đã có dự đoán của lượt khác")
        else:
            config_path.write_text(json.dumps(verification, indent=2), encoding="utf-8", newline="\n")
    elif config_path.exists():
        ap.error("thư mục --out dành cho lượt verification_v2")

    done = set()
    if pred_path.exists():   # chạy tiếp: bỏ qua dòng dữ liệu đã có kết quả
        # Tách theo byte b"\n", không dùng str.splitlines(): hàm đó còn tách ở U+0085/U+2028/U+2029,
        # mà json.dumps(ensure_ascii=False) để nguyên các ký tự này trong chuỗi output model.
        # json.loads bỏ qua "\r" cuối dòng nên file CRLF vẫn đọc được.
        done = {json.loads(l)["line"] for l in pred_path.read_bytes().split(b"\n") if l.strip()}

    decisions, errors_by_stage = Counter(), Counter()
    totals = Counter()
    schema_fail, no_fixture, multi_fixture, upstream_diff = [], [], [], []
    n_run = 0

    # newline="\n": không để Windows đổi \n thành \r\n (sha256 theo byte của predictions.jsonl)
    with pred_path.open("a", encoding="utf-8", newline="\n") as out:
        for line_no, rec in records:
            sid = str(rec["idx"])
            if wanted is not None and sid not in wanted:
                continue
            if args.limit and n_run >= args.limit:
                break
            if line_no in done:
                continue
            n_run += 1

            provenance = {"backend": args.backend}
            if args.backend == "replay":
                paths = fixtures.get(sid, [])
                if not paths:
                    no_fixture.append(sid)
                    continue
                if len(paths) > 1:
                    multi_fixture.append(sid)
                fx = json.loads(paths[0].read_text(encoding="utf-8"))
                provenance["fixture"] = posix_str(paths[0].relative_to(args.replay_dir))
                if oracle is not None:
                    backend = make_replay_backend(args.mode, fx)
                    provenance["upstream_flag"] = published_flag(args.mode, fx, published_results, sid)
                else:
                    backend = ReplayBackend(fx)
                    provenance["upstream_flag"] = fx.get("final_vulnerability_reported")
            else:
                backend = api_backend
                provenance["model"] = backend.model
                if args.max_tokens is not None and args.max_tokens != DEFAULT_MAX_TOKENS:
                    provenance["max_tokens"] = api_backend.max_tokens   # chỉ khi lệch mặc định
                if prefix is not None:
                    tpath = args.reuse_prefix_from / "traces" / f"{sid}_L{line_no}.json"
                    trace = json.loads(tpath.read_text(encoding="utf-8"))["trace"]
                    backend = PrefixReplayBackend(trace, api_backend, prefix["live_agents"])
                    provenance["prefix_from"] = posix_str(tpath)
                if validator_rule is not None:
                    provenance["variant"] = "validator_rule_v3"

            sample = Sample.from_record(rec)
            if verification is not None:
                result = verify_candidates(sample, backend, prompts, baseline[line_no]["candidates"])
                provenance["variant"] = verification["variant"]
            elif args.mode == "cot":
                result = analyse_cot(sample, backend, prompts, skip=tuple(args.skip))
                provenance["variant"] = "cot"
            elif oracle is not None:
                cwe = oracle_cwe_from_record(rec)   # kênh riêng: chỉ trường `cwe`, không `target`
                if args.mode == VULAGENT_ORACLE:
                    result = analyse_vulagent_oracle(sample, cwe, backend, oracle.store,
                                                     system=oracle.system)
                elif args.mode == DIRECT_ORACLE:
                    result = analyse_direct_oracle(sample, cwe, backend, oracle.templates[DIRECT],
                                                   system=oracle.system)
                else:
                    result = analyse_vultrial_oracle(sample, cwe, backend, oracle.templates,
                                                     system=oracle.system)
                provenance["variant"] = args.mode
                provenance["oracle_cwe"] = True
            else:
                result = analyse(sample, backend, prompts,
                                 upstream_quirks=not args.no_upstream_quirks, skip=tuple(args.skip))
            result["line"] = line_no
            result["idx"] = rec["idx"]
            result["provenance"] = provenance

            ok, errs, _ = validate_prototype_output(result)
            if not ok:
                schema_fail.append((sid, errs))

            (args.out / "traces" / f"{sid}_L{line_no}.json").write_text(
                json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8", newline="\n")
            slim = {k: v for k, v in result.items() if k != "trace"}
            out.write(json.dumps(slim, ensure_ascii=False) + "\n")
            out.flush()

            decisions[result["decision"]] += 1
            if result["error"]:
                errors_by_stage[f"{result['error']['stage']}:{result['error']['kind']}"] += 1
            for k in ("llm_calls", "prompt_chars", "output_chars"):
                totals[k] += result["cost"][k]
            for k in ("prompt_tokens", "completion_tokens"):
                if result["cost"][k] is not None:
                    totals[k] += result["cost"][k]
            if args.backend == "replay":
                up = provenance["upstream_flag"]
                if result["pred"] is None or bool(result["pred"]) != bool(up):
                    upstream_diff.append({"idx": rec["idx"], "ours": result["decision"],
                                          "upstream_flag": up, "error": result["error"]})

    n_done = sum(decisions.values())
    meta = {
        "run_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "command": " ".join(sys.argv),
        "mode": args.mode, "prompt_dir": posix_str(prompt_dir),
        "data": posix_str(args.data), "backend": args.backend,
        "provider": args.provider if args.backend == "api" else None,
        "replay_dir": posix_str(args.replay_dir) if args.replay_dir else None,
        "model": api_backend.model if api_backend else "upstream-published-output",
        "max_tokens": api_backend.max_tokens if api_backend else None,
        "effort": getattr(api_backend, "effort", None),
        "upstream_commit": upstream_commit(),
        "upstream_quirks": None if oracle is not None else not args.no_upstream_quirks,
        "skip": args.skip,
        "prompt_sha256": oracle.prompt_sha256() if oracle is not None else prompts.sha256_all(),
        "samples_this_invocation": n_done,
        "decisions": dict(decisions), "errors_by_stage": dict(errors_by_stage),
        "cost_totals": dict(totals),
        "avg_llm_calls_per_sample": round(totals["llm_calls"] / n_done, 3) if n_done else None,
        "schema_failures": schema_fail,
        "replay": {"no_fixture": no_fixture, "multiple_fixtures": multi_fixture,
                   "differs_from_upstream": upstream_diff} if args.backend == "replay" else None,
    }
    if verification is not None:
        meta["verification"] = verification
    if prefix is not None:
        meta["prefix_replay"] = prefix
    if validator_rule is not None:
        meta["validator_rule"] = validator_rule
    if oracle is not None:
        src = oracle.source_file.resolve()
        # đường dẫn tương đối theo vulagent/ khi có thể, để run_meta không mang đường dẫn máy cá nhân
        meta["rq5_oracle"] = oracle.meta(posix_str(src.relative_to(ROOT) if src.is_relative_to(ROOT) else src))
    (args.out / "run_meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False),
                                         encoding="utf-8", newline="\n")

    print(f"Đã chạy {n_done} mẫu ({args.backend}). Quyết định: {dict(decisions)}")
    if errors_by_stage:
        print(f"  unknown theo giai đoạn: {dict(errors_by_stage)}")
    if n_done:
        print(f"  Lời gọi LLM: {totals['llm_calls']} (TB {totals['llm_calls'] / n_done:.2f}/mẫu); "
              f"ký tự prompt {totals['prompt_chars']}, ký tự output {totals['output_chars']}")
    if args.backend == "replay":
        print(f"  Thiếu fixture: {len(no_fixture)} | idx có nhiều fixture: {len(multi_fixture)} | "
              f"khác cờ của repo gốc: {len(upstream_diff)}")
    if schema_fail:
        print(f"  ❌ {len(schema_fail)} bản ghi KHÔNG đạt schema: {schema_fail[:3]}")
    print(f"  Kết quả: {pred_path}")
    return 1 if schema_fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
