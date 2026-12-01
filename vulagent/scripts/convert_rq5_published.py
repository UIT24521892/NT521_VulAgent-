#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
convert_rq5_published.py — Chuyển output RQ5 (oracle-CWE, SVEN 83 cặp) do repo gốc công bố
thành file dự đoán JSONL cho scripts/metrics.py. Không gọi API, không chạy mã của repo gốc.

Nguồn: upstream/VulAgent/Ablation_study_RQ5/ (clone commit 065467c, chỉ đọc).
Quy tắc đọc phán quyết, lấy đúng theo mã của tác giả (đã đọc, không chạy):
  - Direct  (Direct_Evaluation.py): pred = 1 nếu chuỗi "HAS_VUL" xuất hiện ở BẤT KỲ đâu trong
    trường `parsed` của <idx>_full.json, ngược lại 0 (`vuln_flag = 1 if "HAS_VUL" in parsed`).
  - VulTrial (vultrial_oracle_full.py): pred = trường `final_pred` của <idx>_full.json; mã gán
    1 khi có ít nhất một phần tử `board[*].decision == "valid"` (không tính "partially valid").
  - VulAgent (VulAgent-GPT4O.py): pred = trường `final_vulnerability_reported` của
    <tên-file>_<idx>_full.json trong correct/, false_positives/, false_negatives/; mã gán True
    khi có issue `"Is it valid?" == "Yes"` sau khi parse output FinalValidator.

Cách đọc phụ (ghi riêng, để đối chiếu; không thay bản chính):
  - direct/predictions_strict.jsonl: mẫu có cả "HAS_VUL" lẫn "NO_VUL" → unknown (không đoán).
  - direct/predictions_lastmarker.jsonl: mẫu có cả hai → lấy marker xuất hiện SAU CÙNG.
  - vultrial/predictions_run1.jsonl: results.txt có hai lượt nối nhau (mở file mode "a");
    lấy lần xuất hiện ĐẦU của mỗi idx (lượt 1). Bản chính = `final_pred` = lần xuất hiện sau.
  - vulagent/predictions_strict.jsonl: mẫu có output FinalValidator không parse được theo
    `strip_codeblock`/`safe_parse` của repo gốc (confirmed_issues rỗng) → unknown.

Mẫu thiếu file, idx trùng với kết luận trái nhau, hoặc file không đọc được: KHÔNG lấp, ghi
`{"idx":..,"pred":null,"decision":"unknown"}` và liệt kê trong convert_report.json.

Chạy từ thư mục vulagent/:
  python3 scripts/convert_rq5_published.py
Ghi (gitignore):
  results/raw/rq5_published_{direct,vultrial,vulagent}/predictions*.jsonl
  results/raw/rq5_published_{direct,vultrial,vulagent}/convert_report.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from portable import setup_stdio  # noqa: E402

DEFAULT_SRC = ROOT / "upstream" / "VulAgent" / "Ablation_study_RQ5"
DEFAULT_OUT = ROOT / "results" / "raw"
DIRECT_NAME = re.compile(r"^(\d+)_full\.json$")
VULAGENT_NAME = re.compile(r"_(\d+)_full\.json$")
VULAGENT_SUBDIRS = ("correct", "false_positives", "false_negatives")


def read_gt(path: Path):
    gt, order = {}, []
    with path.open("r", encoding="utf-8") as f:
        for raw in f:
            if not raw.strip():
                continue
            obj = json.loads(raw)
            gt[int(obj["idx"])] = int(obj["target"])
            order.append(int(obj["idx"]))
    return gt, order


def read_results_txt(path: Path):
    """Trả về danh sách (idx, pred) theo thứ tự dòng (giữ cả dòng lặp)."""
    rows = []
    with path.open("r", encoding="utf-8") as f:
        for raw in f:
            parts = raw.split()
            if len(parts) == 2:
                rows.append((int(parts[0]), int(parts[1])))
    return rows


def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None


def write_preds(path: Path, order, preds):
    """preds[idx] = 0/1 hoặc None (unknown). idx không có trong preds → bỏ (thiếu)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for idx in order:
            if idx not in preds:
                continue
            p = preds[idx]
            obj = {"idx": idx, "pred": p} if p is not None else {"idx": idx, "pred": None, "decision": "unknown"}
            f.write(json.dumps(obj, ensure_ascii=False) + "\n")


def write_report(path: Path, report):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def missing_of(order, preds):
    return [i for i in order if i not in preds]


# ───────── Direct ─────────
def convert_direct(src: Path, gt, order):
    d = src / "Direct_Evaluation_results"
    preds, strict, last, rep = {}, {}, {}, {"unreadable": [], "extra_files": [], "both_markers": [],
                                            "error_output": [], "no_marker": []}
    for p in sorted(d.iterdir()):
        m = DIRECT_NAME.match(p.name)
        if not m:
            rep["extra_files"].append(p.name)
            continue
        idx = int(m.group(1))
        obj = load_json(p)
        if obj is None or not isinstance(obj.get("parsed"), str):
            rep["unreadable"].append(idx)
            preds[idx] = strict[idx] = last[idx] = None
            continue
        s = obj["parsed"]
        if s.strip() == "ERROR":
            rep["error_output"].append(idx)
        has, no = "HAS_VUL" in s, "NO_VUL" in s
        preds[idx] = 1 if has else 0
        strict[idx] = preds[idx]
        last[idx] = preds[idx]
        if has and no:
            rep["both_markers"].append({"idx": idx, "target": gt.get(idx),
                                        "last_marker": "HAS_VUL" if s.rfind("HAS_VUL") > s.rfind("NO_VUL") else "NO_VUL"})
            strict[idx] = None
            last[idx] = 1 if s.rfind("HAS_VUL") > s.rfind("NO_VUL") else 0
        elif not has and not no:
            rep["no_marker"].append(idx)
    txt = read_results_txt(d / "results.txt")
    txt_map = dict(txt)
    rep["results_txt_lines"] = len(txt)
    rep["results_txt_unique_idx"] = len(txt_map)
    rep["json_vs_results_txt_mismatch"] = [i for i in order if i in preds and txt_map.get(i) != preds[i]]
    rep["missing"] = missing_of(order, preds)
    rep["not_in_gt"] = sorted(i for i in preds if i not in gt)
    return {"predictions.jsonl": preds, "predictions_strict.jsonl": strict,
            "predictions_lastmarker.jsonl": last}, rep


# ───────── VulTrial ─────────
def convert_vultrial(src: Path, gt, order):
    d = src / "vultrial_oracle_results"
    preds, rep = {}, {"unreadable": [], "extra_files": [], "final_pred_vs_board_rule": [],
                      "target_vs_gt": [], "partially_valid_only": [], "board_empty_or_unparsed": []}
    for p in sorted(d.iterdir()):
        m = DIRECT_NAME.match(p.name)
        if not m:
            rep["extra_files"].append(p.name)
            continue
        idx = int(m.group(1))
        obj = load_json(p)
        if obj is None or obj.get("final_pred") not in (0, 1):
            rep["unreadable"].append(idx)
            preds[idx] = None
            continue
        preds[idx] = int(obj["final_pred"])
        board = obj.get("board")
        items = [it for it in board if isinstance(it, dict)] if isinstance(board, list) else []
        if not items:
            rep["board_empty_or_unparsed"].append(idx)
        recomputed = 1 if any(it.get("decision") == "valid" for it in items) else 0
        if recomputed != preds[idx]:
            rep["final_pred_vs_board_rule"].append(idx)
        decisions = {it.get("decision") for it in items}
        if "valid" not in decisions and "partially valid" in decisions:
            rep["partially_valid_only"].append({"idx": idx, "target": gt.get(idx)})
        if obj.get("target") != gt.get(idx):
            rep["target_vs_gt"].append(idx)
    txt = read_results_txt(d / "results.txt")
    first, later = {}, {}
    for idx, p in txt:
        (later if idx in first else first)[idx] = p
    rep["results_txt_lines"] = len(txt)
    rep["results_txt_unique_idx"] = len(first)
    rep["results_txt_idx_seen_twice"] = len(later)
    rep["run1_vs_run2_conflict"] = sorted(i for i in later if later[i] != first[i])
    last_map = {**first, **later}
    rep["json_vs_results_txt_last"] = [i for i in order if i in preds and last_map.get(i) != preds[i]]
    rep["json_vs_results_txt_first"] = [i for i in order if i in preds and first.get(i) != preds[i]]
    rep["missing"] = missing_of(order, preds)
    rep["not_in_gt"] = sorted(i for i in preds if i not in gt)
    run1 = {i: first[i] for i in order if i in first}
    return {"predictions.jsonl": preds, "predictions_run1.jsonl": run1}, rep


# ───────── VulAgent ─────────
def convert_vulagent(src: Path, gt, order):
    d = src / "result_vulagent"
    seen, rep = {}, {"unreadable": [], "bad_name": [], "folder_vs_pred": [], "duplicates": [],
                     "sentinel_llm_error": [], "validator_unparsed": []}
    for sub in VULAGENT_SUBDIRS:
        for p in sorted((d / sub).glob("*_full.json")):
            m = VULAGENT_NAME.search(p.name)
            if not m:
                rep["bad_name"].append(f"{sub}/{p.name}")
                continue
            idx = int(m.group(1))
            obj = load_json(p)
            if obj is None or "final_vulnerability_reported" not in obj:
                rep["unreadable"].append(f"{sub}/{p.name}")
                seen.setdefault(idx, []).append((sub, None))
                continue
            pred = 1 if obj["final_vulnerability_reported"] else 0
            seen.setdefault(idx, []).append((sub, pred))
            t = gt.get(idx)
            expect = {"correct": t, "false_positives": 1, "false_negatives": 0}[sub]
            if pred != expect or (sub == "false_positives" and t != 0) or (sub == "false_negatives" and t != 1):
                rep["folder_vs_pred"].append(f"{sub}/{p.name}")
            if "ERROR: LLM call failed" in json.dumps(obj, ensure_ascii=False):
                rep["sentinel_llm_error"].append(idx)
            try:
                issues = obj["FinalValidatorAgent"]["per_issue_reports"][0]["confirmed_issues"]
            except (KeyError, IndexError, TypeError):
                issues = None
            if not issues:
                rep["validator_unparsed"].append({"idx": idx, "target": t, "folder": sub, "pred": pred})
    preds = {}
    for idx, lst in seen.items():
        vals = {v for _, v in lst}
        if len(lst) > 1:
            rep["duplicates"].append({"idx": idx, "files": [s for s, _ in lst], "preds": [v for _, v in lst]})
        preds[idx] = lst[0][1] if len(vals) == 1 else None  # trùng mà trái nhau → unknown
    txt = read_results_txt(d / "results.txt")
    txt_map = dict(txt)
    rep["results_txt_lines"] = len(txt)
    rep["results_txt_unique_idx"] = len(txt_map)
    rep["json_vs_results_txt_mismatch"] = [i for i in order if i in preds and txt_map.get(i) != preds[i]]
    rep["missing"] = missing_of(order, preds)
    rep["not_in_gt"] = sorted(i for i in preds if i not in gt)
    strict = dict(preds)
    for item in rep["validator_unparsed"]:
        strict[item["idx"]] = None
    return {"predictions.jsonl": preds, "predictions_strict.jsonl": strict}, rep


def main():
    setup_stdio()
    ap = argparse.ArgumentParser(description="Chuyển output RQ5 công bố thành JSONL cho metrics.py.")
    ap.add_argument("--src", type=Path, default=DEFAULT_SRC, help="Thư mục Ablation_study_RQ5 của repo gốc.")
    ap.add_argument("--gt", type=Path, default=None,
                    help="Ground truth (mặc định <src>/test_with_idx_context_cleaned.jsonl).")
    ap.add_argument("--out-root", type=Path, default=DEFAULT_OUT, help="Thư mục cha của rq5_published_*.")
    args = ap.parse_args()

    gt, order = read_gt(args.gt or args.src / "test_with_idx_context_cleaned.jsonl")
    print(f"Ground truth: {len(order)} dòng, {len(gt)} idx duy nhất")
    for name, fn in (("direct", convert_direct), ("vultrial", convert_vultrial), ("vulagent", convert_vulagent)):
        outs, rep = fn(args.src, gt, order)
        out_dir = args.out_root / f"rq5_published_{name}"
        for fname, preds in outs.items():
            write_preds(out_dir / fname, order, preds)
            n_unknown = sum(1 for i in order if preds.get(i, 0) is None)
            n_written = sum(1 for i in order if i in preds)
            rep.setdefault("files", {})[fname] = {"lines": n_written, "unknown": n_unknown}
        write_report(out_dir / "convert_report.json", rep)
        print(f"\n== {name} → {out_dir}")
        for k, v in rep.items():
            if k == "files":
                for fname, info in v.items():
                    print(f"  {fname}: {info['lines']} dòng, {info['unknown']} unknown")
                continue
            shown = v if not isinstance(v, list) or len(v) <= 12 else f"{len(v)} mục: {v[:12]} …"
            print(f"  {k}: {shown}")


if __name__ == "__main__":
    main()
