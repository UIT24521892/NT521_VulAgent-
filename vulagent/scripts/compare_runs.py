#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""So hai lượt chạy cùng tập mẫu (vd Validator v3 với đối chứng ctx_prefix) theo giao thức PLAN §0.2 mục A.

Đọc `predictions.jsonl` của hai thư mục run và GT, in và ghi JSON gồm:
- số đếm mức mẫu (TP/FP/FN/TN, unknown) và mức cặp (P-C, P-R, P-C − P-R) theo cặp liên tiếp của GT;
- số FN có candidate bị bác hết (target 1, pred 0, `stage_counts.candidates > 0`);
- bảng chuyển trạng thái từng cặp (đối chứng → lượt mới);
- McNemar chính xác hai phía mức mẫu (mẫu unknown ở một bên bị loại);
- (tùy chọn) số issue có lý do Validator nhắc giả định không cần, đọc từ trace.

Không gọi API. Ví dụ:
  python3 scripts/compare_runs.py --gt "$D" --base results/raw/seven_claude_haiku_ctx_prefix \\
      --run results/raw/seven_claude_haiku_v3 --out results/tables/seven_claude_haiku_v3.compare.json
"""
import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "src"))

import metrics  # noqa: E402
from analyze_discussion import mcnemar  # noqa: E402

VALIDATOR = "FinalValidatorAgent"
# Cụm từ luật v3 yêu cầu Validator nêu khi giả định bị bác không phải điều kiện cần.
NOT_NECESSARY = re.compile(r"\b(not|isn't|is not|no longer)\s+(a\s+)?necessary\b|\bunnecessary\b", re.I)


def load_run(run_dir: Path):
    rows = {}
    with (run_dir / "predictions.jsonl").open(encoding="utf-8-sig") as f:
        for ln in f:
            if ln.strip():
                r = json.loads(ln)
                rows[int(r["idx"])] = r
    return rows


def pair_state(p1, p2):
    if p1 is None or p2 is None:
        return "thiếu"
    return {(1, 0): "P-C", (0, 1): "P-R", (1, 1): "cả hai vuln", (0, 0): "cả hai benign"}[(p1, p2)]


def summarize(rows, gt, pairs):
    c = Counter()
    for idx, t in gt.items():
        p = rows.get(idx, {}).get("pred")
        if p is None:
            c["unknown"] += 1
        elif t == 1:
            c["TP" if p == 1 else "FN"] += 1
            if p == 0 and (rows[idx].get("stage_counts") or {}).get("candidates", 0) > 0:
                c["FN_candidates_rejected"] += 1
        else:
            c["FP" if p == 1 else "TN"] += 1
    states = Counter(pair_state(rows.get(a, {}).get("pred"), rows.get(b, {}).get("pred")) for a, b in pairs)
    out = {k: c.get(k, 0) for k in ("TP", "FP", "FN", "TN", "unknown", "FN_candidates_rejected")}
    out.update({"P_C": states["P-C"], "P_R": states["P-R"], "P_C_minus_P_R": states["P-C"] - states["P-R"],
                "pairs": len(pairs), "pairs_missing": states["thiếu"]})
    return out


def count_not_necessary(run_dir: Path):
    """Số mẫu có ít nhất một output Validator nhắc giả định 'không cần' (đếm theo cụm từ, thô)."""
    n_samples = n_outputs = 0
    for tf in sorted((run_dir / "traces").glob("*.json")):
        trace = json.loads(tf.read_text(encoding="utf-8")).get("trace") or []
        hits = [t for t in trace if t.get("agent") == VALIDATOR and NOT_NECESSARY.search(str(t.get("output") or ""))]
        n_outputs += len(hits)
        n_samples += bool(hits)
    return {"samples": n_samples, "validator_outputs": n_outputs, "pattern": NOT_NECESSARY.pattern}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--gt", type=Path, required=True)
    ap.add_argument("--base", type=Path, required=True, help="thư mục run đối chứng")
    ap.add_argument("--run", type=Path, required=True, help="thư mục run mới")
    ap.add_argument("--extra-base", type=Path, action="append", default=[], help="đối chứng phụ (chỉ tóm tắt)")
    ap.add_argument("--out", type=Path)
    a = ap.parse_args()

    gt, order, _ = metrics.read_ground_truth(a.gt)
    pairs, warns = metrics.build_pairs(order, gt)
    base, run = load_run(a.base), load_run(a.run)

    trans = Counter()
    for x, y in pairs:
        s0 = pair_state(base.get(x, {}).get("pred"), base.get(y, {}).get("pred"))
        s1 = pair_state(run.get(x, {}).get("pred"), run.get(y, {}).get("pred"))
        trans[f"{s0} -> {s1}"] += 1

    b = c = both = neither = excl = 0
    for idx, t in gt.items():
        p0, p1 = base.get(idx, {}).get("pred"), run.get(idx, {}).get("pred")
        if p0 is None or p1 is None:
            excl += 1
            continue
        ok0, ok1 = p0 == t, p1 == t
        both += ok0 and ok1
        neither += not ok0 and not ok1
        b += ok1 and not ok0
        c += ok0 and not ok1

    res = {
        "gt": str(a.gt.as_posix()), "base": a.base.as_posix(), "run": a.run.as_posix(),
        "base_summary": summarize(base, gt, pairs), "run_summary": summarize(run, gt, pairs),
        "extra_base": {p.as_posix(): summarize(load_run(p), gt, pairs) for p in a.extra_base},
        "pair_transitions": dict(sorted(trans.items())),
        "mcnemar": {"only_run_correct": b, "only_base_correct": c, "both_correct": both,
                    "both_wrong": neither, "excluded_unknown": excl, "p_value": mcnemar(b, c)},
        "variants_in_run": dict(Counter((r.get("provenance") or {}).get("variant") for r in run.values())),
        "not_necessary_mentions": count_not_necessary(a.run) if (a.run / "traces").is_dir() else None,
        "pair_warnings": warns,
    }
    txt = json.dumps(res, ensure_ascii=False, indent=2)
    print(txt)
    if a.out:
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(txt + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
