#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""combine_predictions.py — kết hợp hai predictions.jsonl (A=VulAgent, B=nguồn kia) theo quy tắc or/and.

Không gọi API. Chấm bằng scripts/metrics.py (không tự tính metric).

  # kết hợp
  python scripts/combine_predictions.py --a A/predictions.jsonl --b B/predictions.jsonl \
      --rule or --unknown-policy fallback --out-dir results/raw/<tên>
  # McNemar chính xác hai phía theo đúng/sai ở mức mẫu giữa hai file dự đoán
  python scripts/combine_predictions.py --gt GT.jsonl --mcnemar P1.jsonl P2.jsonl

Chính sách unknown (nguồn có decision='unknown'/pred=null):
  fallback (mặc định): lấy dự đoán nguồn kia nếu nguồn kia có phán quyết; cả hai unknown -> unknown.
  unknown: unknown nếu bất kỳ nguồn nào unknown.
Hai file phải có cùng tập idx; lệch -> lỗi, dừng. (Mẫu unknown vẫn có dòng, nên không phải "thiếu".)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))
from portable import setup_stdio  # noqa: E402

DEC = {0: "benign", 1: "vulnerable"}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path: Path) -> dict:
    """idx -> (record, verdict) với verdict in {0,1,None}. idx lấy từ `idx`, nếu thiếu thì `id`."""
    out = {}
    with path.open("r", encoding="utf-8-sig") as f:
        for n, ln in enumerate(f, 1):
            ln = ln.strip()
            if not ln:
                continue
            obj = json.loads(ln)
            if not isinstance(obj.get("idx"), int) or isinstance(obj.get("idx"), bool):
                raise SystemExit(f"LỖI: {path} dòng {n}: thiếu `idx` kiểu số nguyên (metrics.py cũng yêu cầu).")
            idx = obj["idx"]
            if idx in out:
                raise SystemExit(f"LỖI: {path} lặp idx {idx} (dòng {n}).")
            # Chỉ nhận đúng ba dạng mà pipeline ghi ra; dạng khác dừng thay vì âm thầm thành unknown.
            pred, dec = obj.get("pred"), obj.get("decision")
            if type(pred) is int and (pred, dec) in ((0, "benign"), (1, "vulnerable")):
                v = pred
            elif pred is None and dec == "unknown":
                v = None
            else:
                raise SystemExit(f"LỖI: {path} dòng {n} (idx {idx}): cặp pred={pred!r}, decision={dec!r} "
                                 "không hợp lệ; chỉ nhận 0/benign, 1/vulnerable, null/unknown.")
            out[idx] = (obj, v)
    return out


def combine_one(a, b, rule, policy):
    """Trả (verdict|None, fell_back: bool)."""
    if a is not None and b is not None:
        return ((a | b) if rule == "or" else (a & b)), False
    if policy == "unknown":
        return None, False
    if a is None and b is None:
        return None, False
    return (b if a is None else a), True


def combine(a_path: Path, b_path: Path, rule: str, policy: str, out_dir: Path):
    A, B = load(a_path), load(b_path)
    if set(A) != set(B):
        sa, sb = set(A), set(B)
        raise SystemExit(f"LỖI: hai file lệch tập idx: chỉ có ở A {sorted(sa - sb)[:10]} "
                         f"({len(sa - sb)}), chỉ có ở B {sorted(sb - sa)[:10]} ({len(sb - sa)}).")
    rows, fallback = [], []
    for idx in A:  # giữ thứ tự file A
        (ra, va), (rb, vb) = A[idx], B[idx]
        v, fb = combine_one(va, vb, rule, policy)
        if fb:
            fallback.append(idx)
        d = lambda x: DEC.get(x, "unknown")  # noqa: E731
        rows.append({
            "id": ra.get("id", str(idx)), "idx": idx,
            "decision": d(v), "pred": v,
            "provenance": {"combined_from": [str(a_path), str(b_path)], "rule": rule,
                           "sources": {"A": d(va), "B": d(vb)}},
        })
    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "predictions.jsonl").open("w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    meta = {"sources": {"A": str(a_path), "B": str(b_path)},
            "sha256": {"A": sha256(a_path), "B": sha256(b_path)},
            "rule": rule, "unknown_policy": policy, "n": len(rows),
            "n_fallback": len(fallback), "fallback_idx": fallback,
            "n_unknown_out": sum(1 for r in rows if r["pred"] is None),
            "date": date.today().isoformat()}
    (out_dir / "combine_meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n",
                                               encoding="utf-8", newline="\n")
    print(f"Đã ghi {len(rows)} dòng -> {out_dir / 'predictions.jsonl'} (rule={rule}, policy={policy})")
    print(f"Số mẫu fallback: {len(fallback)} {fallback}; unknown ở output: {meta['n_unknown_out']}")
    return rows, meta


def mcnemar_files(gt_path: Path, p1: Path, p2: Path):
    """McNemar chính xác hai phía trên các idx mà cả hai có phán quyết. Tái dùng analyze_discussion.mcnemar."""
    from analyze_discussion import mcnemar  # import có kèm pipeline/analyze_errors, vẫn offline
    import metrics
    gt, _, _ = metrics.read_ground_truth(gt_path)
    X, Y = load(p1), load(p2)
    b = c = both = neither = excl = 0
    for idx in gt:
        if idx not in X or idx not in Y or X[idx][1] is None or Y[idx][1] is None:
            excl += 1
            continue
        okx, oky = X[idx][1] == gt[idx], Y[idx][1] == gt[idx]
        if okx and oky:
            both += 1
        elif okx:
            b += 1
        elif oky:
            c += 1
        else:
            neither += 1
    res = {"n": both + b + c + neither, "excluded": excl, "both_correct": both, "both_wrong": neither,
           "only_first_correct": b, "only_second_correct": c, "p_value": mcnemar(b, c)}
    print(f"McNemar {p1.parent.name} vs {p2.parent.name}: " + json.dumps(res, ensure_ascii=False))
    return res


def main():
    setup_stdio()
    ap = argparse.ArgumentParser(description="Kết hợp hai predictions.jsonl (or/and) + McNemar.")
    ap.add_argument("--a", type=Path, help="Nguồn A (VulAgent).")
    ap.add_argument("--b", type=Path, help="Nguồn B.")
    ap.add_argument("--rule", choices=["or", "and"], default="or")
    ap.add_argument("--unknown-policy", choices=["fallback", "unknown"], default="fallback")
    ap.add_argument("--out-dir", type=Path, help="Thư mục ghi predictions.jsonl + combine_meta.json.")
    ap.add_argument("--gt", type=Path, help="Ground truth (cho --mcnemar).")
    ap.add_argument("--mcnemar", nargs=2, type=Path, metavar=("PRED1", "PRED2"),
                    help="McNemar chính xác hai phía giữa hai file dự đoán (cần --gt).")
    args = ap.parse_args()
    if args.mcnemar:
        if not args.gt:
            ap.error("--mcnemar cần --gt.")
        mcnemar_files(args.gt, *args.mcnemar)
        return
    if not (args.a and args.b and args.out_dir):
        ap.error("Cần --a, --b, --out-dir (hoặc --gt với --mcnemar).")
    combine(args.a, args.b, args.rule, args.unknown_policy, args.out_dir)


if __name__ == "__main__":
    main()
