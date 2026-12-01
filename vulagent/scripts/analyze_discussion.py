#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
analyze_discussion.py — Số đếm cho docs/discussion.md (T5) và docs/review_rq3_pilot.md (T6).

Không gọi model, chỉ đọc results/raw/ và dữ liệu nhãn. Chạy từ thư mục vulagent/:

    python scripts/analyze_discussion.py discussion   # ghi results/tables/discussion_counts.json
    python scripts/analyze_discussion.py review       # ghi results/tables/discussion_review.json
    python scripts/analyze_discussion.py dossier --run results/raw/primevul100_claude_haiku \
        --gt data/primevul_subset100.jsonl 195801 233867   # in tóm tắt từng mẫu để đọc tay

Quy ước:
- Cặp = hai dòng liền kề trong file nhãn (vuln trước, fixed sau), như metrics.py.
- "Dòng vá" = dòng của vế vuln bị xóa/sửa (và hai dòng quanh chỗ chèn) khi so difflib
  mã vế vuln với mã vế fixed, sau khi đánh số dòng như pipeline (number_code).
  "Gần chỗ vá" = có dòng nằm trong ±3 dòng của một dòng vá. Đây là heuristic để chọn
  ca đọc tay, không phải phán đoán cuối.
- McNemar chính xác hai phía: p = min(1, 2·P[X ≤ min(b,c)]), X ~ Bin(b+c, 1/2).
- Nhãn chỉ dùng để phân tích, không đưa vào prompt nào.
"""
from __future__ import annotations

import argparse
import difflib
import json
import random
import re
import sys
from collections import Counter
from math import comb
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))
from pipeline import number_code, parse_json  # noqa: E402
from portable import setup_stdio  # noqa: E402
from analyze_errors import GROUPS, contradicted, cwe_num, fn_group, pruner_issues  # noqa: E402

RAW = ROOT / "results" / "raw"
SEVEN = ROOT / "upstream/VulAgent/Quickly reproduce the experiment/seven_test_with_idx_context_cleaned.jsonl"
PRIME = ROOT / "data" / "primevul_subset100.jsonl"
SEED = 521
WIN = 3
_NUM = re.compile(r"^\s*\d+:\s?")


# ───────────────────────── Đọc dữ liệu ─────────────────────────
def load_gt(path: Path):
    """(rows theo idx, danh sách cặp (vuln_idx, fixed_idx) theo thứ tự dòng)."""
    rows, order = {}, []
    for raw in path.open(encoding="utf-8-sig"):
        raw = raw.strip()
        if not raw:
            continue
        o = json.loads(raw)
        idx = int(o["idx"])
        rows[idx] = o
        order.append(idx)
    pairs = [(order[i], order[i + 1]) for i in range(0, len(order) - 1, 2)]
    for v, f in pairs:
        assert int(rows[v]["target"]) == 1 and int(rows[f]["target"]) == 0, (v, f)
    return rows, pairs


def load_traces(run: Path):
    out = {}
    for p in sorted((run / "traces").glob("*.json")):
        r = json.loads(p.read_text(encoding="utf-8"))
        r["_path"] = p.resolve().relative_to(ROOT).as_posix()
        out[int(r["idx"])] = r
    return out


def load_preds(path: Path):
    """idx → 1/0/None từ predictions.jsonl (bản ghi sau ghi đè bản trước)."""
    out = {}
    for raw in path.open(encoding="utf-8"):
        if raw.strip():
            o = json.loads(raw)
            d = o.get("decision")
            out[int(o["id"])] = 1 if d == "vulnerable" else 0 if d == "benign" else None
    return out


def cost_sum(paths):
    t = Counter()
    for p in paths:
        for raw in p.open(encoding="utf-8"):
            if raw.strip():
                c = json.loads(raw).get("cost") or {}
                for k in ("llm_calls", "prompt_tokens", "completion_tokens"):
                    t[k] += c.get(k) or 0
    return dict(t)


def code_of(row):
    return "\n".join(_NUM.sub("", l, count=1) for l in number_code(row["func"]).splitlines())


# ───────────────────────── Tiện ích ─────────────────────────
def mcnemar(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    return min(1.0, 2 * sum(comb(n, k) for k in range(min(b, c) + 1)) / 2 ** n)


def parse_lines(s) -> set[int]:
    out = set()
    for a, b, c in re.findall(r"(\d+)\s*[-–]\s*(\d+)|(\d+)", str(s or "")):
        if c:
            out.add(int(c))
        else:
            lo, hi = sorted((int(a), int(b)))
            out.update(range(lo, min(hi, lo + 200) + 1))
    return out


def patch_lines(vuln_code: str, fixed_code: str):
    """(dòng vá ở vế vuln, dòng thêm/sửa ở vế fixed), đánh số từ 1."""
    a, b = vuln_code.splitlines(), fixed_code.splitlines()
    va, fb = set(), set()
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        if i2 > i1:
            va.update(range(i1 + 1, i2 + 1))
        else:
            va.update({i1, i1 + 1})
        fb.update(range(j1 + 1, j2 + 1))
    return va, fb


def near(lines: set[int], target: set[int], w: int = WIN) -> bool:
    return any(abs(x - t) <= w for x in lines for t in target)


def pct(a, b):
    return round(100 * a / b, 2) if b else None


def verdict_of(pred, target):
    return {(1, 1): "TP", (0, 1): "FP", (1, 0): "FN", (0, 0): "TN"}.get((target, pred), "unknown")


def pair_class(pv, pf):
    if pv is None or pf is None:
        return "missing"
    return {(1, 0): "correct", (0, 1): "reversed", (0, 0): "both_benign", (1, 1): "both_vulnerable"}[(pv, pf)]


def pruner_call(tr):
    return next((s for s in tr["trace"] if s["agent"] == "UnifiedPrunerAgent"), None)


def retained_lines(tr):
    """Dòng mà các issue được Validator giữ trỏ tới (code_line của issue, nếu trống thì
    lấy code_line của candidate cùng CWE, cộng các 'L<số>' trong trigger_path)."""
    cand = {}
    for c in tr["candidates"]:
        if isinstance(c, dict):
            cand.setdefault(cwe_num(c.get("cwe")), set()).update(parse_lines(c.get("code_line")))
    out = []
    for it in tr["issues"]:
        if it["verdict"] != "yes":
            continue
        ls = parse_lines(it.get("code_line")) or set(cand.get(cwe_num(it.get("cwe")), set()))
        ls |= {int(x) for x in re.findall(r"\bL(\d+)", str(it.get("trigger_path") or ""))}
        out.append((it.get("cwe"), ls))
    return out


# ───────────────────────── discussion ─────────────────────────
def section_pairs(gt_rows, pairs, preds):
    c = Counter(pair_class(preds.get(v), preds.get(f)) for v, f in pairs)
    rev = [(v, f) for v, f in pairs if pair_class(preds.get(v), preds.get(f)) == "reversed"]
    return dict(c), rev


def section_reversed(gt_rows, rev, traces):
    out = []
    for v, f in rev:
        tv, tf = traces[v], traces[f]
        true_cwe = cwe_num(gt_rows[v]["cwe"])
        pv, pf = patch_lines(code_of(gt_rows[v]), code_of(gt_rows[f]))
        cands = [{"cwe": c.get("cwe"), "code_line": c.get("code_line"),
                  "near_patch": near(parse_lines(c.get("code_line")), pv)}
                 for c in tv["candidates"] if isinstance(c, dict)]
        kept = [{"cwe": cwe, "lines": sorted(ls)[:30], "near_patch_fixed": near(ls, pf)}
                for cwe, ls in retained_lines(tf)]
        pc_v, pc_f = pruner_call(tv), pruner_call(tf)
        out.append({
            "vuln": v, "fixed": f, "label_cwe": gt_rows[v]["cwe"], "cve": gt_rows[v].get("cve"),
            "vuln_fn_group": f"{(g := fn_group(tv, true_cwe))}. {GROUPS[g]}",
            "vuln_patch_lines": sorted(pv), "fixed_patch_lines": sorted(pf),
            "vuln_candidates": cands,
            "vuln_any_candidate_near_patch": any(c["near_patch"] for c in cands),
            "vuln_pruner_stop": pc_v and pc_v.get("stop_reason"),
            "fixed_pruner_stop": pc_f and pc_f.get("stop_reason"),
            "fixed_retained": kept,
            "fixed_retained_cwe_eq_label": any(cwe_num(k["cwe"]) == true_cwe for k in kept),
            "same_cwe_both_sides": sorted({cwe_num(c["cwe"]) for c in cands} &
                                          {cwe_num(k["cwe"]) for k in kept} - {None}),
        })
    return out


def section_cwe_mismatch(gt_rows, pairs, traces):
    fixed_of = dict(pairs)
    group1 = sorted(i for i, tr in traces.items()
                    if tr["pred"] == 0 and int(gt_rows[i]["target"]) == 1
                    and fn_group(tr, cwe_num(gt_rows[i]["cwe"])) == 1)
    sample = random.Random(SEED).sample(group1, 12)
    rows = []
    for i in group1:
        pv, _ = patch_lines(code_of(gt_rows[i]), code_of(gt_rows[fixed_of[i]]))
        cands = [(c.get("cwe"), c.get("code_line"), near(parse_lines(c.get("code_line")), pv))
                 for c in traces[i]["candidates"] if isinstance(c, dict)]
        rows.append({"idx": i, "label_cwe": gt_rows[i]["cwe"], "patch_lines": sorted(pv),
                     "candidates": cands, "any_near_patch": any(c[2] for c in cands),
                     "in_sample": i in sample})
    return {
        "group1_idx": group1, "sample_seed": SEED, "sample_idx": sample,
        "label_cwe_count": Counter(str(gt_rows[i]["cwe"]) for i in group1).most_common(),
        "any_candidate_near_patch_all": sum(r["any_near_patch"] for r in rows),
        "rows": rows,
    }


def section_pruner_cut(gt_rows, traces):
    groups = {"cut": [], "not_cut": []}
    unparsed_not_cut = 0
    for i, tr in traces.items():
        pc = pruner_call(tr)
        if pc is None:
            continue
        cut = pc.get("stop_reason") == "max_tokens"
        parsed = isinstance(parse_json(pc.get("output") or ""), dict)
        unparsed_not_cut += (not parsed) and not cut
        groups["cut" if cut else "not_cut"].append(i)
    out = {"pruner_calls": sum(map(len, groups.values())), "unparsed_but_not_max_tokens": unparsed_not_cut}
    for name, ids in groups.items():
        c = Counter(verdict_of(traces[i]["pred"], int(gt_rows[i]["target"])) for i in ids)
        lens = sorted(len(gt_rows[i]["func"]) for i in ids)
        out[name] = {
            "n": len(ids), "confusion": dict(c),
            "pred_vulnerable": c["TP"] + c["FP"], "pred_benign": c["TN"] + c["FN"],
            "correct": c["TP"] + c["TN"], "acc": pct(c["TP"] + c["TN"], sum(c[k] for k in ("TP", "FP", "TN", "FN"))),
            "target_vuln": sum(int(gt_rows[i]["target"]) for i in ids),
            # Validator chỉ thấy văn bản Pruner: đếm mẫu Validator xét ít issue hơn số candidate
            "validator_fewer_issues_than_candidates": sum(
                len(traces[i]["issues"]) < len(traces[i]["candidates"]) for i in ids),
            "candidates_total": sum(len(traces[i]["candidates"]) for i in ids),
            "validator_issues_total": sum(len(traces[i]["issues"]) for i in ids),
            "func_chars_median": lens[len(lens) // 2] if lens else None,
            "func_chars_mean": round(sum(lens) / len(lens)) if lens else None,
            "prompt_chars_median": sorted(pruner_call(traces[i])["prompt_chars"] for i in ids)[len(ids) // 2] if ids else None,
            "idx": sorted(ids),
        }
    return out


def section_disagree(gt_rows, va, cot):
    common = sorted(i for i in gt_rows if va.get(i) is not None and cot.get(i) is not None)
    diff = [i for i in common if va[i] != cot[i]]
    only_va = [i for i in common if (va[i] == int(gt_rows[i]["target"])) and cot[i] != va[i]]
    only_cot = [i for i in common if (cot[i] == int(gt_rows[i]["target"])) and cot[i] != va[i]]
    return {
        "common": len(common), "differ": len(diff),
        "va_vuln_cot_benign": [i for i in diff if va[i] == 1],
        "va_benign_cot_vuln": [i for i in diff if va[i] == 0],
        "only_vulagent_correct": len(only_va), "only_cot_correct": len(only_cot),
        "mcnemar_p": round(mcnemar(len(only_va), len(only_cot)), 4),
        "sample_seed": SEED, "sample_idx": random.Random(SEED).sample(diff, min(10, len(diff))),
    }


def tp_cwe_match(gt_rows, run: Path):
    """Trong các TP: bao nhiêu mẫu có CWE được giữ (cwe_suspected) trùng số CWE của nhãn."""
    n = hit = 0
    for raw in (run / "predictions.jsonl").open(encoding="utf-8"):
        if not raw.strip():
            continue
        o = json.loads(raw)
        i = int(o["id"])
        if o.get("decision") != "vulnerable" or int(gt_rows[i]["target"]) != 1:
            continue
        n += 1
        sus = o.get("cwe_suspected") or []
        sus = sus if isinstance(sus, list) else [sus]
        hit += cwe_num(gt_rows[i]["cwe"]) in {cwe_num(c) for c in sus}
    return {"TP": n, "label_cwe_retained": hit}


def cmd_discussion(args):
    out = {}
    for name, gt_path, va_run, cot_run, va_cost, cot_cost in (
        ("seven", SEVEN, "seven_claude_haiku", "seven_claude_haiku_cot",
         ["seven_claude_haiku"], ["seven_claude_haiku_cot"]),
        ("primevul", PRIME, "primevul100_claude_haiku", "primevul100_claude_haiku_cot",
         ["primevul100_claude_haiku_parts/" + s for s in ("trial", "s0", "s1", "s2", "s3", "s4", "s5")]
         + ["primevul100_claude_haiku"], ["primevul100_claude_haiku_cot"]),
    ):
        rows, pairs = load_gt(gt_path)
        va = load_preds(RAW / va_run / "predictions.jsonl")
        cot = load_preds(RAW / cot_run / "predictions.jsonl")
        d = {"pairs_vulagent": section_pairs(rows, pairs, va)[0], "pairs_cot": section_pairs(rows, pairs, cot)[0],
             "vulagent_vs_cot": section_disagree(rows, va, cot),
             "tp_cwe_match": {"vulagent": tp_cwe_match(rows, RAW / va_run), "cot": tp_cwe_match(rows, RAW / cot_run)}}
        # Token: mọi bản ghi của mọi lần chạy (kể cả phần và chạy lại), như error_analysis §9c.
        # PrimeVul: 9 dòng cuối của primevul100_claude_haiku là lần chạy lại; 191 dòng đầu trùng các phần.
        cv = cost_sum([RAW / r / "predictions.jsonl" for r in va_cost])
        if name == "primevul":
            dup = cost_sum([RAW / "primevul100_claude_haiku/predictions.jsonl"])
            last9 = Counter()
            lines = [l for l in (RAW / "primevul100_claude_haiku/predictions.jsonl").open(encoding="utf-8") if l.strip()]
            for l in lines[-9:]:
                for k, v in (json.loads(l).get("cost") or {}).items():
                    if k in ("llm_calls", "prompt_tokens", "completion_tokens"):
                        last9[k] += v or 0
            cv = {k: cv[k] - dup[k] + last9[k] for k in cv}
        cc = cost_sum([RAW / r / "predictions.jsonl" for r in cot_cost])
        d["tokens"] = {"vulagent": cv, "cot": cc,
                       "ratio_in": round(cv["prompt_tokens"] / cc["prompt_tokens"], 2),
                       "ratio_out": round(cv["completion_tokens"] / cc["completion_tokens"], 2),
                       "ratio_total": round((cv["prompt_tokens"] + cv["completion_tokens"]) /
                                            (cc["prompt_tokens"] + cc["completion_tokens"]), 2)}
        if name == "primevul":
            tr = load_traces(RAW / va_run)
            _, rev = section_pairs(rows, pairs, va)
            d["reversed_pairs"] = section_reversed(rows, rev, tr)
            d["cwe_mismatch"] = section_cwe_mismatch(rows, pairs, tr)
            d["pruner_cut"] = section_pruner_cut(rows, tr)
        else:
            tr = load_traces(RAW / va_run)
            d["pruner_cut"] = {k: v for k, v in section_pruner_cut(rows, tr).items()}
        out[name] = d
    dest = ROOT / "results/tables/discussion_counts.json"
    dest.write_text(json.dumps(out, indent=1, ensure_ascii=False, default=list) + "\n", encoding="utf-8", newline="\n")
    p = out["primevul"]
    print("PrimeVul cặp VulAgent:", p["pairs_vulagent"], "| CoT:", p["pairs_cot"])
    print("SEVEN cặp VulAgent:", out["seven"]["pairs_vulagent"], "| CoT:", out["seven"]["pairs_cot"])
    for n in ("seven", "primevul"):
        x = out[n]["vulagent_vs_cot"]
        print(f"{n}: khác {x['differ']}/{x['common']} (VA vuln/CoT benign {len(x['va_vuln_cot_benign'])}, "
              f"ngược lại {len(x['va_benign_cot_vuln'])}); chỉ VA đúng {x['only_vulagent_correct']}, "
              f"chỉ CoT đúng {x['only_cot_correct']}, p={x['mcnemar_p']}; mẫu đọc tay {x['sample_idx']}")
        print(f"  token {out[n]['tokens']}")
        print(f"  TP giữ đúng CWE nhãn: {out[n]['tp_cwe_match']}")
        pc = out[n]["pruner_cut"]
        for g in ("cut", "not_cut"):
            print(f"  Pruner {g}: " + json.dumps({k: v for k, v in pc[g].items() if k != 'idx'}, ensure_ascii=False))
        print(f"  Pruner không parse được nhưng không max_tokens: {pc['unparsed_but_not_max_tokens']}")
    print("Đảo nhãn PrimeVul:")
    for r in p["reversed_pairs"]:
        print(f"  {r['vuln']}/{r['fixed']} {r['label_cwe']} | {r['vuln_fn_group']} | cand gần vá: "
              f"{r['vuln_any_candidate_near_patch']} | fixed giữ: {[k['cwe'] for k in r['fixed_retained']]} "
              f"(gần dòng vá fixed: {[k['near_patch_fixed'] for k in r['fixed_retained']]}) | CWE chung {r['same_cwe_both_sides']}")
    cm = p["cwe_mismatch"]
    print(f"Lệch CWE: {len(cm['group1_idx'])} ca; mẫu seed {SEED}: {cm['sample_idx']}; "
          f"có candidate gần chỗ vá (toàn bộ, heuristic): {cm['any_candidate_near_patch_all']}")
    print("  nhãn:", cm["label_cwe_count"])
    print(f"Đã ghi {dest.relative_to(ROOT).as_posix()}")


# ───────────────────────── review (T6) ─────────────────────────
def metrics_of(rows, pairs, preds):
    c = Counter(verdict_of(preds.get(i), int(rows[i]["target"])) for i in rows)
    pc = Counter(pair_class(preds.get(v), preds.get(f)) for v, f in pairs)
    n = sum(pc[k] for k in ("correct", "reversed", "both_benign", "both_vulnerable"))
    return {"TP": c["TP"], "FP": c["FP"], "FN": c["FN"], "TN": c["TN"], "unknown": c["unknown"],
            "pairs_eval": n, "P_C": pct(pc["correct"], n), "P_R": pct(pc["reversed"], n),
            "VPS": pct(pc["correct"] - pc["reversed"], n),
            "VPS_missing_wrong": pct(pc["correct"] - pc["reversed"], len(pairs))}


def flips(a, b):
    common = [i for i in a if a[i] is not None and b.get(i) is not None]
    to_v = sum(a[i] == 0 and b[i] == 1 for i in common)
    to_b = sum(a[i] == 1 and b[i] == 0 for i in common)
    return {"changed": to_v + to_b, "benign_to_vuln": to_v, "vuln_to_benign": to_b,
            "mcnemar_p": round(mcnemar(to_v, to_b), 4)}


def pruner_status_counts(run: Path):
    """Đếm trạng thái giả định trong output Pruner parse được (cấp giả định và cấp issue)."""
    a, iss, rx = Counter(), Counter(), Counter()
    for p in sorted((run / "traces").glob("*.json")):
        tr = json.loads(p.read_text(encoding="utf-8"))
        pc = pruner_call(tr)
        if pc:  # đếm thô trên văn bản, gồm cả output bị cắt không parse được
            for m in re.findall(r'"status"\s*:\s*"(\w+)"', pc.get("output") or ""):
                rx[m.lower()] += 1
        issues, _ = pruner_issues(tr["trace"])
        if not isinstance(issues, list):
            continue
        for it in issues:
            iss["contradicted" if contradicted(it) else "not"] += 1
            for x in it.get("assumptions_checked") or []:
                if isinstance(x, dict):
                    a[str(x.get("status", "")).lower()] += 1
    return {"assumptions_parsed_only": dict(a), "issues_parsed_only": dict(iss), "status_regex_all_outputs": dict(rx)}


def cmd_review(args):
    rows, pairs = load_gt(SEVEN)
    runs = ["seven_claude_haiku", "seven_claude_haiku_noctx", "seven_claude_haiku_noctx_prefix",
            "seven_claude_haiku_ctx_prefix", "seven_claude_haiku_cot"]
    P = {r: load_preds(RAW / r / "predictions.jsonl") for r in runs}
    out = {"metrics": {r: metrics_of(rows, pairs, P[r]) for r in runs},
           "unknown": {r: sorted(i for i, v in P[r].items() if v is None) for r in runs}}
    out["flips"] = {
        "ctx_vs_noctx_full": flips(P["seven_claude_haiku"], P["seven_claude_haiku_noctx"]),
        "ctx_vs_noctx_prefix": flips(P["seven_claude_haiku"], P["seven_claude_haiku_noctx_prefix"]),
        "noise_ctx_vs_ctx_prefix": flips(P["seven_claude_haiku"], P["seven_claude_haiku_ctx_prefix"]),
        "context_ctx_prefix_vs_noctx_prefix": flips(P["seven_claude_haiku_ctx_prefix"], P["seven_claude_haiku_noctx_prefix"]),
    }
    out["pruner_status"] = {r: pruner_status_counts(RAW / r) for r in runs[:4]}
    out["pruner_stop_max_tokens"] = {}
    for r in runs[:4]:
        n = cut = 0
        for p in (RAW / r / "traces").glob("*.json"):
            pc = pruner_call(json.loads(p.read_text(encoding="utf-8")))
            if pc:
                n += 1
                cut += pc.get("stop_reason") == "max_tokens"
        out["pruner_stop_max_tokens"][r] = f"{cut}/{n}"
    # McNemar theo đúng/sai VulAgent vs CoT (error_analysis §9)
    prow, ppairs = load_gt(PRIME)
    pv = {k: load_preds(RAW / k / "predictions.jsonl") for k in
          ("primevul100_claude_haiku", "primevul100_claude_haiku_cot")}
    pv["primevul100_claude_haiku_fallback16k"] = load_preds(
        RAW / "primevul100_claude_haiku_fallback16k/merged_predictions.jsonl")
    out["primevul_metrics"] = {k: metrics_of(prow, ppairs, v) for k, v in pv.items()}
    out["seven_va_vs_cot"] = section_disagree(rows, P["seven_claude_haiku"], P["seven_claude_haiku_cot"])
    out["primevul_va_vs_cot"] = section_disagree(prow, pv["primevul100_claude_haiku"], pv["primevul100_claude_haiku_cot"])
    for k in ("seven_va_vs_cot", "primevul_va_vs_cot"):
        out[k] = {x: y for x, y in out[k].items() if x not in ("va_vuln_cot_benign", "va_benign_cot_vuln", "sample_idx")}
    # Pilot: danh sách ID có đúng 28 FN nhóm 2–5 + 28 TN idx nhỏ nhất không
    err = json.loads((ROOT / "results/tables/seven_claude_haiku.errors.json").read_text(encoding="utf-8"))
    fn25 = sorted(i for k, v in err["fn_groups"].items() if k[0] in "2345" for i in v)
    base = P["seven_claude_haiku"]
    tn = sorted(i for i in rows if base.get(i) == 0 and int(rows[i]["target"]) == 0)
    ids = [int(x) for x in re.findall(r"^\s*(\d+)", (ROOT / "configs/seven_verification_v2_pilot_ids.txt")
                                       .read_text(encoding="utf-8"), re.M)]
    out["pilot_ids"] = {"n_ids": len(ids), "fn_groups_2_5": len(fn25), "tn_total": len(tn),
                        "matches_fn25_plus_28_smallest_tn": sorted(ids) == sorted(fn25 + tn[:28])}
    dest = ROOT / "results/tables/discussion_review.json"
    dest.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(out, indent=1, ensure_ascii=False))
    print(f"Đã ghi {dest.relative_to(ROOT).as_posix()}")


# ───────────────────────── dossier ─────────────────────────
def cmd_dossier(args):
    rows, pairs = load_gt(Path(args.gt))
    partner = {v: f for v, f in pairs} | {f: v for v, f in pairs}
    traces = load_traces(Path(args.run))
    w = args.width
    for i in args.idx:
        tr, row = traces[i], rows[i]
        tgt = int(row["target"])
        vi, fi = (i, partner[i]) if tgt else (partner[i], i)
        pv, pf = patch_lines(code_of(rows[vi]), code_of(rows[fi]))
        print("=" * 100)
        print(f"idx {i} target={tgt} pred={tr['decision']} cwe_nhãn={row.get('cwe')} cve={row.get('cve')} "
              f"len={len(row['func'])} trace={tr['_path']}")
        print(f"  dòng vá (vuln): {sorted(pv)}  | dòng thêm (fixed): {sorted(pf)}")
        if tgt:
            print(f"  nhóm FN: {fn_group(tr, cwe_num(row['cwe'])) if tr['pred'] == 0 else '-'}")
        for c in tr["candidates"]:
            if isinstance(c, dict):
                print(f"  CAND {c.get('cwe')} @ {c.get('code_line')} near={near(parse_lines(c.get('code_line')), pv if tgt else pf)}"
                      f" :: {str(c.get('description'))[:w]}")
        pc = pruner_call(tr)
        if pc:
            print(f"  PRUNER stop={pc.get('stop_reason')} len={len(pc.get('output') or '')}")
            issues, raw = pruner_issues(tr["trace"])
            if isinstance(issues, list):
                for it in issues:
                    st = [(x.get("id") or x.get("assumption", "")[:40], x.get("status"))
                          for x in it.get("assumptions_checked") or [] if isinstance(x, dict)]
                    print(f"    P-issue {it.get('cwe')} {st}")
                    for x in it.get("assumptions_checked") or []:
                        if isinstance(x, dict) and str(x.get("status", "")).lower() == "contradicted":
                            print(f"      contradicted: {str(x)[:w]}")
            else:
                print(f"    (không parse được) đuôi: …{(raw or '')[-200:]!r}")
        for it in tr["issues"]:
            print(f"  VALIDATOR {it['cwe']} {it['verdict']} :: {str(it.get('reason'))[:w]}")
            if args.paths:
                print(f"     path: {str(it.get('trigger_path'))[:w]}")
        if tr["trace"] and tr["trace"][0]["agent"] == "CoTAgent":
            print(f"  COT: {str(tr.get('evidence_or_guard'))[:w]}")
        if args.code:
            lines = code_of(row).splitlines()
            show = sorted({x for t in (pv if tgt else pf) for x in range(t - 4, t + 5) if 1 <= x <= len(lines)})
            for x in show:
                print(f"    {x:4d}{'*' if x in (pv if tgt else pf) else ' '} {lines[x - 1]}")


def main():
    setup_stdio()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("discussion")
    sub.add_parser("review")
    d = sub.add_parser("dossier")
    d.add_argument("--run", required=True)
    d.add_argument("--gt", required=True)
    d.add_argument("--width", type=int, default=400)
    d.add_argument("--code", action="store_true", help="in mã quanh dòng vá")
    d.add_argument("--paths", action="store_true", help="in trigger_path của Validator")
    d.add_argument("idx", nargs="+", type=int)
    a = ap.parse_args()
    {"discussion": cmd_discussion, "review": cmd_review, "dossier": cmd_dossier}[a.cmd](a)


if __name__ == "__main__":
    main()
