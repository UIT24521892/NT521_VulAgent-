#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
show_trace.py — In một trace của pipeline (results/raw/<lượt>/traces/<id>_L<dòng>.json)
ở dạng đọc được, để lần ngược từ kết luận về candidate → đường kích hoạt → lý do giữ/bác.

    python3 scripts/show_trace.py results/raw/<lượt>/traces/45_L45.json [file khác ...]
"""
import json
import sys
import textwrap
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from portable import setup_stdio  # noqa: E402


def wrap(label: str, text, width: int = 100) -> str:
    body = textwrap.fill(str(text), width=width, subsequent_indent=" " * 6)
    return f"    {label}: {body}"


def show(path: str) -> None:
    r = json.load(open(path, encoding="utf-8"))
    prov = r.get("provenance", {})
    print("=" * 100)
    print(f"Mẫu idx={r.get('idx')} (dòng {r.get('line')})  →  QUYẾT ĐỊNH: {r['decision'].upper()}")
    print(f"  Nguồn: backend={prov.get('backend')}"
          + (f", fixture={prov.get('fixture')}" if prov.get("fixture") else "")
          + (f", model={prov.get('model')}" if prov.get("model") else ""))
    c = r["stage_counts"]
    v2 = prov.get("variant") == "verification_v2"
    if v2:
        print(f"  {c['candidates']} candidate từ đối chứng → {c['retained']} candidate được giữ")
        print("  Candidate theo ID trong lượt kiểm chứng:")
    else:
        print(f"  Số lượng qua các bước: {c['detection_agents']} agent phát hiện → "
              f"{c['candidates']} candidate → {c['retained']} giả thuyết được giữ")
        print(f"  1) MetaAgent chọn: {', '.join(r['active_agents']) or '(không có)'}")
        print("  2-3) Candidate sau Aggregator:")
    for i, cand in enumerate(r["candidates"], 1):
        desc = cand.get("description")
        desc = desc[0] if isinstance(desc, list) and desc else desc
        print(f"    [{i}] {cand.get('cwe')} tại dòng {cand.get('code_line')}")
        if desc:
            print(wrap("mô tả", desc))
    if v2:
        print("  Kiểm chứng tĩnh v2 trên candidate đối chứng:")
    else:
        print("  4-6) Phán quyết FinalValidator (sau TriggerPlanner và UnifiedPruner):")
    for i, it in enumerate(r["issues"], 1):
        print(f"    [{i}] {it.get('cwe')} → {it['verdict'].upper()}")
        if it.get("trigger_path"):
            print(wrap("đường kích hoạt", it["trigger_path"]))
        if it.get("reason"):
            print(wrap("lý do", it["reason"]))
    if r.get("error"):
        e = r["error"]
        print(f"  LỖI tại {e['stage']} ({e['kind']}): {e['message']}")
    for w in r.get("warnings", []):
        print(f"  cảnh báo: {w}")
    for call in r.get("trace", []):
        if call.get("stop_reason"):
            print(f"  {call['agent']} stop_reason={call['stop_reason']}")
    cost = r["cost"]
    print(f"  Chi phí: {cost['llm_calls']} lời gọi; {cost['prompt_chars']} ký tự prompt, "
          f"{cost['output_chars']} ký tự output; token đo được: "
          f"{'không' if cost['prompt_tokens'] is None else cost['prompt_tokens'] + cost['completion_tokens']}")


def main(argv: list[str]) -> int:
    setup_stdio()  # trước mọi lần in, kể cả thông báo cách dùng
    if not argv:
        raise SystemExit(__doc__)          # như cũ: in hướng dẫn ra stderr, mã thoát 1
    if argv[0] in ("-h", "--help"):
        print(__doc__.strip("\n"))
        return 0
    status = 0
    for p in argv:
        try:
            show(p)
        except (OSError, json.JSONDecodeError) as e:   # đường dẫn sai/file hỏng: một dòng, không traceback
            sys.stdout.flush()
            print(f"show_trace.py: không đọc được trace '{p}': {getattr(e, 'strerror', None) or e}",
                  file=sys.stderr)
            status = 1
    return status


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
