# docs/review_rq3_pilot.md — Review chéo RQ3 và pilot kiểm chứng v2 (T6)

| | |
|---|---|
| Người review | nguyenxuantrung_24521888 (thành viên 2; không viết error_analysis §5–§9) |
| Ngày | 2026-12-01 |
| Hệ điều hành | Windows 11 Home Single Language, build 26300 (`10.0.26300`) |
| PowerShell / Python / Git | 7.7.0 / 3.14.3 / 2.52.0.windows.1 |
| Commit được review | `dc775e5` (main ngày 2026-12-01) |
| Dữ liệu thô | `vulagent_raw_2026-12-01.zip`, sha256 `444BC96AE08147C8AB4DCAF46E405082FF26D73394A7290950B4F9E9058C337E` (khớp) |
| Repo gốc | `upstream/VulAgent` @ `065467c`, clone với `core.autocrlf=false` |

Tài liệu này không sửa `docs/error_analysis.md`. Chỗ lệch được ghi lại ở đây kèm bằng chứng. Mọi lệnh chạy từ `vulagent/`, không gọi API. Số tính lại nằm ở `results/tables/discussion_review.json`, tạo bằng `python scripts/analyze_discussion.py review`.

## 0. Phiếu kiểm tra trên Windows (README, 9 bước)

| # | Mong đợi | Kết quả | Đạt |
|---|---|---|---|
| 1 | Python ≥ 3.10 | `Python 3.14.3` | ✅ |
| 2 | `Ran 87 tests … OK` | `Ran 87 tests … OK (skipped=2)`; 2 test bỏ qua là nhánh `fcntl` chỉ chạy trên POSIX (`test_posix_flock_second_handle_refused`, `test_posix_oserror_is_normalised`) | ✅ |
| 3 | không in gì | 0 dòng `w/crlf` | ✅ |
| 4 | `166 mẫu … {'benign': 73, 'vulnerable': 64, 'unknown': 29}` | đúng 73 / 64 / 29 (đếm lại từ `predictions.jsonl`) | ✅ |
| 5 | `782C0CF3…51EE2` | `782C0CF33703AC7797BE0EDA57B860012F4A0D6B547DCE8675B1D57AFEA51EE2` | ✅ |
| 6 | `git status --short results/tables` không in gì | không in gì | ✅ |
| 7 | trace có tiếng Việt, không lỗi mã hóa | in đúng, mã thoát 0 | ✅ |
| 8 | `0` | `0`, file ghi ra có `✅ self-test PASS` | ✅ |
| 9 | `sha256=48e13541…7df7ce` | `48e13541f88b5ba6d9d8b41347bcc325c9bd3e5ee22fe93dcf9331384e7df7ce` | ✅ |

Ghi chú: phiếu chạy bằng Python hệ thống, không qua venv, vì phần offline chỉ dùng thư viện chuẩn.

## Bảng đối chiếu

| Mục | Số trong tài liệu | Số tính lại | Khớp/lệch | Lệnh đã dùng |
|---|---|---|---|---|
| **a)** Bảng `seven_claude_haiku` tạo lại | trùng bảng commit | JSON `[]`, CSV `True` | khớp | `metrics.py … --out results/raw/t1_check/<lượt>` + 2 lệnh `python -c` ở PLAN §0.4 T1 |
| a) `seven_claude_haiku_noctx` | trùng | `[]`, `True` | khớp | như trên |
| a) `seven_claude_haiku_noctx_prefix` | trùng | `[]`, `True` | khớp | như trên |
| a) `seven_claude_haiku_ctx_prefix` | trùng | `[]`, `True` | khớp | như trên |
| **b)** VPS có context / không context (chạy cả pipeline) | 25,30 / 28,92 | 25,30 / 28,92 | khớp | `analyze_discussion.py review` → `metrics` |
| b) Mức mẫu có / không context | TP 41 FP 20 FN 42 TN 63 / TP 44 FP 20 FN 39 TN 63 | như tài liệu | khớp | như trên |
| b) Có vs không context, chạy cả pipeline: mẫu đổi | 23 (13 / 10), p ≈ 0,68 | 23 (13 / 10), p = 0,6776 | khớp | `review` → `flips.ctx_vs_noctx_full` |
| b) Nhánh giữ phần đầu, bỏ context: VPS | 29,27 (82 cặp); 28,92 nếu tính cặp thiếu là sai | 29,27; 28,92 | khớp | `review` → `metrics.seven_claude_haiku_noctx_prefix` |
| b) Nhánh đó so với lượt có context: mẫu đổi | 19 (13 / 6), p ≈ 0,17 | 19 (13 / 6), p = 0,1671 | khớp | `flips.ctx_vs_noctx_prefix` |
| b) Nhánh đo nhiễu (giữ phần đầu, có context): VPS | 22,89 | 22,89 | khớp | `metrics.seven_claude_haiku_ctx_prefix` |
| b) Nhiễu: mẫu đổi | 14 (5 / 9), p ≈ 0,42 | 14 (5 / 9), p = 0,4240 | khớp | `flips.noise_ctx_vs_ctx_prefix` |
| b) Bỏ context (hai nhánh chỉ chạy lại Pruner + Validator) | 16, 13 sang vulnerable, p ≈ 0,02 | 16 (13 / 3), p = 0,0213 | khớp | `flips.context_ctx_prefix_vs_noctx_prefix` |
| b) Pruner `contradicted` khi có context | 189 (gốc), 196 (chạy lại) | 189, 196 | khớp **khi đếm regex trên mọi output** | `pruner_status.*.status_regex_all_outputs` |
| b) Pruner `contradicted` khi không context | 154 (prefix), 159 (cả pipeline) | 154, 159 | khớp, cùng điều kiện như trên | như trên |
| b) Pruner `unknown` | 191 / 196 / 225 / 217 | 191 / 196 / 225 / 217 | khớp | như trên |
| b) Mẫu `unknown` | idx 161 ở nhánh bỏ context (prefix), sau một lần chạy lại | chỉ `[161]` ở `noctx_prefix`; ba lượt kia `[]` | khớp | `review` → `unknown` |
| b) Pruner dừng ở `max_tokens` | 37/144 (noctx_prefix), 41/144 (ctx_prefix) | 37/144, 41/144 | khớp | `pruner_stop_max_tokens` |
| **c)** Chấm lại pilot v2 so với bảng commit | trùng | JSON `[]` | khớp | `compare_verification.py --pilot --out results/raw/t1_check/pilot.json` + lệnh so JSON |
| c) FN được cứu | 26/28 | 26 (`fn_rescued`) | khớp | như trên |
| c) TN chuyển thành FP | 19/28 | 19 (`tn_regressed`) | khớp | như trên |
| c) Số lời gọi | 94 (327.491 vào / 91.173 ra) | 94 / 327.491 / 91.173 | khớp | `cost_totals` |
| c) Trùng quy tắc "giữ mọi candidate" | 54/56 | 54 (`post_hoc.keep_all_candidates.matches_v2`) | khớp | như trên |
| c) Pruner `end_turn` | 47/47 | `{"end_turn": 47}` | khớp | `pruner_stop_reasons` |
| c) `configs/seven_verification_v2_pilot_ids.txt` = 28 FN nhóm 2–5 + 28 TN idx nhỏ nhất | đúng | 56 ID; 28 FN nhóm 2–5 (từ `seven_claude_haiku.errors.json`); 63 TN; trùng đúng tập FN ∪ 28 TN nhỏ nhất | khớp | `review` → `pilot_ids` |
| c) Ngưỡng "tối đa 2 TN chuyển sai" ghi trước khi chạy | "Giao thức khóa trước pilot" | **Không chứng minh được bằng git** (xem nhận xét c) | lệch về bằng chứng | `git log -S "2 TN" -- vulagent/PLAN.md` |
| **d)** Bảng `seven_claude_haiku_cot` | trùng | `[]`, `True` | khớp | `metrics.py` + 2 lệnh so |
| d) Bảng `primevul100_claude_haiku` | trùng | `[]`, `True` | khớp | như trên |
| d) Bảng `primevul100_claude_haiku_cot` | trùng | `[]`, `True` | khớp | như trên |
| d) Bảng `primevul100_claude_haiku_fallback16k` | trùng | `[]`, `True` | khớp | `--pred …/merged_predictions.jsonl` |
| d) McNemar VulAgent vs CoT, SEVEN | 19 / 22, p ≈ 0,76 | 19 / 22, p = 0,7552 | khớp | `review` → `seven_va_vs_cot` |
| d) McNemar VulAgent vs CoT, PrimeVul | 17 / 25 trên 197 mẫu, p ≈ 0,28 | 17 / 25, 197 mẫu, p = 0,2800 | khớp | `review` → `primevul_va_vs_cot` |

**Phép kiểm dùng để tính lại p:** McNemar chính xác hai phía trên các cặp bất đồng, p = min(1, 2·P[X ≤ min(b, c)]) với X ~ Binomial(b + c, 1/2). Không hiệu chỉnh liên tục. Hàm `mcnemar()` ở [scripts/analyze_discussion.py](../scripts/analyze_discussion.py) chỉ dùng `math.comb`. Với so sánh "mẫu đổi phán quyết", b và c là số mẫu benign→vulnerable và vulnerable→benign (bỏ mẫu `unknown`). Với so sánh VulAgent vs CoT, b và c là số mẫu chỉ một bên đúng. Cả 6 giá trị p khớp tài liệu khi làm tròn.

Các lệnh chính (PowerShell):

```powershell
$DATA = 'upstream/VulAgent/Quickly reproduce the experiment/seven_test_with_idx_context_cleaned.jsonl'
foreach ($r in 'seven_claude_haiku','seven_claude_haiku_noctx','seven_claude_haiku_noctx_prefix','seven_claude_haiku_ctx_prefix') {
  python scripts/metrics.py --gt "$DATA" --pred results/raw/$r/predictions.jsonl --out results/raw/t1_check/$r
  python -c "import json,sys,pathlib; a,b=[json.loads(pathlib.Path(p).read_bytes()) for p in sys.argv[1:3]]; d=sorted(k for k in a.keys()|b.keys() if not a.get(k)==b.get(k)); print(d); sys.exit(1 if d else 0)" results/raw/t1_check/$r.json results/tables/$r.json
  python -c "import sys,pathlib; print(pathlib.Path(sys.argv[1]).read_bytes()==pathlib.Path(sys.argv[2]).read_bytes())" results/raw/t1_check/$r.pairs.csv results/tables/$r.pairs.csv
}
python scripts/compare_verification.py --gt "$DATA" --baseline results/raw/seven_claude_haiku --run results/raw/seven_claude_haiku_verification_v2_pilot --pilot --out results/raw/t1_check/pilot.json
python scripts/analyze_discussion.py review
git log -S "2 TN" --format="%h %ad %s" --date=iso -- vulagent/PLAN.md
```

## Nhận xét

**a) Tái lập bảng.** Cả 8 bảng (4 lượt RQ3, CoT SEVEN, 3 bảng PrimeVul) tạo lại trên Windows trùng bảng đã commit: JSON so bằng `json.load`, CSV trùng từng byte. Riêng điểm này là bằng chứng cho mục "người khác clone và tạo lại bảng" của CHECKLIST.

**b) RQ3.** Mọi số khớp. Có một chỗ cần ghi rõ trong tài liệu gốc: **số `contradicted`/`unknown` của Pruner (189/191, 196/196, 154/225, 159/217) là số đếm regex `"status": "<x>"` trên văn bản của mọi output Pruner, gồm cả các output bị cắt và không parse được.** Nếu chỉ đếm output parse được, theo đúng cách `analyze_errors.py` dùng để ghép với Validator, thì ra 120 / 123 (có context) và 93 / 95 (không context) giả định `contradicted`. Hai cách đếm cùng chiều nên kết luận không đổi. Nhưng §7–§8 không nêu cách đếm, nên người đọc không tự tái lập được con số. Đề nghị thêm một câu mô tả cách đếm khi sửa error_analysis.

Ý kiến về kết luận "context không cải thiện VPS với Haiku, chênh lệch cùng cỡ nhiễu": **số liệu đỡ được kết luận này, với điều kiện giữ đúng cách phát biểu yếu như hiện tại.**

- Hai lượt có context cho VPS 25,30 và 22,89. Hai lượt không context cho 29,27 và 28,92. Cả bốn số nằm trong khoảng 6,4 điểm. Dao động giữa hai lượt cùng cấu hình là 2,4 điểm, và đó chỉ là một phép đo duy nhất về nhiễu.
- Phần có ý nghĩa thống kê là **chiều** tác động lên phán quyết (16 mẫu đổi, 13 sang vulnerable, p ≈ 0,02) và số `contradicted` giảm khi bỏ context. Phần này không phải tác động lên VPS.
- Ba lưu ý:
  1. p ≈ 0,02 là một phép kiểm trong nhiều phép đã chạy (§6–§8 báo 5 giá trị p McNemar: 0,68; 0,36; 0,17; 0,42; 0,02). Hiệu chỉnh Bonferroni cho 5 phép thì ngưỡng là 0,01, và p ≈ 0,02 không đạt. Nên ghi đây là bằng chứng gợi ý.
  2. Phép McNemar theo mẫu coi 166 mẫu là độc lập, trong khi chúng gồm 83 cặp, và hai vế của một cặp có thể tương quan.
  3. Có 1 mẫu `unknown` (161) bị bỏ ra khỏi so sánh nhánh không context. Bỏ hay tính nó đều không đổi chiều kết luận: tính cặp thiếu là sai thì VPS là 28,92, vẫn cao hơn cả hai lượt có context.
- Với 83 cặp và một lượt mỗi nhánh, không loại được khả năng context có tác động nhỏ (vài điểm VPS) theo chiều nào. "Không cải thiện" ở đây nên đọc là "không thấy cải thiện", không phải "đã chứng minh không có tác động".

**c) Pilot v2.** Kết quả chấm tái lập đúng. Danh sách ID khớp quy tắc chọn đã mô tả. Riêng nhận định "ngưỡng khóa trước khi chạy" thì **git không chứng minh được**:

- `run_meta.json` của pilot ghi `run_at = 2026-11-24T09:43:44+07:00`.
- Câu "nhiều nhất 2 TN chuyển sai" xuất hiện lần đầu trong `PLAN.md` ở commit `adda312` (2026-11-24 10:05:44 +0700). Đây cũng là commit thêm `compare_verification.py` (dòng `len(regressed) <= 2`), `configs/seven_verification_v2_pilot_ids.txt`, `prompts_v2/` và dòng "Kết quả pilot". Như vậy ngưỡng được commit **sau** lượt chạy khoảng 22 phút, cùng lúc với kết quả.
- Trước lượt chạy, git chỉ có tiêu chí ở commit `a9c8424` (08:59) và `3b4a4d1` (09:07): "VPS tăng và số FN 'bị loại hết' giảm, FPR tăng không quá 10 điểm". Tiêu chí này nói về lượt đầy đủ 166 mẫu, không có ngưỡng riêng cho pilot.
- Điều này không có nghĩa ngưỡng được chọn sau khi thấy kết quả. Có thể nó đã được viết trong file làm việc trước khi chạy nhưng chưa commit. Git không xác nhận được điều đó, nên nên sửa câu "khóa trước" thành "ghi cùng commit với kết quả; tiêu chí FPR ≤ 10 điểm có trong git từ trước".
- Kết luận âm **không phụ thuộc** vào ngưỡng 2 TN: 19/28 TN chuyển sai tương đương FPR tăng khoảng 68 điểm trên tập TN của pilot, vượt xa cả tiêu chí 10 điểm đã có trong git từ trước. Kết luận "v2 không đạt" vì vậy vẫn đứng.

**d) RQ1.** Bốn bảng tạo lại trùng. Hai giá trị McNemar khớp. Đề nghị bổ sung cho §9: phép McNemar theo mẫu không phản ánh metric chính, vốn tính theo cặp (VPS). Một phép kiểm theo cặp, ví dụ bootstrap theo cặp cho chênh lệch VPS, sẽ phù hợp hơn với metric đang so. Mục này chưa tính phép kiểm đó.

**Phần chưa kiểm trong review này:**

- Các số chi phí token ở error_analysis §6–§8 (trừ pilot).
- Con số 671/927 lời gọi cùng prompt cho output khác.
- p theo cặp ≈ 0,36 ở §6.
- Phần lượt Qwen3 công bố trên PrimeVul 100 cặp.
