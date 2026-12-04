# docs/error_analysis.md — Phân tích kết quả lượt SEVEN bằng Claude Haiku

Ngày: 2026-11-24. Lượt chạy: `results/raw/seven_claude_haiku/` (166 mẫu = 83 cặp, `claude-haiku-5-5`, 1 lượt, prompt nguyên bản của repo gốc, `max_tokens` 4096). Mọi số ở đây tính lại được, không gọi model:

```bash
D="upstream/VulAgent/Quickly reproduce the experiment/seven_test_with_idx_context_cleaned.jsonl"
python3 scripts/metrics.py --gt "$D" --pred results/raw/seven_claude_haiku/predictions.jsonl --out results/tables/seven_claude_haiku
python3 scripts/analyze_errors.py --gt "$D" --run results/raw/seven_claude_haiku --out results/tables/seven_claude_haiku.errors
python3 scripts/show_trace.py results/raw/seven_claude_haiku/traces/79_L79.json
```

Số của bài báo là tham chiếu lịch sử (khác model, bài lấy trung bình 3 lượt), không phải chạy cùng điều kiện.

## 1. RQ2 — so các backend trên SVEN (83 cặp)

| Backend | Nguồn số | P-C | P-R | VPS | FPR | F1 | ACC |
|---|---|---|---|---|---|---|---|
| GPT-4o | bài báo (arXiv Table 2) | 26.51 | 6.02 | 20.49 | 55.42 | 65.62 | 60.20 |
| DeepSeek v3.1 | bài báo | 30.12 | 9.64 | 20.48 | 31.30 | 56.58 | 60.20 |
| Qwen3-235B | bài báo | 30.12 | 10.84 | 19.28 | 28.91 | 54.42 | 59.63 |
| Qwen3-235B | nhóm tính lại từ output tác giả công bố | 30.12 | 10.84 | 19.28 | 28.92 | 54.42 | 59.64 |
| **Claude Haiku 5.5** | **nhóm chạy pipeline của nhóm, 1 lượt** | **28.92** | **3.61** | **25.30** | **24.10** | **56.94** | **62.65** |

Nhận xét: kết quả Haiku nằm trong cùng vùng với ba backend của bài (ACC 60–63, P-C 27–30) và nghiêng về phía "thận trọng" giống DeepSeek/Qwen3: FPR thấp, recall thấp (49.40%). Điều này phù hợp với kết luận RQ2 của bài rằng phương pháp giữ được hành vi qua các model; nó **không** chứng minh Haiku tốt hơn, vì chỉ có một lượt và 83 cặp (chênh 1 cặp ≈ 1.2 điểm P-C).

## 2. RQ4 — theo CWE trên SVEN

`robust` = (#đúng − #sai)/#mẫu (định nghĩa ở Figure 4 của bài). Cột "bài báo" là Table 4 arXiv (GPT-4o).

| CWE | Mẫu | Prec | Rec | F1 | Acc | FPR | robust | Bài báo: Rec / FPR / Acc |
|---|---|---|---|---|---|---|---|---|
| CWE-089 | 40 | 0.667 | 0.600 | 0.632 | 0.650 | 0.300 | 0.300 | 1.000 / 0.800 / 0.600 |
| CWE-125 | 30 | 0.625 | 0.667 | 0.645 | 0.633 | 0.400 | 0.267 | 0.733 / 0.600 / 0.567 |
| CWE-078 | 22 | 0.600 | 0.273 | 0.375 | 0.545 | 0.182 | 0.091 | 0.636 / 0.455 / 0.591 |
| CWE-476 | 16 | 0.750 | 0.375 | 0.500 | 0.625 | 0.125 | 0.250 | 0.875 / 0.625 / 0.625 |
| CWE-416 | 14 | 0.667 | 0.286 | 0.400 | 0.571 | 0.143 | 0.143 | 0.571 / 0.286 / 0.643 |
| CWE-022 | 12 | 0.600 | 0.500 | 0.545 | 0.583 | 0.333 | 0.167 | 0.667 / 0.667 / 0.500 |
| CWE-787 | 12 | 0.667 | 0.667 | 0.667 | 0.667 | 0.333 | 0.333 | 0.667 / 0.333 / 0.667 |
| CWE-079 | 10 | 1.000 | 0.400 | 0.571 | 0.700 | 0.000 | 0.400 | 0.400 / 0.200 / 0.600 |
| CWE-190 | 10 | 1.000 | 0.400 | 0.571 | 0.700 | 0.000 | 0.400 | 0.800 / 0.400 / 0.700 |

Nhận xét: accuracy theo CWE gần với bài (lệch nhiều nhất 0.1), nhưng cách đạt được khác: GPT-4o trong bài báo recall cao kèm FPR cao (CWE-089: 1.000 / 0.800), còn Haiku recall thấp kèm FPR thấp. `robust` dương ở cả 9 CWE, khớp nhận định của bài rằng VulAgent "giữ điểm dương trên mọi loại". Yếu nhất là CWE-078 (command injection) và CWE-416 (use-after-free), đúng hai nhóm bài xếp vào loại "khó lập giả thuyết / phụ thuộc context". Mỗi CWE chỉ 5–20 cặp nên từng ô có sai số lớn.

## 3. 42 ca FN bị mất ở khâu nào

| Nhóm | Số ca | idx |
|---|---|---|
| 0. Aggregator không giữ candidate nào | 7 | 11, 19, 27, 31, 95, 125, 147 |
| 1. Có candidate nhưng lệch CWE so với nhãn | 7 | 13, 35, 43, 127, 131, 133, 137 |
| 2. UnifiedPruner xóa issue đúng CWE khỏi danh sách | 6 | 15, 17, 45, 83, 93, 117 |
| 3. UnifiedPruner đánh dấu `contradicted` → FinalValidator bác | 8 | 1, 29, 63, 69, 79, 113, 149, 153 |
| 4. Output UnifiedPruner không parse được → FinalValidator bác | 6 | 5, 111, 115, 151, 159, 163 |
| 5. UnifiedPruner không bác, FinalValidator tự bác | 8 | 21, 39, 47, 53, 61, 103, 121, 139 |

**28/42 FN (nhóm 2–5) đã phát hiện đúng CWE rồi bị khâu kiểm chứng loại**; khâu phát hiện chỉ chịu trách nhiệm 14 ca. Ba cơ chế cụ thể đọc được từ trace:

1. **Luật "một giả định bị bác thì bác cả đường".** Prompt FinalValidator của repo gốc có mục *Special Cases*: giả định nào bị Pruner đánh `contradicted` thì coi đường kích hoạt là không hợp lệ. Trên các issue ghép được, Pruner `contradicted` → Validator `no` ở 92/93 trường hợp. Luật này không phân biệt giả định **cần** cho lỗ hổng với giả định phụ. Ca điển hình **idx 79** (`add_input`, `"...VALUES('{}')".format(data)`, mã nguồn còn ghi chú "deliberate security flaw"): Pruner bác giả định A4 "driver cho chạy nhiều câu lệnh trong một `execute`" (đúng: pymysql mặc định không bật) và Validator bác luôn cả SQL injection, dù chèn vào một câu lệnh vẫn thực hiện được.
2. **Thiếu bằng chứng bị coi như bị bác.** Dữ liệu ở mức hàm, không có hàm gọi. Ở **idx 61** (`reportMatch`, `"VALUES ('%s', '%s')" % (winner, loser)`) Validator viết rằng "không có bằng chứng tham số do kẻ tấn công điều khiển" rồi bác; context của mẫu này là thông báo tải lỗi 404. **idx 47** bị bác vì giá trị "đến từ cấu hình do admin kiểm soát". Bài báo mô tả ngược lại: chỉ loại khi có bằng chứng mâu thuẫn, thiếu bằng chứng thì giữ ở trạng thái chưa chắc.
3. **Pruner tự xóa candidate, không để lại lý do.** Prompt yêu cầu Pruner gắn trạng thái cho giả định, nhưng ở 9 mẫu (5 FN, 4 TN) nó trả `"confirmed_issues": []`. **idx 45** (`"insert into comment_like values(%d,%d);" % (userid, commentid)`) mất theo cách này; trace không có lý do để kiểm tra lại.

**Phát hiện phụ — output Pruner bị cắt.** 40/144 output UnifiedPruner không parse được, 39 trong số đó kết thúc giữa câu ở độ dài 6–8 nghìn ký tự, phù hợp với giới hạn `max_tokens` 4096 (pipeline chưa lưu `stop_reason` nên chưa khẳng định được). Văn bản cụt vẫn được chuyển nguyên cho FinalValidator như repo gốc làm. 40 ca này rải trên TP 14, FP 7, TN 12, FN 7, nên chưa thấy nó lệch hẳn về một phía, nhưng Validator đã quyết định trên báo cáo thiếu ở 28% số mẫu có candidate. Cùng cơ chế với 28 ca FinalValidator hỏng JSON trong output Qwen3 công bố ([source_audit §7.6](source_audit.md)).

**Giới hạn của phân tích này.** Nhãn lấy theo commit vá ở mức hàm; có ca lập luận của model đứng được theo context (idx 1: `validateClient` trong context đã chặn ký tự ngoài chữ-số), nên không phải FN nào cũng là model sai. Nhóm 1 chỉ so số CWE. Chưa đọc tay đủ 42 ca; ba cơ chế trên rút từ 8 ca đã đọc (1, 5, 45, 47, 61, 79, 111, 115) cộng thống kê toàn bộ.

## 4. Ba ca dùng cho demo và báo cáo

| Vai trò | idx | Mã | Điều trace cho thấy |
|---|---|---|---|
| Cặp cơ bản (TP + TN) | 71 / 72 | `retrieve_videos_from_playlist`, SQL qua `.format()` so với truy vấn tham số hóa | 71: 4 agent → 1 candidate CWE-89 → giữ. 72: không có candidate. Hai mẫu tổng ~36 giây, chạy trực tiếp được |
| **Candidate bị guard chặn** (phương pháp làm đúng việc của nó) | 143 / 144 | `rds_tcp_kill_sock` (Linux, CWE-476); bản vá thêm `if (tc->t_sock)` | 143: giữ CWE-476 vì "không có kiểm tra `tc->t_sock` trước khi dereference". 144: vẫn nêu candidate CWE-476 nhưng bác với lý do "kiểm tra NULL ở L21 chặn dereference" |
| Như trên, ca bộ nhớ | 165 / 166 | `RemoveICCProfileFromResourceBlock` (ImageMagick, CWE-787); bản vá thêm điều kiện biên trước `CopyMagickMemory` | 165: giữ CWE-787 và CWE-125. 166: bác cả hai, dẫn guard ở L38 |
| **FN do khâu kiểm chứng** (nhược điểm) | 79 | `add_input`, SQL injection có chủ ý | Phát hiện đúng, bị bác vì một giả định phụ (mục 3, cơ chế 1) |

Trong 24 cặp đoán đúng cả hai vế, chỉ 5 cặp có candidate đúng CWE ở vế fixed rồi bị bác (7, 101, 143, 161, 165); các cặp còn lại vế fixed không phát sinh candidate đúng CWE.

## 5. Hệ quả cho biện luận và cho phần cải tiến

- **Ưu điểm thấy được:** FPR 24.10% và P-R 3.61%; khi bản vá thêm guard rõ ràng, khâu kiểm chứng trích đúng dòng guard để bác (143/144, 165/166).
- **Nhược điểm thấy được:** recall 49.40%; 2/3 số FN là lỗ hổng đã được phát hiện rồi bị loại; hai trong ba cơ chế loại nhầm trái với mô tả trong bài ("thiếu bằng chứng thì giữ").
- **Chỗ sửa cho tiêu chí 4** (chi tiết ở [PLAN.md](../PLAN.md) §0.2): (a) chỉ bác đường khi giả định bị bác là điều kiện cần để tới sink; (b) thiếu bằng chứng về nguồn dữ liệu thì giữ, không bác; (c) Pruner không được xóa issue; (d) nâng `max_tokens` cho Pruner và lưu `stop_reason`. Trần cải thiện về lý thuyết: 22 FN ở nhóm 2, 3, 5 (thêm 6 ca nhóm 4 nếu sửa cắt cụt); cái giá phải đo là FPR tăng trên 63 TN, trong đó 48 TN hiện được loại ở chính khâu này.

Pilot khóa trước trên 56 mẫu cho kết quả **âm**. V2 cứu 26/28 FN và làm 19/28 TN thành FP theo nhãn SEVEN, vượt giới hạn 2 TN.

| Phương án | FN → TP (28 mẫu) | TN → FP (28 mẫu) | P-C (12 cặp đủ) | Cả hai vế vulnerable | VPS trên 12 cặp |
|---|---:|---:|---:|---:|---:|
| Haiku gốc | 0 | 0 | 0 | 0 | 0% |
| Giữ mọi candidate | 28 | 19 | 1 | 11 | 8,33% |
| Kiểm chứng v2 | 26 | 19 | 1 | 11 | 8,33% |

Trong đối chiếu hậu nghiệm, quy tắc “giữ mọi candidate” dự đoán vulnerable nếu Aggregator đã lưu ít nhất một candidate. Dự đoán của quy tắc này trùng với v2 ở **54/56 mẫu**. Hai mẫu khác là FN 45 và 121 mà v2 vẫn bác hết. Trên cả 12 cặp đủ hai vế, hai phương án cho cùng dự đoán. So với Haiku gốc, 11 cặp chuyển từ cả hai benign sang cả hai vulnerable. Chỉ cặp 39/40 được dự đoán đúng cả hai vế. Cả ba phương án có P-R bằng 0. Các cặp được chọn theo lỗi của đối chứng nên các tỷ lệ này chỉ mô tả tập pilot. [Bảng kết quả pilot, mục `post_hoc`](../results/tables/seven_claude_haiku_verification_v2_pilot.json)

Validator trả 117 phán quyết giữ và 13 phán quyết bác ở mức issue. Bước kiểm tra trích dẫn không đổi phán quyết nào. Trên 47 mẫu có candidate, output Pruner gốc có 6 ca không parse được. V2 parse được cả 47 và API báo `end_turn` ở cả 47. V2 dùng lại candidate sau Aggregator và thay báo cáo TriggerPlanner bằng đánh giá tĩnh. Thí nghiệm đo hiệu ứng tổng hợp của thiết kế kiểm chứng trên danh sách candidate cố định, gồm thay đổi đầu vào, prompt và trần token.

## 6. RQ3 — có và không có code context trên SVEN (83 cặp)

Lượt không context: `results/raw/seven_claude_haiku_noctx/` (166 mẫu, `claude-haiku-5-5`, mã commit `3b4a4d1`, prompt gốc, `--skip context`; 165 mẫu chạy thành 6 tiến trình song song, idx 1 từ lượt tuần tự trước). Lần chạy đầu có 2 mẫu `unknown`: idx 159 (FinalValidator trả rỗng, `stop_reason=max_tokens`) và idx 79 (Aggregator không parse được). Hai mẫu này được chạy lại riêng một lần bằng đúng mã `3b4a4d1`; bản ghi lỗi còn trong `results/raw/seven_claude_haiku_noctx_parts/`. Chi phí: 1.535 lời gọi, 5,83M token vào và 1,82M token ra, thêm 16 lời gọi (48k vào, 19k ra) của hai lần lỗi.

```bash
python3 scripts/metrics.py --gt "$D" --pred results/raw/seven_claude_haiku_noctx/predictions.jsonl --out results/tables/seven_claude_haiku_noctx
```

Cột: P-C / P-R / VPS / FPR / F1 / ACC (%).

| Lượt | Không context | Có context |
|---|---|---|
| Bài báo, GPT-4o, SVEN (Table 3 arXiv) | 20.48 / 7.20 / 13.25 / 60.00 / 63.27 / 56.63 | 26.51 / 6.02 / 20.48 / 55.42 / 65.62 / 60.20 |
| Nhóm, Haiku, 1 lượt | **34.94 / 6.02 / 28.92 / 24.10 / 59.86 / 64.46** | 28.92 / 3.61 / 25.30 / 24.10 / 56.94 / 62.65 |

Mức mẫu: không context TP 44 FP 20 FN 39 TN 63; có context TP 41 FP 20 FN 42 TN 63.

**Kết luận hiện tại: chưa tách được hiệu ứng của context khỏi biến thiên giữa các lượt chạy.** Với Haiku, bỏ context làm VPS tăng 3,6 điểm, trong khi bài báo ghi giảm 7,2 điểm. Lý do chưa kết luận:

- Giữa hai lượt có 23 mẫu đổi phán quyết (13 mẫu chuyển sang vulnerable, 10 mẫu chuyển sang benign; McNemar chính xác p ≈ 0,68). Theo cặp, 12 cặp mới thành P-C và 7 cặp mất P-C (p ≈ 0,36). Giá trị p chỉ nói chênh lệch nhỏ, không nói chênh lệch đến từ nguồn nào.
- Trong pipeline, context chỉ đi vào **UnifiedPruner** (`{code_context}`). Các agent trước Aggregator (MetaAgent và agent phát hiện) nhận prompt giống hệt nhau ở hai lượt, nhưng output vẫn khác: xét lời gọi đầu tiên của mỗi agent trên mỗi mẫu, 927 cặp lời gọi trùng hash prompt thì 671 cặp khác văn bản output (Codex đếm theo cách lọc khác ra 634/761, cùng kết luận). Backend Anthropic không đặt `temperature`, nên hai lượt khác nhau do cả context lẫn nhiễu ngẫu nhiên của model, và một lượt mỗi bên không tách được hai nguồn.
- Bài báo dùng GPT-4o và lấy trung bình 3 lượt; FPR của bài (55–60%) khác hẳn Haiku (24%), nên chỉ so được chiều thay đổi, không so được độ lớn.

Cách tách hiệu ứng context khỏi nhiễu: (a) giữ nguyên output MetaAgent → TriggerPlanner của lượt có context, chỉ chạy lại Pruner + Validator với context rỗng, khoảng 2 lời gọi mỗi mẫu có candidate; hoặc (b) chạy thêm một lượt có context để đo mức dao động giữa hai lượt cùng cấu hình. **Người dùng chọn (a) ngày 2026-11-24**; kết quả ghi ở mục 7 khi chạy xong.

## 7. RQ3 tách biến (a) — giữ nguyên phần đầu pipeline, chỉ đổi context

Lượt `results/raw/seven_claude_haiku_noctx_prefix/` (mã commit `59039d3`, `--skip context --reuse-prefix-from results/raw/seven_claude_haiku`). Output MetaAgent → TriggerPlanner được phát lại nguyên văn từ trace của lượt có context (hash prompt kiểm từng lời gọi; phát lại offline cả 166 trace tái tạo đúng 166/166 phán quyết). Chỉ UnifiedPruner và FinalValidator được gọi lại, với `{code_context}` = `{}`. 22 mẫu không có candidate không gọi API. Chi phí: 288 lời gọi + 4 lời gọi chạy lại 2 mẫu `unknown`; 1,68M token vào, 0,70M token ra. Idx 159 chạy lại thì có kết quả; idx 161 vẫn `unknown` (Validator chạm `max_tokens`), để nguyên.

```bash
python3 scripts/metrics.py --gt "$D" --pred results/raw/seven_claude_haiku_noctx_prefix/predictions.jsonl --out results/tables/seven_claude_haiku_noctx_prefix
```

Cột: P-C / P-R / VPS / FPR / F1 / ACC (%).

| Lượt | Số liệu |
|---|---|
| Có context (gốc) | 28.92 / 3.61 / 25.30 / 24.10 / 56.94 / 62.65 |
| (a) Không context, phần đầu giữ nguyên | 30.49 / 1.22 / **29.27** / 26.51 / 60.40 / 64.24 (82 cặp; tính cặp thiếu là sai: VPS 28.92) |
| Không context, chạy lại toàn bộ (§6) | 34.94 / 6.02 / 28.92 / 24.10 / 59.86 / 64.46 |

So với lượt có context, (a) đổi phán quyết ở 19 mẫu (13 benign → vulnerable, 6 vulnerable → benign; McNemar p ≈ 0,17), ít hơn 23 mẫu của lượt chạy lại toàn bộ dù chỉ còn hai khâu có thể dao động. Chiều thay đổi nhất quán ở cả hai lượt không context: **bỏ context làm Pruner ít đánh dấu `contradicted` hơn** (189 → 154 ở (a), 159 ở §6; nhãn `unknown` tăng 191 → 225 và 217), nên Validator bác ít hơn, recall và FPR cùng tăng nhẹ, VPS gần như không đổi.

Kết luận dùng cho báo cáo: với Haiku, context chủ yếu giúp Pruner **bác** giả định; trong pipeline này điều đó đổi thêm cả TP lẫn FP thành benign, nên không cải thiện VPS như bài báo ghi với GPT-4o. Bằng chứng vẫn là một lượt mỗi nhánh và Pruner/Validator tự dao động, nên đây là xu hướng, chưa phải kết luận thống kê.

Phát hiện phụ: lượt này lưu `stop_reason`. **37/144 output Pruner gốc kết thúc vì `max_tokens`** (4096), xác nhận giả thuyết ở §3 rằng output Pruner không parse được là do bị cắt cụt.

## 8. RQ3 — đo nhiễu: nhánh có context cũng chỉ chạy lại Pruner + Validator

Lượt `results/raw/seven_claude_haiku_ctx_prefix/` (mã `59039d3`, `--reuse-prefix-from results/raw/seven_claude_haiku`, **có** context). Nhánh này và nhánh (a) ở §7 dùng chung output MetaAgent → TriggerPlanner phát lại, chỉ khác `{code_context}`. Chi phí: 288 lời gọi + 2 lời gọi chạy lại idx 3 (`unknown` ở lần đầu, có kết quả sau 1 lần chạy lại); 1,96M token vào, 0,69M token ra.

```bash
python3 scripts/metrics.py --gt "$D" --pred results/raw/seven_claude_haiku_ctx_prefix/predictions.jsonl --out results/tables/seven_claude_haiku_ctx_prefix
```

| Lượt (cùng phần đầu pipeline) | P-C / P-R / VPS / FPR / F1 / ACC (%) | Pruner `contradicted` / `unknown` |
|---|---|---|
| Có context, lượt gốc | 28.92 / 3.61 / 25.30 / 24.10 / 56.94 / 62.65 | 189 / 191 |
| Có context, chạy lại Pruner + Validator | 25.30 / 2.41 / 22.89 / 22.89 / 54.29 / 61.45 | 196 / 196 |
| Không context, chạy lại Pruner + Validator (§7) | 30.49 / 1.22 / 29.27 / 26.51 / 60.40 / 64.24 | 154 / 225 |

So sánh theo mẫu (bỏ mẫu `unknown`; McNemar chính xác):

| So sánh | Mẫu đổi | benign→vuln / vuln→benign | p |
|---|---:|---:|---:|
| **Nhiễu**: có context gốc vs có context chạy lại | 14 | 5 / 9 | 0,42 |
| **Context**: có context chạy lại vs không context (cùng phần đầu) | 16 | 13 / 3 | 0,02 |

**Kết luận RQ3 cho báo cáo.** Nhiễu của riêng Pruner + Validator đổi 14 mẫu theo cả hai chiều. Bỏ context đổi 16 mẫu, gần như cùng một chiều (13/16 sang vulnerable, p ≈ 0,02), và Pruner đánh dấu `contradicted` ít hơn rõ (189–196 có context so với 154–159 không context ở cả hai lượt không context). Vậy với Haiku, context có tác động thật và nhất quán: **nó giúp Pruner bác giả định, làm pipeline bảo thủ hơn** (FPR và recall cùng giảm). Tác động lên VPS thì ngược với bài báo: hai lượt có context cho VPS 25.30 và 22.89, hai lượt không context cho 29.27 và 28.92. Chênh lệch VPS vẫn cùng cỡ với dao động giữa hai lượt có context (2,4 điểm), nên chỉ phát biểu "context không cải thiện VPS với Haiku", không phát biểu "context làm VPS giảm".

Nhánh này cũng xác nhận lại cắt cụt: 41/144 output Pruner dừng vì `max_tokens` (§7: 37/144).

## 9. RQ1 — baseline CoT cùng model và VulAgent trên PrimeVul 100 cặp

Ngày chạy: 2026-11-30. Model `claude-haiku-5-5`, effort `low`, `max_tokens` 4096 (như các lượt SEVEN trước), mỗi cấu hình **một lượt**. Mã `fc236cb`. Baseline CoT (`--mode cot`) gọi model đúng 1 lần mỗi mẫu với prompt `prompts_cot/CoTAgent.txt` (sha256 `e8a0d70f…021cbd`). Prompt này gồm mã hàm đánh số dòng và context, không có nhãn, CWE, CVE hay bản vá. Tập con PrimeVul do `scripts/make_subset.py` tạo: 100 cặp, seed 521, loại 4 cặp idx trùng, sha256 `48e13541…7df7ce`. Danh sách cặp ở `configs/primevul_subset100_pairs.txt`, quy tắc chọn ghi ở `experiment_manifest.yaml` (`datasets.primevul_subset100`). File PrimeVul không có trường `context`, nên cả VulAgent lẫn CoT trên PrimeVul đều chạy **không context**.

```bash
D="upstream/VulAgent/Quickly reproduce the experiment/seven_test_with_idx_context_cleaned.jsonl"
P=data/primevul_subset100.jsonl
python3 scripts/metrics.py --gt "$D" --pred results/raw/seven_claude_haiku_cot/predictions.jsonl --out results/tables/seven_claude_haiku_cot
python3 scripts/metrics.py --gt $P --pred results/raw/primevul100_claude_haiku/predictions.jsonl --out results/tables/primevul100_claude_haiku
python3 scripts/metrics.py --gt $P --pred results/raw/primevul100_claude_haiku_cot/predictions.jsonl --out results/tables/primevul100_claude_haiku_cot
# Qwen3 công bố, lọc đúng 200 idx của tập con (idx trong tập con là duy nhất)
python3 -c "import json,sys; ids={str(json.loads(l)['idx']) for l in open('$P')}; sys.stdout.writelines(l for l in open('results/raw/replay_primevul_qwen3/predictions.jsonl') if str(json.loads(l)['idx']) in ids)" > /tmp/qwen3_subset100.jsonl
python3 scripts/metrics.py --gt $P --pred /tmp/qwen3_subset100.jsonl --out results/tables/primevul100_qwen3_published
```

Cả năm bảng được tính lại lần hai và cho kết quả trùng byte. Số đếm cũng được kiểm bằng một đoạn mã độc lập, ghép cặp theo thứ tự dòng.

### a) SEVEN 166 mẫu: VulAgent và CoT, cùng `claude-haiku-5-5`, cùng 166 ID, có context

| Lượt | Nguồn | ACC | F1 | FPR | P-C | P-R | VPS | TP / FP / FN / TN |
|---|---|---|---|---|---|---|---|---|
| VulAgent, Haiku, 1 lượt | `results/tables/seven_claude_haiku.json` | 62.65 | 56.94 | 24.10 | 28.92 | 3.61 | 25.30 | 41 / 20 / 42 / 63 |
| **CoT, Haiku, 1 lượt** | `results/tables/seven_claude_haiku_cot.json` | **64.46** | **55.64** | **15.66** | **31.33** | **2.41** | **28.92** | 37 / 13 / 46 / 70 |
| *Tham chiếu:* CoT GPT-4o, bài báo | arXiv v1 Table 1 | 49.4 | 65.5 | 97.5 | 1.20 | 2.40 | −1.20 | — |
| *Tham chiếu:* CoT GPT-3.5, bài báo | arXiv v1 Table 1 | 51.8 | 66.1 | 95.3 | 1.20 | 0.00 | 1.20 | — |
| *Tham chiếu:* VulAgent GPT-4o, bài báo | ACL Table 1 | 60.2 | 65.6 | 55.4 | 26.5 | 6.02 | 20.4 | — |

Hai dòng CoT của bài được trích ngày 2026-11-30 từ bảng HTML của `https://arxiv.org/html/2509.11523v1`. [source_audit §7.7](source_audit.md) ghi rằng các dòng baseline Table 1 giống hệt nhau giữa arXiv v1 và ACL 2026, nhưng không chép số. Các dòng này chưa được đối chiếu lại với PDF ACL. Số của bài là trung bình 3 lượt với model khác, nên chỉ dùng làm tham chiếu lịch sử.

Lượt CoT có 0 mẫu `unknown`, và cả 166 lời gọi đều dừng với `end_turn`. So với VulAgent, CoT dự đoán vulnerable ít hơn (50 so với 61 mẫu): precision 74.00 so với 67.21, recall 44.58 so với 49.40. Hai lượt cho cùng phán quyết ở 125/166 mẫu. Ở 41 mẫu khác nhau, 26 mẫu VulAgent đoán vulnerable còn CoT đoán benign, 15 mẫu theo chiều ngược lại. Xét đúng/sai so với nhãn, có 19 mẫu chỉ VulAgent đúng và 22 mẫu chỉ CoT đúng (McNemar chính xác p ≈ 0,76). Theo cặp, 13 cặp là P-C ở cả hai lượt, 11 cặp chỉ là P-C ở VulAgent, 13 cặp chỉ là P-C ở CoT.

**Điều số liệu cho thấy:** trên 83 cặp SEVEN với Haiku, baseline CoT một lời gọi không kém VulAgent ở metric chính. VPS của CoT là 28.92, của VulAgent là 25.30. Chênh lệch 3 cặp P-C nằm trong cỡ dao động giữa hai lượt cùng cấu hình đã đo ở §8 (2,4 điểm VPS), và kiểm định theo mẫu không phân biệt được hai lượt. Vì vậy không phát biểu được rằng VulAgent hơn CoT với Haiku trên SEVEN, cũng không phát biểu được điều ngược lại. Khác với bài báo, CoT ở đây không đoán gần như mọi mẫu là vulnerable (FPR 15.66 so với 95–97 trong bài). Nguyên nhân chưa được kiểm, vì khác cả model lẫn prompt.

### b) PrimeVul 100 cặp (200 mẫu), không context

| Lượt | Nguồn | ACC | F1 | FPR | P-C | P-R | VPS | TP / FP / FN / TN | `unknown` |
|---|---|---|---|---|---|---|---|---|---|
| VulAgent, Haiku, 1 lượt | `results/tables/primevul100_claude_haiku.json` | 52.79 | 42.94 | 30.30 | 17.35 | 11.22 | **6.12** | 35 / 30 / 63 / 69 | 3 (98/100 cặp; tính cặp thiếu là sai: 17.00 / 11.00 / 6.00) |
| CoT, Haiku, 1 lượt | `results/tables/primevul100_claude_haiku_cot.json` | 56.50 | 39.16 | 15.00 | 16.00 | 3.00 | **13.00** | 28 / 15 / 72 / 85 | 0 |
| VulAgent, Qwen3 tác giả công bố, chấm lại trên cùng 100 cặp | `results/tables/primevul100_qwen3_published.json` | 57.50 | 56.41 | 40.00 | 24.00 | 9.00 | **15.00** | 55 / 40 / 45 / 60 | 0 (đủ 200/200 mẫu) |
| *Tham chiếu:* Qwen3 công bố, đủ 435 cặp | [source_audit §7.7](source_audit.md) | 57.37 | 57.76 | 43.42 | 25.75 | 11.03 | 14.71 | — | — |
| *Tham chiếu:* VulAgent GPT-4o, bài báo, 435 cặp | ACL Table 1 | 58.6 | 56.2 | 36.7 | 26.6 | 10.1 | 16.5 | — | — |
| *Tham chiếu:* CoT GPT-4o, bài báo, 435 cặp | arXiv v1 Table 1 | 51.7 | 28.1 | 30.8 | 9.20 | 6.67 | 2.50 | — | — |

Bản output Qwen3 công bố có đủ cả 200 mẫu của tập con. Idx 267917 (vế fixed của cặp 139) có hai file kết quả mâu thuẫn trong repo gốc: `correct/` ghi không báo lỗi, `false_positives/` ghi có báo lỗi. Bản phát lại lấy file đầu theo thứ tự tên (`correct/`), giống cách `replay_primevul_qwen3` đã làm. Qwen3 trên 100 cặp cho VPS 15.00, gần số trên đủ 435 cặp (14.71), nên tập con không lệch xa toàn tập ở cấu hình này. Đây là một cấu hình duy nhất, chưa phải kiểm chứng tính đại diện.

Trên PrimeVul, VulAgent Haiku có VPS thấp nhất trong ba dòng: P-C chỉ hơn CoT 1 cặp (17 so với 16), nhưng P-R cao hơn 8 cặp (11 so với 3). Theo mẫu, trên 197 mẫu cả hai cùng có phán quyết, VulAgent và CoT trùng 155. Có 17 mẫu chỉ VulAgent đúng và 25 mẫu chỉ CoT đúng (McNemar p ≈ 0,28). So với Qwen3 công bố, VulAgent Haiku có 33 mẫu chỉ nó đúng và 42 mẫu chỉ Qwen3 đúng (p ≈ 0,36). Recall của VulAgent Haiku là 35.71, so với 49.40 trên SEVEN. Trong lượt này, 73/186 output UnifiedPruner dừng vì `max_tokens`, so với 37–41/144 ở các lượt SEVEN (§7, §8). Mục này chưa đọc trace nên không gán nguyên nhân cho chênh lệch.

**Nguyên nhân `unknown` của lượt VulAgent PrimeVul** (đếm từ trace, theo khâu và `stop_reason` của lời gọi cuối):

| Lần chạy | idx (dòng trong tập con) | Khâu | `stop_reason` | Kết quả |
|---|---|---|---|---|
| Lượt chính | 194963 (3), 217569 (4) | AnalyzerAgent, output rỗng | `max_tokens` | chạy lại: vẫn `unknown` (BehaviorAnalyzerAgent rỗng, `max_tokens`) |
| Lượt chính | 210692 (149) | BehaviorAnalyzerAgent, output rỗng | `max_tokens` | chạy lại: vẫn `unknown` (MemoryLayoutAgent rỗng, `max_tokens`) |
| Lượt chính | 195343 (25) | UnifiedPrunerAgent, output rỗng | `max_tokens` | chạy lại: vulnerable |
| Lượt chính | 281662 (68), 459400 (170) | FinalValidatorAgent, output không parse được | `max_tokens` | chạy lại: benign, benign |
| Lượt chính | 212339 (167) | AggregatorAgent, `APIConnectionError` | không có | chạy lại: benign |
| Lượt chính | 212927 (173), 214339 (179) | MetaAgent, `APIConnectionError` | không có | chạy lại: benign, vulnerable |

Lượt chính có 9/200 mẫu `unknown`: 4 do output rỗng khi chạm `max_tokens`, 2 do output FinalValidator bị cắt ở `max_tokens`, 3 do lỗi kết nối. Mỗi mẫu được chạy lại đúng một lần ở cùng điều kiện, bằng `--ids` vào thư mục gộp. Sau lần chạy lại còn 3 mẫu `unknown`, cả ba đều do output rỗng ở `max_tokens`. Ba hàm này dài 28.188, 28.274 và 34.742 ký tự; trung bình tập con là 5.815 ký tự. Bản ghi gốc của các mẫu lỗi vẫn ở `results/raw/primevul100_claude_haiku_parts/` (`trial`: lượt thử 4 mẫu; `s0`–`s5`: 6 tiến trình song song chia theo dòng). `results/raw/primevul100_claude_haiku/` gồm 191 bản ghi tốt gộp từ các phần, sắp theo dòng, cộng 9 bản ghi chạy lại. Thư mục này đủ 200 dòng không trùng và 200 trace. `run_meta.json` của nó là của lần chạy lại.

**Kết quả phụ: chạy lại 3 mẫu còn `unknown` ở trần 16.000 token (lệch giao thức, có khai báo).** Ba mẫu 194963, 217569, 210692 được chạy thêm một lần duy nhất bằng commit `daa262b`, với `--max-tokens 16000`. `run_meta.json` ghi `"max_tokens": 16000`, từng bản ghi có `provenance.max_tokens = 16000`. Cả 3 mẫu ra phán quyết, 0 mẫu còn `unknown`, và 29/29 lời gọi dừng với `end_turn`. Kết quả: 194963 (vulnerable) đoán benign, 217569 (fixed) đoán vulnerable, nên cặp này thành P-R; 210692 (vulnerable) đoán vulnerable. Bản gộp phụ `results/raw/primevul100_claude_haiku_fallback16k/merged_predictions.jsonl` là bản gộp chính với 3 bản ghi này thay vào, giữ thứ tự dòng. Bản gộp chính không bị sửa.

| Lượt | Nguồn | ACC | F1 | FPR | P-C | P-R | VPS | TP / FP / FN / TN |
|---|---|---|---|---|---|---|---|---|
| VulAgent Haiku, 197 mẫu ở 4096 + 3 mẫu ở 16000 | `results/tables/primevul100_claude_haiku_fallback16k.json` | 52.50 | 43.11 | 31.00 | 17.00 | 12.00 | 5.00 | 36 / 31 / 64 / 69 |

Giới hạn của kết quả phụ: với 3 mẫu này, **toàn bộ pipeline** chạy ở trần 16.000, không chỉ lời gọi từng lỗi. Vì vậy chúng khác điều kiện với 197 mẫu còn lại. Bảng chính của PrimeVul vẫn là lượt 4096 ở trên. Không dùng kết quả phụ để so trực tiếp với lượt SEVEN.

### c) Chi phí từng lượt

Token cộng từ trường `cost` của **mọi** dòng `predictions.jsonl`, gồm cả các thư mục phần, lượt thử và bản ghi lỗi gốc, vì `run_meta.json` chỉ phản ánh lần gọi cuối. Số lời gọi đã gồm cả lời gọi lỗi. **Trường `cost` không tính token của lời gọi lỗi**, vì backend ném lỗi trước khi đọc `usage`. Vì vậy tổng token dưới đây thấp hơn số thực trả ở các lượt có lời gọi lỗi. Lượt VulAgent PrimeVul có 10 lời gọi lỗi theo trace: 7 lời gọi dừng ở `max_tokens` với output rỗng (4 ở lượt chính, 3 ở lần chạy lại), mỗi lời gọi đã sinh tới trần 4096 token ra nhưng không được ghi; và 3 lời gọi `APIConnectionError`, không rõ có bị tính phí hay không. Phần thiếu không được ước lượng thành số ở đây.

| Lượt | Thư mục `results/raw/` | Mẫu | Lời gọi | Token vào | Token ra | Lời gọi lỗi | `unknown` trước → sau chạy lại |
|---|---|---:|---:|---:|---:|---:|---|
| CoT SEVEN | `seven_claude_haiku_cot` | 166 | 166 | 668.912 | 187.141 | 0 | 0 → 0 |
| VulAgent PrimeVul, lượt chính | `primevul100_claude_haiku_parts/{trial,s0–s5}` | 200 | 1.856 | 10.401.473 | 2.673.094 | 7 | 9 |
| VulAgent PrimeVul, chạy lại `unknown` | `primevul100_claude_haiku` (9 bản ghi cuối) | 9 | 69 | 442.250 | 107.524 | 3 | → 3 |
| CoT PrimeVul | `primevul100_claude_haiku_cot` | 200 | 200 | 805.417 | 285.799 | 0 | 0 → 0 |
| Kết quả phụ 16.000 token (`daa262b`) | `primevul100_claude_haiku_fallback16k` | 3 | 29 | 549.729 | 94.784 | 0 | 3 → 0 |
| Qwen3 công bố, chấm lại | `replay_primevul_qwen3` (lọc) | 200 | 0 | 0 | 0 | — | — |

Tổng VulAgent PrimeVul ở 4096, gồm lượt chính và lần chạy lại: 1.925 lời gọi, 10,84M token vào, 2,78M token ra, tức khoảng 9,6 lời gọi/mẫu. Tính trên mỗi mẫu, token vào khoảng 54k, so với khoảng 37k ở lượt SEVEN có context (6,15M cho 166 mẫu). CoT tốn khoảng 1/9 số token vào và 1/10 số token ra của VulAgent trên SEVEN (0,67M/0,19M so với 6,15M/1,86M).

### d) Giới hạn

- **Mỗi cấu hình một lượt.** Backend Anthropic không đặt `temperature`. §8 đã đo được rằng chỉ riêng Pruner + Validator chạy lại cũng làm VPS SEVEN dao động khoảng 2,4 điểm. Chênh lệch giữa VulAgent và CoT ở bảng (a) cùng cỡ đó.
- **PrimeVul là tập con 100/435 cặp, chạy không context.** Bài nêu 304/435 cặp PrimeVul có context. Theo [source_audit §7.4](source_audit.md), pipeline GPT-4o PrimeVul của repo gốc không dùng context, nhưng điều kiện chạy của từng bảng trong bài chưa xác minh được. Bảng (b) vì vậy không so trực tiếp được với số 435 cặp của bài.
- **Prompt CoT do nhóm tự viết** theo hướng dẫn source → sink → guard, có yêu cầu trích dòng mã. Prompt này có thể mạnh hơn CoT tối giản của bài, nên số CoT ở đây không đo cùng một baseline với bài.
- **Khác model với bài** (Haiku so với GPT-4o/GPT-3.5/Qwen3). So sánh với số bài báo chỉ là tham chiếu lịch sử.
- **Trần 4096 token cắt output với hàm dài.** Ở PrimeVul, việc này để lại 3 mẫu `unknown` sau một lần chạy lại và nhiều output Pruner bị cắt. Kết quả phụ ở trần 16.000 chỉ áp dụng cho 3 mẫu, nên không cho biết toàn bộ lượt sẽ ra sao nếu nâng trần.
- Chưa đọc trace của CoT và của lượt PrimeVul. Mục này chỉ báo số đếm, không giải thích nguyên nhân các chênh lệch.

## 10. RQ5 — oracle-CWE trên SVEN

RQ5 của bài (arXiv v1 Table 5 = ACL Table 6, số giống hệt nhau theo [source_audit §7.7b](source_audit.md)) cho model biết sẵn CWE đúng của mẫu rồi so ba cách: Direct (một lời gọi), VulTrial (Researcher dùng CWE đúng, sau đó Author → Moderator → Review Board) và VulAgent. Repo gốc công bố output của cả ba trong `upstream/VulAgent/Ablation_study_RQ5/` (commit `065467c`).

### a) Tính lại từ output tác giả công bố

Ngày: 2026-12-01. Không gọi model, không chạy file `.py` nào của repo gốc. Ground truth là `Ablation_study_RQ5/test_with_idx_context_cleaned.jsonl`, trùng byte với file SEVEN nhóm vẫn dùng (sha256 `89e24ba4…ec563c4`): 166 dòng, idx 1–166, 83 cặp ghép theo hai dòng liền kề.

```bash
python3 scripts/convert_rq5_published.py
G=upstream/VulAgent/Ablation_study_RQ5/test_with_idx_context_cleaned.jsonl
for m in direct vultrial vulagent; do
  python3 scripts/metrics.py --gt "$G" --pred results/raw/rq5_published_$m/predictions.jsonl --out results/tables/rq5_published_$m
done
# cách đọc phụ (xem bảng thứ hai)
python3 scripts/metrics.py --gt "$G" --pred results/raw/rq5_published_direct/predictions_strict.jsonl --out results/tables/rq5_published_direct_strict
python3 scripts/metrics.py --gt "$G" --pred results/raw/rq5_published_direct/predictions_lastmarker.jsonl --out results/tables/rq5_published_direct_lastmarker
python3 scripts/metrics.py --gt "$G" --pred results/raw/rq5_published_vultrial/predictions_run1.jsonl --out results/tables/rq5_published_vultrial_run1
python3 scripts/metrics.py --gt "$G" --pred results/raw/rq5_published_vulagent/predictions_strict.jsonl --out results/tables/rq5_published_vulagent_strict
```

`convert_rq5_published.py` còn ghi `results/raw/rq5_published_*/convert_report.json`, liệt kê mọi bất thường kèm idx. Chạy lại cả script chuyển đổi lẫn bảy lệnh `metrics.py` vào thư mục khác cho kết quả trùng byte với lần đầu (10 file `raw/`, 14 file `tables/`). Số đếm TP/FP/FN/TN và P-C/P-R của ba bảng chính được kiểm lại bằng một đoạn mã độc lập: đọc thẳng file của repo gốc, ghép cặp theo thứ tự dòng, ra cùng số với `metrics.py`.

Thứ tự cột: P-C / P-R / VPS / FPR / F1 / ACC (%).

| Cách | Bài báo (arXiv Table 5 = ACL Table 6) | Nhóm tính lại từ output công bố | Mẫu / cặp chấm được | TP / FP / FN / TN | Khớp |
|---|---|---|---|---|---|
| Direct | 36.14 / 12.05 / 24.10 / 49.40 / 65.95 / 62.05 | 36.14 / 12.05 / 24.10 / 49.40 / 65.95 / 62.05 | 166 / 83 | 61 / 41 / 22 / 42 | cả 6 số |
| VulTrial | 25.30 / 7.23 / 18.07 / 39.76 / 58.54 / 59.04 | 25.30 / 7.23 / 18.07 / 39.76 / 58.54 / 59.04 | 166 / 83 | 48 / 33 / 35 / 50 | cả 6 số |
| VulAgent | 24.10 / 1.20 / **22.98** / 20.48 / 52.94 / 61.45 | 24.10 / 1.20 / **22.89** / 20.48 / 52.94 / 61.45 | 166 / 83 | 36 / 17 / 47 / 66 | 5/6; VPS lệch |

Ba bảng chính: `results/tables/rq5_published_{direct,vultrial,vulagent}.json` (+ `.pairs.csv`). Theo cặp: Direct 30 P-C, 10 P-R; VulTrial 21 P-C, 6 P-R; VulAgent 20 P-C, 1 P-R. Không có cặp nào thiếu dự đoán, nên chế độ `skip` và `count_wrong` cho cùng số. Số TP/FP/FN/TN của cả ba khớp với dòng "Final metrics" cuối file log tác giả (`Direct_Evaluation_results/eval.log`, lượt 2 của `vultrial_oracle_results/eval.log`, `result_vulagent/vulagent.log`).

**Quy tắc đọc phán quyết** (đọc từ mã tác giả, không chạy):

- **Direct** (`Direct_Evaluation.py`, `process_one`): `vuln_flag = 1 if "HAS_VUL" in parsed else 0`, tức là mẫu được tính vulnerable nếu chuỗi `HAS_VUL` xuất hiện **ở bất kỳ đâu** trong trường `parsed` của `<idx>_full.json`. Trường `parsed` bằng `raw` đã `strip()`. Phán quyết tính lại từ 166 file JSON trùng với `results.txt` ở cả 166 mẫu.
- **VulTrial** (`vultrial_oracle_full.py`, `process_one`): phán quyết là trường `final_pred` của `<idx>_full.json`. Mã gán 1 khi có ít nhất một phần tử `board[*].decision == "valid"`; `"partially valid"` không tính. Áp lại quy tắc này lên trường `board` cho đúng `final_pred` ở 166/166 file. Trường `target` trong file khớp ground truth ở 166/166.
- **VulAgent** (`VulAgent-GPT4O.py`, `process_one`): phán quyết là trường `final_vulnerability_reported` của `<tên-file>_<idx>_full.json`. Mã gán True khi output FinalValidator parse được và có issue `"Is it valid?" == "Yes"`. Thư mục chứa file (`correct/`, `false_positives/`, `false_negatives/`) nhất quán với cờ và nhãn ở cả 166 file; cờ trùng với `results.txt` ở 166/166 mẫu.

Theo mã công bố, cả ba cách dùng `gpt-4o-2024-11-20`, `temperature` 0. Điều kiện đầu vào không giống nhau: prompt Direct có CWE và context; ba vai VulTrial chỉ nhận mã hàm và JSON CWE của Researcher, không có context; VulAgent ở RQ5 là bản rút gọn 3 lời gọi (TriggerPlannerAgent nhận CWE đúng làm báo cáo đầu vào → UnifiedPrunerAgent có context → FinalValidatorAgent), bỏ các agent phân tích tĩnh và Aggregator.

**Bất thường và chỗ lệch:**

1. **168 file so với 166 mẫu.** Mỗi thư mục `Direct_Evaluation_results/` và `vultrial_oracle_results/` có 166 file `<idx>_full.json` (đủ idx 1–166, không thừa, không thiếu) cộng `eval.log` và `results.txt`. `result_vulagent/` có 102 + 17 + 47 = 166 file JSON, mỗi idx đúng một file, không idx nào nằm ở hai thư mục.
2. **`vultrial_oracle_results/results.txt` có 332 dòng = hai lượt nối nhau** (script mở file ở mode `"a"`). Mỗi idx xuất hiện đúng hai lần; 69/166 idx có kết luận khác nhau giữa hai lượt. Theo `eval.log`, lượt 1 chạy ngày 2025-08-26 với lô 10 mẫu và cho TP 11 / FP 1 / FN 72 / TN 82; lượt 2 chạy ngày 2025-08-29 với lô 20 mẫu. File JSON bị lượt 2 ghi đè, nên trường `final_pred` trùng lượt 2 ở 166/166 mẫu và trùng lượt 1 ở 97/166. Hàm `read_results` trong `evaluate.py` của tác giả để dòng sau ghi đè dòng trước, cũng ra lượt 2. Không còn JSON của lượt 1 nên không kiểm được vì sao lượt đó gần như không báo lỗi.
3. **VPS của VulAgent: bài in 22.98, tính ra 22.89** (= (20 − 1)/83). Năm số còn lại khớp. 22.98 có thể là đảo hai chữ số cuối, nhưng điều này chưa xác minh được. [source_audit §7.7](source_audit.md) ghi 22.90, là phép trừ hai số đã làm tròn (24.10 − 1.20); số tính từ số đếm là 22.89.
4. **Direct: hai mẫu chứa cả `HAS_VUL` lẫn `NO_VUL`**, cả hai là bản fixed và đều bị quy tắc tác giả tính là vulnerable (FP). Idx 44 (CWE-079) kết luận cuối là `**NO_VUL**` kèm giả định; `HAS_VUL` chỉ xuất hiện trong một nhánh điều kiện phía trên. Idx 32 (CWE-078) không đưa phán quyết dứt khoát: "Final Response" nêu cả hai nhánh có điều kiện rồi nói không xác định được. Idx 32 nằm trong cặp (31, 32), một trong 10 cặp P-R của Direct.
5. **VulAgent: idx 58 (bản fixed, CWE-089) có output FinalValidator không parse được** theo `strip_codeblock`/`safe_parse` của repo gốc. Hàm lấy khối code fence đầu tiên, ở đây là khối gắn nhãn `python` trích lại mã hàm, chứ không phải khối JSON ở cuối, nên `confirmed_issues` rỗng và mẫu thành benign. Khối JSON ở cuối output cũng ghi `"Is it valid?": "No"`, `"vulnerability_reported": false`, nên phán quyết tình cờ trùng. Đây là cùng kiểu "lỗi parse → benign" đã ghi ở [source_audit §7.6](source_audit.md). Không file nào trong ba thư mục chứa chuỗi `ERROR: LLM call failed`; Direct không có output `ERROR`; VulTrial không có `board` rỗng.
6. **VulTrial: 6 mẫu chỉ có `"partially valid"`** (không có `"valid"`) và bị tính benign theo mã: idx 14, 30, 36, 50, 74 (bản fixed) và 95 (bản vulnerable, thành FN). Đây là quy tắc của tác giả, nhóm giữ nguyên.
7. **Script công bố không phải đúng bản đã chạy.** Log của cả ba lượt in thông điệp tiếng Trung (vd `▶ 批 1 样本=20`), còn script trong repo in tiếng Anh. `Direct_Evaluation.py` trỏ tới `test.jsonl` và thư mục `D_rusult`, `VulAgent-GPT4O.py` trỏ tới `test.jsonl`, khác tên thư mục và file công bố. Các kiểm tra nhất quán ở trên (JSON ↔ `results.txt` ↔ quy tắc trong mã ↔ nhãn) đều khớp 166/166, nhưng không chứng minh được mã đã chạy giống hệt mã công bố ở các phần khác, chẳng hạn prompt.

**Cách đọc phụ.** Với các mẫu ở mục 4, 2 và 5, nhóm tính thêm một cách đọc khác để xem số thay đổi bao nhiêu. Không cách đọc phụ nào khớp số in trong bài; chỉ cách đọc theo mã tác giả (bảng trên) khớp.

| Cách đọc phụ | Bảng | P-C / P-R / VPS / FPR / F1 / ACC | Mẫu / cặp | TP / FP / FN / TN |
|---|---|---|---|---|
| Direct, idx 32 và 44 → `unknown` | `rq5_published_direct_strict.json` | 37.04 / 11.11 / 25.93 / 48.15 / 66.67 / 62.80 | 164 / 81 | 61 / 39 / 22 / 42 |
| Direct, lấy marker xuất hiện cuối cùng (chỉ đổi idx 44 → benign) | `rq5_published_direct_lastmarker.json` | 37.35 / 12.05 / 25.30 / 48.19 / 66.30 / 62.65 | 166 / 83 | 61 / 40 / 22 / 43 |
| VulTrial, lượt 1 của `results.txt` | `rq5_published_vultrial_run1.json` | 12.05 / 0.00 / 12.05 / 1.20 / 23.16 / 56.02 | 166 / 83 | 11 / 1 / 72 / 82 |
| VulAgent, idx 58 → `unknown` | `rq5_published_vulagent_strict.json` | 23.17 / 1.22 / 21.95 / 20.73 / 52.94 / 61.21 | 165 / 82 | 36 / 17 / 47 / 65 |

Với cách đọc `strict`, nếu tính cặp thiếu là sai thì Direct ra 36.14 / 10.84 / 25.30, VulAgent ra 22.89 / 1.20 / 21.69 (P-C / P-R / VPS).

**Điều số liệu cho thấy:** output công bố tái tạo đúng 17/18 số của bảng RQ5, trừ VPS của VulAgent (in 22.98, số đếm cho 22.89), với điều kiện đọc phán quyết đúng theo mã tác giả và lấy lượt 2 của VulTrial. Theo số đếm, VulAgent dự đoán vulnerable ít nhất (53 mẫu, so với 81 của VulTrial và 102 của Direct). Vì vậy VulAgent có FPR thấp nhất (20.48) và P-R chỉ 1 cặp (95, 96), nhưng recall cũng thấp nhất (43.37) và P-C thấp nhất (20 cặp). VPS của VulAgent (22.89) thấp hơn Direct (24.10) đúng 1 cặp tính theo P-C − P-R, và cao hơn VulTrial (18.07) 4 cặp. Theo mẫu, Direct và VulAgent cùng phán quyết ở 97/166 mẫu; 35 mẫu chỉ Direct đúng, 34 mẫu chỉ VulAgent đúng (McNemar chính xác p ≈ 1,0). VulTrial và VulAgent trùng 122/166, với 20 mẫu chỉ VulTrial đúng và 24 mẫu chỉ VulAgent đúng (p ≈ 0,65). Trên số liệu này, khi được cho CWE đúng, VulAgent không vượt Direct ở VPS; nó chỉ khác ở chỗ đổi FP lấy FN. Chênh VPS giữa Direct và VulAgent (1.20 điểm) nhỏ hơn mức VPS của Direct thay đổi khi đọc khác hai mẫu mơ hồ (24.10 → 25.30 hoặc 25.93), nên không xếp hạng được hai cách này bằng VPS. Mỗi cách chỉ có một lượt công bố trên 83 cặp; chênh 1 cặp ≈ 1.2 điểm. Số in trong bài trùng với số đếm của đúng một lượt này; chưa kiểm được bài có lấy trung bình nhiều lượt cho RQ5 hay không.

### b) Chạy lại bằng Claude Haiku

Ngày chạy: 2026-12-01 cho Direct, VulTrial và 151 mẫu đầu của VulAgent (idx 1–151); 15 mẫu còn lại của VulAgent (idx 152–166) và lần chạy lại idx 90, 158 chạy ngày 2026-12-04. Cả ba dùng `claude-haiku-5-5`, trần 4096 token, mã của commit RQ5 (`--mode {direct,vultrial,vulagent}-oracle`, lệnh ở [README](../README.md#rq5--oracle-cwe-trên-seven-thí-nghiệm-riêng)), mỗi chế độ 1 lượt. Chấm bằng `metrics.py` như mục a. Ngày 2026-12-04, chạy lại `metrics.py` từ `results/raw/` vào thư mục tạm thì ra ba bảng (6 file `.json` và `.pairs.csv`) trùng byte với bảng đã lưu.

| Cách | P-C / P-R / VPS / FPR / F1 / ACC | Mẫu / cặp | TP / FP / FN / TN | Bảng |
|---|---|---|---|---|
| Direct (Haiku) | 44.58 / 3.61 / 40.96 / 18.07 / 66.67 / 70.48 | 166 / 83 | 49 / 15 / 34 / 68 | `rq5_claude_haiku_direct.json` |
| VulTrial (Haiku) | 34.94 / 0.00 / 34.94 / 4.82 / 55.00 / 67.47 | 166 / 83 | 33 / 4 / 50 / 79 | `rq5_claude_haiku_vultrial.json` |
| VulAgent (Haiku) | 38.55 / 0.00 / 38.55 / 7.23 / 59.84 / 69.28 | 166 / 83 | 38 / 6 / 45 / 77 | `rq5_claude_haiku_vulagent.json` |

Ghi chú:

- VulTrial: lượt đầu có idx 161 ra `unknown` (lưu ở `predictions_pass1.jsonl`, `traces_pass1/`). Chạy lại riêng idx 161 một lần (`--ids 161`) thì ra vulnerable. Bảng dùng kết quả sau khi chạy lại. Ngoài mẫu này, 165 mẫu còn lại không đổi. Bản ghi mới của idx 161 nằm ở cuối `predictions.jsonl` và dòng `unknown` cũ không còn trong file: script chỉ nối thêm và bỏ qua dòng dữ liệu đã có bản ghi, nên dòng cũ phải được bỏ khỏi file trước khi chạy lại (như với VulAgent bên dưới).
- `run_meta.json` chỉ ghi chi phí của lần gọi script cuối cùng: Direct 164 lời gọi, 0,60M token vào và 0,19M token ra; VulTrial 3 lời gọi (lần chạy lại idx 161). Tổng của cả lượt tính lại được bằng cách cộng trường `cost` của mọi dòng `predictions.jsonl` và `predictions_pass1.jsonl`, như ở §9c: Direct 166 lời gọi, 598.815 token vào, 190.144 ra; VulTrial 501 lời gọi (498 của lượt đầu và 3 của lần chạy lại), 1.033.335 token vào, 326.996 ra. Trace của cả ba chế độ không có lời gọi lỗi nào, nên không có token bị sót vì lỗi.
- VulAgent: 151 mẫu đầu (idx 1–151) chạy ngày 2026-12-01. Idx 1–2 đến từ lượt thử `--limit 2` (`run_meta_part1.json`); idx 3–151 đến từ một lần gọi script khác không để lại `run_meta` (file này chỉ được ghi khi script chạy hết; giờ ghi trace là 19:36–20:32). Ngày 2026-12-04 chạy nốt 15 mẫu idx 152–166 (cùng lệnh README, script bỏ qua dòng đã có; `run_meta_part2.json`). Sau lượt này còn 2 mẫu `unknown`: idx 90 (có từ ngày 12-01) và idx 158, cả hai do UnifiedPrunerAgent bị cắt ở `max_tokens` (4096). Bản trước khi chạy lại lưu ở `predictions_pass1.jsonl`, `traces_pass1/`. Vì script bỏ qua mọi dòng dữ liệu đã có bản ghi (theo trường `line`), nhóm **xóa tay** hai dòng `unknown` khỏi `predictions.jsonl` rồi chạy `--ids 90,158` một lần (lệnh đầy đủ ở `run_meta_part3.json`, trùng `run_meta.json`); cả hai ra benign. Cả hai là bản fixed nên thành TN. Bảng dùng kết quả sau khi chạy lại. Không có mẫu `unknown` nào trong bảng (coverage 100%).
- VulAgent, kiểm lại dữ liệu thô ngày 2026-12-04: `predictions.jsonl` bằng `predictions_pass1.jsonl` bỏ hai dòng `unknown`, cộng hai bản ghi mới nối ở cuối; 164 dòng còn lại trùng byte; file có 166 idx duy nhất, trùng tập idx của file dữ liệu, và mỗi bản ghi trùng với file trace của nó. Thứ tự dòng không ảnh hưởng điểm, vì `metrics.py` ghép dự đoán theo `idx` và ghép cặp theo thứ tự file ground truth. Prompt của cả 498 lời gọi dựng lại được từ `func`, `cwe`, `context` của bản ghi và output của khâu trước, cho đúng `prompt_sha256` trong trace; vậy 151 mẫu cũ và 17 mẫu mới dùng cùng prompt, và prompt không chứa trường `target`. Chấm bản trước khi chạy lại (`predictions_pass1.jsonl`, 164 mẫu, 81 cặp) ra 38.27 / 0.00 / 38.27 / 7.41 / 59.84 / 68.90, TP / FP / FN / TN = 38 / 6 / 45 / 75; nếu tính 2 cặp thiếu là sai thì P-C = VPS = 37.35. Lần chạy lại vì vậy chỉ thêm 2 TN và 1 cặp P-C.
- Chi phí VulAgent, cộng trường `cost` của mọi bản ghi (từng phần khớp đúng `cost_totals` trong `run_meta_part{1,2,3}.json`): 151 mẫu đầu 452 lời gọi, 1.852.385 token vào, 694.430 ra; chạy nốt 15 mẫu 44 lời gọi, 606.801 vào, 83.920 ra; chạy lại 2 mẫu 6 lời gọi, 43.431 vào, 12.685 ra. Tổng cả lượt, gồm cả hai lần Pruner bị cắt: 502 lời gọi, 2.502.617 token vào, 791.035 ra, ước tính khoảng 0,65 USD theo giá 0,10/0,50 USD mỗi triệu token vào/ra. Riêng hai lần gọi script ngày 2026-12-04: 50 lời gọi, 650.232 token vào, 96.605 ra, khoảng 0,11 USD. Đây là ước tính, chưa đối chiếu với số tiền trên Console. Giá trên áp dụng cho prompt tới 100 nghìn token; hai lời gọi Pruner của idx 163 và 164 ước khoảng 98 nghìn token vào (chia token của mẫu theo số ký tự prompt từng lời gọi), nên nếu chúng vượt ngưỡng thì số tiền thật cao hơn ước tính.
- So ba chế độ trên cùng 166 mẫu (mỗi chế độ 1 lượt, backend không đặt `temperature`). Số mẫu đúng: Direct 117, VulAgent 115, VulTrial 112. Số mẫu báo vulnerable (TP + FP): Direct 64, VulAgent 44, VulTrial 37. Theo thứ tự đó FPR là 18.07, 7.23, 4.82 và recall là 59.04, 45.78, 39.76; precision của VulAgent là 86.36 (Direct 76.56, VulTrial 89.19). Cả VulAgent và VulTrial đều P-R = 0, Direct có 3 cặp P-R. VPS: Direct 40.96, VulAgent 38.55, VulTrial 34.94, tức chênh 2 và 3 cặp trên 83 cặp (1 cặp ≈ 1.2 điểm). Thứ tự VPS Direct > VulAgent > VulTrial giống thứ tự của output công bố bằng GPT-4o (§a: 24.10, 22.89, 18.07). Thứ tự này chỉ dựa trên chênh 2 và 3 cặp của một lượt chạy (bản công bố: 1 và 4 cặp), nên chưa đủ để coi là ổn định. Haiku có FPR thấp hơn ở cả ba cách (bản công bố: 49.40, 20.48, 39.76), và thứ tự FPR cũng khác: ở Haiku VulTrial thấp nhất, ở bản công bố VulAgent thấp nhất. Đây là hai model, hai lần chạy khác điều kiện nên chỉ là đối chiếu mô tả, không phải tái hiện cùng điều kiện.
- McNemar chính xác hai phía trên mức mẫu (đếm mẫu chỉ một cách đúng, kiểm nhị thức với p = 0,5 trên các mẫu bất đồng, nhân đôi phía nhỏ; đoạn mã nhỏ đọc `pred` từ ba `predictions.jsonl` và `target` từ file ground truth, không lưu vào repo): Direct–VulTrial 17 / 12 mẫu (chỉ Direct đúng / chỉ VulTrial đúng), p ≈ 0,46; Direct–VulAgent 18 / 16, p ≈ 0,86; VulTrial–VulAgent 10 / 13, p ≈ 0,68. Không cặp nào khác biệt có ý nghĩa thống kê ở mức 0,05. Với chỉ 23–34 mẫu bất đồng mỗi cặp, phép kiểm này cũng không đủ mạnh để khẳng định ba cách ngang nhau. Với một lượt mỗi chế độ, không đặt `temperature` và chỉ 166 mẫu (hai mẫu cùng cặp không độc lập), nhóm không kết luận cách nào tốt hơn. Điều số liệu cho thấy: accuracy của ba cách nằm trong khoảng 67,5–70,5% và chênh lệch chưa phân biệt được với nhiễu; ba cách khác nhau rõ hơn ở số mẫu báo vulnerable (64 / 44 / 37).
