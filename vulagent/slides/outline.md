# slides/outline.md — Dàn ý slide thuyết trình VulAgent (T7)

Phạm vi: 18 slide, tiếng Việt (giữ thuật ngữ tiếng Anh). Đây là **dàn ý**, chưa phải file slide. Trạng thái số liệu: 2026-12-04.

**Quy ước số và nguồn.** Số của nhóm lấy từ `results/tables/*.json` (đọc lại bằng Python ngày 2026-12-04; định dạng % 2 chữ số, dấu phẩy thập phân). Số của paper ghi phiên bản và bảng; baseline của paper lấy từ arXiv v1 ([error_analysis §9a](../docs/error_analysis.md)); riêng hai dòng CoT (GPT-4o, GPT-3.5) đã được người duyệt đối chiếu với PDF ACL Table 1 ngày 2026-12-04 và trùng, các baseline khác chưa đối chiếu. Mọi số Haiku là **1 lượt mỗi cấu hình**, model `claude-haiku-5-5`, effort `low`, `max_tokens` 4096, không đặt `temperature`; PrimeVul là **tập con 100/435 cặp, không context**. Số trích từ `docs/*.md` mà không có JSON tương ứng được đánh dấu `(doc)`.

**Cột tiêu chí:** TC1 = bối cảnh + thuyết trình (1đ); TC2 = phương pháp (3đ); TC3 = tái hiện + demo + biện luận (5đ); TC4 = cải tiến (1đ).

**Placeholder còn lại:** `[CHƯA CHỐT: thời lượng]`; `[CHƯA CHỐT: A=…, B=…, C=…]` (slide 1); `[CHƯA CHỐT: hình thức demo]`; `[CHƯA CHỐT: thời lượng demo]` và `[CHƯA CÓ: video dự phòng]` (slide 16).

---

## Phần 1 — Bối cảnh và phương pháp

### Slide 1 — Tiêu đề và phạm vi (TC1)
- VulAgent: phát hiện lỗ hổng bằng lập và kiểm chứng giả thuyết (đề CK19)
- Bài gốc: arXiv 2509.11523 (đề giao); mốc số liệu: Findings of ACL 2026
- Nhóm tái hiện bằng `claude-haiku-5-5`, không dùng model của bài
- Thành viên: `[CHƯA CHỐT: A=…, B=…, C=…]`

**Hình:** tên đề tài, logo trường, một dòng "R2 – tái hiện có thay thế khai báo".
**Lời thoại:** Nhóm chọn bài VulAgent trong danh sách đề. Bài có mã nguồn công khai nên nhóm phải tái hiện thí nghiệm và biện luận. Nhóm dùng một model khác với bài nên mọi so sánh với số của bài chỉ là tham chiếu.
Nguồn: [REQUIREMENTS.md](../REQUIREMENTS.md); [PLAN.md](../PLAN.md) §0.

### Slide 2 — Bài toán và cách đo (TC1)
- Phát hiện lỗ hổng ở mức hàm; LLM hay báo nhầm (FPR cao)
- Dữ liệu cặp: bản vuln + bản fixed của cùng hàm
- P-C: cả hai vế đúng. P-R: nhãn bị đảo (vuln đoán benign, fixed đoán vuln). VPS = P-C − P-R
- Hai bộ dữ liệu: PrimeVul (435 cặp test), SVEN/SEVEN (nhóm dùng 83 cặp)

**Hình:** sơ đồ một cặp vuln/fixed với ba ô P-C / P-R / còn lại.
**Lời thoại:** Chỉ đo accuracy thì model có thể đoán "có lỗi" cho tất cả. Vì vậy bài dùng cặp vuln/fixed và đo VPS, tức số cặp đúng cả hai vế trừ số cặp bị đảo. Định nghĩa P-R theo ACL là nhãn đảo, và `metrics.py` của nhóm tính đúng như vậy.
Nguồn: ACL 2026 Sec 4.3 "Performance Metrics" (định nghĩa P-C, P-R, VPS; arXiv v1 là Sec 3.3); [source_audit §7.5, §7.7c](../docs/source_audit.md); `results/tables/seven_claude_haiku.json` (83 cặp).

### Slide 3 — Ý tưởng VulAgent: sinh giả thuyết rồi kiểm chứng (TC1, TC2)
- Thay vì hỏi "hàm có lỗi không?", sinh nghi vấn (source → sink) rồi kiểm chứng từng nghi vấn
- 4 giai đoạn: phát hiện → lập đường kích hoạt → loại giả định → kết luận
- Đa agent: MetaAgent chọn agent chuyên biệt theo mã
- Mô tả của bài: thiếu bằng chứng thì giữ candidate (đối chiếu ở slide 5)

**Hình:** sơ đồ khối MetaAgent → agent phát hiện → Aggregator → TriggerPlanner → UnifiedPruner → FinalValidator.
**Lời thoại:** Điểm khác chính so với hỏi trực tiếp là mỗi nghi vấn phải đi qua đường kích hoạt và bị thử bác bằng context. Nhóm đọc mã repo gốc và thấy cấu trúc khớp mô tả: 15 prompt template, agent chuyên biệt rồi Aggregator, TriggerPlanner, Pruner, Validator.
Nguồn: [source_audit §2](../docs/source_audit.md) (cấu hình pipeline); arXiv v1 Sec 2 "Approach" (2.3–2.4: thiếu bằng chứng thì giữ), ACL 2026 Sec 3 "Approach".

### Slide 4 — Giai đoạn I–II với cặp 71/72 (TC2)
- Mẫu 71: `retrieve_videos_from_playlist`, SQL dựng bằng `str.format`
- MetaAgent chọn 4 agent; Aggregator gộp thành 1 candidate CWE-89 ở L2–3
- TriggerPlanner: `playlist_id` (source L1) → `db.execute` (sink L2), không ép kiểu
- Mẫu 72 (bản fixed, truy vấn tham số hóa): không phát sinh candidate

**Hình:** đoạn mã 71 đánh số dòng, mũi tên source → sink; cạnh đó đoạn 72.
**Lời thoại:** Đây là cặp nhóm dùng xuyên suốt và cũng là cặp demo. Ở 71 nhóm thấy rõ source, sink và điều kiện kích hoạt: kẻ tấn công điều khiển `playlist_id` và giá trị không được ép kiểu. Ở 72, bản vá dùng truy vấn tham số hóa nên không có candidate nào để đi tiếp.
Nguồn: [discussion §5a](../docs/discussion.md); [error_analysis §4](../docs/error_analysis.md) (trace `71_L71.json`, tổng hai mẫu khoảng 36 giây).

### Slide 5 — Giai đoạn III–IV: Pruner và Validator (TC2)
- UnifiedPruner đánh trạng thái từng giả định: `plausible` / `unknown` / `contradicted`
- FinalValidator xem guard, đưa phán quyết theo từng issue
- Mẫu 71: A1 `plausible`, A2 `unknown`, không giả định nào bị bác, Validator giữ
- Ca guard (143/144): ở vế fixed, Validator bác candidate CWE-476 và có trích guard `if (tc->t_sock)` ở L21; candidate này gộp ba nghi vấn và Pruner cũng đã đánh một giả định `contradicted`, nên không nói "bị bác chỉ vì L21"
- Luật Special Cases trong prompt Validator: một giả định `contradicted` thì bác cả đường

**Hình:** bảng giả định A1–A4 của mẫu 71 (lượt chính) với trạng thái; ghép cặp 143 (giữ) và 144 (bác) cùng dòng L21.
**Lời thoại:** Pruner và Validator là khâu kiểm chứng của bài. Ở 144, lý do bác của Validator có trích đúng dòng guard mà bản vá thêm vào, còn ở 143 cùng candidate được giữ vì thiếu guard đó; đây là một ca đọc tay cho thấy khâu kiểm chứng làm được việc của nó, không phải số đo. Luật Special Cases cũng là nguồn của nhiều ca loại nhầm mà nhóm sẽ trình bày ở phần biện luận.
Nguồn: [discussion §5a–5b](../docs/discussion.md); [error_analysis §3–4](../docs/error_analysis.md).

---

## Phần 2 — arXiv ↔ ACL và cài đặt của nhóm

### Slide 6 — Khác biệt arXiv v1 ↔ ACL 2026 (TC1, TC2)
- Số chính (VulAgent GPT-4o) trùng nhau; ACL chỉ cắt bớt chữ số (vd 19,28 → 19,2); riêng ACC PrimeVul ở Table 1 arXiv in 58,4, ACL in 58,6
- P-R: arXiv mô tả "cả hai bị đoán vulnerable", nhưng số in theo nghĩa nhãn đảo; ACL sửa câu chữ (Qwen3 SVEN: 9/83 cặp đảo khớp 10,84%)
- ACL thêm: ablation bỏ FinalValidator/PathPruner (Table 2), Semgrep, 3 lượt trung bình, URL repo
- Split SVEN: arXiv 9:1, ACL 8:1:1; cả hai không nêu số cặp test
- Còn lệch ở cả hai bản: VPS baseline không bằng P-C − P-R; RQ5 VulAgent in 22,98 so với tính ra 22,89

**Hình:** bảng 6 dòng "điểm | arXiv v1 | ACL | nhận xét" rút từ [source_audit §7.7c](../docs/source_audit.md).
**Lời thoại:** Đề giao bản arXiv nhưng nhóm lấy ACL làm mốc vì bản này nhất quán hơn, sửa câu định nghĩa P-R, nêu số lượt chạy và là bản duy nhất dẫn URL mã nguồn. Điều này không đổi mục tiêu tái hiện, vì các RQ của arXiv vẫn nguyên và ablation chỉ có ở ACL là phần cộng thêm.
Nguồn: arXiv v1 Table 1–5; ACL 2026 Table 1–7 (bảng đối chiếu ở [source_audit §7.7](../docs/source_audit.md)).

### Slide 7 — Phần nhóm viết, phần dùng lại, phần thay thế (TC3)
- Nhóm tự viết: pipeline (`src/pipeline.py`), backend Haiku/replay, `metrics.py`, schema validator, baseline CoT, kiểm chứng v2
- Dùng lại từ repo tác giả: prompt template gốc, dữ liệu SEVEN/PrimeVul, output công bố (làm fixture)
- Thay thế: model `claude-haiku-5-5` thay GPT-4o/Qwen3/DeepSeek; 1 lượt thay vì 3 lượt; không đặt `temperature` (bài: 0), effort `low`
- Không dùng key nhúng của repo gốc; lỗi LLM và lỗi parse ghi `unknown`, không thành benign

**Hình:** bảng 3 cột tự viết / dùng lại / thay thế; biểu tượng khóa cạnh dòng về key.
**Lời thoại:** Mức tái hiện của nhóm là tái hiện có thay thế khai báo. Điểm nhóm sửa so với repo gốc là tách trạng thái `unknown`: repo gốc quy lỗi LLM và lỗi parse thành benign, nhóm đo được 29/166 mẫu SEVEN Qwen3 công bố rơi vào trường hợp này khi phát lại. Pipeline có `--no-upstream-quirks` để sửa lỗi hoán đổi tham số nhưng mặc định giữ nguyên để tái hiện.
Nguồn: [source_audit §7.2, §7.6](../docs/source_audit.md); `results/tables/replay_seven_qwen3.json` (`unknown_idx` 29 mẫu, 137 mẫu có dự đoán); `src/llm.py` (backend Anthropic không đặt `temperature`).

---

## Phần 3 — Kết quả RQ1–RQ5

### Slide 8 — Kiểm chứng metric: tính lại số công bố (TC3)
- Tính lại từ output Qwen3 công bố bằng `metrics.py` của nhóm
- SVEN: P-C 30,12 / P-R 10,84 / VPS 19,28 / F1 54,42 khớp bài; FPR 28,92 và ACC 59,64 so với bài in 28,91 và 59,63 (bài cắt chữ số)
- PrimeVul 435 cặp: P-C 25,75 / P-R 11,03 / VPS 14,71 khớp; FPR 43,42 so với bài in 40,15, chưa giải thích được
- Không gọi model

**Hình:** bảng "bài in | nhóm tính lại" 6 cột cho hai bộ dữ liệu.
**Lời thoại:** Trước khi chạy model, nhóm chứng minh bộ chấm của mình đúng bằng cách tính lại số công bố. SVEN khớp gần như hoàn toàn. FPR PrimeVul lệch 3,27 điểm; ba số theo cặp khớp chính xác, F1 và ACC lệch dưới 0,1 điểm (57,76 so với 57,70; 57,37 so với 57,36). Nhóm ghi lệch FPR này như điểm chưa giải thích được thay vì chỉnh cho khớp.
Nguồn: `results/tables/seven_qwen3.json`, `primevul_qwen3.json`; bài: ACL 2026 Table 3, arXiv v1 Table 2.

### Slide 9 — RQ1: VulAgent so với CoT cùng model, SEVEN 83 cặp (TC3)
- Cùng `claude-haiku-5-5`, cùng 166 ID, cùng context, 1 lượt
- VulAgent: VPS 25,30, ACC 62,65, FPR 24,10, recall 49,40
- CoT: VPS 28,92, ACC 64,46, FPR 15,66, recall 44,58
- Chênh trong cỡ nhiễu (McNemar p ≈ 0,76); VulAgent không hơn CoT
- Tham chiếu bài: VulAgent GPT-4o VPS 20,4 (ACL Table 1); CoT GPT-4o VPS −1,20 (arXiv v1 Table 1)

**Hình:** bảng 6 metric × {VulAgent, CoT, bài GPT-4o}; ghi chú "1 lượt, 83 cặp, chênh 1 cặp ≈ 1,2 điểm".
**Lời thoại:** Ở bài, CoT GPT-4o gần như đoán tất cả là vulnerable (FPR 97,5 trên SVEN) nên VPS âm. CoT của nhóm dùng prompt source → sink → guard, có thể mạnh hơn CoT của bài; nguyên nhân chưa kiểm được vì khác cả model lẫn prompt. Với Haiku nó ngang VulAgent, thậm chí VPS cao hơn 3,61 điểm (3 cặp). Chênh lệch này cùng cỡ với mức dao động 2,41 điểm (2 cặp) giữa hai lượt cùng cấu hình mà nhóm đo ở RQ3, và McNemar không phân biệt được hai lượt, nên nhóm không kết luận ai hơn.
Nguồn: `results/tables/seven_claude_haiku.json`, `seven_claude_haiku_cot.json`, `discussion_counts.json` (McNemar p = 0,7552); arXiv v1 Table 1, ACL 2026 Table 1.

### Slide 10 — RQ1: PrimeVul tập con 100 cặp (TC3)
- VulAgent Haiku: VPS 6,12 (98 cặp chấm được, 3 mẫu `unknown`), P-R 11,22
- CoT Haiku: VPS 13,00, P-R 3,00
- Qwen3 công bố, chấm lại trên cùng 100 cặp: VPS 15,00
- VulAgent đảo nhãn nhiều hơn CoT (P-R 11,22 so với 3,00; 11 so với 3 cặp); McNemar theo mẫu (đúng/sai, 197 mẫu chung) p ≈ 0,28
- Tập con 100/435 cặp, không context: không so trực tiếp với 435 cặp của bài

**Hình:** bảng 3 dòng × 6 metric; cột `unknown`.
**Lời thoại:** Trên PrimeVul tình hình xấu hơn cho VulAgent: ít cặp đúng hơn Qwen3 công bố và đảo nhãn nhiều hơn CoT. Nhóm chọn tập con 100 cặp theo seed 521 vì ngân sách, nên số này không thay cho 435 cặp. Ba mẫu `unknown` là do hàm dài làm output rỗng ở trần 4096 token.
Nguồn: `results/tables/primevul100_claude_haiku.json`, `primevul100_claude_haiku_cot.json`, `primevul100_qwen3_published.json`, `discussion_counts.json` (p = 0,28); `configs/primevul_subset100_pairs.txt`.

### Slide 11 — RQ2: các backend (TC3)
- Bài (SVEN, VulAgent): GPT-4o VPS 20,49; DeepSeek v3.1 VPS 20,48; Qwen3 VPS 19,28 (arXiv v1 Table 2)
- Nhóm: Qwen3 tính lại 19,28; **Haiku 25,30** (ACC 62,65; FPR 24,10)
- Haiku nằm cùng vùng với ba backend của bài (ACC bài 59,63–60,20; Haiku 62,65), hướng "thận trọng": FPR thấp, recall 49,40
- Không chứng minh Haiku tốt hơn: 1 lượt, 83 cặp

**Hình:** biểu đồ cột VPS theo backend, ghi chú nguồn từng cột (bài / nhóm tính lại / nhóm chạy).
**Lời thoại:** Nhóm không chạy lại ba model của bài vì ngân sách, nên RQ2 được trả lời bằng hai nguồn: số công bố tính lại và Haiku do nhóm chạy. Kết quả phù hợp với kết luận của bài rằng phương pháp giữ hành vi qua các model. Nhưng cũng cần nhớ chênh 1 cặp bằng 1,2 điểm P-C.
Nguồn: `results/tables/seven_qwen3.json`, `seven_claude_haiku.json`; arXiv v1 Table 2 = ACL 2026 Table 3.

### Slide 12 — RQ3: có và không context (TC3)
- Bài (GPT-4o, SVEN): VPS 13,25 không context → 20,48 có context
- Nhóm (Haiku): VPS 28,92 không context so với 25,30 có context, nhưng lượt chạy lại toàn bộ chưa tách được khỏi nhiễu
- Nhiễu Pruner + Validator: chạy lại cùng cấu hình đổi 14 mẫu, VPS 25,30 → 22,89
- Cùng phần đầu pipeline: bỏ context đổi 16 mẫu, 13/16 sang vulnerable (p ≈ 0,02)
- Kết luận: context giúp Pruner bác giả định (bảo thủ hơn), không tăng VPS như bài

**Hình:** bảng 4 dòng (gốc, chạy lại có context, không context cùng phần đầu, không context chạy lại toàn bộ) + cột `contradicted`.
**Lời thoại:** Ở lượt đầu, bỏ context lại làm VPS tăng, ngược với bài. Vì chỉ có một lượt nên nhóm thêm hai nhánh dùng chung phần đầu pipeline để tách nhiễu khỏi hiệu ứng thật. Kết quả là context có tác động nhất quán lên Pruner, nhưng tác động đó là bác nhiều hơn chứ không phải VPS cao hơn. Với một lượt mỗi nhánh và năm phép kiểm đã chạy, p ≈ 0,02 chỉ là bằng chứng gợi ý.
Nguồn: `results/tables/seven_claude_haiku_noctx.json`, `seven_claude_haiku_noctx_prefix.json`, `seven_claude_haiku_ctx_prefix.json`; số mẫu đổi và McNemar ở `discussion_review.json` (`flips`); `contradicted` 189–196 so với 154 ở `discussion_review.json` (`pruner_status`, đếm regex trên mọi output Pruner, kể cả output bị cắt); diễn giải ở [error_analysis §7–8](../docs/error_analysis.md) và [review_rq3_pilot.md](../docs/review_rq3_pilot.md) mục b; bài: arXiv v1 Table 3.

### Slide 13 — RQ4: theo CWE (TC3)
- SVEN 9 CWE, 83 cặp: nhiều CWE chỉ 5–10 cặp, mỗi cặp lệch rất lớn
- Haiku mạnh ở CWE-089 (recall 60,00; 40 mẫu) và CWE-787 (recall 66,67); yếu ở CWE-078 (recall 27,27) và CWE-416 (recall 28,57)
- CWE-079, CWE-190: FPR 0,00 nhưng recall 40,00
- Xu hướng khác bài (arXiv v1 Table 4, GPT-4o: recall CWE-089 100,00 nhưng FPR 80,00): Haiku thận trọng hơn

**Hình:** bảng 9 hàng (mẫu, recall, FPR, robust) hoặc radar giống Figure 4 của bài.
**Lời thoại:** Số mẫu mỗi CWE quá nhỏ để kết luận chắc, nên nhóm dùng bảng này để thấy xu hướng. Với Haiku, SQL injection được phát hiện tương đối tốt còn command injection và use-after-free thì kém. So với số GPT-4o in trong bài thì Haiku có FPR thấp hơn ở 8/9 CWE (bằng nhau ở CWE-787); đây là tham chiếu khác model, không phải chạy cùng điều kiện.
Nguồn: `results/tables/seven_claude_haiku.json` (`per_cwe`); arXiv v1 Table 4 (đối chiếu ở [error_analysis §2](../docs/error_analysis.md) `(doc)`).

### Slide 14 — RQ5: oracle-CWE (TC3)
- Bài (GPT-4o, SVEN, VPS): Direct 24,10; VulTrial 18,07; VulAgent 22,98 (arXiv v1 Table 5 = ACL Table 6)
- Nhóm tính lại output công bố: 17/18 số khớp (đọc phán quyết theo mã tác giả, VulTrial lấy lượt 2); VulAgent VPS 22,89 (bài in 22,98)
- Haiku, 1 lượt: Direct VPS 40,96 (ACC 70,48); VulTrial VPS 34,94 (FPR 4,82); VulAgent-oracle VPS 38,55 (P-R 0,00; FPR 7,23; ACC 69,28; TP/FP/FN/TN 38/6/45/77)
- Số công bố: VulAgent (22,89) không vượt Direct (24,10), chênh 1 cặp. Haiku: VPS Direct 40,96 > VulAgent 38,55 > VulTrial 34,94, nhưng chênh chỉ 2–3 cặp và McNemar theo mẫu không có ý nghĩa ở mức 0,05 (p ≈ 0,46 / 0,86 / 0,68), mỗi cách 1 lượt; chưa có lượt Direct không CWE nên chưa nói được oracle giúp bao nhiêu

**Hình:** bảng 3 cách × {bài, nhóm tính lại, Haiku}; ô VulAgent-Haiku ghi chú "2 mẫu `unknown` (idx 90, 158) chạy lại 1 lần".
**Lời thoại:** RQ5 cho model biết CWE đúng. Nhóm tính lại được hầu hết số công bố và chạy Haiku cho Direct và VulTrial. Với Haiku, Direct và VulTrial đều cao hơn mọi số VulAgent mà nhóm đã đo ở RQ1, nhưng điều kiện đầu vào khác nhau nên không so thẳng được. VulAgent-oracle với Haiku cho VPS 38,55, nằm giữa Direct và VulTrial; ba cách chênh nhau 2–3 cặp, chưa đủ để nói cách nào tốt hơn.
Nguồn: `results/tables/rq5_published_direct.json`, `rq5_published_vultrial.json`, `rq5_published_vulagent.json`, `rq5_claude_haiku_direct.json`, `rq5_claude_haiku_vultrial.json`, `rq5_claude_haiku_vulagent.json`; so sánh ba cách ở [error_analysis §10b](../docs/error_analysis.md).

---

## Phần 4 — Cải tiến, demo, biện luận

### Slide 15 — Cải tiến v2: kiểm chứng ít loại nhầm hơn (kết quả âm) (TC4)
- Căn cứ: 28/42 FN SEVEN đã có đúng CWE rồi bị khâu kiểm chứng loại
- Ba cơ chế: luật Special Cases bác cả đường; thiếu bằng chứng bị coi như bị bác; Pruner xóa issue không lý do
- V2: hai prompt kiểm chứng tĩnh của nhóm, chỉ bác khi trích được dòng mã; tiêu chí "FPR tăng không quá 10 điểm" có trong git **trước** khi chạy, còn ngưỡng pilot "≤ 2 TN" được commit cùng lúc với kết quả
- Pilot 56 mẫu: cứu 26/28 FN nhưng 19/28 TN thành FP; vượt cả ngưỡng ≤ 2 TN lẫn tiêu chí 10 điểm → **không đạt**, dừng trước lượt 166 mẫu
- Hậu nghiệm: v2 trùng quy tắc "giữ mọi candidate" ở 54/56 mẫu

**Hình:** bảng 3 phương án (gốc / giữ mọi candidate / v2) × (FN→TP, TN→FP, P-C 12 cặp, VPS 12 cặp).
**Lời thoại:** Nhóm chọn sửa đúng chỗ thấy hỏng trong trace. Kết quả là âm: v2 cứu được hầu hết FN nhưng 45/56 mẫu thành vulnerable, tức thực chất không khác việc giữ tất cả candidate. Nhóm báo kết quả âm theo tiêu chí đã ghi và không chạy lượt 166 mẫu; ngưỡng 2 TN của pilot vào git cùng commit với kết quả, nhưng 19/28 TN chuyển sai cũng vượt xa tiêu chí 10 điểm FPR đã có từ trước. Pilot chỉ cho biết một thiết kế kiểm chứng lỏng hơn chuyển lỗi từ FN sang FP trên tập chọn theo lỗi; nó không thay cho ablation bỏ khâu kiểm chứng.
Nguồn: `results/tables/seven_claude_haiku_verification_v2_pilot.json` (`fn_rescued` 26, `tn_regressed` 19, `matches_v2` 54, chi phí 94 lời gọi, 327.491 token vào, 91.173 token ra); `seven_claude_haiku.errors.json`; [PLAN §0.2](../PLAN.md), [review_rq3_pilot.md](../docs/review_rq3_pilot.md) mục c (thời điểm commit ngưỡng: `run_at` 09:43, commit `adda312` 10:05 ngày 2026-11-24).

### Slide 16 — Demo trực tiếp (TC3)
- Chạy pipeline trên cặp 71/72 bằng model thật (đo một lần ngày 2026-12-04: 36,3 giây cho hai mẫu); output dao động giữa các lượt, nếu phán quyết lệch thì chuyển sang trace đã lưu
- Mở trace bằng `show_trace.py`: candidate → giả định → phán quyết
- Ca Validator trích guard của bản vá khi bác candidate (143/144) từ trace có sẵn; output Pruner của 144 không parse được, nói rõ khi trình bày
- Phương án dự phòng: trace đã lưu của lượt chính; video `[CHƯA CÓ: video dự phòng]` (chưa quay, [demo_script §8](../docs/demo_script.md))

**Hình:** ảnh chụp terminal + trace; chi tiết kịch bản ở [docs/demo_script.md](../docs/demo_script.md) (bản 2026-12-04 lập cho 8–10 phút và có thêm ca FN idx 79, lệch với 3 phút ở bảng thời lượng: `[CHƯA CHỐT: thời lượng demo]`; `[CHƯA CHỐT: hình thức demo]`).
**Lời thoại:** Phần demo và từng bước nói gì nằm trong kịch bản demo riêng. Ở slide này chỉ cần nhắc người xem theo dõi ba thứ: candidate nào được sinh, giả định nào bị đánh dấu, và Validator giữ hay bác vì lý do gì.
Nguồn: [error_analysis §4](../docs/error_analysis.md); [demo_script §0](../docs/demo_script.md); trace Haiku ở `results/raw/seven_claude_haiku/traces/` (71, 72, 143, 144) và lượt chạy thử `results/raw/demo_live/` (gitignore). Không dùng `results/raw/demo_seven_pair_71_72/`: đó là bản phát lại output Qwen3 công bố, không phải lượt Haiku.

### Slide 17 — Biện luận: ưu, nhược và threats to validity (TC3)
- **Ưu:** mọi kết luận lần ngược được tới dòng mã; recall cao hơn CoT (SEVEN 49,40 so với 44,58; PrimeVul 35,71 so với 28,00), đổi lại FPR cao hơn (24,10 so với 15,66; 30,30 so với 15,00)
- **Nhược:** đảo nhãn PrimeVul (P-R 11,22 so với 3,00); 28/42 FN SEVEN bị loại sau khi đã phát hiện đúng CWE; Pruner bị cắt 73/186 lần (PrimeVul), 37–41/144 (SEVEN, hai lượt chạy lại Pruner + Validator; lượt chính không lưu `stop_reason`); chi phí gấp 9,35 lần token (SEVEN) và 12,49 lần (PrimeVul)
- **Threats:** khác model; 1 lượt, không đặt `temperature`; SEVEN chỉ 83 cặp; PrimeVul tập con không context; prompt CoT do nhóm viết; trần 4096 token; nhiễm dữ liệu huấn luyện; nhãn mức hàm; pilot v2 chọn mẫu theo lỗi
- Không phát biểu "khâu kiểm chứng giảm FP" vì chưa có ablation

**Hình:** hai cột ưu/nhược có số; dải threats bên dưới; ô nhỏ cặp 5d (206815/387149) cho cơ chế đảo nhãn.
**Lời thoại:** Điểm mạnh thật của VulAgent trong thí nghiệm của nhóm là khả năng giải thích: mỗi kết luận có dòng mã, giả định và lý do. Điểm yếu là chi phí cao hơn khoảng 9 đến 12 lần mà VPS và ACC không tốt hơn CoT; F1 và recall cao hơn nhưng đi kèm FPR cao hơn. Nhóm nêu rõ các giới hạn, đặc biệt là một lượt mỗi cấu hình, nên các kết luận ở đây là xu hướng chứ không phải thống kê.
Nguồn: `results/tables/discussion_counts.json` (`tokens`, `primevul.pruner_cut` 73/186), `discussion_review.json` (`pruner_stop_max_tokens` 37/144 và 41/144), `seven_claude_haiku.json`, `seven_claude_haiku_cot.json`, `primevul100_claude_haiku.json`, `primevul100_claude_haiku_cot.json`; [discussion §3, §6–7](../docs/discussion.md).

---

## Phần 5 — Tái lập và kết luận

### Slide 18 — Tái lập và kết luận (TC1, TC3)
- Tái lập: clone đúng commit + kết quả thô `results/raw/` (ngoài git, chia sẻ bằng zip có sha256) → `metrics.py` và các script phân tích trong `scripts/` tạo lại bảng; chạy lại bằng key riêng thì số có thể khác (không đặt `temperature`); CI chạy unit test + self-test trên Ubuntu/Windows/macOS, không gọi API
- Đã tính lại byte-to-byte các bảng chính; bảng ở `results/tables/`, prompt băm sha256, `experiment_manifest.yaml`
- Kết luận 1: số công bố tái tạo được (SVEN Qwen3 khớp; RQ5 17/18 số); còn lệch chưa giải thích: FPR PrimeVul Qwen3 43,42 so với 40,15
- Kết luận 2: với Haiku, VulAgent không hơn CoT (SEVEN VPS 25,30 so với 28,92; PrimeVul 6,12 so với 13,00) và đắt gấp 9–12 lần
- Kết luận 3: cải tiến v2 âm. Validator v3 đổi một luật: P-C − P-R 23 so với 19, đạt tiêu chí đăng ký trước nhưng McNemar p ≈ 0,48. OR(VulAgent, CoT) âm trên PrimeVul. Hướng tiếp: lặp lượt v3 và đối chứng, ablation, lượt 2–3

**Hình:** hộp lệnh một dòng tạo lại bảng; ba ô kết luận.
**Lời thoại:** Nhóm chạy lại các RQ của bài ở mức có thay thế khai báo (model khác, một lượt, PrimeVul tập con, RQ2 chỉ thêm một backend) và đưa ra kết quả trung thực kể cả khi âm. Với Haiku, giá trị của VulAgent nằm ở tính giải thích được hơn là ở metric. Phần chưa làm là ablation ACL và các lượt lặp.
Nguồn: [README.md](../README.md); [CHECKLIST.md](../CHECKLIST.md); `experiment_manifest.yaml`; `.github/workflows/tests.yml`.

---

## Bảng thời lượng

`[CHƯA CHỐT: thời lượng]` — chưa có thông tin từ đề; tạm lập kế hoạch khoảng **25–27 phút** (bảng dưới cộng ra 27,0 phút; trong khoảng 20–30 phút), chưa tính hỏi đáp. Demo giả định chạy trực tiếp trong 3 phút; nếu quay video thay thì dành thêm 1 phút. [demo_script.md](../docs/demo_script.md) bản 2026-12-04 lập cho 8–10 phút: nếu theo kịch bản đó thì tổng vượt 30 phút, `[CHƯA CHỐT: thời lượng demo]`.

| Slide | Nội dung | Phút |
|---|---|---:|
| 1–2 | Tiêu đề, bài toán, cách đo | 2,0 |
| 3–5 | Ý tưởng, 4 giai đoạn, trace 71/72 | 5,0 |
| 6–7 | arXiv ↔ ACL, phần tự viết/dùng lại/thay thế | 3,0 |
| 8 | Tính lại số công bố | 1,0 |
| 9–10 | RQ1 (SEVEN, PrimeVul) | 3,5 |
| 11–13 | RQ2, RQ3, RQ4 | 3,5 |
| 14 | RQ5 | 1,0 |
| 15 | Cải tiến v2 (kết quả âm) | 2,0 |
| 16 | Demo | 3,0 |
| 17 | Biện luận, threats | 2,0 |
| 18 | Tái lập, kết luận | 1,0 |
| **Tổng** | | **27,0** |

Nếu phải cắt về 20 phút: gộp slide 8 vào 7, gộp 11 và 13 vào một slide, rút demo còn 2 phút. Số phút trên là ước lượng của người soạn, chưa diễn tập.

---

## Câu hỏi dự kiến và câu trả lời

1. **Vì sao VulAgent của nhóm không hơn CoT, trái với bài?**
   Với Haiku, SEVEN VPS 25,30 so với 28,92 (McNemar theo mẫu p ≈ 0,76): chênh 3,61 điểm, cùng cỡ nhiễu đã đo (2,41 điểm). PrimeVul 6,12 so với 13,00 (p ≈ 0,28): chênh 6,88 điểm, chưa có số đo nhiễu cho PrimeVul nên chưa kết luận. Bài dùng GPT-4o và CoT GPT-4o của bài có VPS −1,20 trên SVEN, trong khi CoT nhóm viết theo hướng source → sink → guard, có thể mạnh hơn; nguyên nhân chưa kiểm được vì khác cả model lẫn prompt. Nguồn: `seven_claude_haiku*.json`, `primevul100_*.json`, `discussion_counts.json`.

2. **Một lượt thì có tin được không?**
   Chưa kết luận chắc. Chạy lại riêng Pruner + Validator đổi 14/166 phán quyết và làm VPS SEVEN dao động 25,30 → 22,89 (2,41 điểm). Vì vậy chênh VPS 3,61 giữa VulAgent và CoT trên SEVEN được coi là cùng cỡ nhiễu. Nguồn: `seven_claude_haiku.json`, `seven_claude_haiku_ctx_prefix.json`.

3. **Vì sao dùng Haiku mà không dùng model của bài?**
   Ngân sách và khả năng truy cập. Haiku là model nhóm có; nhóm khai báo là tái hiện có thay thế (R2) và so với số của bài chỉ như tham chiếu lịch sử. Số của bài được tính lại để kiểm chứng bộ chấm: SVEN Qwen3 khớp 6/6 số, chỉ lệch chữ số cuối ở FPR (28,92 so với 28,91) và ACC (59,64 so với 59,63) do bài cắt chữ số. Nguồn: `seven_qwen3.json`; arXiv v1 Table 2.

4. **Tập con PrimeVul 100 cặp có đại diện không?**
   Chọn ngẫu nhiên theo seed 521. Kiểm tra: Qwen3 công bố cho VPS 15,00 trên tập con, 14,71 trên đủ 435 cặp. Nhưng đó là một cấu hình và tập con chạy không context, nên số Haiku không so trực tiếp với 435 cặp của bài. Nguồn: `primevul100_qwen3_published.json`, `primevul_qwen3.json`.

5. **Cải tiến v2 thất bại ở đâu, và nhóm kết luận gì?**
   Pilot 56 mẫu: cứu 26/28 FN nhưng 19/28 TN thành FP, vượt ngưỡng pilot (≤ 2 TN, commit cùng lúc với kết quả) và vượt cả tiêu chí "FPR tăng không quá 10 điểm" đã có trong git trước khi chạy. V2 trùng quy tắc "giữ mọi candidate" ở 54/56 mẫu, nên thiết kế kiểm chứng lỏng hơn chỉ chuyển lỗi từ FN sang FP. Pilot chọn mẫu theo lỗi nên không suy ra tỷ lệ cho toàn tập. Nguồn: `seven_claude_haiku_verification_v2_pilot.json`; [review_rq3_pilot.md](../docs/review_rq3_pilot.md) mục c.

6. **Chi phí VulAgent so với CoT là bao nhiêu?**
   SEVEN: 1.540 lời gọi so với 166; token vào 6.146.537 so với 668.912; token ra 1.859.441 so với 187.141; tổng gấp 9,35 lần. PrimeVul: gấp 12,49 lần. Số này chưa tính token của lời gọi lỗi vì backend không đọc `usage` khi lỗi. Nguồn: `discussion_counts.json` (`tokens`).

7. **Vì sao nhiều FN dù đã phát hiện đúng CWE?**
   28/42 FN SEVEN ở nhóm 2–5 (candidate đúng CWE bị Pruner hoặc Validator loại). Cơ chế chính: luật Special Cases bác cả đường khi một giả định bị `contradicted`; Pruner/Validator đòi bằng chứng ngoài hàm; Pruner trả `confirmed_issues` rỗng ở 9 mẫu. Nguồn: `seven_claude_haiku.errors.json`, [error_analysis §3](../docs/error_analysis.md).

8. **RQ5 nhóm có chạy không, kết quả ra sao?**
   Có: tính lại 17/18 số công bố (VulAgent VPS 22,89 so với bài in 22,98); chạy Haiku 1 lượt: Direct VPS 40,96, VulTrial VPS 34,94, VulAgent-oracle VPS 38,55; McNemar giữa từng cặp cách đều p > 0,4. Ba cách có điều kiện đầu vào khác nhau (Direct có context, VulTrial không), nên không so thẳng. Nguồn: `rq5_published_*.json`, `rq5_claude_haiku_direct.json`, `rq5_claude_haiku_vultrial.json`, `rq5_claude_haiku_vulagent.json`.

9. **Nhóm có rò nhãn vào prompt không? Có kiểm tra gì?**
   Tầng điều phối của repo gốc không truyền `target` vào `analyse`; trường `context` đã được mở và không chứa nhãn. Prompt CoT của nhóm không chứa nhãn, CWE, CVE. Ngoài ra rủi ro nhiễm dữ liệu huấn luyện (CVE công khai) chưa loại trừ được và được nêu ở threats. Nguồn: [source_audit §7.1, §7.4](../docs/source_audit.md), [error_analysis §9](../docs/error_analysis.md).

10. **Bỏ Pruner hoặc Validator thì sao (ablation)?**
    Nhóm chưa chạy. Bài (ACL 2026 Table 2, VulAgent GPT-4o, PrimeVul) báo: đầy đủ VPS 16,50; bỏ FinalValidator 3,62; bỏ PathPruner 5,29. Không có số tương ứng của nhóm, nên nhóm không phát biểu khâu kiểm chứng giảm FP trong thí nghiệm của mình. Mỗi cấu hình ước tốn ≈ 1 lượt SEVEN. Nguồn: ACL 2026 Table 2; [source_audit §7.7b](../docs/source_audit.md).

11. **Định nghĩa P-R trong bài có mâu thuẫn không?**
    Câu chữ arXiv v1 ("cả hai bị đoán vulnerable") khác ACL (nhãn đảo), nhưng số in trong bảng tính theo nghĩa đảo: Qwen3 SVEN 9/83 = 10,84% khớp, còn "cả hai vulnerable" là 15/83 = 18,07% không khớp. Vì vậy `metrics.py` tính theo ACL. Nguồn: `seven_qwen3.json` (`both_vulnerable` 15, `P_R` 9).

---

## Số hoặc dữ kiện chưa có nguồn trong `results/tables/`

- Số của paper (ACL Table 1–2, arXiv v1 Table 1–5) chỉ có trong `docs/source_audit.md` §7.5/§7.7 và `docs/error_analysis.md`, không có JSON. Người duyệt đã đối chiếu ngày 2026-12-04 các số paper dùng trong outline với bảng HTML arXiv v1 (Table 1–5) và văn bản trích từ PDF ACL (Table 1 dòng CoT và VulAgent, Table 2, Table 3, Table 6): trùng (ACL Table 3 là bản cắt chữ số của arXiv Table 2). Tiêu đề bài ở hai bản khác nhau (arXiv: "A Hypothesis Validation-Based Multi-Agent System for Software Vulnerability Detection"; ACL: "Hypothesis-Validation Driven Multi-Agent Architecture for Vulnerability Detection"), chưa có trong bảng khác biệt của slide 6. `source_audit §7.5` ghi định nghĩa metric ở "Sec 4.2" của ACL, đúng ra là Sec 4.3 (như §7.7c).
- Số mẫu đổi phán quyết, McNemar ở RQ3 (14 mẫu, 16 mẫu, p ≈ 0,02), `contradicted` 189/196/154, số Pruner dừng ở `max_tokens` 37–41/144: có trong `discussion_review.json` (`flips`, `pruner_status`, `pruner_stop_max_tokens`). 29 ca `unknown` Qwen3 SEVEN công bố: `replay_seven_qwen3.json` (`unknown_idx`). 28/42 FN nhóm 2–5: `seven_claude_haiku.errors.json` (`fn_groups`). Chỉ có trong `docs/*.md`: 9 mẫu Pruner trả `confirmed_issues` rỗng (câu hỏi 7), thời điểm commit ngưỡng pilot.
- Per-CWE của bài (RQ4, GPT-4o) lấy từ `error_analysis §2`, không có JSON.
- Chi phí RQ5 Haiku (cộng trường `cost` từng bản ghi, error_analysis §10b): Direct 166 lời gọi, VulTrial 501, VulAgent-oracle 502 (2,50M vào / 0,79M ra, ước khoảng 0,65 USD); số tiền chưa đối chiếu Console.
- 72 (bản fixed của cặp demo): "không có candidate" đã được người duyệt kiểm ngày 2026-12-04 trong `results/raw/seven_claude_haiku/predictions.jsonl` (idx 72: `candidates` rỗng, 4 agent) và `results/raw/demo_live/` (0 candidate, 3 agent). Mẫu 71 ở lượt chính có 4 giả định A1–A4 (`plausible`, `unknown`, `plausible`, `plausible`).
- Thời lượng từng slide là ước lượng, chưa diễn tập; video dự phòng chưa quay ([demo_script §8](../docs/demo_script.md)).
