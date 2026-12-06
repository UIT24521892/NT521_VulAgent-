# Báo cáo đồ án NT521 — Tái hiện VulAgent (CK19) bằng Claude Haiku

> **BẢN NHÁP (T7), soạn 2026-12-04, chưa review chéo.** Mọi con số có nguồn ngay cạnh bảng: file trong `results/tables/` (số nhóm tự chạy) hoặc số của paper kèm phiên bản (arXiv v1 / ACL 2026). Số của paper là **tham chiếu lịch sử**, không phải kết quả chạy cùng điều kiện. Chỗ chưa có số hoặc chưa chốt ghi `[CHỜ SỐ: …]` hoặc `[CHƯA CHỐT: …]`.
>
> **Duyệt độc lập 2026-12-04 (không gọi API, chưa phải review chéo của thành viên):** tính lại các số "nhóm chạy" từ `results/tables/` và `results/raw/`, chạy lại lệnh offline ở mục 8.2 vào thư mục tạm (bảng tạo lại trùng bảng đã commit), kiểm commit bằng `git log`, đối chiếu số paper với [source_audit](source_audit.md) và với bảng HTML arXiv v1 / text PDF ACL tải lại cùng ngày. Chỗ đã sửa sau khi duyệt ghi ở cuối mục 9.

## Tóm tắt

- **Bài toán.** VulAgent (Wang et al.) phát hiện lỗ hổng ở mức hàm bằng nhiều agent LLM: lập giả thuyết lỗ hổng, dựng đường kích hoạt, kiểm tra giả định bằng context, rồi quyết định. Đề giao bản arXiv 2509.11523. Nhóm lấy bản Findings of ACL 2026 làm mốc số liệu và định nghĩa (mục 3).
- **Việc nhóm làm.** Viết lại pipeline (Python, có test offline), dùng lại 15 prompt của repo gốc, chạy bằng `claude-haiku-5-5` thay GPT-4o/Qwen3 (mức tái hiện **có thay thế khai báo**). Mỗi cấu hình chỉ **một lượt**; PrimeVul chỉ **tập con 100/435 cặp**, không context.
- **Kết quả chính (SEVEN 83 cặp, Haiku, 1 lượt).** VulAgent: P-C 28,92 · P-R 3,61 · VPS 25,30 · FPR 24,10. Baseline CoT cùng model, cùng 166 ID: VPS 28,92. Chênh 3,6 điểm VPS (3 cặp) cùng cỡ với dao động đo được giữa hai lượt cùng cấu hình (2,4 điểm, mới một phép đo) và kiểm định theo mẫu không phân biệt được (p ≈ 0,76). **Với Haiku, VulAgent không hơn CoT**, trong khi tốn khoảng 9–13 lần token. Trên PrimeVul 100 cặp: VulAgent VPS 6,12 so với CoT 13,00 (p ≈ 0,28).
- **Kiểm chứng số công bố.** Từ output Qwen3 do tác giả công bố, nhóm tính lại đủ 6 cột SEVEN và P-C/P-R/VPS của PrimeVul; ba dòng RQ5 oracle-CWE khớp 17/18 số (VPS của VulAgent: in 22,98, số đếm cho 22,89).
- **Điểm yếu thấy từ trace.** 28/42 FN trên SEVEN là lỗ hổng đã được phát hiện đúng CWE rồi bị khâu kiểm chứng loại (luật *Special Cases*, thiếu bằng chứng bị coi như bị bác, Pruner tự xóa issue). Output Pruner bị cắt ở `max_tokens`: 73/186 trên PrimeVul, 37–41/144 trên SEVEN.
- **Cải tiến (tiêu chí 4)** gồm ba bước (mục 6). Giao thức ghi vào git trước khi chạy chỉ áp dụng cho bước (2) và việc chấm PrimeVul ở bước (3); ngưỡng của pilot v2 vào git sau khi pilot chạy xong (mục 6.2):
  - (1) Kiểm chứng tĩnh v2, pilot 56 mẫu: cứu 26/28 FN nhưng làm 19/28 TN thành FP. **Âm**, dừng trước lượt đầy đủ.
  - (2) **Validator v3**: chỉ đổi một luật (giả định bị bác chỉ làm hỏng đường kích hoạt khi là điều kiện cần), chạy đủ 166 mẫu SEVEN. **Đạt cả ba tiêu chí đăng ký trước**: P-C − P-R 23 so với 19 của đối chứng, FP 20 so với 19, recall 51,81 so với 45,78. Mức tăng chưa có ý nghĩa thống kê (McNemar p ≈ 0,48) và cùng cỡ dao động giữa hai lượt đối chứng.
  - (3) Kết hợp OR(VulAgent, CoT), chọn trên SEVEN, kiểm tra trên PrimeVul 100 cặp: VPS 9,00, kém CoT (13,00). **Âm**; tập kiểm tra không mù.
- **Chưa làm / chưa có:** ablation thành phần của bản ACL, lượt 2–3, RQ3 trên PrimeVul, video demo dự phòng (kịch bản demo mới có bản nháp, mục 7.6).

## Mục lục

1. Bối cảnh và vấn đề
2. Phương pháp: 4 giai đoạn và trace cặp 71/72
3. Khác biệt arXiv ↔ ACL và lý do lấy ACL làm mốc
4. Cài đặt của nhóm
5. Kết quả RQ1–RQ5
6. Cải tiến: v2 (âm), Validator v3 (đạt tiêu chí, chưa có ý nghĩa thống kê), OR (âm)
7. Biện luận
8. Tái lập: lệnh, commit, chi phí
9. Thông tin chưa chốt

---

## 1. Bối cảnh và vấn đề

**Bài toán.** Cho một hàm, quyết định hàm có lỗ hổng hay không (phân loại nhị phân ở mức mẫu), và hàm đã vá có bị đoán nhầm là còn lỗ hổng hay không. Phát hiện bằng LLM thường báo nhiều dương tính giả vì model dễ "thấy" nghi vấn ở bất kỳ chỗ nào có mẫu nguy hiểm (nguồn: phần Introduction của paper, arXiv v1 mục 1, đọc lại 2026-12-04: bài đặt vấn đề là phát hiện lỗ hổng phụ thuộc context "with low false positive rates"; đây là diễn đạt lại của nhóm, không phải trích nguyên văn).

**Ý tưởng của VulAgent.** Thay vì hỏi model một lần, pipeline: (1) để nhiều agent chuyên biệt nêu nghi vấn, (2) với mỗi nghi vấn lập điều kiện và đường kích hoạt, (3) kiểm tra từng giả định bằng context (hàm gọi, import), (4) chỉ giữ nghi vấn còn đứng vững. Mục tiêu là giảm dương tính giả mà không mất recall.

**Dữ liệu và metric (theo ACL 2026: dữ liệu ở Sec 4.1, metric ở Sec 4.3 "Performance Metrics"; nhóm đọc 2026-11-09, xem [source_audit §7.5](source_audit.md); số mục kiểm lại trên text PDF ACL ngày 2026-12-04, Sec 4.2 là "Experimental Details").**

- Đánh giá theo **cặp** (hàm vulnerable + bản fixed). P-C = tỷ lệ cặp mà vế vuln đoán vulnerable **và** vế fixed đoán benign. P-R = tỷ lệ cặp bị đoán **đảo** (vuln → benign và fixed → vulnerable). **VPS = P-C − P-R.**
- **PrimeVul**: 435 cặp test của paper. **SVEN/SEVEN**: paper nói 803 cặp, C/C++ và Python; tập đánh giá của repo gốc là **83 cặp (166 mẫu)**, số này suy từ dữ liệu repo, paper không nêu ([source_audit §7.5](source_audit.md)).
- Chênh 1 cặp trên SEVEN bằng khoảng 1,2 điểm P-C/VPS. Cần nhớ điều này khi đọc mọi bảng dưới đây.

**Đề bài của nhóm.** Đề CK19, tiêu chí chấm ở [REQUIREMENTS.md](../REQUIREMENTS.md): bài có mã công khai nên phải tái hiện các thí nghiệm trong bài, có demo, biện luận ưu/nhược; điểm cộng cho cải tiến hoặc dữ liệu mới có đối chứng.

## 2. Phương pháp: 4 giai đoạn

Pipeline của repo gốc (commit `065467c`) và của nhóm theo cùng thứ tự `analyse()`. Nhóm gom 6 bước của mã thành 4 giai đoạn như sau. Tên giai đoạn theo arXiv v1 mục 2.1–2.4 (Phase I–IV, kiểm trên HTML ngày 2026-12-04). Bản ACL (mục 3.1–3.4) giữ bốn tiêu đề này, chỉ đổi tiêu đề cuối thành "Hypothesis-Path validation", nhưng gọi là **ba stage** (phát hiện, dựng giả thuyết, kiểm chứng), trong đó kiểm chứng gồm hai bước III và IV. Paper gọi agent ở giai đoạn III là AssumptionPruner (bảng ablation ACL: PathPrunerAgent); file prompt trong repo gốc tên `UnifiedPrunerAgent`.

| Giai đoạn | Agent (prompt) | Việc làm | Đầu ra |
|---|---|---|---|
| I. Phát hiện đa góc nhìn (Multi-view Vulnerability Detection) | `MetaAgent` chọn agent chuyên biệt; các agent phát hiện (`AnalyzerAgent`, `BehaviorAnalyzerAgent`, `MemoryLayoutAgent`, `CodeInjectionAgent`, `ErrorHandlingAgent`, …); `AggregatorAgent` gộp | Mỗi agent nêu nghi vấn (CWE, dòng); Aggregator gộp thành danh sách candidate | Danh sách candidate (CWE, dòng, mô tả) |
| II. Dựng giả thuyết (Vulnerability Hypothesis Construction) | `TriggerPlannerAgent` | Với mỗi candidate: giả định cần có, đường từ nguồn tới sink | Báo cáo đường kích hoạt kèm giả định A1, A2, … |
| III. Kiểm chứng điều kiện giả thuyết (Hypothesis-Conditions Validation) | `UnifiedPrunerAgent` (nhận context) | Gắn trạng thái từng giả định (`plausible` / `unknown` / `contradicted`) bằng code context | Báo cáo đã gắn trạng thái |
| IV. Kiểm chứng đường kích hoạt (Hypothesis-Path Verification) | `FinalValidatorAgent` | Quyết định "Is it valid?" cho từng issue, dẫn guard hoặc bằng chứng | Phán quyết cuối; mẫu là `vulnerable` nếu còn ít nhất một issue `Yes` |

Repo gốc có đúng 15 file prompt (5 agent điều phối/kiểm chứng + 10 agent phát hiện); xem `prompt_sha256` ở `results/raw/seven_claude_haiku/run_meta.json` và `experiment_manifest.yaml`.

### Trace cặp 71/72 (SEVEN, Haiku, có context)

Nguồn: `results/raw/seven_claude_haiku/traces/71_L71.json` và `72_L72.json`, đọc bằng `scripts/show_trace.py`. Chi tiết từng khâu ở [discussion §5a](discussion.md) và [error_analysis §4](error_analysis.md). Lưu ý: lượt này chạy có context, nhưng riêng hai mẫu 71 và 72 có trường `context` rỗng trong dữ liệu (`imports` và `callee_funcs` đều `[]`), nên cặp này minh họa luồng 4 giai đoạn chứ không minh họa việc dùng context.

Hai hàm là `retrieve_videos_from_playlist` (Python): vế vuln dựng SQL bằng `str.format()` rồi `db.execute()`, vế fixed dùng truy vấn tham số hóa. Nhãn CWE-89.

| Khâu | idx 71 (vuln) | idx 72 (fixed) |
|---|---|---|
| MetaAgent | chọn 4 agent: Analyzer, BehaviorAnalyzer, MemoryLayout, CodeInjection | chọn 4 agent: Analyzer, BehaviorAnalyzer, MemoryLayout, ErrorHandling |
| Aggregator | 1 candidate: CWE-89 ở dòng 2–3 | 0 candidate, pipeline dừng |
| TriggerPlanner | đường: `playlist_id` từ request → L1 vào hàm → L2–3 `str.format` ghép chuỗi thô → L2 `db.execute()` nhận SQL đã bị sửa | không gọi |
| Pruner | A1 (nguồn từ request) `plausible`, A2 (caller không ép kiểu) `unknown`, không bác giả định nào | không gọi |
| FinalValidator | `YES`: "No guard exists within the function … the injection path stands" | không gọi |
| Kết luận | vulnerable (đúng) | benign (đúng) |
| Chi phí | 9 lời gọi, 22.098 token đo được | 6 lời gọi, 7.086 token đo được |

Điều trace cho thấy: khâu kiểm chứng xử lý giả định `unknown` theo hướng "giữ khi chưa bị chặn rõ ràng". Mục 7 cho thấy cũng Validator này xử lý ngược lại ở nhiều ca khác.

## 3. Khác biệt arXiv ↔ ACL và lý do lấy ACL làm mốc

Nguồn: [source_audit §7.7](source_audit.md), đọc 2026-11-24 (arXiv v1 HTML `arxiv.org/html/2509.11523v1`; ACL PDF `aclanthology.org/2026.findings-acl.928.pdf`). Trang arXiv abs chỉ liệt kê v1.

| Điểm | arXiv v1 | ACL 2026 |
|---|---|---|
| Định nghĩa P-R (câu chữ) | "both functions are incorrectly classified as vulnerable" | nhãn bị đoán **đảo** |
| Số trong bảng | tính theo nghĩa **đảo** (Qwen3 SVEN công bố: đảo 9/83 = 10,84% khớp; "cả hai vuln" 15/83 = 18,07% không khớp) | như arXiv; câu chữ đã sửa |
| Tên tập 435 cặp PrimeVul | "validation set" (Sec 3.1) và "test set" (Sec 4.3), tự mâu thuẫn | "test set" thống nhất |
| Split SVEN | 9:1 train/validation | 8:1:1 train/validation/test; cả hai bản không nêu số cặp đánh giá |
| ACC VulAgent GPT-4o trên PrimeVul | 58,4 (Table 1) và 58,62 (Table 2) | 58,6 ở cả hai bảng |
| Số lượt chạy | không nêu | 3 lượt, lấy trung bình |
| Ablation thành phần (bỏ FinalValidator / bỏ PathPruner) | không có | Table 2 (mới) |
| Baseline Semgrep, phụ lục A–G | không có | có |
| Hạn chế của phương pháp | một đoạn ngắn trong mục 6 Discussion | mục 9 Limitations riêng (context, độ phủ, chi phí) |
| Cách gọi các giai đoạn | Phase I–IV (mục 2.1–2.4) | ba stage, kiểm chứng gồm hai bước (mục 3.1–3.4, cùng bốn tiêu đề) |
| URL mã nguồn | không có URL | `github.com/HotFrom/VulAgent` |

Các dòng baseline của Table 1 giống nhau từng số giữa hai bản; RQ2, RQ3, RQ5 cùng số (ACL cắt bớt chữ số thập phân; RQ5: arXiv Table 5 = ACL Table 6).

**Điểm tồn tại ở cả hai bản** (khi trích phải ghi "số in trong bài"): cột VPS của các dòng baseline Table 1 không bằng P-C − P-R (dòng VulAgent thì khớp); RQ5 VulAgent in VPS 22,98 trong khi 24,10 − 1,20 = 22,90; FPR Qwen3 trên PrimeVul in 40,15 trong khi tính từ output công bố ra 43,42 ([source_audit §7.7c](source_audit.md), [error_analysis §10a](error_analysis.md)).

**Lý do lấy ACL làm mốc** (theo source_audit §7.7c): cùng tác giả, cùng phương pháp, cùng bộ số chính; ACL là bản đã bình duyệt, sửa câu định nghĩa P-R cho đúng cách tính thực tế, thống nhất tên split, nêu số lượt chạy, và là bản duy nhất dẫn URL repo (căn cứ xếp đề vào nhánh "có mã công khai"). Lấy ACL làm mốc không đổi mục tiêu tái hiện của bản arXiv; ablation Table 2 là thí nghiệm cộng thêm.

## 4. Cài đặt của nhóm

### 4.1 Phần nhóm tự viết

| Thành phần | File | Ghi chú |
|---|---|---|
| Điều phối pipeline, parse, luật quyết định, trace | [src/pipeline.py](../src/pipeline.py) | `Sample` không có trường nhãn/CWE, nên nhãn không thể lọt vào prompt |
| Lớp gọi LLM (backend `replay`, `api` DashScope/OpenAI-compat, `anthropic`) | [src/llm.py](../src/llm.py) | Lỗi gọi thì ném `LLMError`, không trả chuỗi lỗi |
| Validator schema output | [src/schema.py](../src/schema.py) | |
| Baseline CoT (`--mode cot`), prompt riêng | `analyse_cot()`, [prompts_cot/](../prompts_cot/) | 1 lời gọi/mẫu, prompt do nhóm viết |
| Ba chế độ RQ5 oracle-CWE | [src/rq5.py](../src/rq5.py), `analyse_*_oracle()` | prompt Direct/VulTrial trích lúc chạy từ script gốc, không chép vào repo |
| Kiểm chứng tĩnh v2 | `verify_candidates()`, [prompts_v2/](../prompts_v2/) | prompt Pruner và Validator của nhóm |
| Metric theo mẫu và theo cặp, per-CWE | [scripts/metrics.py](../scripts/metrics.py) | P-R theo nghĩa đảo nhãn, khớp ACL |
| Phân tích lỗi, so v2, tập con PrimeVul, thống kê biện luận | `analyze_errors.py`, `compare_verification.py`, `make_subset.py`, `analyze_discussion.py` | |
| Test offline (không cần mạng) | [tests/](../tests/) | CI chạy trên Ubuntu/Windows/macOS ([.github/workflows/tests.yml](../../.github/workflows/tests.yml)) |

### 4.2 Phần dùng lại từ repo gốc (`HotFrom/VulAgent`, commit `065467c`)

- **15 prompt template**, nạp lúc chạy từ `upstream/` (repo gốc **không có LICENSE** nên nhóm không chép prompt vào repo; xem [experiment_manifest.yaml](../experiment_manifest.yaml)).
- Dữ liệu SEVEN (`seven_test_with_idx_context_cleaned.jsonl`, sha256 `89e24ba4…ec563c4`) và PrimeVul (`primevul_test_paired.jsonl`, sha256 `82f44306…d885`); output Qwen3 và RQ5 mà tác giả công bố, dùng để chấm lại bằng `metrics.py`.
- **Không chạy mã `.py` của repo gốc** (có key nhúng cứng, không dùng).

### 4.3 Model thay thế

Nhóm dùng `claude-haiku-5-5` (backend `anthropic`), mức tái hiện **R2: có thay thế khai báo** ([PLAN §0](../PLAN.md)). Paper dùng GPT-4o, Qwen3-235B và DeepSeek v3.1, `temperature` 0. Backend Anthropic của nhóm **không đặt `temperature`**, nên hai lần chạy cùng cấu hình khác nhau ([error_analysis §6](error_analysis.md): 927 cặp lời gọi cùng hash prompt, 671 cặp cho output khác nhau; con số này chưa được review tính lại). Trần output `max_tokens` 4096 như mã gốc; token suy nghĩ của Claude tính vào trần này. Backend gửi `effort` mặc định `low` (biến môi trường `VULAGENT_EFFORT`, [src/llm.py](../src/llm.py)); [error_analysis §9](error_analysis.md) ghi `low` cho các lượt 2026-11-30, còn `run_meta.json` không lưu giá trị này nên với các lượt khác chỉ biết qua mặc định của mã.

### 4.4 Những chỗ khác mã gốc

1. **Lỗi LLM (ở bất kỳ khâu nào) hoặc output Aggregator/FinalValidator không parse được → `unknown`**, không rơi về benign. Output MetaAgent không đọc được thì dùng hai agent mặc định như mã gốc; output Pruner không được parse mà chuyển nguyên văn (điểm 3). Mã gốc trả chuỗi `"ERROR: LLM call failed"` rồi bước sau coi như không có lỗ hổng ([source_audit §7.2](source_audit.md)). Từ output Qwen3 công bố, nhóm tìm thấy 29/166 mẫu SEVEN (28 do FinalValidator, 1 do Aggregator không parse được) và 7 mẫu PrimeVul (3 do lỗi gọi LLM, 4 do không parse được) bị tính thành benign âm thầm ([source_audit §7.6](source_audit.md)).
2. Giữ **quirk** của mã gốc để tái hiện (`upstream_quirks=True`): `analyse(code, name, proj, context)` gọi với thứ tự tham số sai chữ ký, nên `{proj}` nhận tên file. Cờ `--no-upstream-quirks` để sửa.
3. Giữ hành vi **chuyển output Pruner nguyên văn** (kể cả bị cắt) sang Validator, như mã gốc.
4. Mỗi lời gọi ghi trace (agent, hash prompt, output), `run_meta.json` ghi lệnh, model, hash prompt, chi phí.
5. Backend Anthropic: không đặt `temperature`; bản gốc đặt 0 (khác điều kiện, mục 7).
6. **Baseline CoT** do nhóm viết prompt (source → sink → guard, trích dòng mã); có thể mạnh hơn CoT tối giản của paper.
7. PrimeVul chạy **không context** (file PrimeVul không có trường `context`).

## 5. Kết quả RQ1–RQ5

**Quy ước.** Thứ tự cột: P-C / P-R / VPS / FPR / F1 / ACC (%). Mọi số "nhóm chạy" là **một lượt**, `claude-haiku-5-5`, trần 4096 token, trừ khi ghi khác. Số trong bảng được đối chiếu với `results/tables/*.json` bằng một đoạn mã Python ngày 2026-12-04 (không có số nào lệch với [error_analysis](error_analysis.md); xem ghi chú cuối mục 9).

### 5.0 Kiểm chứng số công bố (0 đồng, nền cho mọi so sánh)

Chấm lại output Qwen3 do tác giả công bố bằng `metrics.py` ([source_audit §7.7b](source_audit.md), [error_analysis §10a](error_analysis.md)):

| Tập | Nguồn số paper | Nhóm tính lại | Bảng | Khớp |
|---|---|---|---|---|
| SVEN, Qwen3 | arXiv v1 Table 2: 30,12 / 10,84 / 19,28 / 28,91 / 54,42 / 59,63 | 30,12 / 10,84 / 19,28 / 28,92 / 54,42 / 59,64 | `seven_qwen3.json` | 6/6 (lệch làm tròn 0,01) |
| PrimeVul, Qwen3 (435 cặp) | arXiv v1 Table 2: 25,75 / 11,03 / 14,71 / 40,15 / 57,70 / 57,36 | 25,75 / 11,03 / 14,71 / 43,42 / 57,76 / 57,37 | `primevul_qwen3.json` | P-C, P-R, VPS; **FPR lệch** (40,15 so với 43,42), chưa giải thích |
| PrimeVul, GPT-4o | ACL Table 1: 26,6 / 10,1 / 16,5 / 36,7 / 56,2 / 58,6 | 26,40 / 10,28 / 16,12 / 36,62 / 55,98 / 58,20 (428/435 cặp chấm được; 1 lượt, paper là trung bình 3 lượt) | `primevul_gpt4o.json` | lệch < 0,5 điểm |
| SVEN, RQ5 (ba cách) | arXiv Table 5 = ACL Table 6 | mục 5.5 | `rq5_published_*.json` | 17/18 số |

### 5.1 RQ1 — VulAgent so với baseline

**a) SEVEN 166 mẫu (83 cặp), có context, cùng model, cùng ID** ([error_analysis §9a](error_analysis.md)).

| Lượt | Nguồn | ACC | F1 | FPR | P-C | P-R | VPS | TP/FP/FN/TN |
|---|---|---|---|---|---|---|---|---|
| VulAgent, Haiku | `seven_claude_haiku.json` | 62,65 | 56,94 | 24,10 | 28,92 | 3,61 | 25,30 | 41/20/42/63 |
| **CoT, Haiku** | `seven_claude_haiku_cot.json` | 64,46 | 55,64 | 15,66 | 31,33 | 2,41 | 28,92 | 37/13/46/70 |
| *Tham chiếu:* VulAgent GPT-4o | ACL 2026 Table 1 | 60,2 | 65,6 | 55,4 | 26,5 | 6,02 | 20,4 | — |
| *Tham chiếu:* CoT GPT-4o | arXiv v1 Table 1 | 49,4 | 65,5 | 97,5 | 1,20 | 2,40 | −1,20 | — |
| *Tham chiếu:* CoT GPT-3.5 | arXiv v1 Table 1 | 51,8 | 66,1 | 95,3 | 1,20 | 0,00 | 1,20 | — |

Hai dòng CoT của paper trích từ bảng HTML arXiv v1 ngày 2026-11-30. Ngày 2026-12-04 đối chiếu lại: bảng HTML arXiv v1 cho đúng các số này, và Table 1 trong text trích từ PDF ACL (`aclanthology.org/2026.findings-acl.928.pdf`) in cùng số cho hai dòng CoT (cả dòng CoT GPT-4o PrimeVul ở mục b). Theo ACL, số paper là trung bình 3 lượt; model khác với nhóm.

Đọc kết quả: hai lượt cho cùng phán quyết ở 125/166 mẫu. Ở 41 mẫu khác nhau: 26 mẫu VulAgent đoán vulnerable còn CoT đoán benign, 15 mẫu ngược lại. 19 mẫu chỉ VulAgent đúng, 22 mẫu chỉ CoT đúng (McNemar chính xác p ≈ 0,76; `discussion_review.json`, mục `seven_va_vs_cot`). **Không phát biểu được VulAgent hơn CoT với Haiku, cũng không phát biểu ngược lại.** Khác với paper, CoT ở đây không đoán gần như mọi mẫu là vulnerable (FPR 15,66 so với 95–97); nguyên nhân chưa kiểm vì khác cả model lẫn prompt.

**b) PrimeVul, tập con 100 cặp (200 mẫu), không context** ([error_analysis §9b](error_analysis.md); tập con: seed 521, loại 4 cặp trùng idx, sha256 `48e13541…7df7ce`).

| Lượt | Nguồn | ACC | F1 | FPR | P-C | P-R | VPS | `unknown` |
|---|---|---|---|---|---|---|---|---|
| VulAgent, Haiku | `primevul100_claude_haiku.json` | 52,79 | 42,94 | 30,30 | 17,35 | 11,22 | **6,12** | 3 mẫu (chấm trên 98/100 cặp; tính cặp thiếu là sai: 17,00 / 11,00 / 6,00) |
| CoT, Haiku | `primevul100_claude_haiku_cot.json` | 56,50 | 39,16 | 15,00 | 16,00 | 3,00 | **13,00** | 0 |
| VulAgent, Qwen3 **công bố**, chấm lại trên 100 cặp | `primevul100_qwen3_published.json` | 57,50 | 56,41 | 40,00 | 24,00 | 9,00 | **15,00** | 0 |
| *Tham chiếu:* Qwen3 công bố, 435 cặp | `primevul_qwen3.json` | 57,37 | 57,76 | 43,42 | 25,75 | 11,03 | 14,71 | — |
| *Tham chiếu:* VulAgent GPT-4o | ACL Table 1 | 58,6 | 56,2 | 36,7 | 26,6 | 10,1 | 16,5 | — |
| *Tham chiếu:* CoT GPT-4o | arXiv v1 Table 1 | 51,7 | 28,1 | 30,8 | 9,20 | 6,67 | 2,50 | — |

Kết quả phụ (lệch giao thức, có khai báo): chạy lại 3 mẫu `unknown` ở trần 16.000 token cho 0 `unknown`, VPS 5,00 (`primevul100_claude_haiku_fallback16k.json`). Toàn pipeline của 3 mẫu này chạy ở trần 16.000, nên không so trực tiếp với lượt chính.

Đọc kết quả: trên 197 mẫu cả hai có phán quyết, VulAgent và CoT trùng 155; 17 mẫu chỉ VulAgent đúng, 25 mẫu chỉ CoT đúng (p ≈ 0,28). VulAgent có VPS thấp nhất trong ba dòng của nhóm. P-C hơn CoT 1 cặp (17 so với 16) nhưng P-R cao hơn 8 cặp (11 so với 3). Tập con không lệch xa toàn tập ở một cấu hình: Qwen3 công bố cho VPS 15,00 trên 100 cặp và 14,71 trên 435 cặp (một cấu hình, chưa phải kiểm chứng tính đại diện).

**Chưa làm cho RQ1:** lượt 2–3 như ACL ("3 lượt, lấy trung bình"); PrimeVul đủ 435 cặp; PrimeVul **có context** (paper nêu 304/435 cặp PrimeVul có context; nhóm không dùng).

### 5.2 RQ2 — nhiều backend (SEVEN)

Nhóm **không chạy lại ba model của paper**. Thay bằng: số công bố được tính lại + một model của nhóm ([error_analysis §1](error_analysis.md)).

| Backend | Nguồn số | P-C | P-R | VPS | FPR | F1 | ACC |
|---|---|---|---|---|---|---|---|
| GPT-4o | paper (arXiv v1 Table 2) | 26,51 | 6,02 | 20,49 | 55,42 | 65,62 | 60,20 |
| DeepSeek v3.1 | paper (arXiv v1 Table 2) | 30,12 | 9,64 | 20,48 | 31,30 | 56,58 | 60,20 |
| Qwen3-235B | paper (arXiv v1 Table 2) | 30,12 | 10,84 | 19,28 | 28,91 | 54,42 | 59,63 |
| Qwen3-235B | nhóm tính lại từ output công bố (`seven_qwen3.json`) | 30,12 | 10,84 | 19,28 | 28,92 | 54,42 | 59,64 |
| **Claude Haiku 5.5** | **nhóm chạy, 1 lượt** (`seven_claude_haiku.json`) | **28,92** | **3,61** | **25,30** | **24,10** | **56,94** | **62,65** |

Haiku nằm cùng vùng với ba backend của paper (ACC 60–63, P-C 27–30) và nghiêng về phía thận trọng như DeepSeek/Qwen3 (FPR thấp, recall 49,40%). Phù hợp với kết luận RQ2 của paper rằng phương pháp giữ hành vi qua các model; **không** chứng minh Haiku tốt hơn (một lượt, 83 cặp).

### 5.3 RQ3 — có và không có code context (SEVEN)

Trong pipeline, context chỉ đi vào `UnifiedPrunerAgent`. Nhóm chạy ba nhánh ([error_analysis §6–§8](error_analysis.md)):

| Lượt | Nguồn | P-C | P-R | VPS | FPR | F1 | ACC |
|---|---|---|---|---|---|---|---|
| Paper, GPT-4o, **không** context | arXiv v1 Table 3 (= ACL Table 4) | 20,48 | 7,20 | 13,25 | 60,00 | 63,27 | 56,63 |
| Paper, GPT-4o, **có** context | arXiv v1 Table 3 | 26,51 | 6,02 | 20,48 | 55,42 | 65,62 | 60,20 |
| Haiku, có context, lượt gốc | `seven_claude_haiku.json` | 28,92 | 3,61 | 25,30 | 24,10 | 56,94 | 62,65 |
| Haiku, **không** context, chạy lại toàn bộ | `seven_claude_haiku_noctx.json` | 34,94 | 6,02 | 28,92 | 24,10 | 59,86 | 64,46 |
| Haiku, có context, chỉ chạy lại Pruner + Validator (đo nhiễu) | `seven_claude_haiku_ctx_prefix.json` | 25,30 | 2,41 | 22,89 | 22,89 | 54,29 | 61,45 |
| Haiku, **không** context, chỉ chạy lại Pruner + Validator | `seven_claude_haiku_noctx_prefix.json` | 30,49 | 1,22 | 29,27 | 26,51 | 60,40 | 64,24 |

Dòng cuối chấm trên 82/83 cặp (1 mẫu `unknown`, idx 161); nếu tính cặp thiếu là sai, VPS là 28,92. Hai nhánh "chỉ chạy lại Pruner + Validator" dùng chung output MetaAgent → TriggerPlanner phát lại nguyên văn từ lượt gốc (kiểm hash prompt từng lời gọi), chỉ khác `{code_context}`.

So sánh theo mẫu (McNemar chính xác hai phía, bỏ mẫu `unknown`; tính lại ở [review_rq3_pilot.md](review_rq3_pilot.md) và `discussion_review.json`):

| So sánh | Mẫu đổi | benign→vuln / vuln→benign | p |
|---|---:|---:|---:|
| Nhiễu: có context gốc so với có context chạy lại | 14 | 5 / 9 | 0,42 |
| Context: có context chạy lại so với không context (cùng phần đầu) | 16 | 13 / 3 | 0,02 |
| Chạy cả pipeline: có context so với không context | 23 | 13 / 10 | 0,68 |

**Kết luận (yếu, đúng như số liệu cho phép).**

- Với Haiku, bỏ context làm Pruner đánh dấu `contradicted` ít hơn rõ (189–196 có context so với 154–159 không context; số đếm regex trên mọi output Pruner, gồm output bị cắt; chỉ đếm output parse được thì 120/123 so với 93/95, cùng chiều, theo [review_rq3_pilot](review_rq3_pilot.md)). Validator bác ít hơn: ở hai nhánh chỉ chạy lại Pruner + Validator, recall tăng 45,78 → 54,88 và FPR tăng 22,89 → 26,51; ở lượt chạy lại toàn bộ, recall tăng 49,40 → 53,01 còn FPR giữ 24,10.
- **VPS không cải thiện khi có context**, ngược chiều paper (GPT-4o: 13,25 → 20,48). Nhưng chênh VPS giữa nhánh không context và nhánh có context (3,6 đến 6,4 điểm tùy cặp lượt đem so) chưa tách được khỏi dao động giữa hai lượt có context (2,4 điểm, mới một phép đo). Chỉ phát biểu "không thấy context cải thiện VPS với Haiku", không phát biểu "context làm VPS giảm".
- p ≈ 0,02 là một trong 5 phép kiểm đã chạy; hiệu chỉnh Bonferroni (ngưỡng 0,01) thì không đạt. Ghi là bằng chứng gợi ý. McNemar theo mẫu coi 166 mẫu độc lập dù chúng gồm 83 cặp ([review_rq3_pilot, mục b](review_rq3_pilot.md)).
- **Chưa làm:** RQ3 trên PrimeVul (bản paper có; PrimeVul tập con của nhóm không có context).

### 5.4 RQ4 — theo CWE (SEVEN)

`robust` = (#đúng − #sai)/#mẫu (định nghĩa ở Figure 4 của paper). Haiku lấy từ `seven_claude_haiku.json` (`per_cwe`); cột paper là arXiv v1 Table 4 (GPT-4o) như chép ở [error_analysis §2](error_analysis.md); ngày 2026-12-04 đối chiếu lại với bảng HTML arXiv v1, cả 27 ô (9 CWE × Rec/FPR/Acc) khớp.

| CWE | Mẫu | Prec | Rec | F1 | Acc | FPR | robust | Paper: Rec / FPR / Acc |
|---|---|---|---|---|---|---|---|---|
| CWE-089 | 40 | 0,667 | 0,600 | 0,632 | 0,650 | 0,300 | 0,300 | 1,000 / 0,800 / 0,600 |
| CWE-125 | 30 | 0,625 | 0,667 | 0,645 | 0,633 | 0,400 | 0,267 | 0,733 / 0,600 / 0,567 |
| CWE-078 | 22 | 0,600 | 0,273 | 0,375 | 0,545 | 0,182 | 0,091 | 0,636 / 0,455 / 0,591 |
| CWE-476 | 16 | 0,750 | 0,375 | 0,500 | 0,625 | 0,125 | 0,250 | 0,875 / 0,625 / 0,625 |
| CWE-416 | 14 | 0,667 | 0,286 | 0,400 | 0,571 | 0,143 | 0,143 | 0,571 / 0,286 / 0,643 |
| CWE-022 | 12 | 0,600 | 0,500 | 0,545 | 0,583 | 0,333 | 0,167 | 0,667 / 0,667 / 0,500 |
| CWE-787 | 12 | 0,667 | 0,667 | 0,667 | 0,667 | 0,333 | 0,333 | 0,667 / 0,333 / 0,667 |
| CWE-079 | 10 | 1,000 | 0,400 | 0,571 | 0,700 | 0,000 | 0,400 | 0,400 / 0,200 / 0,600 |
| CWE-190 | 10 | 1,000 | 0,400 | 0,571 | 0,700 | 0,000 | 0,400 | 0,800 / 0,400 / 0,700 |

Accuracy theo CWE gần paper (lệch nhiều nhất 0,1) nhưng cách đạt khác: GPT-4o recall cao kèm FPR cao, Haiku recall thấp kèm FPR thấp. `robust` dương ở cả 9 CWE, khớp nhận định "giữ điểm dương trên mọi loại". Yếu nhất là CWE-078 và CWE-416. Mỗi CWE chỉ 5–20 cặp nên từng ô có sai số lớn. Không có bảng PrimeVul theo CWE (chưa chạy).

### 5.5 RQ5 — oracle-CWE (SEVEN)

RQ5 cho model biết sẵn CWE đúng, so ba cách: Direct (1 lời gọi), VulTrial (Author → Moderator → Review Board) và VulAgent rút gọn (TriggerPlanner nhận CWE → Pruner có context → FinalValidator, 3 lời gọi). Đây là thí nghiệm oracle, **không gộp số với RQ1–RQ4**. Mã của nhóm: `--mode {direct,vultrial,vulagent}-oracle`.

**a) Tính lại từ output tác giả công bố** (2026-12-01, không gọi model; [error_analysis §10a](error_analysis.md); thư mục `Ablation_study_RQ5/` của repo gốc):

| Cách | Paper (arXiv v1 Table 5 = ACL Table 6) | Nhóm tính lại | Bảng | TP/FP/FN/TN | Khớp |
|---|---|---|---|---|---|
| Direct | 36,14 / 12,05 / 24,10 / 49,40 / 65,95 / 62,05 | 36,14 / 12,05 / 24,10 / 49,40 / 65,95 / 62,05 | `rq5_published_direct.json` | 61/41/22/42 | 6/6 |
| VulTrial | 25,30 / 7,23 / 18,07 / 39,76 / 58,54 / 59,04 | 25,30 / 7,23 / 18,07 / 39,76 / 58,54 / 59,04 | `rq5_published_vultrial.json` | 48/33/35/50 | 6/6 |
| VulAgent | 24,10 / 1,20 / **22,98** / 20,48 / 52,94 / 61,45 | 24,10 / 1,20 / **22,89** / 20,48 / 52,94 / 61,45 | `rq5_published_vulagent.json` | 36/17/47/66 | 5/6 (VPS) |

Điều kiện để khớp: đọc phán quyết đúng theo mã tác giả, và lấy **lượt 2** của VulTrial (file `results.txt` gồm hai lượt nối nhau; lượt 1 cho TP 11 / FP 1 / FN 72 / TN 82, `rq5_published_vultrial_run1.json`). Các bất thường khác (Direct: idx 32 và 44 chứa cả `HAS_VUL` lẫn `NO_VUL`; VulAgent idx 58 hỏng parse; script công bố không phải đúng bản đã chạy do log tiếng Trung) ở [error_analysis §10a](error_analysis.md). Theo số đếm, khi được cho CWE đúng VulAgent không vượt Direct ở VPS (22,89 so với 24,10; chênh 1 cặp, nhỏ hơn mức VPS của Direct thay đổi khi đọc khác hai mẫu mơ hồ).

**b) Chạy lại bằng Claude Haiku** (2026-12-01, 1 lượt mỗi cách; [error_analysis §10b](error_analysis.md)):

| Cách | P-C | P-R | VPS | FPR | F1 | ACC | TP/FP/FN/TN | Bảng |
|---|---|---|---|---|---|---|---|---|
| Direct (Haiku) | 44,58 | 3,61 | 40,96 | 18,07 | 66,67 | 70,48 | 49/15/34/68 | `rq5_claude_haiku_direct.json` |
| VulTrial (Haiku) | 34,94 | 0,00 | 34,94 | 4,82 | 55,00 | 67,47 | 33/4/50/79 | `rq5_claude_haiku_vultrial.json` |
| VulAgent-oracle (Haiku) | 38,55 | 0,00 | 38,55 | 7,23 | 59,84 | 69,28 | 38/6/45/77 | `rq5_claude_haiku_vulagent.json` |

Ghi chú: VulTrial idx 161 ra `unknown` ở lượt đầu, chạy lại riêng một lần ra vulnerable; bảng dùng kết quả sau chạy lại (165 mẫu còn lại không đổi). VulAgent-oracle: 151 mẫu chạy ngày 2026-12-01, 15 mẫu ngày 2026-12-04; 2 mẫu `unknown` (idx 90, 158, Pruner bị cắt ở `max_tokens`) được xóa tay khỏi `predictions.jsonl` (bản gốc giữ ở `predictions_pass1.jsonl`) rồi chạy lại một lần, cả hai ra benign; bản trước chạy lại (164 mẫu) cho VPS 38,27 ([error_analysis §10b](error_analysis.md)). Ba cách trên Haiku xếp VPS Direct 40,96 > VulAgent 38,55 > VulTrial 34,94, nhưng chênh chỉ 2–3 cặp; McNemar chính xác hai phía theo mẫu: Direct–VulTrial p ≈ 0,46, Direct–VulAgent p ≈ 0,86, VulTrial–VulAgent p ≈ 0,68, không cặp nào có ý nghĩa ở mức 0,05. Mỗi cách chỉ một lượt và backend không đặt `temperature`, nên **không xếp hạng** được ba cách. Trên Haiku, Direct có VPS cao hơn mọi số công bố của GPT-4o ở cùng thí nghiệm; nhóm **không** diễn giải thêm vì khác model và một lượt.

### 5.6 Ablation thành phần của bản ACL (Table 2): **không chạy**

Paper ACL Table 2 (bỏ FinalValidator / bỏ PathPruner), số tham chiếu ([source_audit §7.7b](source_audit.md), ACL 2026):

| Dataset | Cấu hình | P-C / P-R / VPS / FPR / F1 / ACC |
|---|---|---|
| SVEN | đầy đủ | 26,50 / 6,02 / 20,40 / 55,40 / 65,60 / 60,20 |
| SVEN | bỏ FinalValidator | 12,07 / 7,23 / 4,48 / 72,29 / 61,48 / 52,41 |
| SVEN | bỏ PathPruner | 18,07 / 4,82 / 13,25 / 62,65 / 63,64 / 56,62 |
| PrimeVul | đầy đủ | 26,61 / 10,10 / 16,50 / 36,70 / 56,20 / 58,60 |
| PrimeVul | bỏ FinalValidator | 15,56 / 11,94 / 3,62 / 65,00 / 58,74 / 51,81 |
| PrimeVul | bỏ PathPruner | 15,63 / 10,34 / 5,29 / 61,15 / 58,38 / 52,64 |

Lý do không chạy (theo [PLAN §0.1, T8](../PLAN.md) và [source_audit §7.7a](source_audit.md)): (1) thí nghiệm **chỉ có ở bản ACL**, không có trong bản arXiv mà đề giao nên không bắt buộc; (2) pipeline của nhóm có `--skip pruner` nhưng **chưa có mã bỏ FinalValidator**; (3) mỗi cấu hình tốn khoảng một lượt SEVEN (SEVEN có context của nhóm: 1.540 lời gọi, theo trường `cost` trong `predictions.jsonl`). Hệ quả: nhóm **không** phát biểu "khâu kiểm chứng làm giảm dương tính giả" như một kết quả của nhóm; ca 143/144 và 165/166 chỉ là minh họa đọc tay ([discussion §6](discussion.md)). `[CHƯA CHỐT: nhóm có chạy ablation nếu còn ngân sách hay không, theo PLAN T8]`.

### 5.7 Tóm tắt phạm vi tái hiện

| Thí nghiệm | Trạng thái | Chỗ trong báo cáo |
|---|---|---|
| Kiểm chứng số công bố | Làm | 5.0 |
| RQ1 SEVEN: VulAgent + CoT | Làm, 1 lượt | 5.1a |
| RQ1 PrimeVul | Làm trên tập con 100/435 cặp, không context | 5.1b |
| RQ2 | Số công bố tính lại + Haiku; không chạy lại 3 model của paper | 5.2 |
| RQ3 SEVEN | Làm, 3 nhánh; PrimeVul không làm | 5.3 |
| RQ4 SEVEN | Làm; PrimeVul không làm | 5.4 |
| RQ5 | Tính lại số công bố; Haiku chạy đủ ba cách, 1 lượt | 5.5 |
| Ablation ACL Table 2 | Không làm, có lý do | 5.6 |

## 6. Cải tiến (tiêu chí 4): v2 âm → v3 một luật đạt tiêu chí → kết hợp OR âm

### 6.1 Căn cứ và giả thuyết

Từ lượt Haiku trên SEVEN ([error_analysis §3](error_analysis.md)): trong 42 FN, **28 ca phát hiện đúng CWE rồi bị khâu kiểm chứng loại**, 7 ca có candidate lệch CWE, 7 ca không có candidate nào. Ba cơ chế loại nhầm đọc từ trace (rút từ 8 ca đã đọc tay cộng thống kê toàn bộ, chưa đọc đủ 42 ca): (a) luật *Special Cases* của FinalValidator bác cả đường khi **bất kỳ** giả định nào bị `contradicted` (idx 79); (b) thiếu bằng chứng về nguồn dữ liệu bị coi như bị bác (idx 61, 47), trái với mô tả của paper "thiếu bằng chứng thì giữ"; (c) Pruner tự xóa issue không lý do (idx 45).

**Giả thuyết.** Nếu chỉ cho phép loại một giả thuyết khi khâu kiểm chứng trích được dòng mã hoặc guard cụ thể làm bằng chứng (thiếu bằng chứng thì giữ), recall và P-C tăng mà FPR không tăng quá mức ([PLAN §0.2](../PLAN.md)).

### 6.2 Thiết kế và ngưỡng

- V2 dùng lại CWE và vị trí của mọi candidate sau Aggregator từ lượt Haiku có context, kiểm chứng tĩnh trên cùng hàm và context bằng hai prompt của nhóm ([prompts_v2/](../prompts_v2/)). Pruner chỉ gắn nhận xét theo ID (trần 8.192 token); Validator (trần 4.096) chỉ bác khi bằng chứng ở dòng mã cụ thể chứng minh điều kiện cần bị phủ định hoặc guard chặn mọi đường liên quan. Mẫu giữ ít nhất một candidate tính là `vulnerable`.
- **Đối chứng:** lượt SEVEN đã có (cùng model, cùng 166 ID, cùng context).
- **Tiêu chí lượt đầy đủ (ghi trong git trước khi chạy pilot):** VPS tăng, số FN "bị loại hết" giảm, FPR tăng không quá 10 điểm phần trăm; không đạt thì báo kết quả âm.
- **Pilot 56 mẫu:** 28 FN nhóm 2–5 + 28 TN có idx nhỏ nhất ([danh sách ID](../configs/seven_verification_v2_pilot_ids.txt)). Ngưỡng pilot: tối đa 2 TN chuyển sai.

**Lưu ý trung thực về "khóa trước".** Review chéo ([review_rq3_pilot, mục c](review_rq3_pilot.md)) thấy câu "nhiều nhất 2 TN chuyển sai" xuất hiện lần đầu trong git ở commit `adda312` (2026-11-24 10:05), khoảng 22 phút **sau** lượt pilot (`run_at` 09:43), cùng commit với kết quả. Trước lượt chạy, git chỉ có tiêu chí FPR ≤ 10 điểm cho lượt đầy đủ. Không có nghĩa ngưỡng được chọn sau khi thấy kết quả, nhưng git không chứng minh được. Kết luận âm **không phụ thuộc** ngưỡng 2 TN: 19/28 TN chuyển sai tương đương FPR tăng khoảng 68 điểm trên tập TN của pilot, vượt xa tiêu chí 10 điểm có từ trước. Báo cáo ghi: "ngưỡng ghi cùng commit với kết quả".

### 6.3 Kết quả

Nguồn: `results/tables/seven_claude_haiku_verification_v2_pilot.json`; [error_analysis §5](error_analysis.md).

| Chỉ số (56 mẫu) | Giá trị |
|---|---|
| Mẫu có phán quyết | 56/56 (0 `unknown`) |
| FN → TP (cứu được) | **26/28** |
| TN → FP (chuyển sai) | **19/28** (giới hạn 2) |
| Pilot đạt? | **Không** (`passed: false`) |
| Pruner dừng `end_turn` | 47/47 (không còn cắt cụt) |
| Phán quyết issue của Validator | 117 giữ, 13 bác |
| Chi phí pilot | 94 lời gọi, 327.491 token vào, 91.173 token ra |

Đối chiếu hậu nghiệm trên pilot (các cặp được chọn theo lỗi của đối chứng nên tỷ lệ chỉ mô tả tập này):

| Phương án | FN → TP (28) | TN → FP (28) | P-C (12 cặp đủ) | Cả hai vế vulnerable | VPS (12 cặp) |
|---|---:|---:|---:|---:|---:|
| Haiku gốc | 0 | 0 | 0 | 0 | 0% |
| Giữ mọi candidate (quy tắc hậu nghiệm) | 28 | 19 | 1 | 11 | 8,33% |
| Kiểm chứng v2 | 26 | 19 | 1 | 11 | 8,33% |

V2 trùng quy tắc "giữ mọi candidate" ở **54/56 mẫu** (hai mẫu khác: 45 và 121, v2 vẫn bác hết). Nghĩa là trong thí nghiệm này v2 gần như thôi không loại candidate nào; thêm vào đó đây là đo hiệu ứng **tổng hợp** của cả thiết kế (đổi đầu vào, prompt, trần token), không quy được cho từng luật. Mới có 1 trong 12 cặp là P-C.

**Kết luận.** Hướng "chỉ bác khi có bằng chứng ở dòng cụ thể" cứu được FN (26/28) nhưng đổi 19/28 TN thành FP: đó là toàn bộ 19 TN có candidate, 9 TN còn lại không có candidate nào để giữ; chưa mở rộng sang 166 mẫu ([PLAN §0.2](../PLAN.md)). Bài học rút ra: nới cả khâu kiểm chứng làm mất khả năng phân biệt hai vế cặp. Vì vậy biến thể tiếp theo chỉ đổi **một luật** (6.4).

### 6.4 Validator v3: chỉ đổi luật "contradicted" (SEVEN, 166 mẫu)

**Thiết kế.** Giao thức, lệnh và ngưỡng được commit ở `7060023` **trước khi** chạy. Commit chưa push nên mốc thời gian chỉ theo git cục bộ. Một subagent model khác duyệt trước khi commit; repo không lưu dấu vết của lần duyệt.

- *Thay đổi.* Luật *Special Cases* gốc ("giả định bị `contradicted` → bác cả đường") được thay bằng: chỉ bác khi giả định đó là **điều kiện cần** để kích hoạt; nếu không thì xét theo các tiêu chí còn lại ([prompts_v3/](../prompts_v3/)). Prompt dựng lúc chạy bằng cách thay đúng một lần chuỗi cũ trong prompt gốc. 14 prompt còn lại giữ nguyên byte.
- *Cách chạy.* Phần đầu (MetaAgent → TriggerPlanner) phát lại từ trace của lượt gốc. Chỉ Pruner và Validator gọi API.
- *Đối chứng chính.* `ctx_prefix`: cùng cách phát lại, prompt Validator gốc.
- *Tiêu chí (cả ba).* P-C − P-R ≥ 22 (vượt cả hai lượt đối chứng); FP ≤ 27; số FN có candidate bị bác hết ≤ 34.

**Kết quả** ([error_analysis §11b](error_analysis.md); bảng `results/tables/seven_claude_haiku_v3.json`, `.compare.json`):

| Lượt | P-C | P-R | P-C − P-R | VPS | FPR | Recall | FN có candidate bị bác hết |
|---|---:|---:|---:|---:|---:|---:|---:|
| Đối chứng `ctx_prefix` | 21 | 2 | 19 | 22,89 | 22,89 | 45,78 | 38 |
| Lượt gốc | 24 | 3 | 21 | 25,30 | 24,10 | 49,40 | 35 |
| **v3** | **26** | 3 | **23** | **27,71** | 24,39 | 51,81 | **33** |

- **Đạt cả ba tiêu chí** sau 2 lần chạy lại theo giao thức, với mọi cách gán mẫu duy nhất còn `unknown` (idx 90, vế fixed). Cách gán bất lợi nhất cho P-C − P-R = 22, bằng đúng ngưỡng.
- **Kết luận phụ thuộc vào kết quả chạy lại.** Ở lượt đầu, 3 mẫu unknown do Validator bị cắt ở `max_tokens`, và chỉ 4/8 cách gán đạt.
- **Không có ý nghĩa thống kê.** McNemar mức mẫu: so với đối chứng 11 / 7, p ≈ 0,48; so với lượt gốc 7 / 6, p = 1,0. Mức tăng 4 cặp so với đối chứng chính, 2 cặp so với lượt gốc, trong khi hai lượt đối chứng đã chênh nhau 2 cặp.
- **Không thấy v3 làm mất khả năng phân biệt cặp như v2.** Số cặp cả hai vulnerable vẫn là 17 (3 cặp vào, 3 cặp ra), FPR gần như giữ nguyên.
- **Chưa tách được hiệu ứng của luật mới khỏi dao động khi gọi lại.** Đếm chuỗi thô, chỉ idx 131 rõ ràng giữ đường vì giả định bị bác "không cần". Ở 4/8 mẫu được cứu, Pruner không đánh dấu giả định nào bị bác. Output Pruner chỉ trùng nhau giữa hai lượt ở 4/144 mẫu.
- **Chi phí:** 296 lời gọi, 2,04M token vào, 0,74M token ra.

**Kết luận v3.** Đây là cải tiến có đối chứng cùng model, cùng ID, có tiêu chí ghi trước, và đạt tiêu chí. Bằng chứng còn yếu: 1 lượt, p ≈ 0,48, đối chứng chạy trước v3 11 ngày (không kiểm được model phía máy chủ có đổi không), cùng benchmark đã dùng để tìm ra lỗi. Báo cáo trình bày v3 là **"cải thiện nhỏ, phù hợp giả thuyết, chưa khẳng định"**.

### 6.5 Kết hợp OR(VulAgent, CoT): chọn trên SEVEN, kiểm tra trên PrimeVul (0 đồng)

Trên SEVEN, OR cho P-C − P-R = 26, so với 21 của VulAgent và 24 của CoT. Quy tắc được khóa trong commit `7060023`, rồi chấm trên PrimeVul 100 cặp ([error_analysis §11a](error_analysis.md)):

| | P-C − P-R | VPS | FPR | Recall |
|---|---:|---:|---:|---:|
| VulAgent | 6 | 6,12 | 30,30 | 35,71 |
| CoT | 13 | 13,00 | 15,00 | 28,00 |
| OR | 9 | 9,00 | 33,00 | 42,00 |

- **Không đạt** tiêu chí ≥ 14. So với CoT, OR tăng recall 14 điểm nhưng FPR tăng 18 điểm. So với VulAgent, cả hai đều tăng ít hơn: recall +6,29, FPR +2,70.
- Tập kiểm tra **không mù**: bảng chéo VulAgent × CoT trên PrimeVul đã được commit từ trước. Kết quả âm này chỉ cho thấy cách kết hợp chọn trên SEVEN không chuyển sang PrimeVul.

Hướng còn lại, chưa làm: lặp lượt v3 và đối chứng để đo phương sai; chạy v3 trên PrimeVul; nâng trần Pruner **và Validator** (idx 90 bị cắt cả 3 lần ở 4096) ([error_analysis §5](error_analysis.md)).

## 7. Biện luận

Chi tiết, ca đọc tay và bảng đầy đủ ở [discussion.md](discussion.md) (T5) và review chéo ở [review_rq3_pilot.md](review_rq3_pilot.md) (T6). Mục này chỉ tóm tắt.

### 7.1 Kết quả chính

Với Haiku, VulAgent **không hơn** CoT trên cả hai bộ dữ liệu, và chênh lệch chưa đạt ý nghĩa thống kê; VulAgent tốn khoảng 9–13 lần token ([discussion §6](discussion.md)).

| Metric (%) | SEVEN VulAgent | SEVEN CoT | PrimeVul VulAgent | PrimeVul CoT |
|---|---:|---:|---:|---:|
| ACC | 62,65 | 64,46 | 52,79 | 56,50 |
| F1 | 56,94 | 55,64 | 42,94 | 39,16 |
| FPR | 24,10 | 15,66 | 30,30 | 15,00 |
| P-C | 28,92 | 31,33 | 17,35 | 16,00 |
| P-R | 3,61 | 2,41 | 11,22 | 3,00 |
| VPS | 25,30 | 28,92 | 6,12 | 13,00 |

Nguồn: bốn bảng ở mục 5.1. Chi phí: SEVEN 9,19 lần token vào và 9,94 lần token ra của CoT; PrimeVul 13,46 và 9,73 lần; 9,3–9,6 lời gọi/mẫu so với 1 ([discussion §6](discussion.md), tính từ trường `cost`).

### 7.2 Ba ca (TP, candidate bị bác đúng, FN) và một cặp đảo nhãn

| Vai trò | Ca | Điều trace cho thấy | Nguồn |
|---|---|---|---|
| TP | SEVEN 71 | Chuỗi 4 giai đoạn chạy đúng thiết kế (mục 2), giữ CWE-89 | [discussion §5a](discussion.md) |
| Candidate bị bác đúng nhờ kiểm chứng | SEVEN 143/144 (`rds_tcp_kill_sock`, CWE-476) | 143 giữ vì "không có kiểm tra `tc->t_sock`"; 144 nêu cùng candidate và Validator bác, có trích guard `if (tc->t_sock)` ở L21 (bản vá chỉ bọc L22–24 trong khối `if` này). Lưu ý của discussion §5b: candidate CWE-476 ở 144 gộp ba nghi vấn và Pruner đã đánh `contradicted` một giả định khác, nên riêng luật Special Cases đã đủ để bác; chỉ nói Validator "có trích guard L21", không nói "bị bác vì L21" | [discussion §5b](discussion.md) |
| FN do kiểm chứng | SEVEN 79 (`add_input`, SQL injection có chủ ý) | Phát hiện đúng; Pruner bác giả định phụ A4 (driver chạy nhiều câu lệnh) và Validator bác cả đường theo luật Special Cases dù tự nêu đường tấn công còn lại | [discussion §5c](discussion.md) |
| Đảo nhãn PrimeVul | 206815/387149 (ImageMagick, CVE-2019-11598, CWE-125) | Cùng một tiền đề ("chỉ số pixel có vượt `colors` được không") được coi là không xảy ra ở vế vuln (bác lỗi thật) và là kẻ tấn công làm được ở vế fixed (giữ nghi vấn bản vá không nhắm tới) | [discussion §5d](discussion.md) |

Các ca là đọc tay, không đại diện thống kê. Trong cặp đảo nhãn, nhãn "FP" là theo nhãn PrimeVul; nhóm chưa kiểm với mã nguồn sau bản vá.

### 7.3 Ưu điểm (có số)

- **Truy vết được tới dòng mã:** mỗi mẫu có candidate kèm dòng, trạng thái từng giả định, lý do của Validator. Nhờ vậy phân loại được 42 FN SEVEN và 63 FN PrimeVul theo khâu. CoT chỉ để lại một đoạn suy luận.
- **Khi guard nằm trong hàm, khâu kiểm chứng trích đúng guard** (143/144, 165/166). Đây là ca đọc tay.
- **Recall cao hơn CoT:** SEVEN 49,40 so với 44,58; PrimeVul 35,71 so với 28,00; F1 cũng cao hơn ở cả hai bộ. Cái giá: FPR cao hơn (24,10 so với 15,66; 30,30 so với 15,00). Chênh recall là 4 mẫu trên 83 (SEVEN) và 35/98 so với 28/100 (PrimeVul), một lượt, chưa kiểm định riêng; không dùng để nói VulAgent hơn CoT (mục 7.1).
- Nhóm **không** phát biểu "khâu kiểm chứng giảm FP" (thiếu ablation, mục 5.6).

### 7.4 Nhược điểm (có số)

- **Loại nhầm lỗi đã phát hiện:** SEVEN 28/42 FN thuộc nhóm đã có candidate đúng CWE rồi bị loại; PrimeVul 18/63 FN nhóm 2–5 (đếm toàn bộ). Ngoài ra, trong 12/38 ca nhóm "lệch CWE" đã đọc tay, 5 ca nêu đúng chỗ và đúng cơ chế rồi bị loại, thêm 1 ca đúng chỗ tràn nhưng bản vá nằm ngoài hàm ([discussion §2](discussion.md)); 12 ca là quá ít để ngoại suy thành một con số cho cả 38 ca. Cơ chế hay gặp: Validator đòi bằng chứng ngoài phạm vi hàm. Điều này trái với mô tả phương pháp của paper (arXiv v1 mục 2.4: giữ đường khi không có guard rõ ràng, "forward uncertain cases without suppression"; ACL mục 3.4: chỉ loại khi sink bị guard chặn), nhưng trùng với hạn chế mà chính bản ACL nêu ở mục 9 Limitations: context thiếu hoặc nhiễu "may cause the validator to reject otherwise real issues due to missing supporting evidence" (đọc trên text PDF ACL ngày 2026-12-04).
- **Đảo nhãn trên PrimeVul** (P-R 11,22 so với 3,00 của CoT): trong 11 cặp đảo nhãn (đọc tay đủ 22 trace), ở 7 cặp **cùng một nghi vấn** bị phán quyết ngược nhau giữa hai vế gần như giống hệt ([discussion §1](discussion.md)). Hai lời gọi riêng cho hai vế, không đặt `temperature`.
- **Cắt cụt ở trần 4096:** 73/186 output Pruner trên PrimeVul, 37–41/144 trên SEVEN (hai lượt có lưu `stop_reason`). Văn bản cụt vẫn được chuyển nguyên cho Validator. Nhóm bị cắt có FPR 48,5% so với 22,6%, nhưng không quy được nhân quả vì hàm trong nhóm bị cắt dài gấp khoảng 2 lần theo trung bình (8.268 so với 4.065 ký tự; theo trung vị 3.099 so với 2.245) ([discussion §3](discussion.md)).
- **Định vị lỗi kém trên PrimeVul:** chỉ 16/35 TP giữ đúng số CWE nhãn (46%), so với 30/41 (73%) trên SEVEN. CoT theo cùng cách đếm: 9/28 (32%) trên PrimeVul và 31/37 (84%) trên SEVEN, tức đây không phải điểm VulAgent kém hơn CoT trên PrimeVul. Metric theo mẫu vì vậy đánh giá VulAgent cao hơn mức nó định vị đúng lỗi ([discussion §4](discussion.md)).
- **Không ổn định giữa các lượt:** chạy lại riêng Pruner + Validator đổi 14/166 phán quyết, VPS dao động 2,4 điểm ([error_analysis §8](error_analysis.md)).
- **Chi phí:** gấp 9–13 lần token so với CoT, trong khi VPS, ACC và FPR đều không tốt hơn ở cả hai bộ (recall và F1 cao hơn; P-C trên PrimeVul hơn đúng 1 cặp).

VulAgent và CoT không khác nhau ở chỗ "ai tìm ra lỗi" mà ở **ngưỡng giữ một nghi vấn**: VulAgent sinh khoảng 3 candidate mỗi mẫu có candidate và chỉ cần giữ một là mẫu thành vulnerable; vì vậy "đúng" trên vế vuln nhờ phát hiện phụ và "sai" trên vế fixed vì cùng loại phát hiện phụ ([discussion §4](discussion.md), đọc tay 20 ca cộng đếm toàn bộ).

### 7.5 Threats to validity

Đầy đủ ở [discussion §7](discussion.md). Các điểm chính:

1. **Khác model:** Haiku so với GPT-4o/DeepSeek/Qwen3; kết luận "không hơn CoT" chỉ đúng cho Haiku với prompt gốc, và các cơ chế ở mục 7.4 có thể nặng hay nhẹ khác với model khác.
2. **Một lượt mỗi cấu hình**, không đặt `temperature`. Chênh VPS SEVEN giữa VulAgent và CoT (3,6 điểm) cùng cỡ nhiễu đã đo (2,4 điểm). Chênh PrimeVul (6,9 điểm) lớn hơn nhưng chưa có số đo nhiễu cho PrimeVul.
3. **SEVEN chỉ 83 cặp**, 1 cặp ≈ 1,2 điểm. PrimeVul chỉ tập con 100/435 cặp, **không context**; paper nêu 304/435 cặp có context ([source_audit §7.4](source_audit.md): pipeline PrimeVul GPT-4o của repo gốc không dùng context nhưng điều kiện từng bảng của paper chưa xác minh), nên không so trực tiếp với số 435 cặp.
4. **Prompt CoT do nhóm tự viết**, có thể mạnh hơn CoT của paper.
5. **Trần 4096 token** cắt 26–39% output Pruner; kết quả ở 16.000 token chỉ có 3 mẫu.
6. **Nhiễm dữ liệu huấn luyện:** CVE PrimeVul (2008–2022) và mã SEVEN công khai trước khi model được huấn luyện; chưa có bằng chứng theo chiều nào.
7. **Chất lượng nhãn:** nhãn mức hàm theo commit vá; có ca bản vá nằm ngoài hàm (210420); một số FP ở vế fixed có thể là lỗi còn sót thật (387149, 477975, 267917), chưa kiểm với mã upstream.
8. **Pilot v2 chọn mẫu theo lỗi** và ngưỡng 2 TN được commit cùng lúc với kết quả (mục 6.2).
9. **Đọc tay chỉ phủ một phần:** 22/22 trace đảo nhãn, 12/38 ca lệch CWE, 10/41 (SEVEN) và 10/42 (PrimeVul) mẫu khác phán quyết. Mọi tỷ lệ "N/M ca" là của tập đã đọc.
10. McNemar theo mẫu coi mẫu độc lập dù chúng thuộc cặp; metric chính tính theo cặp. Chưa có kiểm định theo cặp (ví dụ bootstrap) ([review_rq3_pilot, mục d](review_rq3_pilot.md)).

### 7.6 Demo

Kịch bản ở [demo_script.md](demo_script.md) (T4, bản nháp 2026-12-04; video dự phòng chưa quay). Cặp 71/72 chạy trực tiếp: lượt thử 2026-12-04 mất 36,3 giây, 14 lời gọi Haiku, phán quyết khớp lượt chính (71 vulnerable CWE-89, 72 benign); cộng ca 143/144 và ca FN 79 từ trace có sẵn ([error_analysis §4](error_analysis.md)). Xem trace: `python3 scripts/show_trace.py results/raw/seven_claude_haiku/traces/71_L71.json`.

## 8. Tái lập

### 8.1 Môi trường và commit

| Mục | Giá trị |
|---|---|
| Repo gốc | `https://github.com/HotFrom/VulAgent`, commit `065467c5130c25addb312da69d7238582c8c93b2`, clone vào `vulagent/upstream/VulAgent` (gitignore); trên Windows clone với `-c core.autocrlf=false` |
| Python | ≥ 3.10; phần offline chỉ dùng thư viện chuẩn; thư viện `anthropic` chỉ cần khi chạy `--backend api --provider anthropic` (`openai` khi `--provider dashscope`) |
| Commit lúc soạn báo cáo | `94fa1a7` (`main`); lượt v3 chạy ở `7060023`, kết quả ghi ở `72cb6bd` (nhánh `vulagent-tc4-v3-or`) `[CHƯA CHỐT: commit nộp bài]` |
| Commit của từng lượt chạy | RQ3 không context `3b4a4d1`; RQ3 tách biến `59039d3`; CoT + PrimeVul `fc236cb`; kết quả phụ 16.000 token `daa262b`; pilot v2 và kết quả: `adda312` (theo [error_analysis](error_analysis.md) và [review_rq3_pilot](review_rq3_pilot.md)); lượt SEVEN gốc: `[CHƯA CHỐT: commit mã của lượt 2026-11-24; run_meta.json không ghi commit]` |
| Dữ liệu thô | `results/raw/` bị gitignore; chia sẻ qua `vulagent_raw_2026-12-01.zip`, sha256 `444BC96AE08147C8AB4DCAF46E405082FF26D73394A7290950B4F9E9058C337E` ([review_rq3_pilot](review_rq3_pilot.md)). Zip này lập trước lượt v3 và OR, nên thiếu kết quả của các lượt đó. Phần thiếu nằm ở zip bổ sung `vulagent_raw_2026-12-06_bosung.zip` (4,9 MB, 888 mục, sha256 `8998bc332f649868fb87d19af79dfefb7bc490faf7d3fe9087ec8b7a8ec3b3f1`).

Zip bổ sung gồm `seven_claude_haiku_v3/`, `seven_or_vulagent_cot/`, `primevul100_or_vulagent_cot/`, `seven_claude_haiku_ctx_prefix{,_parts}/` và bản đủ 166 mẫu của `rq5_claude_haiku_vulagent/`.

Cách dùng: từ thư mục `vulagent/`, bung zip 12-01 trước rồi bung zip bổ sung, cho ghi đè. Cả hai zip đều có đường dẫn bắt đầu bằng `results/raw/`. |
| API key | Đọc từ biến môi trường / `.env` (mẫu [.env.example](../.env.example)), không commit |

### 8.2 Lệnh (không tốn phí; lệnh gọi API ở 8.3)

```bash
cd vulagent
python3 -m unittest discover -s tests          # 131 test ở commit 72cb6bd (112 ở 94fa1a7), offline
U=upstream/VulAgent
D="$U/Quickly reproduce the experiment/seven_test_with_idx_context_cleaned.jsonl"
# kiểm chứng số công bố (replay output Qwen3, 0 đồng)
python3 scripts/run_pipeline.py --data "$U/Dataset/SEVEN_context/test_with_idx_context_cleaned.jsonl" \
    --replay-dir "$U/VulAgent_Seven/With contetxt/Qwen3" --out results/raw/replay_seven_qwen3
# tạo lại bảng từ kết quả thô
python3 scripts/metrics.py --gt "$D" --pred results/raw/seven_claude_haiku/predictions.jsonl --out results/tables/seven_claude_haiku
python3 scripts/metrics.py --gt "$D" --pred results/raw/seven_claude_haiku_cot/predictions.jsonl --out results/tables/seven_claude_haiku_cot
python3 scripts/analyze_errors.py --gt "$D" --run results/raw/seven_claude_haiku --out results/tables/seven_claude_haiku.errors
# PrimeVul tập con 100 cặp (tạo lại: sha256 48e13541…7df7ce)
python3 scripts/make_subset.py
python3 scripts/metrics.py --gt data/primevul_subset100.jsonl --pred results/raw/primevul100_claude_haiku/predictions.jsonl --out results/tables/primevul100_claude_haiku
# RQ5, pilot v2 và thống kê biện luận
python3 scripts/convert_rq5_published.py
python3 scripts/compare_verification.py --gt "$D" --baseline results/raw/seven_claude_haiku \
    --run results/raw/seven_claude_haiku_verification_v2_pilot --pilot --out results/tables/seven_claude_haiku_verification_v2_pilot.json
python3 scripts/analyze_discussion.py review
# Tiêu chí 4: chấm Validator v3 so với đối chứng ctx_prefix (lượt chạy ở 8.3)
python3 scripts/metrics.py --gt "$D" --pred results/raw/seven_claude_haiku_v3/predictions.jsonl --out results/tables/seven_claude_haiku_v3
python3 scripts/compare_runs.py --gt "$D" --base results/raw/seven_claude_haiku_ctx_prefix --run results/raw/seven_claude_haiku_v3 \
    --extra-base results/raw/seven_claude_haiku --out results/tables/seven_claude_haiku_v3.compare.json
# Tiêu chí 4: kết hợp OR (0 đồng), lệnh đầy đủ ở PLAN §0.2 mục B
python3 scripts/combine_predictions.py --a results/raw/primevul100_claude_haiku/predictions.jsonl \
    --b results/raw/primevul100_claude_haiku_cot/predictions.jsonl --rule or --out-dir results/raw/primevul100_or_vulagent_cot
```

Các lệnh đầy đủ cho từng bảng ở [error_analysis](error_analysis.md) (§6–§10) và [README](../README.md) (có bản PowerShell cho Windows và phiếu kiểm tra 9 bước). Cách kiểm "bảng tạo lại trùng bảng đã commit": so JSON bằng `json.load` và CSV theo byte (xem [PLAN §0.4 T1](../PLAN.md)). Review chéo trên Windows 11 tạo lại trùng 8 bảng ([review_rq3_pilot, mục a](review_rq3_pilot.md)): `seven_claude_haiku{,_noctx,_noctx_prefix,_ctx_prefix}`, `seven_claude_haiku_cot`, ba bảng PrimeVul.

### 8.3 Lệnh chạy model thật (tốn phí; chỉ chạy sau khi nhóm duyệt)

```bash
# Tiêu chí 4: Validator v3, SEVEN 166 mẫu (~290 lời gọi Pruner + Validator, khoảng 2M token vào / 0,7M ra)
python3 scripts/run_pipeline.py --data "$D" --out results/raw/seven_claude_haiku_v3 --backend api --provider anthropic \
    --reuse-prefix-from results/raw/seven_claude_haiku --validator-rule v3 --limit 166 --confirm-paid
python3 scripts/run_pipeline.py --data "$D" --out results/raw/<tên> \
    --backend api --provider anthropic --confirm-paid --limit 166     # VulAgent, SEVEN
python3 scripts/run_pipeline.py --mode cot --data "$D" --out results/raw/<tên> \
    --backend api --provider anthropic --confirm-paid --limit 166     # baseline CoT
# --skip context: bỏ context (RQ3);  --reuse-prefix-from <dir>: giữ output MetaAgent→TriggerPlanner
```

Chạy thử `--limit 2` trước. Chạy lại cùng lệnh và cùng thư mục để tiếp tục các dòng còn thiếu.

### 8.4 Chi phí từng lượt

Token cộng từ trường `cost` của mọi dòng `predictions.jsonl` (gồm cả bản ghi chạy lại). **Trường `cost` không tính token của lời gọi lỗi** (backend ném lỗi trước khi đọc `usage`), nên tổng thực tế cao hơn ở các lượt có lỗi ([error_analysis §9c](error_analysis.md)). Chi phí tiền (USD) `[CHƯA CHỐT: nhóm chưa ghi hóa đơn thực tế; không ước lượng ở đây]`.

| Lượt | Thư mục `results/raw/` | Lời gọi | Token vào | Token ra | Nguồn |
|---|---|---:|---:|---:|---|
| VulAgent SEVEN có context (lượt gốc) | `seven_claude_haiku` | 1.540 | 6,15M | 1,86M | tính từ `predictions.jsonl`; token cũng ở error_analysis §9c |
| RQ3: không context, chạy lại toàn bộ | `seven_claude_haiku_noctx` | 1.535 (+16 lời gọi lỗi: 48k vào, 19k ra) | 5,83M | 1,82M | error_analysis §6 |
| RQ3: không context, chỉ Pruner + Validator | `seven_claude_haiku_noctx_prefix` | 288 + 4 chạy lại | 1,68M | 0,70M | error_analysis §7 |
| RQ3: có context, chỉ Pruner + Validator | `seven_claude_haiku_ctx_prefix` | 288 + 2 chạy lại | 1,96M | 0,69M | error_analysis §8 |
| CoT SEVEN | `seven_claude_haiku_cot` | 166 | 668.912 | 187.141 | error_analysis §9c |
| VulAgent PrimeVul (lượt chính + chạy lại) | `primevul100_claude_haiku_parts`, `primevul100_claude_haiku` | 1.925 | 10,84M | 2,78M | error_analysis §9c |
| CoT PrimeVul | `primevul100_claude_haiku_cot` | 200 | 805.417 | 285.799 | error_analysis §9c |
| Kết quả phụ 16.000 token | `primevul100_claude_haiku_fallback16k` | 29 | 549.729 | 94.784 | error_analysis §9c |
| Pilot v2 | `seven_claude_haiku_verification_v2_pilot` | 94 | 327.491 | 91.173 | `seven_claude_haiku_verification_v2_pilot.json` |
| RQ5 Direct (Haiku) | `rq5_claude_haiku_direct` | 166 | 598.815 | 190.144 | error_analysis §10b (cộng trường `cost`) |
| RQ5 VulTrial (Haiku) | `rq5_claude_haiku_vultrial` | 501 (498 + 3 chạy lại idx 161) | 1.033.335 | 326.996 | error_analysis §10b |
| RQ5 VulAgent-oracle (Haiku) | `rq5_claude_haiku_vulagent` | 502 (gồm 2 lần Pruner bị cắt) | 2.502.617 | 791.035 | error_analysis §10b (khớp `run_meta_part{1,2,3}.json`) |
| Validator v3 (chỉ Pruner + Validator) | `seven_claude_haiku_v3` | 288 + 6 + 2 chạy lại | 2.044.459 | 743.293 | error_analysis §11b (cộng `cost_totals` của 3 `run_meta`) |
| Kết hợp OR trên SEVEN và PrimeVul | `seven_or_vulagent_cot`, `primevul100_or_vulagent_cot` | 0 | 0 | 0 | tổ hợp hai lượt đã có |

Số lời gọi trong trường `cost` của các lượt `*_prefix` đã cộng cả lời gọi phát lại (1.540); bảng trên chỉ ghi lời gọi API thật như error_analysis. Tham chiếu: paper nêu trung bình 8,83 lời gọi LLM và 7.036,95 token output mỗi mẫu (arXiv v1 Sec 3.2, [source_audit §7.5](source_audit.md)); nhóm đo khoảng 9,3 lời gọi/mẫu và 11,2k token ra/mẫu trên SEVEN (1,86M/166), khác model và cách đếm nên chỉ để tham khảo.

### 8.5 Người khác tái lập từ đầu

1. Clone repo nhóm đúng commit, clone repo gốc (mục 8.1), tạo venv, chạy test.
2. Bung zip dữ liệu thô vào `results/raw/` (không đặt tiền tố `results/raw/` thừa).
3. Chạy các lệnh `metrics.py` ở 8.2, so `git status --short results/tables` không in gì.
4. Nếu muốn chạy lại model: dùng key riêng, `--limit 2` trước. Kết quả sẽ **không trùng byte** (backend không đặt `temperature`), chỉ trùng trong cỡ nhiễu ở mục 5.3.

## 9. Thông tin chưa chốt

| Mục | Trạng thái |
|---|---|
| Tên thành viên A / B / C (AGENT.md §6) | `[CHƯA CHỐT: A=…, B=…, C=…]` |
| Hạn nộp báo cáo, ngày thuyết trình | `[CHƯA CHỐT: hạn nộp đề tài, ngày seminar]` ([ROADMAP](../../ROADMAP.md)) |
| Hình thức demo (trực tiếp hay video), thời lượng, file phải nộp | `[CHƯA CHỐT]` ([REQUIREMENTS](../REQUIREMENTS.md)) |
| Kịch bản demo (T4) | có bản nháp [demo_script.md](demo_script.md); video dự phòng và diễn tập hai lần `[CHƯA CHỐT]` |
| Chi phí tiền thực tế (USD) | `[CHƯA CHỐT]` |
| Ablation ACL Table 2 | `[CHƯA CHỐT: chạy hay không, PLAN T8]` |
| Biến thể thứ hai của cải tiến | `[CHƯA CHỐT]` |
| Commit nộp bài; commit mã của lượt SEVEN gốc | `[CHƯA CHỐT]` |
| Tên bốn Phase trong paper | đã kiểm 2026-12-04 trên HTML arXiv v1 (mục 2.1–2.4) và text PDF ACL (mục 3.1–3.4); xem mục 2 |
| Hai dòng CoT của paper (Table 1, mục 5.1) | đã kiểm 2026-12-04: HTML arXiv v1 và text PDF ACL in cùng số |
| Số RQ4 của paper (cột "Paper", mục 5.4) | đã kiểm 2026-12-04 với Table 4 trên HTML arXiv v1, 27/27 ô khớp |
| Cách dẫn bài (tác giả đứng đầu, tên bài) | `[CẦN KIỂM TRA NGUỒN]`: arXiv v1 ghi Ziliang Wang đứng đầu, tên bài như ở [REQUIREMENTS](../REQUIREMENTS.md); trang đầu PDF ACL có tên bài khác ("VulAgent: Hypothesis-Validation Driven Multi-Agent Architecture for Vulnerability Detection") và thứ tự tác giả trích từ text PDF bắt đầu bằng Ge Li. Chưa đối chiếu với bản ghi ACL Anthology, nên "Wang et al." ở phần Tóm tắt mới chắc cho bản arXiv |
| Tài liệu tham khảo ngoài paper | Không đưa vào báo cáo; danh sách ở [references/kien_thuc_can_hoc.md](../references/kien_thuc_can_hoc.md) chưa tra cứu. Nếu cần trích, ghi `[CẦN KIỂM TRA NGUỒN]` |
| Review chéo báo cáo | chưa |

**Ghi chú đối chiếu số.** Ngày 2026-12-04, số "nhóm chạy" ở mục 5.0–5.5 và 7.1 được so với `results/tables/*.json` bằng mã Python (P-C, P-R, VPS, FPR, F1, ACC, TP/FP/FN/TN, per-CWE, pilot): không có số nào lệch với [error_analysis](error_analysis.md). Chỗ cần chú ý: (1) VPS của RQ5 VulAgent công bố là 22,98 (in), 22,90 ([source_audit §7.7](source_audit.md)) và 22,89 (số đếm); báo cáo dùng 22,89 như error_analysis §10a; (2) PLAN ghi "~1.550 lời gọi" cho một lượt SEVEN, trong khi trường `cost` cho 1.540; (3) chi phí RQ5 Haiku mục 8.4 tính từ `predictions.jsonl`, khác ghi chú "chưa ghi lại" trong error_analysis §10b.

**Ghi chú duyệt độc lập (2026-12-04, không gọi API).** Đã kiểm: (a) số ở mục 5.0–5.5, 6.3, 7.1, 7.3–7.4 tính lại từ `results/tables/*.json`; McNemar và số mẫu đổi phán quyết tính lại thẳng từ `predictions.jsonl`; số lời gọi và token mục 8.4 cộng lại từ trường `cost` (gồm thư mục `*_parts`): không số nào lệch. (b) Chạy `metrics.py`, `analyze_errors.py`, `compare_verification.py --pilot` vào thư mục tạm: 20 file tạo lại trùng bảng đã commit; `make_subset.py` ra đúng sha256 `48e13541…7df7ce`; lệnh replay ra 73 / 64 / 29. (c) Sáu commit ở 8.1 và hai mốc giờ ở 6.2 khớp `git log` và `run_meta.json`. Chỗ đã sửa trong bản này: số test (112, không phải 87); tên bốn giai đoạn theo paper (mục 2) và hai dòng thêm ở bảng mục 3; Sec 4.3 thay cho Sec 4.2 (mục 1); câu tóm tắt về cỡ nhiễu và về kịch bản demo; diễn đạt 143/144 theo lưu ý của discussion §5b (mục 7.2); câu "gần như toàn bộ TN" (mục 6.3); câu ngoại suy nhóm "lệch CWE", số CoT cạnh tỷ lệ giữ đúng CWE, câu "không có metric chính nào tốt hơn" và chỗ dẫn mục Limitations của ACL (mục 7.4); FPR ở RQ3 (mục 5.3); điều kiện ra `unknown` và cách đếm 7 mẫu PrimeVul (mục 4.4); `effort` (mục 4.3). Ba chỗ `[CẦN KIỂM TRA NGUỒN]` về số paper đã đối chiếu với nguồn gốc tải lại. Chưa kiểm: số 671/927 (mục 4.3), các kết luận đọc tay trong discussion (chỉ kiểm có đúng chỗ trong tài liệu, không đọc lại trace ngoài cặp 71/72), số tiền thực tế.