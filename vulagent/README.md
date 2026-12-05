# Đề tài VulAgent — phát hiện lỗ hổng mã nguồn bằng lập và kiểm chứng giả thuyết

**Trạng thái (2026-11-30): đã chạy bằng `claude-haiku-5-5` SEVEN 166 mẫu (RQ1, RQ3 ba nhánh), baseline CoT trên SEVEN và PrimeVul tập con 100 cặp (VulAgent + CoT); có bảng RQ2/RQ4, phân tích lỗi và pilot cải tiến v2 (kết quả âm); 2026-12-05 thêm Validator v3 một luật (đạt tiêu chí đăng ký trước, chưa có ý nghĩa thống kê) và kết hợp OR(VulAgent, CoT) (âm trên PrimeVul), xem `docs/report.md` §6; còn demo, biện luận, báo cáo/slide. Việc đang chia cho thành viên: [PLAN.md §0.4](PLAN.md); trạng thái theo tiêu chí chấm: [PLAN.md §0.1](PLAN.md).** Quy tắc chung: [../AGENT.md](../AGENT.md). Tài liệu: [docs/source_audit.md](docs/source_audit.md), [experiment_manifest.yaml](experiment_manifest.yaml), [docs/reproduction_contract.md](docs/reproduction_contract.md), [docs/reproduction_plan.md](docs/reproduction_plan.md) (C0–C5). Mã: [src/pipeline.py](src/pipeline.py), [src/llm.py](src/llm.py), [src/schema.py](src/schema.py), [scripts/run_pipeline.py](scripts/run_pipeline.py), [scripts/show_trace.py](scripts/show_trace.py), [scripts/metrics.py](scripts/metrics.py), [tests/](tests/). Repo gốc clone cô lập ở `upstream/` (gitignore, không commit — có key nhúng cứng, không dùng).

## Chạy thử (0 đồng, cần clone repo gốc vào `upstream/VulAgent`, commit `065467c`)

```bash
cd vulagent
python3 -m unittest discover -s tests
U=upstream/VulAgent
python3 scripts/run_pipeline.py --data "$U/Dataset/SEVEN_context/test_with_idx_context_cleaned.jsonl" \
    --replay-dir "$U/VulAgent_Seven/With contetxt/Qwen3" --out results/raw/replay_seven_qwen3
python3 scripts/metrics.py --gt "$U/Dataset/SEVEN_context/test_with_idx_context_cleaned.jsonl" \
    --pred results/raw/replay_seven_qwen3/predictions.jsonl --out results/tables/replay_seven_qwen3
python3 scripts/show_trace.py results/raw/replay_seven_qwen3/traces/71_L71.json   # đọc một ca
```

`--backend replay` phát lại output từng agent mà repo gốc đã công bố; đó **không** phải kết quả nhóm chạy model. Chạy model thật: `--backend api --confirm-paid` cùng `--limit`/`--ids`, sau khi nhóm chốt key và ngân sách (xem [docs/reproduction_plan.md](docs/reproduction_plan.md) C1). Cờ `--max-tokens N` (chỉ với `--backend api`) nâng trần token output mỗi lời gọi so với mặc định 4096 của mọi lượt đã chạy — dùng nó là lệch điều kiện, phải ghi rõ khi báo cáo (giá trị được lưu ở `run_meta.json` và `provenance`).

## Chạy trên Windows (PowerShell)

Hướng dẫn này **chưa được thử trên máy Windows thật**. Bằng chứng tự động là job `windows-latest` của CI [../.github/workflows/tests.yml](../.github/workflows/tests.yml): chạy unit test, self-test và `--help` của các script, kiểm file prompt checkout ra không chứa CR. CI không chạy replay vì không clone `upstream/`.

**Yêu cầu:** Python ≥ 3.10 (khi cài, chọn "Add python.exe to PATH"), Git for Windows. Trong PowerShell dùng `python` thay cho `python3`; nếu `python` không có trong PATH thì dùng `py -3`.

**Clone repo gốc với `core.autocrlf=false`.** Git for Windows mặc định `core.autocrlf=true`, tức đổi LF thành CRLF khi checkout. Dữ liệu và prompt của repo gốc được băm sha256 theo byte ([experiment_manifest.yaml](experiment_manifest.yaml), `run_meta.json`), nên CRLF làm lệch mã băm. Repo của nhóm đã có [../.gitattributes](../.gitattributes) ép LF, nhưng repo gốc thì không.

```powershell
cd vulagent
git clone -c core.autocrlf=false https://github.com/HotFrom/VulAgent upstream/VulAgent
git -C upstream/VulAgent checkout 065467c
git -C upstream/VulAgent ls-files --eol | Select-String "w/crlf"   # phải không in gì
```

Nếu đã lỡ clone theo cách thông thường, cách đơn giản và chắc chắn là xóa thư mục rồi clone lại bằng lệnh trên: `Remove-Item -Recurse -Force upstream/VulAgent`.

**Môi trường ảo.** Phần offline chỉ dùng thư viện chuẩn; `anthropic`/`openai` chỉ cần khi chạy `--backend api`.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install anthropic openai
```

Nếu PowerShell chặn script kích hoạt, chạy `Set-ExecutionPolicy -Scope Process RemoteSigned` (chỉ có hiệu lực trong cửa sổ hiện tại) rồi kích hoạt lại.

**Khối "Chạy thử" bằng PowerShell.** Dấu backtick (`` ` ``) ở cuối dòng là ký tự nối dòng, phải là ký tự cuối cùng của dòng; cũng có thể viết mỗi lệnh trên một dòng.

```powershell
python -m unittest discover -s tests
$U = "upstream/VulAgent"
python scripts/run_pipeline.py --data "$U/Dataset/SEVEN_context/test_with_idx_context_cleaned.jsonl" `
    --replay-dir "$U/VulAgent_Seven/With contetxt/Qwen3" --out results/raw/replay_seven_qwen3
python scripts/metrics.py --gt "$U/Dataset/SEVEN_context/test_with_idx_context_cleaned.jsonl" `
    --pred results/raw/replay_seven_qwen3/predictions.jsonl --out results/tables/replay_seven_qwen3
python scripts/show_trace.py results/raw/replay_seven_qwen3/traces/71_L71.json
```

Các khối bash khác trong repo chuyển theo cùng quy tắc: `python3` → `python`, `DATA='...'` → `$DATA = '...'`, `\` cuối dòng → backtick. Cách kiểm "bảng tạo lại trùng bảng đã commit" chạy được trên mọi hệ điều hành ở [PLAN.md §0.4 T1](PLAN.md#t1--dựng-môi-trường-và-kiểm-tra-tái-lập).

**File `.env`:** `Copy-Item .env.example .env`, sửa bằng trình soạn thảo và lưu dạng UTF-8 (Notepad trên Windows 10/11 mặc định UTF-8). Không tạo `.env` bằng `echo ... > .env` trong Windows PowerShell 5.1, vì lệnh đó ghi UTF-16.

### Phiếu kiểm tra trên Windows (không tốn phí, không cần kết quả thô)

Làm lần lượt từ `vulagent/` sau khi clone `upstream` và kích hoạt venv như trên. Mỗi bước có giá trị mong đợi đo trên macOS ngày 2026-12-01; bước nào lệch thì dừng và chép nguyên thông báo lỗi.

| # | Lệnh | Mong đợi |
|---|---|---|
| 1 | `python --version` | 3.10 trở lên |
| 2 | `python -m unittest discover -s tests` | `Ran 87 tests` … `OK` |
| 3 | `git -C upstream/VulAgent ls-files --eol \| Select-String "w/crlf"` | không in gì |
| 4 | Lệnh `run_pipeline.py` trong khối "Chạy thử" ở trên, thư mục `--out` chưa tồn tại | `Đã chạy 166 mẫu (replay). Quyết định: {'benign': 73, 'vulnerable': 64, 'unknown': 29}` |
| 5 | `(Get-FileHash -Algorithm SHA256 results/raw/replay_seven_qwen3/predictions.jsonl).Hash` | `782C0CF33703AC7797BE0EDA57B860012F4A0D6B547DCE8675B1D57AFEA51EE2` (trùng tức là file ghi ra giống macOS từng byte, không có CRLF) |
| 6 | Lệnh `metrics.py` trong khối "Chạy thử", rồi `git status --short results/tables` | `git status` không in gì (bảng tạo lại trùng bảng đã commit) |
| 7 | `python scripts/show_trace.py results/raw/replay_seven_qwen3/traces/71_L71.json` | in trace có tiếng Việt, không lỗi mã hóa |
| 8 | `python scripts/metrics.py --selftest > selftest_out.txt; $LASTEXITCODE` | `0` (kiểm in tiếng Việt khi stdout bị chuyển hướng); xóa `selftest_out.txt` sau đó |
| 9 | `python scripts/make_subset.py --out results/raw/t1_check/s.jsonl --pairs-out results/raw/t1_check/p.txt` | dòng có `sha256=48e13541f88b5ba6d9d8b41347bcc325c9bd3e5ee22fe93dcf9331384e7df7ce` |

Báo lại: phiên bản Windows, PowerShell, Python, Git; bước nào đạt, bước nào lệch; ghi một dòng vào nhật ký [../ROADMAP.md](../ROADMAP.md). Phần chưa kiểm được bằng phiếu này: lượt gọi API thật và khóa file của lượt kiểm chứng v2 (khóa đã có test hai tiến trình trong bước 2).

## RQ5 — oracle-CWE trên SEVEN (thí nghiệm riêng)

RQ5 cho model biết sẵn CWE đúng (trường `cwe` của bản ghi) rồi so ba cách theo `upstream/VulAgent/Ablation_study_RQ5/`: `vulagent-oracle` (TriggerPlanner → UnifiedPruner → FinalValidator, 3 lời gọi/mẫu), `direct-oracle` (1 lời gọi) và `vultrial-oracle` (Code Author → Moderator → Review Board, 3 lời gọi). Đây là thí nghiệm **oracle**: CWE thật nằm trong prompt, nên không gộp số với RQ1–RQ4. Mỗi chế độ ghi vào một thư mục `--out` riêng; script từ chối ghi lẫn với chế độ khác. Prompt Direct/VulTrial được trích lúc chạy từ script gốc bằng `ast` (kiểm sha256 file nguồn trước), không chép vào repo. Lỗi LLM, output bị cắt hoặc thiếu phán quyết ra `unknown`, không ra benign; các điểm khác mã gốc ghi trong docstring của `src/pipeline.py`.

Phát lại output tác giả công bố (0 đồng) để kiểm phần parse/quyết định: thêm `--replay-dir "$R/Direct_Evaluation_results"` (hoặc `result_vulagent`, `vultrial_oracle_results`) và bỏ các cờ API. Chạy thật **tốn phí** (166 mẫu ≈ 498 / 166 / 498 lời gọi), chỉ chạy sau khi nhóm duyệt số mẫu và token:

```bash
R=upstream/VulAgent/Ablation_study_RQ5
python3 scripts/run_pipeline.py --mode vulagent-oracle --data "$R/test_with_idx_context_cleaned.jsonl" \
    --out results/raw/rq5_claude_haiku_vulagent --backend api --provider anthropic --confirm-paid --limit 166
python3 scripts/run_pipeline.py --mode direct-oracle --data "$R/test_with_idx_context_cleaned.jsonl" \
    --out results/raw/rq5_claude_haiku_direct --backend api --provider anthropic --confirm-paid --limit 166
python3 scripts/run_pipeline.py --mode vultrial-oracle --data "$R/test_with_idx_context_cleaned.jsonl" \
    --out results/raw/rq5_claude_haiku_vultrial --backend api --provider anthropic --confirm-paid --limit 166
```

Chấm như các lượt khác: `python3 scripts/metrics.py --gt "$R/test_with_idx_context_cleaned.jsonl" --pred <out>/predictions.jsonl --out results/tables/<tên>`.

## Validator v3 (đổi một luật)

Cờ `--validator-rule v3` (mặc định `upstream`) chỉ đổi luật `contradicted` trong prompt FinalValidatorAgent: thay đúng một lần dòng trong `prompts_v3/special_cases_old.txt` bằng `prompts_v3/special_cases_v3.txt`, các prompt khác giữ nguyên byte; chuỗi cũ không xuất hiện đúng 1 lần thì dừng. Chỉ dùng với `--mode vulagent --backend api` (nên kèm `--reuse-prefix-from` để chỉ chạy lại Pruner + Validator). `run_meta.json` ghi khóa `validator_rule`, provenance từng mẫu ghi `validator_rule_v3`. Chi tiết ở [prompts_v3/README.md](prompts_v3/README.md).

## Kết hợp OR(VulAgent, CoT)

`scripts/combine_predictions.py` kết hợp hai file `predictions.jsonl` cùng tập idx theo `--rule or|and` (`--unknown-policy fallback` lấy nguồn kia khi một nguồn `unknown`) và ghi `predictions.jsonl` + `combine_meta.json` để chấm bằng `metrics.py`; `--gt GT --mcnemar P1 P2` tính McNemar chính xác hai phía mức mẫu. Giao thức và lệnh ở [PLAN §0.2](PLAN.md).

`scripts/compare_runs.py --gt GT --base RUN0 --run RUN1 [--extra-base RUN2] --out X.compare.json` so hai lượt chạy trên cùng tập mẫu. Kết quả gồm:
- số đếm mức mẫu và mức cặp;
- số FN có candidate bị bác hết;
- bảng chuyển trạng thái từng cặp;
- McNemar;
- số output Validator nhắc giả định "không cần".

Script này dùng để chấm Validator v3 (`--validator-rule v3`) với đối chứng `ctx_prefix`.

## Kiểm chứng tĩnh v2 trên SEVEN

Giao thức và ngưỡng quyết định đã khóa trong [PLAN.md §0.2](PLAN.md#02-tiêu-chí-4-1đ-cải-tiến-có-đối-chứng). V2 dùng cùng hàm, context và model với lượt Haiku đối chứng. Chế độ này đọc CWE và vị trí của candidate từ đầu ra Aggregator đã lưu. Pruner ghi nhận bằng chứng theo ID và Validator xét toàn bộ danh sách gốc.

Từ thư mục `vulagent/`, dùng môi trường Python có SDK Anthropic. Pilot cần bản đối chứng có đủ `run_meta.json` và `predictions.jsonl`. Sau khi duyệt ngân sách, chạy và chấm như sau.

```bash
DATA='upstream/VulAgent/Quickly reproduce the experiment/seven_test_with_idx_context_cleaned.jsonl'
BASE=results/raw/seven_claude_haiku
PILOT=results/raw/seven_claude_haiku_verification_v2_pilot

python3 scripts/run_pipeline.py --data "$DATA" --out "$PILOT" \
    --backend api --provider anthropic --confirm-paid \
    --verification-v2-from "$BASE" --ids-file configs/seven_verification_v2_pilot_ids.txt

python3 scripts/compare_verification.py --gt "$DATA" --baseline "$BASE" --run "$PILOT" \
    --pilot --out results/tables/seven_claude_haiku_verification_v2_pilot.json
```

Chạy lại cùng lệnh và cùng thư mục để tiếp tục các dòng còn thiếu. Mỗi trace ghi `stop_reason`, xem qua `scripts/show_trace.py`. Nếu pilot đạt và lượt đầy đủ được duyệt, đổi thư mục kết quả, dùng `--limit 166` thay cho `--ids-file`, rồi chấm với `compare_verification.py` ở chế độ mặc định.

- **Paper:** đề giao bản [arXiv 2509.11523](https://arxiv.org/abs/2509.11523); nhóm lấy bản [Findings of ACL 2026](https://aclanthology.org/2026.findings-acl.928/) làm mốc số liệu và định nghĩa, khác biệt giữa hai bản ở [docs/source_audit.md](docs/source_audit.md) §7.7. Mã công khai: https://github.com/HotFrom/VulAgent
- **Dữ liệu:** PrimeVul, SVEN — xác định đường dẫn, phiên bản, giấy phép, split thực tế từ nguồn chính thức trước khi tải.
- **Tiêu chí chấm đồ án cuối kì (thang 10, theo bảng tiêu chí người dùng cung cấp ngày 2026-11-06):**

  | # | Tiêu chí | Điểm |
  |---|---|---|
  | 1 | Hiểu rõ ngữ cảnh, vai trò, vấn đề của bài toán & kỹ năng thuyết trình | 1đ |
  | 2 | Nắm bắt và giải thích được phương pháp – kỹ thuật được sử dụng | 3đ |
  | 3 | Hiện thực và demo — bài báo **có mã công khai** nên yêu cầu: tái hiện các thí nghiệm trong bài báo; biện luận, phân tích ưu và nhược điểm của phương pháp | 5đ |
  | 4 | Điểm cộng xuất sắc — bài báo có mã công khai: thực nghiệm bổ sung trên kịch bản mới hoặc dữ liệu mới; hoặc cải tiến phương pháp và thực nghiệm trên kịch bản/dữ liệu có sẵn | 1đ |

  "Chạy ra một ví dụ" là demo, **không phải** tái hiện toàn bộ.

| File | Nội dung |
|---|---|
| [PLAN.md](PLAN.md) | Kế hoạch giai đoạn A–D, prototype, thực nghiệm, lịch tuần, phân công |
| [KNOWLEDGE.md](KNOWLEDGE.md) | Kiến thức cần học (bản cô đọng + lộ trình) |
| [CHECKLIST.md](CHECKLIST.md) | Checklist nộp và tự kiểm tra |
| [references/prompt_nhom_3.md](references/prompt_nhom_3.md) | Prompt tổng gốc của nhóm cho Claude Code/Codex (đặc tả chi tiết các giai đoạn) |
| [references/kien_thuc_can_hoc.md](references/kien_thuc_can_hoc.md) | Giải thích chi tiết kiến thức theo nhóm và danh sách đọc |

Khi bắt đầu, tạo cấu trúc mã trong thư mục này: `configs/`, `src/`, `scripts/`, `tests/`, `data/README.md`, `results/raw/`, `results/tables/`, `docs/`, `slides/`, `.env.example`, `experiment_manifest.yaml`.

**Biến nhóm cần điền:** `[ĐƯỜNG_DẪN_REPO]`, `[HẠN_NỘP]`, `[NGÂN_SÁCH_API]`, `[MODEL/API_ĐƯỢC_PHÉP]`, `[MÔI_TRƯỜNG_CHẠY]`, `[YÊU_CẦU_NỘP_BÀI]`. Máy mặc định: Mac Apple Silicon; Joern có thể cần Docker/VM.
