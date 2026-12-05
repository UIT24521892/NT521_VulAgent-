# AGENT.md — Hướng dẫn cho trợ lý AI xuyên suốt dự án NT521

Đọc file này đầu tiên ở mọi phiên làm việc. Ngôn ngữ làm việc và tài liệu: **tiếng Việt** (giữ nguyên thuật ngữ kỹ thuật tiếng Anh, tên lệnh, tên file).

## 1. Dự án gồm hai sản phẩm tách biệt

Nhóm 3 sinh viên, môn **NT521 – Lập trình khai thác lỗ hổng**. Hai phần dùng chung một cách phân tích (source → sink → điều kiện → guard → kết luận có bằng chứng) nhưng **là hai sản phẩm riêng, không trộn tài liệu, mã hay kết quả**.

| Phần | Thư mục | Sản phẩm | Trạng thái |
|---|---|---|---|
| Mini seminar **S05 – Return-to-libc (ret2libc)** | [seminar_S05/](seminar_S05/) | Slide 12–14 trang + demo CTF + CVE, 20–30 phút | **TẠM DỪNG (2026-11-23)**: demo `split` ra flag (lần 1) + nội dung 10 mục đã có; còn demo lần 2 + ảnh evidence + file slide. Dừng theo yêu cầu người dùng để dồn sức VulAgent |
| Đề tài **VulAgent** (đề CK19) – phát hiện lỗ hổng bằng lập và kiểm chứng giả thuyết | [vulagent/](vulagent/) | Mã pipeline, dữ liệu đánh giá, báo cáo, slide | **🎯 TRỌNG TÂM HIỆN TẠI**: đã có RQ1 (SEVEN, baseline CoT, PrimeVul tập con 100 cặp), RQ2, RQ3, RQ4 bằng Claude Haiku và pilot cải tiến (kết quả âm); còn demo, biện luận, báo cáo/slide. Việc chia cho thành viên ở [vulagent/PLAN.md](vulagent/PLAN.md) §0.4 (cập nhật 2026-11-30) |

**Git (từ 2026-11-24):** `seminar_S01/` và `seminar_S05/` đã gỡ khỏi repo và nằm trong `.gitignore`; file vẫn ở máy, bản cũ còn trong lịch sử git. Repo trên GitHub chỉ chứa VulAgent. Không `git add` lại hai thư mục này khi người dùng chưa yêu cầu.

**Quy tắc trọng tâm:** **Từ 2026-11-23, trọng tâm là VulAgent; S05 tạm dừng** theo yêu cầu người dùng (quyết định này thay cho mặc định "hai phần song song"). Làm phần người dùng nêu trong yêu cầu, nếu không nêu thì theo "Việc tiếp theo" trong [ROADMAP.md](ROADMAP.md) (hiện là VulAgent). Với VulAgent: mỗi lượt gọi API tốn phí phải được người dùng đồng ý trước (nêu số mẫu và ước lượng token); việc không tốn phí thì làm luôn. Một ngoại lệ hợp lý: ghi chú nối hai phần đặt ở `notes/` của phần phát sinh và trỏ sang phần kia, không copy.

**S05 là phạm vi làm việc độc lập:** chọn kiến thức, challenge và CVE theo mức độ liên quan trực tiếp đến ret2libc. Mọi kết quả, offset, slide và bằng chứng phải được xác nhận cho chính S05; không lấy chủ đề seminar trước làm cơ sở chọn nội dung.

## 2. Bản đồ thư mục

```
project_521/
├── AGENT.md            # file này – quy tắc xuyên suốt
├── CLAUDE.md           # trỏ tới AGENT.md để Claude Code tự nạp
├── README.md           # tổng quan repo cho người đọc ngoài
├── ROADMAP.md          # kế hoạch tổng + trạng thái hiện tại + nhật ký
├── .gitattributes      # ép LF khi checkout (prompt băm sha256 theo byte); *.csv giữ nguyên byte (CRLF)
├── .github/workflows/  # CI tests.yml: unit test + self-test + --help trên Ubuntu/Windows/macOS, không gọi API
├── seminar_S05/        # PHẦN 1 – mini seminar (tạm dừng; chỉ ở máy, gitignore)
│   ├── README.md       #   tổng quan, quyết định đã chốt
│   ├── REQUIREMENTS.md #   yêu cầu nguyên văn của đề seminar (nguồn chuẩn)
│   ├── PLAN.md         #   kế hoạch theo 10 mục của đề + kịch bản demo + lịch
│   ├── KNOWLEDGE.md    #   kiến thức cần học cho S05
│   ├── CHECKLIST.md    #   checklist nộp bài và tự kiểm tra
│   ├── slides/         #   slide và nguồn slide
│   ├── demo/           #   binary challenge, script/lệnh demo, kịch bản dự phòng
│   ├── cve/            #   ghi chú CVE, advisory, bản vá
│   ├── evidence/       #   ảnh minh chứng + chú thích (ảnh 1–6)
│   └── notes/          #   phân tích thủ công, bài tập 3 đoạn mã, nháp
├── vulagent/           # PHẦN 2 – đề tài chính
│   ├── README.md
│   ├── REQUIREMENTS.md #   tiêu chí chấm + đề CK19 nguyên văn (nguồn chuẩn)
│   ├── PLAN.md         #   giai đoạn A–D, thực nghiệm, lịch
│   ├── KNOWLEDGE.md    #   kiến thức cần học cho VulAgent
│   ├── CHECKLIST.md
│   ├── experiment_manifest.yaml  # khóa giao thức thực nghiệm, số liệu paper, shasum dữ liệu
│   ├── .env.example    #   mẫu biến môi trường (không chứa key)
│   ├── docs/           #   source_audit, reproduction_contract, reproduction_plan (C0–C5), error_analysis (RQ2/RQ4, FN theo khâu, ca demo)
│   ├── scripts/        #   run_pipeline.py, show_trace.py, metrics.py, analyze_errors.py, compare_verification.py (chấm cải tiến v2), make_subset.py (tập con PrimeVul), combine_predictions.py (kết hợp OR/AND hai lượt + McNemar), compare_runs.py (so hai lượt cùng tập: cặp, McNemar)
│   ├── src/            #   pipeline.py, llm.py (backend replay/api), schema.py (validator output), portable.py (helper tương thích hệ điều hành)
│   ├── tests/          #   test_pipeline.py, test_verification.py, test_prefix_replay.py, test_make_subset.py, test_portable.py, test_scripts_portable.py, test_validator_rule.py, test_combine_predictions.py, test_compare_runs.py (unittest, không cần mạng)
│   ├── configs/        #   danh sách ID cố định (demo, R3, pilot kiểm chứng v2)
│   ├── prompts_v2/     #   prompt Pruner và Validator của nhóm cho kiểm chứng tĩnh v2
│   ├── prompts_v3/     #   luật cũ/mới cho Validator v3 (chỉ đổi luật contradicted; không chép prompt gốc)
│   ├── prompts_cot/    #   prompt baseline CoT (--mode cot)
│   ├── results/        #   tables/ (bảng tính lại được); raw/ (gitignore)
│   ├── data/ slides/   #   đã tạo, còn rỗng
│   ├── upstream/       #   clone repo gốc HotFrom/VulAgent (gitignore; có key nhúng, không dùng, không commit)
│   └── references/     #   tài liệu gốc của nhóm (prompt_nhom_3.md, kien_thuc_can_hoc.md)
└── _archive/           # bản gốc đã tách; không sửa, không dùng làm nguồn chính
```

Khi cần thư mục mới, đặt đúng phần của nó và cập nhật bản đồ này. Cấu trúc mã/dữ liệu VulAgent theo mục 7 của [vulagent/references/prompt_nhom_3.md](vulagent/references/prompt_nhom_3.md).

Các thư mục sản phẩm `slides/`, `demo/`, `cve/`, `evidence/`, `notes/` của S05 tạo khi bắt đầu thực hiện phần tương ứng; bản đồ trên mô tả vị trí quy ước.

## 3. Cách làm việc mỗi phiên

1. Đọc `AGENT.md` → [ROADMAP.md](ROADMAP.md) (trạng thái hiện tại) → `PLAN.md` và `CHECKLIST.md` của phần đang làm.
2. Làm việc tuần tự theo kế hoạch; mỗi việc phải tạo ra **đầu ra kiểm tra được** (file, ảnh, lệnh chạy được), không dừng ở đề xuất.
3. Cuối phiên: tick checklist, thêm một dòng vào "Nhật ký" trong [ROADMAP.md](ROADMAP.md) (ngày, việc đã xong, bằng chứng ở đâu, vướng mắc, bước tiếp theo), nêu rõ cho người dùng: file đã đổi, lệnh đã chạy, kết quả thực tế, điều chưa xác minh.
4. Không chắc về yêu cầu của đề hoặc hạn nộp → hỏi người dùng; điền placeholder `[CHƯA CHỐT: …]` thay vì tự bịa.

## 4. Quy tắc trung thực và bằng chứng (bắt buộc)

- **Không bịa**: số đo, trích dẫn, kết quả chạy, screenshot, offset, output debugger, hay claim "đã tái hiện/khai thác thành công" khi chưa có bằng chứng thật trong `evidence/` hoặc `results/`.
- **Mức bằng chứng tách bạch** (S05): "có ghi vượt", "chương trình crash", "đã thay đổi địa chỉ trả về", "gọi được hàm thư viện với đối số đúng", "đạt mục tiêu challenge" là các nhận định khác nhau. Chỉ phát biểu điều đã kiểm chứng. Phân biệt gọi libc qua PLT với nhảy trực tiếp vào libc; không suy ra đã vượt ASLR chỉ từ demo có NX.
- Sơ đồ stack **minh họa** không dùng để khẳng định offset của binary thật; offset phải **đo trên binary đang dùng**.
- Nguồn tham khảo (tác giả, năm, URL) tên trong [vulagent/references/kien_thuc_can_hoc.md](vulagent/references/kien_thuc_can_hoc.md) được nêu từ trí nhớ, **chưa tra cứu**: kiểm tra lại trước khi đưa vào slide/báo cáo.
- Với VulAgent: số trích từ paper là "tham chiếu lịch sử", không phải kết quả chạy cùng điều kiện; ghi rõ phiên bản paper. **Đề giao bản arXiv 2509.11523; nhóm lấy ACL 2026 làm mốc số liệu/định nghĩa** và giải thích khác biệt theo [source_audit §7.7](vulagent/docs/source_audit.md). Thí nghiệm bắt buộc tái hiện là các RQ có trong bản arXiv.
- Thông tin CVE, phạm vi phiên bản, bản vá: xác nhận theo advisory của nhà cung cấp; các bản phân phối có thể backport.

## 5. An toàn và đạo đức

- Chỉ phân tích/chạy challenge trong **môi trường cô lập, được phép** (VM Kali qua UTM, challenge CTF như ROP Emporium). Không nhắm vào hệ thống thật.
- **CVE chỉ nghiên cứu và trình bày**, không tái hiện khai thác, không viết exploit hoàn chỉnh cho phần mềm đang chạy ngoài thực tế.
- Không commit hoặc ghi log **API key/token/`.env`**. Repo VulAgent gốc có thể chứa key nhúng cứng: không dùng, không in giá trị.
- Không tải/chạy mã hoặc dữ liệu chưa kiểm tra nguồn, giấy phép; không ghi đè dữ liệu gốc.
- Hành động khó hoàn tác (xóa, ghi đè, gọi API tốn phí, gửi nội dung ra ngoài) → xác nhận trước.

## 6. Vai trò nhóm 3 người (để gắn người phụ trách trong bảng tiến độ)

| Vai trò | S05 | VulAgent |
|---|---|---|
| **A** – lỗ hổng & seminar | Chính: stack/ABI, ret2libc, debugger, phân tích và demo | Nắm luồng source–sink–guard và ý chính pipeline |
| **B** – phương pháp & hiện thực | Sơ đồ gọi thư viện, slide, review điều kiện và bảo vệ | Chính: paper, CFG/data-flow, agent, schema, mã pipeline |
| **C** – dữ liệu & đánh giá | CVE, nguồn tham khảo và phản biện chéo | Chính: PrimeVul/SVEN, metric, baseline, ablation, error analysis |

Mọi mốc cần review chéo ít nhất một người khác. Tên thành viên: `[CHƯA CHỐT: A=…, B=…, C=…]`.

## 7. Quy ước tài liệu

- Markdown, tiêu đề rõ, link tương đối giữa các file; checklist dạng `- [ ]` / `- [x]`.
- Ảnh minh chứng: `seminar_S05/evidence/NN_mo_ta.png` kèm dòng chú thích (ảnh chứng minh điều gì, lệnh nào, ngày nào) trong `evidence/README.md`.
- Mỗi lần chạy demo/thí nghiệm ghi: lệnh, môi trường (`uname -m`, phiên bản công cụ), ngày, kết quả.
- Đổi tên/di chuyển file thì sửa link và bản đồ ở mục 2.
- Đừng thêm tài liệu thừa; sửa file hiện có nếu đã có chỗ phù hợp.

## 8. Tiêu chuẩn hoàn thành

- **S05:** mọi mục 1–10 của đề có chỗ trong slide; giải thích được ret2libc, quan hệ với buffer overflow và bảo vệ; demo tái sử dụng hàm thư viện chạy được ít nhất hai lần liên tiếp trên môi trường đã chốt; ảnh có chú thích; tổng thời gian 20–30 phút; checklist trong [seminar_S05/CHECKLIST.md](seminar_S05/CHECKLIST.md) xong.
- **VulAgent:** bám [vulagent/REQUIREMENTS.md](vulagent/REQUIREMENTS.md). Tiêu chí 3 (5đ): mỗi thí nghiệm của bài (RQ1–RQ5) hoặc có bảng số nhóm tự chạy, tính lại được từ kết quả thô, hoặc ghi rõ lý do không chạy; có demo một cặp và biện luận ưu/nhược. Tiêu chí 4 (1đ): một cải tiến hoặc dữ liệu mới có đối chứng cùng model, cùng ID. Người khác clone đúng commit, dùng key riêng, chạy theo README và tạo lại bảng; xem [vulagent/CHECKLIST.md](vulagent/CHECKLIST.md).
