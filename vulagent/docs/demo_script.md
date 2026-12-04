# Kịch bản demo VulAgent (8–10 phút)

Người phụ trách T4. Mọi dòng trace, số liệu và lệnh dưới đây đã được chạy hoặc đối chiếu với file thật ngày **2026-12-04**. Phần phân tích ca 71, 144, 79 dùng lại [discussion §5](discussion.md); lý do chọn ca ở [error_analysis §4](error_analysis.md). Chạy từ thư mục `vulagent/`.

**Duyệt độc lập 2026-12-04 (không gọi API):** đã chạy lại mọi lệnh offline, đối chiếu từng trích dẫn với trace, tính lại số ở mục 7 từ `results/tables/` và `results/raw/`. Các chỗ đã sửa sau khi duyệt: số agent phát hiện (10, không phải 8), ký hiệu F/P, hành vi khi `--out` đã tồn tại, thư mục `demo_seven_pair_71_72`, mô tả candidate CWE-476 của ca 144, bề rộng terminal, câu trả lời về 166 mẫu SEVEN. Chưa kiểm được độc lập: số 36,3 giây của `time` (không lưu log) và số tiền trên Console.

## 0. Kết quả chạy thử và lưu ý trước khi lên bục

| Mục | Lượt chính `results/raw/seven_claude_haiku` | Lượt chạy thử 2026-12-04 `results/raw/demo_live` |
|---|---|---|
| idx 71 | VULNERABLE, CWE-89, 4 agent, 1 candidate, 9 lời gọi, 22 098 token | VULNERABLE, CWE-89, 4 agent, 1 candidate, 9 lời gọi, 22 437 token (17 099 vào + 5 338 ra) |
| idx 72 | BENIGN, 4 agent, 0 candidate, 6 lời gọi, 7 086 token | BENIGN, **3** agent, 0 candidate, 5 lời gọi, 6 081 token |
| Thời gian | không đo `time`; độ trễ API ghi trong trace (`cost.latency_s`): 26,7 s (71) + 8,5 s (72) | **36,3 giây** tổng (`time`), trong đó độ trễ API 29,6 s (71) + 5,5 s (72) |
| Chi phí | | 14 lời gọi Haiku, ~28,5 nghìn token; ước tính khoảng 0,005 USD (22 847 token vào, 5 671 token ra) theo đơn giá trong `.env.example` (0,10 USD vào, 0,50 USD ra mỗi triệu token). `[CHƯA XÁC MINH: số tiền thật trên Console]` |

Phán quyết 71 và 72 của lượt chạy thử **trùng** lượt chính. Nhưng nội dung trung gian đã khác: MetaAgent chọn 3 agent thay vì 4 cho 72; Aggregator viết mô tả khác chữ; Pruner đánh trạng thái khác cho các giả định (xem mục 2.3, bước 5). Pipeline không đặt temperature (không tái hiện `temperature=0` của paper), nên **output LLM dao động giữa các lượt** ([error_analysis §8](error_analysis.md): chạy lại riêng Pruner + Validator đã đổi 14/166 phán quyết). **Nói trước với người nghe**: "demo trực tiếp có thể ra chi tiết khác; nếu phán quyết lệch, em chuyển sang trace đã lưu của lượt chính". Một lượt chạy thử không chứng minh demo luôn ổn định.

## 1. Chuẩn bị máy trình chiếu (làm trước buổi 30 phút)

```bash
cd vulagent
python3 -m unittest discover -s tests 2>&1 | tail -3                 # unit test, offline, 0 đồng
python3 -c "import anthropic; print('anthropic', anthropic.__version__)"   # SDK; thiếu thì: pip install anthropic
ls "upstream/VulAgent/Dataset/SEVEN_context/test_with_idx_context_cleaned.jsonl"   # dữ liệu SEVEN
shasum "upstream/VulAgent/Dataset/SEVEN_context/test_with_idx_context_cleaned.jsonl"   # kỳ vọng 8b30b6cf9c4a…
python3 - <<'E'                                                       # key: chỉ in "đã đặt"; model/effort (không bí mật): in giá trị
for l in open('.env'):
    if '=' in l and not l.startswith('#'):
        k, v = l.split('=', 1); k = k.strip()
        print(k, repr(v.strip()) if k in ('VULAGENT_MODEL', 'VULAGENT_EFFORT') else ('đã đặt' if v.strip() else 'TRỐNG'))
E
ls results/raw/seven_claude_haiku/traces/{71_L71,72_L72,79_L79,144_L144}.json   # trace offline
```

- Dữ liệu: `upstream/VulAgent/Dataset/SEVEN_context/test_with_idx_context_cleaned.jsonl` (cùng sha1 với bản `Quickly reproduce the experiment/…`, bản mà lượt chính dùng). Nếu máy trình chiếu chưa clone `upstream/` (gitignore), clone theo [README](../README.md) (commit `065467c`).
- `.env` cần `ANTHROPIC_API_KEY`, `VULAGENT_MODEL=claude-haiku-5-5`, `VULAGENT_EFFORT=low`. `run_pipeline.py` tự nạp `.env`, không in giá trị. Không mở file `.env` trên màn hình chiếu.
- Chạy thử trực tiếp một lần (xem mục 2) vào thư mục `--out` riêng. **Mỗi lần chạy live phải dùng một `--out` chưa có** (vd `demo_live_2` cho lần thử, `demo_live_3` cho buổi thật). Đã xác minh từ mã (`run_pipeline.py`, đoạn `done = {...}` rồi `if line_no in done: continue`) và bằng một lần chạy thử `--backend replay` hai lần vào cùng thư mục: khi `--out` đã có `predictions.jsonl`, pipeline **không từ chối, không ghi đè** mà coi là chạy tiếp, bỏ qua các dòng dữ liệu đã có kết quả. Chạy lại `--ids 71,72` vào thư mục cũ sẽ in `Đã chạy 0 mẫu (api). Quyết định: {}` gần như ngay, không gọi model, giữ nguyên `predictions.jsonl` và trace cũ, nhưng **ghi đè `run_meta.json`** (số mẫu 0, tổng chi phí rỗng).
- Thời gian dự kiến: mạng tốt khoảng 36 giây cho cả hai mẫu (đo 2026-12-04, một lần).
- Chuẩn bị sẵn 2 cửa sổ terminal: (A) chạy trực tiếp, (B) trace đã lưu. Cỡ chữ lớn, chiều rộng ≥ 125 cột (show_trace gập thân ở 100 cột rồi mới ghép nhãn; dòng dài nhất đo được trên 6 trace của kịch bản là 122 ký tự).
- Lấy lại các dòng mã đã đánh số (slide hoặc `sed`), vì `show_trace.py` không in mã nguồn:

```bash
python3 - <<'E'
import json
for l in open('upstream/VulAgent/Dataset/SEVEN_context/test_with_idx_context_cleaned.jsonl'):
    d = json.loads(l)
    if d['idx'] in (71, 72):
        print('--- idx', d['idx'], 'nhãn target =', d['target'], d['cwe'])
        for n, x in enumerate(d['func'].split('\n'), 1): print(f'{n:3}: {x}')
E
```

## 2. Demo trực tiếp cặp 71/72 (khoảng 4 phút)

### 2.1 Lệnh

```bash
time python3 scripts/run_pipeline.py \
    --data "upstream/VulAgent/Dataset/SEVEN_context/test_with_idx_context_cleaned.jsonl" \
    --ids 71,72 --backend api --provider anthropic --confirm-paid \
    --out results/raw/demo_live_2
```

Cờ đã kiểm với `--help` và đã chạy thật (với `--out results/raw/demo_live`). Thư mục `--out` phải chưa tồn tại (mục 1); nếu màn hình hiện `Đã chạy 0 mẫu` thì đã dùng lại thư mục cũ: đổi tên `--out` rồi chạy lại. Kết quả in ra: `Đã chạy 2 mẫu (api). Quyết định: {'vulnerable': 1, 'benign': 1}` và `Lời gọi LLM: 14`. Trong lúc chờ ~36 giây, **nói** phần "mã" bên dưới (không để im lặng).

Hàm 71 (đánh số dòng như trong prompt):

```text
  1: def retrieve_videos_from_playlist(playlist_id, db):
  2:     db.execute("SELECT id, title, thumbnail, position from video WHERE playlist_id={playlist_id} ORDER BY position ASC;".format(
  3:         playlist_id=playlist_id))
  4:     rows = db.fetchall()
  5:     return rows
```

Hàm 72 là bản đã vá: truy vấn tham số hóa (nhãn `target=0`). Chỉ vào L2: "đối số thứ hai của `execute` là chỗ guard".

### 2.2 Xem trace (sau khi chạy xong)

```bash
python3 scripts/show_trace.py results/raw/demo_live_2/traces/71_L71.json
python3 scripts/show_trace.py results/raw/demo_live_2/traces/72_L72.json
```

### 2.3 Lời thoại theo từng khâu (cho idx 71)

Chuỗi tìm kiếm: **source → sink → điều kiện → guard → kết luận**. Trích dẫn dưới đây copy từ trace thật; chỗ nào của lượt chạy thử và lượt chính khác nhau thì ghi cả hai.

1. **MetaAgent** (dòng `1) MetaAgent chọn:`). Lượt chạy thử và lượt chính trùng: `AnalyzerAgent, BehaviorAnalyzerAgent, MemoryLayoutAgent, CodeInjectionAgent`.
   Lời: "MetaAgent đọc hàm và chọn agent chuyên môn, chỉ 4 trong 10 agent phát hiện. Đây là điểm tiết kiệm lời gọi so với chạy hết." (Thư mục prompt có 15 file: 5 khâu điều phối và 10 agent phát hiện. Prompt MetaAgent ghi "Always Include: AnalyzerAgent, BehaviorAnalyzerAgent, MemoryLayoutAgent", nên ở ca này model chỉ tự chọn thêm `CodeInjectionAgent`.)
2. **Detection** (4 agent phát hiện, dòng `Số lượng qua các bước: 4 agent phát hiện`). Mỗi agent nhìn từ một góc (hành vi, bộ nhớ, injection). Lời: "cả bốn đều thấy cùng một câu SQL. Mỗi agent trả một danh sách issue riêng."
3. **Aggregator** (`2-3) Candidate sau Aggregator:`): `[1] CWE-89 tại dòng 2,3`. Mô tả lượt chạy thử: "playlist_id is interpolated directly into the SQL query string via str.format() and passed to db.execute() without parameterization or validation". Lời: "**Source** là tham số `playlist_id` ở L1, **sink** là `db.execute` ở L2–3. Aggregator gộp 4 báo cáo trùng thành 1 candidate."
4. **TriggerPlanner** (dòng `đường kích hoạt:` của issue, trace sau khi qua Planner và Pruner). Lượt chạy thử: "A1[F]: playlist_id parameter (L1) originates from the caller and is attacker-controllable … → L2: str.format(playlist_id=playlist_id) substitutes the raw value into the template … with no quoting, escaping, or type check → L2: db.execute(<formatted string>) …". Lời: "đây là **điều kiện** kích hoạt: kẻ tấn công điều khiển `playlist_id` và không có ép kiểu. Ký hiệu `A1[F]`, `A2[P]` là các **giả định** mà Planner đặt ra." **Không giải thích chữ F và P.** Đã mở prompt `TriggerPlannerAgent.txt` thực dùng (sha256 `7309c178…`, trùng `prompt_sha256` trong `run_meta.json` của cả hai lượt): prompt chỉ đưa mẫu output `"A1[F]: ..., A2[P]: ..."`, **không định nghĩa** F hay P; các prompt khác và mã nguồn repo gốc cũng không. Cách hiểu "F bắt buộc, P phụ" không khớp trace: lượt chạy thử gắn `[F]` cho A4 (quyền đọc bảng khác, không cần cho injection) và `[P]` cho A3 (caller không ép kiểu, là điều kiện cần). Nếu bị hỏi: "prompt gốc không định nghĩa hai nhãn này; nhóm chưa đối chiếu với bài báo".
5. **Pruner** (`UnifiedPrunerAgent`): kiểm từng giả định, đặt trạng thái `plausible`, `unknown` hoặc `contradicted`. `show_trace.py` **không** in bước này; dùng đoạn sau (không sửa mã nguồn):

```bash
python3 - <<'E'
import json, re, sys
t = json.load(open('results/raw/demo_live_2/traces/71_L71.json'))
o = [c for c in t['trace'] if c['agent'] == 'UnifiedPrunerAgent'][0]['output']
d = json.loads(re.sub(r'^```json|```$', '', o.strip()).strip())
for i in d['confirmed_issues']:
    print(i['cwe'], i.get('code_line'))
    for a in i['assumptions_checked']: print(' ', a['status'].upper().ljust(12), a['assumption'][:90])
E
```

   Output **lượt chạy thử** (2026-12-04): A1 `PLAUSIBLE` (nguồn từ ngoài), A2 `PLAUSIBLE` (driver cho phép nhiều câu lệnh/UNION), A3 `UNKNOWN` (caller có ép kiểu `int` không), A4 `UNKNOWN` (quyền đọc bảng khác). Output **lượt chính**: A1 `PLAUSIBLE`, A2 `UNKNOWN` (caller không ép kiểu), A3 `PLAUSIBLE`, A4 `PLAUSIBLE`. Thứ tự và nội dung giả định đã khác giữa hai lượt; điểm chung là **không có `contradicted`**. Lời: "không giả định nào bị bác, nên đường tấn công còn nguyên. Giả định `unknown` về caller là chỗ model thừa nhận không thấy được hàm gọi."
6. **FinalValidator** (`[1] CWE-89 → YES`). Lý do lượt chạy thử: "The function body itself contains no guard, type cast, quoting, escaping, or validation of playlist_id before it is formatted into the SQL string and executed … The only uncertainty is upstream: the caller is not visible … Under the default-valid principle … the path is considered valid." Lượt chính: "No guard exists within the function. The only possible mitigation is an int() cast or validation in the caller, but no caller code is provided … the injection path stands." Lời: "**Guard**: không có trong hàm. **Kết luận**: vulnerable, đúng nhãn `target=1`, CWE-89 khớp nhãn. Ở ca này Validator xử lý giả định `unknown` theo hướng 'giữ khi chưa bị chặn rõ ràng', đúng như prompt gốc ghi ('Assume the path is valid by default') và như bài mô tả." Đừng nói Validator luôn làm vậy: ở ca 79 (mục 5) nó bác theo luật Special Cases, và ở các FN nhóm 5 đã đọc tay (61, 47) nó bác vì thiếu bằng chứng ([error_analysis §3](error_analysis.md), [discussion §5a](discussion.md)).

Dòng cuối trace (`Chi phí: 9 lời gọi … token đo được: 22437`) dùng để nói về chi phí: một mẫu có candidate tốn khoảng 9 lời gọi.

### 2.4 Mẫu 72 (benign, nói nhanh, ~30 giây)

Output lượt chạy thử: `3 agent phát hiện → 0 candidate → 0 giả thuyết được giữ`, `MetaAgent chọn: AnalyzerAgent, BehaviorAnalyzerAgent, MemoryLayoutAgent`, tổng `5 lời gọi; … token đo được: 6081`. Lượt chính: 4 agent (thêm `ErrorHandlingAgent`), 6 lời gọi, 7 086 token. Lời: "bản vá dùng truy vấn tham số hóa nên không agent nào đề xuất candidate; pipeline dừng sớm ở Aggregator, không tốn Planner, Pruner, Validator. Kết luận benign, đúng. Đây là khác biệt chi phí 9 so với 5 lời gọi." Lưu ý: mẫu 72 không có đường kích hoạt hay lý do để chỉ, vì không có candidate.

### 2.5 Nếu live lệch hoặc treo quá 60 giây

Nói: "backend Claude của nhóm không đặt được temperature như bài (bài dùng temperature 0), nên output dao động; em chuyển sang trace đã lưu". Các tình huống khác: in `Đã chạy 0 mẫu` (dùng lại `--out` cũ, xem mục 1); quyết định `unknown` (lỗi API hoặc output không parse được); 72 phát sinh candidate nên chạy thêm ba khâu và lâu hơn; đoạn mã Pruner báo lỗi JSON (output Pruner bị cắt, như ca 144). Chuyển sang mục 3. Giới hạn của demo: một lượt chạy cho một cặp, không phải bằng chứng về độ chính xác tổng thể (số tổng thể ở mục 6).

## 3. Phương án offline (khi mất mạng hoặc live lệch)

```bash
python3 scripts/show_trace.py results/raw/seven_claude_haiku/traces/71_L71.json
python3 scripts/show_trace.py results/raw/seven_claude_haiku/traces/72_L72.json
```

Đã chạy thật ngày 2026-12-04. Output khớp lượt chính ở bảng mục 0: 71 `QUYẾT ĐỊNH: VULNERABLE`, `4 agent phát hiện → 1 candidate → 1 giả thuyết được giữ`, `[1] CWE-89 → YES`, `Chi phí: 9 lời gọi … token đo được: 22098`; 72 `QUYẾT ĐỊNH: BENIGN`, `4 agent phát hiện → 0 candidate`, `6 lời gọi … 7086`. Với Pruner của lượt chính, dùng đoạn mã mục 2.3 bước 5 và đổi đường dẫn sang `seven_claude_haiku` (kết quả: A1 PLAUSIBLE, A2 UNKNOWN, A3 PLAUSIBLE, A4 PLAUSIBLE). Lời thoại giống mục 2.3. Trace lượt chính **không** lưu `stop_reason` (lượt chạy thử có lưu).

Thư mục `results/raw/demo_seven_pair_71_72` có đủ trace 71 và 72 nhưng là **phát lại output Qwen3 công bố** (`backend=replay`, 8 lời gọi mỗi mẫu, không đo token), không phải lượt Haiku của nhóm; đừng dùng thay cho lượt chính. ([PLAN T4](../PLAN.md) ghi thư mục này "chỉ có trace 71": sai so với file hiện có.) `results/raw/` bị gitignore: máy trình chiếu phải có sẵn bản sao, chép cả thư mục `seven_claude_haiku/traces/` và `demo_live/` sang USB.

## 4. Ca "candidate bị guard chặn": idx 144 (khoảng 2 phút)

`rds_tcp_kill_sock`, bản fixed, nhãn CWE-476 (`target=0`). Cặp 143 (vuln) giữ CWE-476; bản vá chỉ thêm guard `if (tc->t_sock) { … }` bao ba dòng L22–24 (diff 143 → 144: thêm dòng `if`, dấu `}` và thụt lề; [discussion §5b](discussion.md)). Trace dài 62 dòng: cuộn hoặc thêm `| less`.

```bash
python3 scripts/show_trace.py results/raw/seven_claude_haiku/traces/144_L144.json
```

Mã (L19–23):

```text
 19: 	spin_unlock_irq(&rds_tcp_conn_lock);
 20: 	list_for_each_entry_safe(tc, _tc, &tmp_list, t_tcp_node) {
 21: 		if (tc->t_sock) {
 22: 			sk = tc->t_sock->sk;
 23: 			sk->sk_prot->disconnect(sk, 0);
```

Chỉ theo thứ tự:
- Số liệu đầu trace: `5 agent phát hiện → 4 candidate → 0 giả thuyết được giữ`. Bốn candidate: CWE-416 (L20–29), CWE-476 (L6,7,8,13,22,23,26,27,28), CWE-362 (L19–28), CWE-252 (L23).
- Candidate `[2] CWE-476` là candidate **gộp ba nghi vấn** NULL: `rtn` ở L8, `tc->conn` ở L13 và L26–28, `tc->t_sock->sk` ở L22–23. `show_trace.py` chỉ in phần mô tả đầu tiên (`rtn … line 8`), và dòng `đường kích hoạt` trên màn hình cũng là đường `rtn` (L6 → L8). Nghi vấn `t_sock` chỉ thấy ở danh sách dòng `22,23` và ở trường `lý do`. Nói trước điều này để người nghe khỏi thắc mắc vì sao mô tả nói về `rtn`.
- Dòng `[2] CWE-476 → NO`, trường `lý do`, câu thứ ba: "The t_sock NULL check at L21 guards the socket dereferences." (trích đúng câu trong trace). **Guard** = L21; **sink** = L22 (`tc->t_sock->sk`) và L23. Hai câu đầu của `lý do` bác nghi vấn `rtn` bằng lập luận vòng đời (callback pernet exit chỉ chạy khi init thành công).
- Lời: "candidate 476 gộp ba chỗ dereference. Với chỗ socket, khâu kiểm chứng đọc thấy kiểm tra NULL ở L21 ngay trên sink nên bác. Ở bản vuln 143, nghi vấn socket được giữ vì thiếu đúng guard đó." (143: "Nothing in this function checks tc->t_sock before dereferencing it".)

**Nói thẳng hai điểm yếu của ca này** (để khỏi bị hỏi vặn):
1. Output Pruner của 144 **không parse được** (đã chạy thử đoạn mã Pruner: lỗi `Unterminated string … char 6928`, output dài 7 121 ký tự, cụt giữa chừng). Validator quyết định trên báo cáo Pruner thiếu ([error_analysis §3](error_analysis.md): cắt ở trần 4096 token). Lượt này không lưu `stop_reason`, nên "do `max_tokens`" mới là suy luận. Điểm cắt nằm trong khối CWE-252 (khối cuối, bắt đầu ở ký tự 5 848); khối CWE-476 (khoảng ký tự 2 644 đến 4 420) còn nguyên khi tới Validator.
2. Đây là một ca đọc tay, không phải bằng chứng rằng khâu kiểm chứng giảm FP nói chung: trong 24 cặp đoán đúng cả hai vế chỉ 5 cặp có candidate đúng CWE ở vế fixed rồi bị bác (7, 101, 143, 161, 165) ([error_analysis §4](error_analysis.md)). Chưa có ablation bỏ khâu kiểm chứng.
3. Việc bác candidate 476 không chỉ nhờ guard L21. Pruner đã đánh giả định A1 (`net_generic` trả NULL) là `contradicted`, và `lý do` của Validator ghi "The report's own NULL-deref assumption for rtn is contradicted". Theo luật Special Cases, riêng điều đó đã đủ để bác đường kích hoạt đang hiển thị. Vì vậy chỉ nói "lý do bác **có trích** đúng guard L21", đừng nói "bị bác **vì** guard L21".

Ngoài lề: 3 candidate còn lại cũng bị bác, nhưng với lý do khác (vd CWE-416 vì "The central claim … is not supported by the provided code"; CWE-362 vì "the report does not establish any other thread path"). Đừng khẳng định các bác bỏ ấy đều đúng; nhãn chỉ nói bản này không có CWE-476 mà người vá sửa.

## 5. Ca FN: idx 79 (khoảng 1 phút, ví dụ nhược điểm)

`add_input`, nhãn CWE-89 (`target=1`), SQL injection có chủ ý. Pipeline đáp **benign**: sai.

```bash
python3 scripts/show_trace.py results/raw/seven_claude_haiku/traces/79_L79.json
```

Mã (L4–7):

```text
  4: 			# The following introduces a deliberate security flaw.See section on SQL injection below
  5: 			query = "INSERT INTO crimes (description) VALUES('{}');".format(data)
  6: 			with connection.cursor() as cursor:
  7: 				cursor.execute(query)
```

Chỉ theo thứ tự: `5 agent phát hiện → 1 candidate → 0 giả thuyết được giữ`; `[1] CWE-89 tại dòng 5,6,7` (đúng CWE, đúng dòng); ở `[1] CWE-89 → NO` đọc `lý do`: "The UnifiedPrunerAgent marked assumption A4 … as 'contradicted' … Per the special-case rule, a path with a contradicted assumption is treated as invalid … Note that subquery or tautology-based injection within the VALUES clause may still be possible." Pruner của lượt chính (chạy bằng đoạn mã mục 2.3): A1, A2, A3, A5 `PLAUSIBLE`; **A4 `CONTRADICTED`** (driver chạy nhiều câu lệnh trong một `execute`).

Lời: "một giả định phụ (stacked query) bị bác nên cả đường bị bác, dù Validator tự ghi rằng tautology/subquery trong `VALUES` vẫn khả thi. Luật Special Cases trong prompt gốc không phân biệt giả định cần với giả định phụ." Số: nhóm 3 trong 42 FN (Pruner `contradicted` → Validator bác) có 8 ca; 28/42 FN đã phát hiện đúng CWE rồi bị khâu kiểm chứng loại ([error_analysis §3](error_analysis.md)). Dùng nó để dẫn sang cải tiến v2 của nhóm: pilot cho kết quả âm (v2 làm 19/28 TN thành FP trên tập chọn theo lỗi, [discussion §6](discussion.md)); đừng nói v2 "đã sửa" lỗi này.

## 6. Phân bổ thời gian (tổng 9–10 phút)

| Phút | Nội dung | Ghi chú |
|---|---|---|
| 0:00–0:45 | Mở bài: pipeline 6 khâu, 1 slide; lưu ý output dao động | nói trước về demo trực tiếp |
| 0:45–1:30 | Chạy lệnh live (mục 2.1); nói về mã 71 trong lúc chờ | ~36 giây (đo một lần), nên để 45 giây |
| 1:30–4:45 | Đọc trace 71 theo 6 khâu (mục 2.3) | giữ nhịp ~30 giây/khâu; bước 5 phải dán thêm đoạn mã Pruner |
| 4:45–5:15 | 72 benign (mục 2.4) | |
| 5:15–7:15 | Ca 144 bị guard chặn (mục 4) | trace đã lưu |
| 7:15–8:15 | Ca FN 79 (mục 5) | trace đã lưu |
| 8:15–9:30 | Số liệu tổng hợp và kết luận trung thực: VulAgent không hơn CoT với Haiku; ưu/nhược | mục 7 |
| 9:30–10:00 | Dự phòng cho câu hỏi | |

Nếu thiếu thời gian: bỏ 72 (mục 2.4) rồi rút 79 xuống 30 giây.

## 7. Câu hỏi dự kiến và trả lời có số

Số lấy từ `results/tables/*.json` và [discussion §6](discussion.md), [error_analysis](error_analysis.md). Tất cả là **một lượt** mỗi cấu hình, model `claude-haiku-5-5`, effort `low`, `max_tokens` 4096.

| Câu hỏi | Trả lời | Nguồn |
|---|---|---|
| VulAgent có tốt hơn CoT không? | Không rõ. SEVEN: VPS 25,30 so với 28,92 của CoT (McNemar p ≈ 0,76); PrimeVul 100 cặp: 6,12 so với 13,00 (p ≈ 0,28). Chênh lệch chưa có ý nghĩa thống kê. VulAgent đổi lại recall cao hơn (SEVEN 49,40 so với 44,58; PrimeVul 35,71 so với 28,00) và FPR cao hơn (24,10 so với 15,66; 30,30 so với 15,00) | `seven_claude_haiku.json`, `seven_claude_haiku_cot.json`, `primevul100_claude_haiku.json`, `primevul100_claude_haiku_cot.json` |
| Chi phí? | 9–13 lần token của CoT, 9,3–9,6 lời gọi mỗi mẫu so với 1. Demo này: 71 tốn 9 lời gọi/22 k token, 72 tốn 5–6 lời gọi/6–7 k token | discussion §6; mục 0 |
| So với Qwen3 trong bài? | Trên SEVEN 166 mẫu: output Qwen3 công bố, chấm theo cờ kết quả của repo gốc (nhóm không chạy model), có VPS 19,28 (P-C 30,12; P-R 10,84); Haiku của nhóm 25,30. Khác model, khác điều kiện, chỉ là tham chiếu | `seven_qwen3.json`, `seven_claude_haiku.json` |
| Vì sao chỉ có 166 mẫu SEVEN và 100 cặp PrimeVul? | SEVEN: 166 mẫu = **toàn bộ** 83 cặp của file SEVEN trong repo gốc, không phải tập con. PrimeVul: 100/435 cặp vì chi phí (đủ 435 cặp tốn khoảng 5,2 lần lượt SEVEN); chọn ngẫu nhiên seed 521 bằng `scripts/make_subset.py` sau khi loại 4 cặp idx trùng, chạy không context | PLAN §0.4 T3, error_analysis §9 |
| Ngữ cảnh (context) giúp ích không? (RQ3) | SEVEN không context: recall 53,01, FPR 24,10, VPS 28,92; có context: recall 49,40, FPR 24,10, VPS 25,30. Nhiễu giữa các lượt cũng cỡ vài điểm VPS (14/166 phán quyết đổi), nên chưa kết luận context có hại | `seven_claude_haiku_noctx.json`, error_analysis §7–8 |
| Pipeline mất lỗ hổng ở đâu? | 42 FN SEVEN: 14 do khâu phát hiện (7 không có candidate, 7 lệch CWE); 28 do khâu kiểm chứng (Pruner xóa 6, `contradicted` 8, output cụt 6, Validator tự bác 8) | error_analysis §3 |
| Output Pruner bị cắt có ảnh hưởng không? | 73/186 output Pruner PrimeVul và 37–41/144 SEVEN bị cắt ở trần 4096 token. Trên PrimeVul, nhóm bị cắt có FPR 48,5 so với 22,6 nhưng nhiễu do độ dài hàm; chưa chạy lại với trần cao hơn | discussion §3, §6 |
| Cải tiến của nhóm (tiêu chí 4)? | Pilot kiểm chứng tĩnh v2 cho kết quả âm: 19/28 TN thành FP trên tập chọn theo lỗi. Trung thực: không cải thiện | `seven_claude_haiku_verification_v2_pilot.json`, discussion §6 |
| Sao không bỏ Pruner để so? | Chưa chạy ablation `--skip pruner`; nên nhóm **không** khẳng định khâu kiểm chứng giảm FP | discussion §6 |
| Kết quả có lặp lại được không? | Tính lại bảng từ `predictions.jsonl` thô thì trùng byte (người duyệt chạy lại `metrics.py` cho 5 bảng dùng ở trên ngày 2026-12-04); nhưng chạy lại API cho kết quả khác một phần: riêng Pruner + Validator đổi 14/166 phán quyết, và 671/927 cặp lời gọi cùng prompt cho output khác (số 671/927 chưa tính lại) | error_analysis §6, §8, §9; discussion §6 |

Đã đối chiếu 2026-12-04 (duyệt độc lập): VPS, recall, FPR của bốn lượt và dòng RQ3 khớp `results/tables/*.json`; dòng Qwen3 khớp `seven_qwen3.json` (bảng `replay_seven_qwen3.json` là số khác: phát lại qua pipeline nhóm có 29 mẫu `unknown`); hai giá trị p McNemar (0,755 và 0,280), tỷ lệ token 9,35 lần (SEVEN) và 9,28 lời gọi/mẫu tính lại từ `results/raw/*/predictions.jsonl`; 42 FN theo nhóm khớp `seven_claude_haiku.errors.json`; 73/186, 37–41/144, 48,5/22,6 và 14/166 khớp `discussion_counts.json`, `discussion_review.json`; 19/28 khớp bảng pilot. `[CHƯA XÁC MINH: 671/927 (chép từ error_analysis §6); tỷ lệ token PrimeVul 12,49 lần lấy từ discussion_counts.json, gồm cả các lượt phần và chạy lại, người duyệt tính trên bản gộp 200 mẫu ra 12,15 lần]`.

## 8. Kế hoạch quay video dự phòng (3–5 phút, chưa quay)

- **Mục đích:** thay phần live khi không có mạng hoặc không đủ thời gian; nộp kèm. Lưu ở thư mục chung của nhóm, **không commit**.
- **Cách quay:** ghi màn hình terminal (cỡ chữ lớn, 110 cột) cùng giọng nói tiếng Việt. Quay từ trace đã lưu (offline, không tốn tiền) và **một** lượt live nếu muốn (khoảng 14 lời gọi, dưới 0,01 USD theo ước tính). Không để lộ `.env`, tên thư mục cá nhân hay key.
- **Kịch bản cảnh:** (1) 0:00–0:30 tóm tắt pipeline 6 khâu; (2) 0:30–2:30 `show_trace.py` 71, đọc 6 khâu và dừng ở `Chi phí`; (3) 2:30–3:15 72 benign; (4) 3:15–4:15 144 (guard L21); (5) 4:15–5:00 79 FN và câu kết "VulAgent không hơn CoT với Haiku, có truy vết nhưng đắt".
- **Quy tắc trung thực trong video:** ghi chú bằng chữ trên màn hình ngày chạy và `claude-haiku-5-5`; nói rõ "một lượt, output LLM dao động".
- **Diễn tập:** đủ hai lần liên tiếp, ghi thời gian từng lần vào bảng dưới (PLAN T4 mục 5). `[CHƯA XÁC MINH: chưa diễn tập, chưa quay]`

| Lần | Ngày | Thời gian live | Thời gian toàn bài | Ghi chú |
|---|---|---|---|---|
| Chạy thử tự động (T4) | 2026-12-04 | 36,3 s (`time`) | không áp dụng | 71 VULNERABLE, 72 BENIGN, trùng lượt chính |
| Diễn tập 1 | | | | `[CHƯA LÀM]` |
| Diễn tập 2 | | | | `[CHƯA LÀM]` |
