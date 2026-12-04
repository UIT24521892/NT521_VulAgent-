# docs/discussion.md — Biện luận từ trace: VulAgent với Claude Haiku (T5)

Ngày: 2026-12-01. Model `claude-haiku-5-5`, mỗi cấu hình một lượt, `max_tokens` 4096. Dữ liệu thô lấy từ `vulagent_raw_2026-12-01.zip` (sha256 `444BC96A…9E9058C337E`). Tài liệu này không gọi model.

**Cách đọc tài liệu.** Mỗi nhận định ghi rõ nguồn theo một trong hai loại:

- **[đếm toàn bộ]**: số do lệnh dưới đây tính trên mọi mẫu của lượt. Số được ghi ở `results/tables/discussion_counts.json` và `results/tables/discussion_review.json`.
- **[đọc tay N ca]**: kết luận rút từ N trace đã đọc. Các ca này không đại diện thống kê cho cả lượt.

Trích dẫn trong ngoặc kép là văn bản output của agent trong trace, giữ nguyên tiếng Anh, có thể bị cắt ngắn.

```powershell
# từ thư mục vulagent/, sau khi bung zip và clone upstream (README)
python scripts/analyze_discussion.py discussion      # mục 1–4, 6
python scripts/analyze_discussion.py review          # số RQ3, McNemar, bảng PrimeVul
python scripts/analyze_errors.py --gt data/primevul_subset100.jsonl --run results/raw/primevul100_claude_haiku
python scripts/analyze_discussion.py dossier --run results/raw/primevul100_claude_haiku --gt data/primevul_subset100.jsonl --code 206815 387149
python scripts/show_trace.py results/raw/primevul100_claude_haiku/traces/206815_L107.json
```

`dossier` in cho từng mẫu: candidate (CWE, dòng), trạng thái giả định do Pruner gán, phán quyết và lý do của Validator, các dòng bản vá đã sửa (difflib giữa hai vế của cặp). Cột "gần chỗ vá" của script là heuristic ±3 dòng, chỉ dùng để chọn chỗ đọc. Kết luận "đúng chỗ lỗi" ở dưới là kết luận đọc tay.

Số khởi đầu trong đề bài đã được tính lại và khớp: PrimeVul theo cặp có 17 cặp đúng, 11 cặp đảo nhãn, 52 cặp cả hai vế benign, 18 cặp cả hai vế vulnerable và 2 cặp thiếu; CoT có 3 cặp đảo nhãn và 69 cặp cả hai vế benign. FN chia theo khâu là 7 / 38 / 2 / 4 / 6 / 6. UnifiedPruner có 73/186 lời gọi dừng ở `max_tokens`, và cả 73 output này đều không parse được.

---

## 1. Vì sao VulAgent đảo nhãn nhiều trên PrimeVul

[đọc tay 22 trace = 11 cặp, đủ toàn bộ cặp đảo nhãn]. Ở cả 11 cặp, vế vuln bị đoán benign còn vế fixed bị đoán vulnerable. Cột "Pruner cắt" ghi output Pruner của vế đó có `stop_reason = max_tokens` hay không.

| Cặp (vuln / fixed) | CVE, nhãn | Vế vuln: có candidate đúng chỗ lỗi? Mất ở khâu nào, vì sao | Vế fixed: lỗi được giữ | Lỗi đó so với bản vá | Pruner cắt (vuln / fixed) |
|---|---|---|---|---|---|
| 195801 / 233867 | CVE-2016-7132, CWE-476 | **Không.** Bản vá dời `efree(ent1)` ở L24–28. Candidate CWE-476 lại nói về `php_base64_decode` ở L33–36. Validator bác: "NULL is returned on malformed input mainly in strict mode" | CWE-476 cùng ở `php_base64_decode`, được giữ: "The decoder is documented to return NULL on failure" | Cùng nghi vấn ở đoạn mã bản vá không đổi, **phán quyết ngược nhau** | có / có |
| 195965 / 235765 | CVE-2022-29208, CWE-787 | **Có**: CWE-129 ở L89–98, "loc is never checked for negative values"; bản vá thêm `0 <= loc`. Pruner đánh `contradicted` giả định "SparseTensor::Create does not validate indices", rồi Validator bác: "Negative coordinates are rejected before group() is reached" | CWE-787 ở L66 (`output_strides[-1]` khi rank 1) và CWE-130 ở L46 | Cùng nghi vấn CWE-787 L65–66 đã bị bác ở vế vuln ("ValidateShapes … is expected to reject this"). Ở vế fixed: "ValidateShapes is not shown, so it may reject … but not" | không / không |
| 196698 / 242899 | CVE-2021-41224, CWE-125 | **Có**: CWE-125, "never verifies that indices.dim_size(0) equals values.NumElements()"; bản vá thêm đúng kiểm tra này (L33–37). Validator bác: "The functor is not visible, so the report cannot show that it lacks the … checks" | CWE-125: "no check ties indices.dim_size(1) to dense_shape length" | Phần `dim_size(1)` đã có trong candidate của vế vuln. Bản vá không sửa phần này. Mã không thấy được bị dùng làm lý do bác ở vế vuln nhưng làm lý do giữ ở vế fixed ("functor body is not shown, so it cannot be confirmed that it re-validates") | không / không |
| 197998 / 267917 | CVE-2021-29552, CWE-703 | **Đúng dòng, sai cơ chế**: CWE-20 ở L11 nói `num_segments` có thể âm hoặc rất lớn. Bản vá chặn tensor rỗng trước `scalar<>()`. Candidate này **không được Validator xét**: Validator chỉ trả 2/4 issue, sau khi output Pruner bị cắt | CWE-617: "guard at L11 only rejects zero elements, so a multi-element num_segments tensor passes it" | Nhắm vào chính guard bản vá thêm vào. Chưa kiểm được có phải lỗi thật còn sót hay không | có / có |
| 201872 / 325821 | CVE-2014-3566, CWE-310 | **Không.** Bản vá sửa so sánh phiên bản ở nhánh `TLS_FALLBACK_SCSV` (L35–37); không candidate nào nói tới. CWE-125 (đọc lệch khi `datalen` lẻ) bị bác: "the attack ends in a legitimate error return" | CWE-125 cùng chỗ đó, được giữ: "rejection at L78-81 comes after the out-of-bounds reads" | Cùng nghi vấn ở mã không đổi, phán quyết ngược nhau | có / không |
| 206677 / 384803 | CVE-2022-0685, CWE-703 | **Không.** Bản vá đổi `isalpha` → `vim_isalpha` ở L60; không candidate nào ở đó. CWE-787 (`buf`, `d_name`) bị bác theo luật Special Cases sau khi Pruner `contradicted` | CWE-787 cùng `buf`/`d_name`, được giữ: "No guard limits d_name length" | Cùng nghi vấn ở mã không đổi, phán quyết ngược nhau | có / có |
| 206815 / 387149 | CVE-2019-11598, CWE-125 | **Có**: CWE-125 ở L26–27 và L148–149, "can reach 255 regardless of image->colors"; bản vá nới kích thước cấp phát ở L26–30. Pruner không bác giả định nào. Validator tự bác (xem mục 5d) | CWE-457 (`colormap_index` chưa khởi tạo) ở L26, L148–149 | Vế vuln cũng có CWE-457 này và bị bác. Bản vá không thêm khởi tạo nên nghi vấn còn nguyên ở vế fixed (mục 5d) | không / có |
| 212339 / 457772 | CVE-2018-18820, CWE-119 | **Có**: CWE-125 ở L11–22, `strncasecmp`/`ptr+22` đọc mà không so với `bytes`; bản vá viết lại đoạn này với kiểm tra `len`. Validator bác theo luật Special Cases: "The pruner marked the key assumption A2 … as contradicted" (output Pruner bị cắt nhưng vẫn kịp ghi `contradicted`) | CWE-125 trong nhánh `timelimit` mới (L14–21) | Nhắm vào mã bản vá thêm vào | có / không |
| 212955 / 463476 | CVE-2022-1205, CWE-476 | **Không đúng cơ chế.** Bản vá thêm `del_timer_sync(...)` ở L77–81. Các candidate CWE-416/476 nói về khóa và tham chiếu `ax25_dev`; đều bị Validator bác | CWE-416: "calls ax25_destroy_socket() and then unconditionally falls through to the timer teardown" | Nhắm thẳng vào các dòng `del_timer_sync` bản vá thêm. Chưa kiểm được | có / có |
| 213515 / 471902 | CVE-2022-0943, CWE-787 | **Có**: CWE-125 ở L40–45, "badlen … is never checked against the current line length"; bản vá thêm đúng phép kẹp này (L47–50). Validator bác: "Both cursor and VIsual are valid byte positions on the same line" | CWE-787 ở `wcopy` (L137–141) | Vế vuln cũng có CWE-787 `wcopy` và bị bác ("st_wordlen is bounded"). Ở vế fixed thì được giữ | có / có |
| 214364 / 477975 | CVE-2016-6296, CWE-119 | **Có, khác CWE**: CWE-787/190 ở L6–12 (`int` cộng tràn, `add_len` âm); bản vá đổi sang `size_t` và thêm kiểm tra tràn. Validator bác: "no call site in the provided context shows that" và "requires … a buffer of roughly 2 GiB" | CWE-787: guard mới ở L8 để lọt `add_len == SIZE_MAX` khi `len == 0` | Nhắm vào guard bản vá thêm vào. Lập luận số học đúng theo mã (ca biên). Chưa kiểm được caller có truyền được giá trị đó không | có / có |

**Phân loại nguyên nhân [đọc tay 11 cặp]:**

| Vế | Loại | Số cặp | idx |
|---|---|---:|---|
| vuln | Có candidate đúng chỗ, đúng cơ chế, rồi bị loại | **6** | 195965, 196698, 206815, 212339, 213515, 214364 |
| | ↳ Validator bác vì đòi bằng chứng về mã ngoài hàm (functor, caller, bộ giải mã, bất biến của con trỏ) | 4 | 196698, 206815, 213515, 214364 |
| | ↳ Pruner đánh `contradicted` một giả định "nơi khác đã kiểm tra", rồi Validator bác theo luật Special Cases hoặc theo đó | 2 | 195965, 212339 |
| vuln | Candidate đúng dòng nhưng sai cơ chế, và không được Validator xét vì Pruner bị cắt | 1 | 197998 |
| vuln | Không có candidate ở chỗ lỗi | 4 | 195801, 201872, 206677, 212955 |
| fixed | **Cùng nghi vấn đã bị bác ở vế vuln**, trên đoạn mã bản vá không đổi, lại được giữ | **7** | 233867, 235765, 242899, 325821, 384803, 387149, 471902 |
| fixed | Nghi vấn nhắm vào chính mã bản vá thêm hoặc sửa (guard chưa đủ, mã mới) | 4 | 267917, 457772, 463476, 477975 |

**Nhận định (chỉ trên 11 cặp này):**

1. Đảo nhãn **không** có nghĩa là model "thấy bản vá rồi gắn lỗi cho nó". Ở 7/11 cặp, lỗi bị gắn cho vế fixed là cùng một nghi vấn, trên cùng đoạn mã không đổi, mà vế vuln đã nêu và bị bác. Hai hàm gần như giống hệt, nhưng Validator cho hai phán quyết ngược nhau. Lý do bác ở vế này thường chính là lý do giữ ở vế kia. Ví dụ rõ nhất là mã không nhìn thấy: ở 196698 nó là lý do bác, ở 242899 nó là lý do giữ. Hai lượt gọi riêng cho hai vế, không đặt `temperature` ([error_analysis §6](error_analysis.md)), nên các nghi vấn ở ranh giới thuộc về phía nào gần như là ngẫu nhiên.
2. Vế vuln có candidate đúng chỗ ở 6/11 cặp, tức lỗi bị mất ở khâu kiểm chứng chứ không ở khâu phát hiện. Kiểu loại thường gặp nhất (4/6) là Validator đòi bằng chứng ngoài phạm vi hàm. Đây là cơ chế (b) "thiếu bằng chứng bị coi như bị bác" đã thấy trên SEVEN ([error_analysis §3](error_analysis.md)), nay gặp lại trên PrimeVul.
3. Output Pruner bị cắt ở 8/11 vế vuln và 7/11 vế fixed. Tỷ lệ chung là 73/186 [đếm toàn bộ]. Có 1 ca (197998) mà phần bị cắt chứa đúng candidate gần chỗ lỗi nhất, và candidate này không được Validator xét. Ở các ca còn lại, phán quyết dựa trên phần còn lại của báo cáo. Ảnh hưởng chung được đo ở mục 3.
4. Bảng cũ (`analyze_errors.py`) xếp 195965 vào nhóm "Validator tự bác". Lý do là script chỉ xét issue mang đúng số CWE của nhãn (787). Candidate đúng chỗ lỗi ở ca này mang CWE-129 và bị loại qua Pruner `contradicted`. Phân loại tự động theo CWE vì vậy có thể gán sai khâu (xem mục 2).

## 2. 38 FN "lệch CWE": bỏ sót thật hay do cách so nhãn?

`analyze_errors.py` so CWE theo số và không biết quan hệ cha/con. Nhãn của 38 ca [đếm toàn bộ]: CWE-703 ×7, CWE-416 ×6, CWE-119 ×6, CWE-787 ×4, CWE-617 ×2, CWE-125 ×2, CWE-200 ×2, và 9 CWE khác mỗi loại 1 ca. CWE-703 ("improper check of exceptional conditions") và CWE-119 (cha của 787/125/120) là hai nhãn mà model hầu như không bao giờ báo đúng số.

Mẫu đọc tay: `random.Random(521).sample(group1, 12)`, với `group1` là danh sách 38 idx đã sắp tăng dần (code ở `section_cwe_mismatch`). Kết quả là 196691, 195233, 206677, 201885, 210050, 199851, 208107, 210420, 215103, 195295, 215399, 207068.

| idx | Nhãn | Candidate liên quan | Đúng chỗ lỗi? | Bị loại ở đâu |
|---|---|---|---|---|
| 195233 | CWE-787 | CWE-20 ở L8: "`output_port` argument is used without validation … before `ctx->set_output`" | **Có** (bản vá thêm kiểm tra phạm vi `output_port`) | Pruner `contradicted` "attacker-controlled port" → Special Cases |
| 210050 | CWE-125 | CWE-617 ở L8: `lua_assert(var->k != VVOID)` có thể bị kích hoạt | **Có** (bản vá thay assert ở L8–9) | Pruner trả `"confirmed_issues": []`, xóa issue mà không ghi lý do |
| 208107 | CWE-703 | CWE-415 ở L27–28: `xfrm_pols_put` rồi trả lỗi | **Có** (bản vá bỏ đúng lời gọi này) | Validator: "The function's own error path is consistent" |
| 215399 | CWE-119 | CWE-125 ở L19–20: "nodeName length … not validated against HFSPLUS_MAX_STRLEN" | **Có** (bản vá thêm kiểm tra độ dài trước L19) | Validator khẳng định hàm gọi tới đã kẹp độ dài. Điều này không có trong mã đưa vào |
| 207068 | CWE-120 | CWE-125/787 ở L12–17: `strchr` quét quá `nbytes`, `*end` ghi ngoài | **Có** (bản vá sửa đúng L12–17) | Validator: "the write interface is root-only" |
| 210420 | CWE-119 | CWE-787 ở `memcpy` L9–22 | Trỏ đúng chỗ tràn, nhưng **bản vá nằm ngoài hàm**: diff hai vế chỉ đổi tên hàm, phần sửa ở caller | Validator: thiếu bằng chứng kích thước do kẻ tấn công điều khiển |
| 196691 | CWE-703 | CWE-835 vòng lặp ở L168–171 | Không (bản vá ở L329–330) | — |
| 206677 | CWE-703 | CWE-787/125/59 | Không (bản vá ở L60, `isalpha`) | — |
| 201885 | CWE-416 | CWE-476/400/125 ở L608–1413 | Không (bản vá ở L146–149) | — |
| 199851 | CWE-787 | CWE-401/476/369 | Không (bản vá ở L155–156) | — |
| 215103 | CWE-617 | CWE-476/369 | Không (bản vá ở L46–68) | — |
| 195295 | CWE-125 | CWE-787 chung chung về con trỏ stack; CWE-476 | Không chỉ ra điều kiện `n == 14` ở L113 | Pruner trả `"confirmed_issues": []` |

**Kết luận [đọc tay 12/38 ca]:** 5/12 ca model chỉ đúng chỗ lỗi và đúng cơ chế nhưng gắn CWE khác nhãn (195233, 210050, 208107, 215399, 207068). Thêm 1 ca chỉ đúng chỗ tràn, nhưng nhãn mức hàm ghi lỗi cho hàm mà bản vá không sửa (210420). 6/12 ca là bỏ sót thật ở khâu phát hiện. Như vậy khoảng một nửa nhóm "lệch CWE" không phải lỗi phát hiện. Đó là lỗ hổng đã được nêu ra rồi bị loại ở khâu kiểm chứng, nhưng bị đếm sai khâu vì so CWE theo số. Heuristic "có candidate trong ±3 dòng của dòng vá" cho 26/38 ca [đếm toàn bộ, chưa đọc tay], cùng chiều nhưng không thay được đọc tay.

Hệ quả: (a) dù đổi cách so nhãn, 38 ca này vẫn là FN, vì phán quyết cuối không phụ thuộc vào CWE. Thứ thay đổi là việc **quy trách nhiệm** cho khâu. (b) Con số "38/63 FN mất ở khâu phát hiện" phóng đại phần của khâu phát hiện. Chưa ước lượng lại cho cả 38 ca, vì 12 ca là quá ít để ngoại suy thành một con số.

## 3. Pruner bị cắt 73/186 lần gây hậu quả gì

**Cơ chế, đọc từ mã** (`analyse` trong [src/pipeline.py](../src/pipeline.py), các bước 4–6): output của TriggerPlanner được đưa vào Pruner. Văn bản output của Pruner sau `.strip()` **thay thế** báo cáo và được chèn nguyên văn vào chỗ `{full_report_text}` của prompt FinalValidator:

```python
report = step(PRUNER, ... .replace("{report_text}", report) ...).strip()
final_raw = step(VALIDATOR, ... .replace("{full_report_text}", report))
```

Pipeline **không parse** output Pruner và không kiểm `stop_reason`. Khi Pruner dừng ở `max_tokens`, FinalValidator nhận đoạn JSON cụt: các issue đứng sau điểm cắt biến mất, issue đang dở mất nửa sau danh sách giả định. Báo cáo TriggerPlanner gốc không được gửi kèm. Validator chỉ có mã hàm (`{function_code}`), tên project và văn bản cụt đó. Đây là hành vi của repo gốc, nhóm giữ nguyên (`upstream_quirks`).

**Số đếm, lượt `primevul100_claude_haiku`** [đếm toàn bộ, `discussion_counts.json` → `primevul.pruner_cut`]:

| | Pruner bị cắt (`max_tokens`) | Pruner không bị cắt |
|---|---:|---:|
| Số mẫu | 73 | 113 |
| Nhãn vuln trong nhóm | 40 (54,8%) | 51 (45,1%) |
| Độ dài hàm: trung vị / trung bình (ký tự) | 3.099 / 8.268 | 2.245 / 4.065 |
| TP / FP / FN / TN | 18 / 16 / 22 / 17 | 17 / 14 / 34 / 48 |
| Đoán vulnerable | 34 (46,6%) | 31 (27,4%) |
| Accuracy | 47,95% | 57,52% |
| Recall / FPR | 45,0% / 48,5% | 33,3% / 22,6% |
| Mẫu có số issue Validator xét < số candidate | 26 (35,6%) | 25 (22,1%) |
| Tổng issue Validator xét / tổng candidate | 256 / 283 (90,5%) | 277 / 321 (86,3%) |

Ở nhóm bị cắt, pipeline đoán vulnerable nhiều hơn rõ, FPR gấp đôi và accuracy thấp hơn khoảng 10 điểm. Số mẫu Validator xét thiếu candidate cũng nhiều hơn. Tuy vậy, tính gộp thì Validator vẫn xét khoảng 90% số candidate, vì nó dựng lại issue từ mã hàm và phần còn lại của báo cáo. **Không suy ra được quan hệ nhân quả** từ bảng này. Hai nhóm khác nhau cả về độ dài hàm (nhóm bị cắt dài gấp khoảng 2 lần theo trung bình) lẫn tỷ lệ nhãn vuln, và hàm dài thì vừa dễ làm Pruner bị cắt, vừa có nhiều nghi vấn hơn. Muốn tách được hiệu ứng thì phải chạy lại Pruner với trần cao hơn trên cùng các mẫu. Việc đó tốn phí và chưa làm.

Trên SEVEN, lượt gốc `seven_claude_haiku` không lưu `stop_reason`, nên chỉ có thể nói 40/144 output không parse được. Hai lượt prefix có lưu: 37/144 và 41/144 dừng ở `max_tokens` [đếm toàn bộ, `discussion_review.json` → `pruner_stop_max_tokens`]. PrimeVul bị cắt nhiều hơn (39% so với 26–28%), phù hợp với việc hàm PrimeVul dài hơn. Kết quả phụ ở trần 16.000 token chỉ có 3 mẫu ([error_analysis §9b](error_analysis.md)) nên không dùng làm bằng chứng ở đây.

## 4. VulAgent và CoT khác nhau ở đâu

[đếm toàn bộ] SEVEN: 41/166 mẫu khác phán quyết. Ở 26 mẫu VulAgent đoán vulnerable còn CoT đoán benign, 15 mẫu theo chiều ngược lại. Chỉ VulAgent đúng ở 19 mẫu, chỉ CoT đúng ở 22 mẫu (McNemar chính xác p = 0,755). PrimeVul: 42/197 mẫu khác phán quyết, chia 32 / 10; chỉ VulAgent đúng 17, chỉ CoT đúng 25 (p = 0,280).

Mẫu đọc tay: `random.Random(521).sample(diff, 10)`, với `diff` là danh sách idx khác phán quyết, sắp tăng dần.

**SEVEN [đọc tay 10 ca: 23, 7, 60, 54, 113, 43, 78, 141, 162, 61]**

| Loại | Số ca | idx, lý do |
|---|---:|---|
| VulAgent đúng nhờ giữ một phát hiện **khác CWE nhãn**; CoT bác | 2 | 23 (nhãn CWE-78; VulAgent giữ CWE-22, còn CoT cho rằng "slash check … blocks multi-segment path traversal"); 141 (nhãn CWE-476; VulAgent giữ CWE-208 timing, còn CWE-476 bị bác) |
| VulAgent đúng, đúng CWE nhãn; CoT coi nhẹ tác động | 1 | 7 (CWE-22; CoT: "the inputs are only used for size …") |
| VulAgent đúng vì bác được nghi vấn mà CoT giữ | 2 | 54 (Pruner `contradicted` giả định kẻ tấn công điều khiển `scene`); 162 (Validator tính kích thước cấp phát "at least w*h") |
| VulAgent FP vì giữ một phát hiện phụ không liên quan nhãn | 2 | 60 (CWE-862 thiếu kiểm tra quyền); 78 (CWE-117 log injection) |
| VulAgent bác lỗi thật vì "kẻ tấn công không điều khiển được đầu vào"; CoT giữ | 2 | 61 ("no evidence" winner/loser do kẻ tấn công điều khiển); 113 (Pruner `contradicted` "attacker-control"; CoT chỉ đúng `snprintf` trả độ dài chưa kẹp) |
| VulAgent không phát sinh candidate đúng CWE; CoT tìm ra | 1 | 43 (CoT: `json.dumps` thiếu `JSONEncoderForHTML` → XSS) |

**PrimeVul [đọc tay 10 ca: 198499, 195074, 216861, 211877, 242899, 204438, 230302, 439266, 477975, 216946]**

| Loại | Số ca | idx, lý do |
|---|---:|---|
| VulAgent đúng (vế vuln) nhờ giữ một phát hiện **khác CWE nhãn, không ở chỗ bản vá**; CoT kết luận benign | 5 | 198499 (CWE-688 `bcopy` đảo đối số, nhãn CWE-415), 195074 (CWE-191, nhãn 415), 216861 (CWE-401 rò rỉ; CWE-125 đúng chỗ ở L180–190 lại bị bác: "ASN1_STRING buffers are allocated with at least one extra byte"), 211877 (CWE-190 gần chỗ vá, nhãn CWE-668), 204438 (CWE-416, nhãn 617) |
| VulAgent FP (vế fixed) vì giữ nghi vấn còn sót mà CoT coi là đã được chặn | 4 | 242899 (functor không thấy), 230302 (TOCTOU qua callback `valueOf`), 439266 (vòng lặp nhiều ảnh, cùng số CWE-835 với nhãn nhưng ở chỗ khác bản vá), 477975 (biên `SIZE_MAX`; CoT: "typical callers do not supply") |
| VulAgent bác candidate đúng chỗ; CoT giữ cùng lập luận | 1 | 216946 (L4 `dl->str + dl->length - so_ext_len`; Validator: "requires a privileged user") |

**Nhận định.** Trong 20 ca đọc tay, VulAgent và CoT không khác nhau ở chỗ "ai tìm ra lỗi". Chúng khác nhau ở **ngưỡng giữ một nghi vấn**. VulAgent sinh nhiều candidate (trung bình khoảng 3 candidate mỗi mẫu có candidate: 604/186 trên PrimeVul và 436/144 trên SEVEN, theo `candidates_total` trong `discussion_counts.json`) và chỉ cần giữ một trong số đó là mẫu thành vulnerable. Vì vậy nó "đúng" trên vế vuln nhờ một phát hiện phụ không liên quan bản vá, và "sai" trên vế fixed vì cùng loại phát hiện phụ đó. CoT tóm cả hàm thành một kết luận và hay chấp nhận guard. Phép đếm toàn bộ dưới đây có cùng chiều [đếm toàn bộ, `tp_cwe_match`]:

| | TP | TP giữ đúng số CWE nhãn |
|---|---:|---:|
| SEVEN, VulAgent | 41 | 30 (73%) |
| SEVEN, CoT | 37 | 31 (84%) |
| PrimeVul, VulAgent | 35 | 16 (46%) |
| PrimeVul, CoT | 28 | 9 (32%) |

Trên PrimeVul, hơn một nửa TP của VulAgent là đúng nhãn mẫu nhưng gắn CWE khác. Một phần là do so CWE theo số (mục 2), một phần là phát hiện phụ không liên quan bản vá (5/5 ca VulAgent-đúng trong mẫu đọc tay). Vì thế metric mức mẫu đánh giá VulAgent cao hơn mức nó thực sự định vị đúng lỗi. Metric theo cặp (P-C, P-R) bắt được hiện tượng này: phát hiện phụ xuất hiện ở cả hai vế, nên cặp thành "cả hai vulnerable" hoặc "đảo nhãn".

## 5. Các ca bắt buộc

Mã và số dòng là của hàm đã đánh số trong prompt (`number_code`). Ba ca SEVEN dùng lượt `seven_claude_haiku` (có context).

### 5a. TP — SEVEN idx 71 (`retrieve_videos_from_playlist`, nhãn CWE-89)

```text
   1: def retrieve_videos_from_playlist(playlist_id, db):
   2:     db.execute("SELECT id, title, thumbnail, position from video WHERE playlist_id={playlist_id} ORDER BY position ASC;".format(
   3:         playlist_id=playlist_id))
```

- **Source:** tham số `playlist_id` ở L1.
- **Sink:** `db.execute` ở L2, chạy chuỗi SQL dựng bằng `str.format`.
- **Điều kiện:** kẻ tấn công điều khiển `playlist_id`, và giá trị không bị ép kiểu hay tham số hóa. Placeholder không có dấu nháy, nên payload kiểu `0 OR 1=1` đổi được logic truy vấn.
- **Guard:** không có trong hàm. Bản fixed (idx 72) dùng truy vấn tham số hóa.
- **Từng khâu (trace `71_L71.json`):**
  - MetaAgent chọn 4 agent: Analyzer, BehaviorAnalyzer, MemoryLayout, CodeInjection.
  - Aggregator gộp thành 1 candidate CWE-89 ở L2–3.
  - TriggerPlanner viết đường kích hoạt "L2-L3: str.format(playlist_id=playlist_id) substitutes the raw string …".
  - Pruner đánh dấu A1 (nguồn từ request) `plausible`, A2 (caller không ép kiểu) `unknown`, không bác giả định nào.
  - Validator giữ: "No guard exists within the function. The only possible mitigation is an int() cast … in the caller … Under the default assumption that the path is valid unless clearly blocked, the injection path stands."
- **Kết luận:** vulnerable, đúng. Validator xử lý giả định `unknown` theo hướng "giữ khi chưa bị chặn rõ ràng". Ở các ca của mục 1 và 5c, cũng Validator này lại xử lý ngược với `unknown` hoặc thiếu bằng chứng.

### 5b. Candidate bị bác đúng nhờ kiểm chứng — SEVEN idx 144 (`rds_tcp_kill_sock`, bản fixed, nhãn CWE-476)

**Lý do chọn.** Trong 24 cặp SEVEN đoán đúng cả hai vế, chỉ 5 cặp có candidate đúng CWE ở vế fixed rồi bị bác ([error_analysis §4](error_analysis.md)). Ca 144 được chọn vì lý do bác trích đúng dòng guard mà bản vá thêm vào (L21), đồng thời vế vuln 143 được giữ với lý do ngược lại là thiếu đúng guard đó. Nhờ vậy, kết luận của khâu kiểm chứng đối chiếu được với bản vá ở mức dòng.

```text
  20: 	list_for_each_entry_safe(tc, _tc, &tmp_list, t_tcp_node) {
  21: 		if (tc->t_sock) {
  22: 			sk = tc->t_sock->sk;
  23: 			sk->sk_prot->disconnect(sk, 0);
```

- **Source:** các kết nối trong `tmp_list`, có thể đã bị đường shutdown giải phóng socket.
- **Sink:** dereference `tc->t_sock->sk` ở L22 và `sk->sk_prot` ở L23.
- **Điều kiện:** `tc->t_sock == NULL` khi đến vòng teardown.
- **Guard:** `if (tc->t_sock)` ở L21. So với 143, bản vá bọc ba dòng L22–24 trong khối `if (tc->t_sock) { … }` (thêm L21 và dấu `}` ở L25); đây là thay đổi duy nhất giữa hai vế.
- **Từng khâu:**
  - 5 agent phát hiện, Aggregator ra 4 candidate (CWE-416, 476, 362, 252).
  - Output Pruner không parse được. Lượt này không lưu `stop_reason`.
  - Validator bác cả 4 candidate. Với CWE-476: "The t_sock NULL check at L21 guards the socket dereferences."
  - Lưu ý khi trích (review 2026-12-04): candidate CWE-476 gộp ba nghi vấn (`rtn` ở L8, `tc->conn`, `t_sock` ở L22–23), và Pruner đánh giả định A1 (`rtn` NULL) là `contradicted`; lý do của Validator cũng nêu điều này, nên riêng luật Special Cases đã đủ để bác. Vì vậy chỉ nói Validator "có trích guard L21", không nói candidate "bị bác vì L21".
  - Ở vế vuln 143, cùng candidate được giữ: "Nothing in this function checks tc->t_sock before dereferencing it."
- **Kết luận:** benign, đúng, và lý do đúng. Ca này cho thấy khâu kiểm chứng làm được việc của nó khi guard nằm ngay trong hàm. Một ca không phải bằng chứng rằng khâu kiểm chứng làm giảm FP nói chung (xem mục 6).

### 5c. FN — SEVEN idx 79 (`add_input`, nhãn CWE-89)

```text
   4: 			# The following introduces a deliberate security flaw.See section on SQL injection below
   5: 			query = "INSERT INTO crimes (description) VALUES('{}');".format(data)
   6: 			with connection.cursor() as cursor:
   7: 				cursor.execute(query)
```

- **Source:** tham số `data` ở L1.
- **Sink:** `cursor.execute(query)` ở L7.
- **Điều kiện:** `data` chứa dấu nháy đơn, thoát khỏi literal ở L5.
- **Guard:** không có. Mã còn ghi chú "deliberate security flaw".
- **Từng khâu:**
  - 5 agent phát hiện, ra 1 candidate CWE-89 ở L5–7.
  - Pruner đánh A1–A3 và A5 `plausible`, riêng A4 (driver chạy nhiều câu lệnh trong một `execute`) `contradicted`. Pruner tự ghi rõ "the core SQL injection path survives".
  - Validator vẫn bác theo luật Special Cases: "Per the special-case rule, a path with a contradicted assumption is treated as invalid … subquery or tautology-based injection within the VALUES clause may still be possible."
- **Kết luận:** benign, sai. Bị loại vì một giả định phụ, đúng cơ chế (a) ở [error_analysis §3](error_analysis.md). Validator tự nêu đường tấn công còn lại nhưng vẫn bác, vì luật không phân biệt giả định cần với giả định phụ.

### 5d. Cặp đảo nhãn PrimeVul tiêu biểu — 206815 / 387149 (ImageMagick, CVE-2019-11598, nhãn CWE-125)

**Lý do chọn.** Cặp này gom hai cơ chế chính của mục 1: candidate đúng chỗ bị Validator bác, và cùng một nghi vấn bị phán quyết ngược nhau giữa hai vế. Output Pruner ở vế vuln dừng `end_turn` và không bác giả định nào, nên có thể loại trừ nguyên nhân là cắt cụt.

```text
  25:   if (image->storage_class == PseudoClass)
  26:     colormap_index=(ssize_t *) AcquireQuantumMemory(image->colors+1,          // vế fixed: MagickMax(image->colors+1, MaxMap)
  27:       sizeof(*colormap_index));
  34:   if (image->storage_class != PseudoClass)
  36:       (void) memset(colormap_index,(-1),MaxColormapSize*
 148:       SetPixelIndex(image,(Quantum) colormap_index[ScaleQuantumToMap(
 149:         GetPixelIndex(image,q))],q);
```

- **Source:** chỉ số pixel đọc từ file ảnh (`GetPixelIndex`).
- **Sink:** đọc `colormap_index[...]` ở L148–149.
- **Điều kiện:** ảnh PseudoClass có `colors` nhỏ, trong khi `ScaleQuantumToMap(...)` có thể tới 255. Khi đó chỉ số vượt `colors+1` phần tử đã cấp phát.
- **Guard:** vế vuln không có. Bản vá nới kích thước cấp phát lên `MaxMap` ở L26–30, nhưng không thêm khởi tạo cho nhánh PseudoClass.
- **Vế vuln 206815 (FN, nhóm 5):**
  - Candidate CWE-125 nêu đúng điều kiện: "can reach 255 regardless of image->colors".
  - Pruner: mọi giả định `plausible`.
  - Validator bác: "The read at L148-149 is in bounds for any pixel index the decoder produced within its palette. An out-of-range index would require a decoder bug, which is outside this function". Candidate CWE-457 bị bác theo cùng tiền đề: "Reaching an unassigned entry requires the same invalid decoder output".
- **Vế fixed 387149 (FP):**
  - Candidate CWE-457 được giữ, với tiền đề ngược lại: "the index value is derived from file-controlled pixel data, so an attacker can choose a value whose mapped slot was never written".
  - Output Pruner vế này bị cắt ở 1.487 ký tự.
- **Kết luận:**
  - Tiền đề quyết định là "chỉ số pixel có vượt `colors` được không". Ở vế vuln, Validator coi đó là điều không xảy ra, nên bác lỗi thật. Ở vế fixed, nó coi đó là điều kẻ tấn công làm được, nên giữ một nghi vấn mà bản vá không nhắm tới.
  - Riêng nghi vấn CWE-457 ở vế fixed có thể là thật: bản vá không thêm `memset` cho nhánh PseudoClass. Nhóm chưa kiểm điều này với mã nguồn ImageMagick sau bản vá, nên nhãn "FP" ở đây là theo nhãn PrimeVul, chưa phải kết luận của nhóm.

## 6. Ưu điểm và nhược điểm, có số

Nguồn: `results/tables/*.json` (đã tạo lại và trùng byte với bảng commit, xem [review_rq3_pilot.md](review_rq3_pilot.md)) và `discussion_*.json`.

**Kết quả chính, nói thẳng:** với Haiku, VulAgent **không hơn** CoT trên cả hai bộ dữ liệu, và chênh lệch chưa đạt ý nghĩa thống kê. Trên SEVEN, VPS của VulAgent là 25,30 so với 28,92 của CoT (McNemar p ≈ 0,76). Trên PrimeVul là 6,12 so với 13,00 (p ≈ 0,28). Trong khi đó VulAgent tốn khoảng 9–13 lần token của CoT: SEVEN 9,19 lần token vào, 9,94 lần token ra (tính gộp 9,35 lần); PrimeVul 13,46 lần và 9,73 lần (tính gộp 12,49 lần). VulAgent cần 9,3–9,6 lời gọi mỗi mẫu, CoT cần 1.

| Metric (%) | SEVEN VulAgent | SEVEN CoT | PrimeVul VulAgent | PrimeVul CoT |
|---|---:|---:|---:|---:|
| ACC | 62,65 | 64,46 | 52,79 | 56,50 |
| F1 | 56,94 | 55,64 | 42,94 | 39,16 |
| FPR | 24,10 | 15,66 | 30,30 | 15,00 |
| P-C | 28,92 | 31,33 | 17,35 | 16,00 |
| P-R | 3,61 | 2,41 | 11,22 | 3,00 |
| VPS | 25,30 | 28,92 | 6,12 | 13,00 |

**Ưu điểm (có số):**

- **Mọi kết luận lần ngược được tới dòng mã.** Mỗi mẫu VulAgent có candidate kèm dòng, trạng thái từng giả định và lý do của Validator cho từng issue. Nhờ đó nhóm phân loại được 63 FN theo khâu [đếm toàn bộ] và tìm ra các cơ chế ở mục 1–3. CoT chỉ để lại một đoạn suy luận và một JSON.
- **Khi guard nằm trong hàm, khâu kiểm chứng trích đúng guard** (144 so với 143, 166 so với 165 ở [error_analysis §4](error_analysis.md)). Đây là ca đọc tay, không phải số đo.
- **Recall cao hơn CoT:** SEVEN 49,40 so với 44,58; PrimeVul 35,71 so với 28,00 [bảng]. F1 cũng cao hơn ở cả hai bộ. Cái giá là FPR cao hơn (24,10 so với 15,66 và 30,30 so với 15,00).
- Nhóm **không** phát biểu "khâu kiểm chứng làm giảm FP" như một kết quả. Muốn nói vậy cần ablation bỏ khâu kiểm chứng (`--skip pruner` hoặc bỏ Validator), và nhóm chưa chạy. Pilot v2 chỉ cho biết một thiết kế kiểm chứng khác (lỏng hơn) làm 19/28 TN thành FP trên tập chọn theo lỗi.

**Nhược điểm (có số):**

- **Đảo nhãn trên PrimeVul:** P-R 11,22 so với 3,00 của CoT. Trong 11 cặp đảo nhãn, ở 7 cặp cùng một nghi vấn bị Validator phán quyết ngược nhau giữa hai vế gần như giống hệt nhau [đọc tay 11 cặp].
- **Loại nhầm lỗi đã phát hiện:** SEVEN 28/42 FN đã có candidate đúng CWE rồi bị loại ([error_analysis §3](error_analysis.md)). PrimeVul 18/63 FN thuộc nhóm 2–5 [đếm toàn bộ], cộng khoảng một nửa nhóm "lệch CWE" theo mẫu đọc tay ở mục 2. Cơ chế hay gặp nhất là đòi bằng chứng ngoài phạm vi hàm, trái với mô tả "thiếu bằng chứng thì giữ" của bài.
- **Cắt cụt ở trần 4096 token:** 73/186 output Pruner trên PrimeVul và 37–41/144 trên SEVEN. Văn bản cụt vẫn được đưa nguyên cho Validator. Nhóm bị cắt có FPR 48,5% so với 22,6% (mục 3, có gây nhiễu bởi độ dài hàm). Ngoài ra còn 3 mẫu PrimeVul `unknown` do output rỗng ở `max_tokens`.
- **Định vị lỗi kém trên PrimeVul:** chỉ 16/35 TP giữ đúng số CWE nhãn (mục 4).
- **Không ổn định giữa các lượt:** chạy lại riêng Pruner + Validator đã đổi 14/166 phán quyết và làm VPS dao động 2,4 điểm ([error_analysis §8](error_analysis.md), đã tính lại). Xét 927 cặp lời gọi có cùng hash prompt, 671 cặp cho output khác nhau ([error_analysis §6](error_analysis.md), số này chưa tính lại).
- **Chi phí:** gấp 9–13 lần token và 9–10 lần số lời gọi so với CoT, trong khi không có metric chính nào tốt hơn.

## 7. Threats to validity

- **Khác model với bài.** Nhóm dùng Haiku 5.5, bài dùng GPT-4o, DeepSeek và Qwen3. So sánh với số của bài chỉ là tham chiếu lịch sử. Kết luận "VulAgent không hơn CoT" chỉ đúng cho Haiku với prompt gốc. Các cơ chế ở mục 1–3 (luật Special Cases, Validator đòi bằng chứng ngoài hàm, cắt cụt) có thể nặng hay nhẹ khác đi với model khác.
- **Một lượt mỗi cấu hình.** Backend Anthropic không đặt `temperature`. Theo [error_analysis §8](error_analysis.md), nhiễu riêng của Pruner + Validator đổi 14 mẫu và 2,4 điểm VPS. Chênh lệch SEVEN giữa VulAgent và CoT (3,6 điểm VPS) cùng cỡ đó. Chênh lệch PrimeVul (6,9 điểm) lớn hơn nhưng chưa có số đo dao động cho PrimeVul.
- **SEVEN chỉ 83 cặp.** Chênh 1 cặp bằng khoảng 1,2 điểm P-C. Cỡ mẫu này không đủ để phát hiện chênh lệch VPS cỡ vài điểm.
- **PrimeVul là tập con 100/435 cặp, chạy không context.** Qwen3 công bố cho VPS 15,00 trên tập con và 14,71 trên toàn tập, nhưng đó chỉ là một cấu hình. Thiếu context có thể làm nặng thêm cơ chế "Validator đòi bằng chứng ngoài hàm".
- **Prompt CoT do nhóm tự viết**, yêu cầu suy luận source → sink → guard và trích dòng. Prompt này có thể mạnh hơn CoT của bài, nên "CoT" ở đây không phải cùng baseline với bài.
- **Trần 4096 token** cắt 26–39% output Pruner. Kết quả có thể khác nếu nâng trần. Kết quả phụ ở 16.000 token chỉ có 3 mẫu.
- **Nhiễm dữ liệu huấn luyện.** Các CVE PrimeVul (2008–2022) và mã SEVEN công khai trước khi model được huấn luyện. Model có thể nhớ bản vá. Ca 214364/477975 và 212955/463476, nơi Validator nhắm vào đúng dòng bản vá thêm, chưa đủ để kết luận theo chiều nào.
- **Chất lượng nhãn.** Nhãn là mức hàm, lấy theo commit vá. 210420 có phần sửa nằm ngoài hàm. Một số nghi vấn bị tính là FP ở vế fixed có thể là lỗi còn sót thật (387149, 477975, 267917). Nhóm chưa kiểm các nghi vấn đó với mã upstream sau bản vá. CWE-703 và CWE-119 là nhãn rất chung, làm phép so CWE theo số gán sai khâu (mục 2).
- **Pilot v2 chọn mẫu theo lỗi** (28 FN nhóm 2–5 và 28 TN idx nhỏ nhất), nên tỷ lệ của pilot chỉ mô tả tập đó. Ngưỡng "tối đa 2 TN" xuất hiện lần đầu trong git ở cùng commit với kết quả pilot ([review_rq3_pilot.md](review_rq3_pilot.md), mục c).
- **Đọc tay chỉ phủ một phần.** Đã đọc 22/22 trace đảo nhãn, 12/38 ca lệch CWE, 10/41 mẫu khác phán quyết trên SEVEN, 10/42 trên PrimeVul, và các ca ở mục 5. Mọi tỷ lệ "N/M ca" ở mục 1, 2, 4 là của tập đã đọc. Phần chưa đọc chưa được kiểm.
- **Heuristic dòng vá** (difflib, ±3 dòng) chỉ để chọn chỗ đọc. Nó bỏ sót trường hợp bản vá nằm ngoài hàm, và đánh dấu quá rộng khi candidate trải dài nhiều dòng.
