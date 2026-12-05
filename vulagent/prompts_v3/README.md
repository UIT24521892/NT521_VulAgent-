# prompts_v3 — biến thể Validator v3 (đổi đúng một luật)

Thí nghiệm cải tiến v3 chỉ đổi **một luật** trong prompt `FinalValidatorAgent` của repo gốc, mục `### Special Cases`: luật "assumption bị Pruner đánh dấu `contradicted` thì coi path là invalid" chỉ còn áp dụng khi assumption đó là điều kiện **cần** để kích hoạt lỗi. Mọi prompt khác giữ nguyên byte.

## Cách dựng prompt

- `special_cases_old.txt`: nguyên văn dòng luật cũ trong `FinalValidatorAgent.txt` của repo gốc (commit 065467c).
- `special_cases_v3.txt`: luật mới.
- `python3 scripts/run_pipeline.py ... --validator-rule v3` đọc prompt gốc (thư mục mặc định hoặc `--prompts`), thay **đúng một lần** nội dung `special_cases_old.txt` bằng `special_cases_v3.txt` (cả hai đã bỏ xuống dòng cuối). Chuỗi cũ xuất hiện khác 1 lần thì báo lỗi và dừng, chưa gọi API.
- Chỉ dùng với `--mode vulagent --backend api`, không dùng cùng `--verification-v2-from`. Dùng cùng `--reuse-prefix-from` để chỉ chạy lại UnifiedPruner + FinalValidator.
- `run_meta.json` ghi `validator_rule` (sha256 prompt Validator cũ/mới, file luật), `prompt_sha256` phản ánh prompt Validator đã thay, mỗi dòng dự đoán có `provenance.variant = "validator_rule_v3"`.

## Vì sao không chép prompt gốc

`upstream/` bị gitignore và giấy phép repo gốc chưa rõ, nên repo này chỉ chứa phần nhóm đổi (một dòng cũ, một dòng mới) và sinh prompt v3 từ bản gốc lúc chạy. Test trong `tests/test_validator_rule.py`; phần dùng prompt thật được bỏ qua khi máy không có `upstream/`.
