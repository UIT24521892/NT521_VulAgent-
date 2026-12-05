# Checklist VulAgent

Xếp theo tiêu chí chấm ở [REQUIREMENTS.md](REQUIREMENTS.md); trạng thái chi tiết ở [PLAN.md](PLAN.md) §0.

## Tiêu chí 1–2 (4đ): hiểu bài toán, giải thích phương pháp
- [ ] Nhóm diễn giải được vai trò từng giai đoạn bằng một trace thật (cặp 71/72).
- [ ] Slide có bảng khác biệt arXiv ↔ ACL và lý do lấy ACL làm mốc.

## Tiêu chí 3 (5đ): tái hiện + demo + biện luận
- [x] Pipeline của nhóm chạy trọn một cặp bằng model thật, lưu trace (2026-11-23, Haiku, idx 71/72).
- [x] Schema, lỗi parse → `unknown`, ca thiếu context được xử lý rõ (có test).
- [x] Metric kiểm bằng selftest và khớp số công bố khi tính lại từ output của tác giả (Qwen3 SEVEN).
- [x] RQ1: VulAgent trên SEVEN đủ 166 mẫu, 1 lượt (2026-11-24).
- [x] RQ1: baseline CoT cùng model, cùng ID — SEVEN 166 mẫu và PrimeVul 100 cặp, 1 lượt (2026-11-30, [error_analysis §9](docs/error_analysis.md)).
- [x] RQ1: PrimeVul tập con 100/435 cặp (seed 521, [danh sách cặp](configs/primevul_subset100_pairs.txt)), 1 lượt, không context; còn 3 mẫu `unknown` ở trần 4096 (2026-11-30, [error_analysis §9](docs/error_analysis.md)).
- [x] RQ2: bảng so backend (Qwen3 công bố tính lại + Haiku) — `docs/error_analysis.md` §1.
- [x] RQ3: SEVEN không context, 166 mẫu ([error_analysis §6](docs/error_analysis.md)).
- [x] RQ3 (a): giữ nguyên phần đầu pipeline, chỉ chạy lại Pruner + Validator với context rỗng ([error_analysis §7](docs/error_analysis.md)).
- [x] RQ3 đo nhiễu: nhánh có context cũng chỉ chạy lại Pruner + Validator ([error_analysis §8](docs/error_analysis.md)).
- [x] RQ4: bảng per-CWE — `docs/error_analysis.md` §2.
- [x] RQ5 và ablation ACL: ghi rõ làm hay không và vì sao. RQ5: tính lại số công bố (17/18 số khớp) và chạy Haiku đủ ba chế độ, 166/166 mẫu mỗi chế độ (VPS Direct 40,96 / VulAgent-oracle 38,55 / VulTrial 34,94; [error_analysis §10](docs/error_analysis.md), Fable duyệt 2026-12-04). Ablation ACL Table 2: không chạy, lý do ở [report §5.6](docs/report.md).
- [ ] Kịch bản demo + video dự phòng + một ca candidate bị guard chặn. Đã có [docs/demo_script.md](docs/demo_script.md) (chạy thử trực tiếp 71/72 một lần ngày 2026-12-04, Fable duyệt); còn diễn tập hai lần liên tiếp và quay video.
- [x] Error analysis ≥ 3 ca (TP, FP bị loại, FN) + ưu/nhược + threats to validity: [discussion.md](docs/discussion.md) (T5, thành viên, PR #1, 2026-12-01).
- [ ] Báo cáo nêu phần nhóm tự hiện thực, phần dùng lại, mọi khác biệt với bài (model, số lượt, tập mẫu).

## Tiêu chí 4 (1đ): cải tiến
- [x] Phân loại 42 FN theo khâu, chốt ba chỗ sửa — `docs/error_analysis.md` §3 (đọc tay 8 ca + thống kê toàn bộ).
- [x] Ghi giả thuyết + tiêu chí thành công trước khi chạy — `PLAN.md` §0.2.
- [x] Hiện thực hai prompt kiểm chứng tĩnh, giữ candidate theo ID, tăng trần Pruner và ghi `stop_reason`.
- [x] Hoàn tất pilot 28 FN + 28 TN theo danh sách cố định và chấm điều kiện mở rộng.
- [x] Ghi nhận kết quả âm trước lượt 166 mẫu vì 19 TN chuyển sai, vượt ngưỡng 2.
- [x] Commit giao thức v3 (một luật) và OR trước khi có số (`7060023`); một subagent model khác duyệt (repo không lưu dấu vết duyệt).
- [x] Chạy v3 đủ 166 mẫu SEVEN: sau 2 lần chạy lại theo giao thức, đạt cả 3 tiêu chí (P-C − P-R 23, trường hợp xấu nhất 22 bằng đúng ngưỡng; FP 20; FN có candidate bị bác hết 33). McNemar p ≈ 0,48 nên chưa có ý nghĩa thống kê. Xem `docs/error_analysis.md` §11b.
- [x] Chấm OR(VulAgent, CoT) trên PrimeVul 100 cặp: 9 < 14, âm. Xem `docs/error_analysis.md` §11a.
- [ ] Lặp lượt v3 và đối chứng để đo phương sai, hoặc chạy v3 trên tập khác. Cả hai đều tốn phí và cần duyệt.

## Tái lập và an toàn
- [ ] Tập mẫu, model, prompt hash, ngày chạy, chi phí của mỗi lượt nằm trong `run_meta.json`/manifest.
- [ ] Không có API key/token trong repo hay log.
- [ ] Người khác clone đúng commit, dùng key riêng, chạy theo README và tạo lại bảng từ kết quả thô.
