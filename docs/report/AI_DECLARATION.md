> **BẢN NHÁP — owner chưa xác nhận**

# Khai báo phần việc AI — SentinelAI (KHUNG, M5)

> **PENDING HUMAN CONFIRMATION.** Bản này do Claude (Claude Code, model Claude Opus) soạn từ bằng chứng trong repo.
> Claude **không** ký, xác nhận hay điền danh tính thay người. Owner đọc, sửa từng dòng cho đúng thực tế, rồi tự ký.
> Nếu đồ án là của nhóm, khai báo theo nhóm như quy ước IAM302 (Group 8) — owner quyết.

Công cụ: Claude Code (CLI) chạy trên máy lab, không sudo; mọi lệnh đặc quyền do owner tự chạy.
Brief và North Star do owner viết và dán vào phiên (`SENTINELAI_BRIEF.md`, `docs/NORTH_STAR.md`).

## Bảng khai báo

| Hạng mục | AI (Claude Code) đã làm | Người (owner) đã làm / quyết | Kiểm chứng được ở |
|---|---|---|---|
| Định hướng, phạm vi, luật liêm chính | — | viết brief, North Star, quy tắc bất biến; chọn mốc | `SENTINELAI_BRIEF.md`, `docs/NORTH_STAR.md`, D-001, D-025 |
| Kiểm kê dữ liệu lab | đọc `results/`, liệt kê run / biến thể / chỗ thiếu | xác nhận dùng mọi run, định dạng JSONL | brief mục "Ghi chú từ kiểm kê"; D-002 |
| Thu dữ liệu lab (chạy tấn công, Falco, Auditd) | không (không sudo) | chạy toàn bộ lab, E1–E8 | `../results/`, `../rc4/` (ngoài SentinelAI) |
| Thiết kế schema, nhãn, cửa sổ, split | đề xuất phương án + lý do | chọn / duyệt (các mục ghi "owner") | D-003, D-004, D-007, D-010, D-011, D-014, D-016, D-017 |
| Code pipeline (a)–(i), images, analysis, findings | viết code + unit test | chạy thử, duyệt, merge | `sentinelai/`, `tests/`; mọi commit có dòng `Co-Authored-By: Claude` (`git log --format=%B \| grep -c Co-Authored-By`) |
| Phát hiện + sửa lỗi dữ liệu | phát hiện và đề xuất sửa (dedupe msg, reparent, confound span, ghost→shim, đính chính e6commv1) | duyệt các sửa đổi đổi số liệu tham chiếu | D-006, D-009, D-015, D-023, D-031 (+ DUYỆT) |
| Chạy đánh giá + mở test | chạy harness; mở test chỉ khi owner cho phép (TEST-LOOK-n) | quyết định mở test ở mốc | D-028, D-030, D-034, D-035; `benchmarks/history.csv` |
| Phân tích M2 (vì sao ML thua) | khai báo giả thuyết trước, chạy, viết diễn giải; rút lại kết quả lỗi (D-038) | yêu cầu phép thử phản bác R16, duyệt model mới R15 | D-036…D-040; `docs/M2_FINDINGS.md` |
| Văn bản tài liệu (README, DECISIONS, STATE, ROADMAP, M2_FINDINGS, khung báo cáo này) | soạn thảo | đọc, sửa, duyệt | các file trong `docs/` |
| Số liệu trong báo cáo | không gõ tay; sinh bằng script | kiểm tra | quy tắc 6 brief; `make verify`, `make analysis` |
| Dịch vụ AI bên ngoài / gửi log ra ngoài | không có: API LLM bên ngoài vẫn KHOÁ; dữ liệu agent chỉ đi tới model cục bộ trên máy host của owner qua mạng host-only, sau khi redact + quét dư (fail closed) | quyết cho phép model cục bộ, dựng mạng host-only + firewall | D-072, D-077, D-082; `sentinelai/llm_adapter.py` (`build_payload`) |
| LLM cục bộ (Ollama, Qwen3 8B) | là ĐỐI TƯỢNG được đo trong pilot RQ4, không dùng để viết code hay văn bản; Claude viết harness, bản khai báo trước, chạy smoke + pilot, chẩn đoán post-hoc | cài model, dựng mạng, yêu cầu thứ tự smoke → khai báo → pilot; chọn hướng tất định sau FAIL | D-088, D-089, D-090; `benchmarks/model_compare/` |
| Audit rule (L0–L3, `--explain`), dashboard, kiểm thử bảo mật / hiệu năng | viết code + test, đo trước khi sửa, kiểm kết quả giống hệt bản cũ | yêu cầu, chọn thứ tự, duyệt chính sách model/effort | D-073, D-078, D-086, D-087, D-091…D-097 |
| Viết văn báo cáo cuối, blog, demo | [chưa làm — điền khi làm] | [owner điền] | |

## Cách đọc nhãn "ai quyết" trong DECISIONS.md

- `owner` = owner quyết hoặc duyệt. Ở các mục này DECISIONS **không ghi riêng** ai soạn đề xuất ban đầu; brief
  yêu cầu Claude đề xuất rồi hỏi chốt, nên nhiều phương án có thể do Claude soạn — owner nên ghi rõ ở bản cuối những mục nào owner tự nghĩ ra.
- `Claude` = Claude đề xuất/thực hiện. Chỉ một số mục có dòng owner DUYỆT riêng (vd D-031); các sửa lỗi dữ liệu như
  D-006, D-009, D-015 do Claude ghi, không có dòng duyệt riêng — owner kiểm lại và ghi xác nhận nếu đồng ý.
- Đếm theo nhãn: `grep -oE "^- \*\*D-[0-9]+[^·]*· [0-9-]+ · [^·]+" docs/DECISIONS.md | sed -E 's/.*· [0-9-]+ · //' | sort | uniq -c`.

## Owner xác nhận

- [ ] Đã đọc và sửa bảng cho đúng thực tế
- Họ tên / nhóm: [owner điền] · Ngày: [owner điền] · Chữ ký: [owner ký]
