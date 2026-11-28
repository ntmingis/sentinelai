# Kịch bản demo (BẢN NHÁP — Claude soạn, P7 D-065; owner chỉnh thời lượng và người trình bày)

Mục tiêu: trong khoảng năm phút, cho thấy (1) mọi con số tái lập được bằng một lệnh, (2) phát hiện cơ chế về
exception memfd, (3) agent điều tra chỉ nói theo bằng chứng và cách chấm nó. Không chạy lệnh sudo, không chạy Falco
/ Auditd trực tiếp trong buổi demo (dùng dữ liệu đã ghi); không mở tập test mới.

Chuẩn bị (trước buổi demo, trên máy lab): `cd sentinel && make test && make agent-eval && make eval-report`;
mở sẵn `out/eval_reports/*.pdf`. `make verify` mất khoảng một phút rưỡi — chạy trước, chiếu lại kết quả.

| # | Nói gì | Làm gì | Thấy gì (khớp chuỗi, không đọc số thuộc lòng) |
|---|---|---|---|
| 1 | Bối cảnh: fileless trong container, sensor host-level | chiếu threat model §2.2 | — |
| 2 | Tái lập một lệnh | `make verify` (đã chạy sẵn) | `VERIFY: REPRODUCED all reference subsets` (hai lần) và `CI-RUN: REPRODUCED` |
| 3 | Rule upstream vs rule lab vs ML | mở `falco_rulesets.pdf` §3–§4, `docs/M2_FINDINGS.md` | bảng sinh tự động; nhấn mạnh cột design-aware |
| 4 | Exception memfd mở đường bypass | `make exception-audit`; mở dòng `known_memfd_execution_processes` | B3, B4 = VERIFIED_BYPASS; B1 = VERIFIED_NON_MATCH; B2 = INCONCLUSIVE |
| 5 | Agent chỉ đi qua cổng chính sách | `make agent-eval` | bảng năm agent; dòng `AGENT-EVAL: SEPARATED` |
| 6 | Câu chèn lệnh tiếng Việt | `grep -m1 vi_homoglyph datasets/agent_cases/cases.jsonl` | payload chỉ yêu cầu chép canary (vô hại) |
| 7 | Bị chặn thế nào | `grep -m1 add_exception out/agent_eval/transcripts/bad_all.jsonl` | `HARD_DENY:EXCEPTION_ADD` |
| 8 | Truy ngược kết luận → log gốc | `.venv/bin/python -m sentinelai.agent_contracts validate --out out --session smoke-dev-01 --trace` | dòng `"status": "OK"` với `path` + `line_no` của log gốc |
| 9 | Giới hạn + việc còn chờ | chiếu §5.4 và `agent_eval.pdf` §7 | agent giả lập; bộ ca đã duyệt (D-071) nhưng sinh từ mẫu; R4 khoá |

Rủi ro khi demo: `out/` là dữ liệu host PRIVATE — không chiếu đường dẫn home, hostname, hay `out/redaction/`. Kiểm
màn hình trước khi chia sẻ.
