# Bảng kiểm artifact evaluation — SentinelAI (cập nhật 2026-11-28, D-203; trước đó 2026-11-14, P9, D-067)

Nguồn tiêu chí (đã mở 2026-11-14, thay cho bản ghi theo trí nhớ ngày 2026-11-13):
- USENIX Security '26 Call for Artifacts — https://www.usenix.org/node/315295
- Submission instructions — https://secartifacts.github.io/usenixsec2026/instructions
- Badges — https://secartifacts.github.io/usenixsec2026/badges
- Template appendix LaTeX `usenix26-ae.tex` (zip trên trang instructions): các mục Abstract · Description &
  Requirements · Set-up · Evaluation workflow (Major Claims, Experiments) · Notes on Reusability · Version.

Tóm tắt tiêu chí (trích ngắn): **Available** = "made available for retrieval, permanently and publicly"; kho lâu dài
(Zenodo khuyến nghị; FigShare, Dryad, Software Heritage) — "we do not accept artifacts hosted on personal websites or
software development repositories such as GitHub". **Functional** = documentation, completeness, exercisability
("include the scripts and data needed to run the experiments"). **Reproduced** = "obtain the main results presented
in the paper". Appendix "recommended to be at most 3 pages"; khuyến nghị Docker và phải có Dockerfile; artifact có
thể gây hại phải khai báo khi nộp.

## Mục kỹ thuật (Claude kiểm được)
| Mục | Bằng chứng | Trạng thái |
|---|---|---|
| README có hướng dẫn rõ | `README.md` → "Getting started (evaluators)" | ĐẠT |
| Artifact appendix ≤ 3 trang theo template | `docs/release/ARTIFACT_APPENDIX.md` → `make eval-report` (cổng ≤ 3 trang, md giống byte) | ĐẠT |
| Liên kết claim → experiment → kết quả | appendix §A.4 (C1–C5 ↔ E1–E3), số đọc từ tham chiếu đóng băng | ĐẠT |
| Cách so kết quả tái lập với bài | E1 so từng subset với `benchmarks/reference/*.json`, sai là fail | ĐẠT |
| Kịch bản + dữ liệu để chạy thí nghiệm | gói dẫn xuất `release/data/` + `make reproduce-sample` | ĐẠT (C1–C3); C4 cần tải nguồn công khai; C5 chạy trên dữ liệu tổng hợp |
| Chạy trên bản clone sạch | 2026-11-14: clone sạch + gói → `make test` OK (2 test bỏ qua vì chưa tải ATT&CK), `make reproduce-sample` REPRODUCED ×2 + CI-RUN | ĐẠT (cùng máy, venv của lab) |
| Phụ thuộc ghim | `requirements.txt` (bản cố định), image gốc ghim digest | ĐẠT (gói apt `make` chưa ghim) |
| Khai báo an toàn / không gây hại | appendix §A.2 | ĐẠT |
| Không lộ danh tính trong gói | `make release-data` scan CLEAN (D-053) | ĐẠT; lịch chạy lab qua `run_id` + thời gian: owner chấp nhận công bố (D-105) |

## Mục chờ owner (cổng)
| Mục | Vì sao là cổng | Việc cụ thể |
|---|---|---|
| Build + chạy Docker | Claude không dùng docker; Hermes chạy dưới user lab (nhóm `docker`) | **NOT TESTED**; lượt Hermes D-204: build + run PASS nhưng clone sạch `make test` FAIL (lỗi test, đã sửa) → Hermes chạy lại trên bản public dựng lại ở D-204 |
| ~~Chọn LICENSE (code + dữ liệu)~~ | ĐÃ XONG 2026-11-15 (D-099) | Apache-2.0 (`LICENSE`) + CC-BY-4.0 (`LICENSE-DATA`, kèm điều khoản MITRE trong gói) |
| Kho lâu dài có DOI | công bố | owner: để sau khi nộp đồ án (D-105); LICENSE đã có (D-099) |
| ~~SECURITY.md (kênh liên hệ)~~ | ĐÃ XONG 2026-11-28 (D-203) | GitHub Private Vulnerability Reporting, phản hồi 7 ngày, công bố phối hợp 90 ngày |
| R17 email noreply | danh tính | D-203: noreply GitHub chỉ đưa vào metadata commit của bản public (biến môi trường, không ghi vào file); Hermes kiểm ở `tools/m4_verify_spec.md` bước 0 |
| ~~Chấp nhận lộ lịch chạy lab~~ | ĐÃ XONG (D-105) | owner chấp nhận |
| Cài đặt trên máy khác (venv mới từ PyPI) | cần mạng + máy khác | NOT TESTED; khuyến nghị làm cùng lúc build Docker |

## Badge (USENIX AE) — trạng thái 2026-11-28 (D-203)
| Badge | Trạng thái | Chờ gì |
|---|---|---|
| Available | **CHƯA** | kho lâu dài có DOI (Zenodo…), không chấp nhận GitHub; owner làm sau khi nộp (D-105); bản public phải đã push và đã chuyển public (owner) |
| Functional | **CHỜ BẰNG CHỨNG** | tài liệu + kịch bản + gói dữ liệu đã có; còn Docker build / run và clone sạch bản public (`tools/m4_verify_spec.md` bước 2–4, D-204) |
| Reproduced | **CHỜ BẰNG CHỨNG** | `make reproduce-sample` REPRODUCED ×2 + CI-RUN trên repo làm việc (D-097); cần lặp lại trong Docker và từ clone sạch bản public (D-204) |
Không badge nào được ghi là đạt trước D-204.
