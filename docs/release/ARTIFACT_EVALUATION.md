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
| ~~Build + chạy Docker~~ | Claude không dùng docker; Hermes chạy dưới user lab (nhóm `docker`) | **TESTED 2026-11-28 bởi Hermes** (D-204 + lượt kiểm lại trên `ed354f8` = v1.0.0, image `48d5036a97b9`, `--network none`, 3/3 REPRODUCED); lượt đầu trên `6f1aa17` (image `01c9d8a501aa`) cũng PASS. Cùng một VM; ảnh 1.0.1 chưa build lại (D-205) |
| ~~Chọn LICENSE (code + dữ liệu)~~ | ĐÃ XONG 2026-11-15 (D-099) | Apache-2.0 (`LICENSE`) + CC-BY-4.0 (`LICENSE-DATA`, kèm điều khoản MITRE trong gói) |
| Kho lâu dài có DOI | công bố | owner: để sau khi nộp đồ án (D-105); LICENSE đã có (D-099) |
| ~~SECURITY.md (kênh liên hệ)~~ | ĐÃ XONG 2026-11-28 (D-203) | GitHub Private Vulnerability Reporting, phản hồi 7 ngày, công bố phối hợp 90 ngày |
| R17 email noreply | danh tính | D-203: noreply GitHub chỉ đưa vào metadata commit của bản public (biến môi trường, không ghi vào file); Hermes kiểm ở `tools/m4_verify_spec.md` bước 0 |
| ~~Chấp nhận lộ lịch chạy lab~~ | ĐÃ XONG (D-105) | owner chấp nhận |
| Cài đặt trên máy khác (venv mới từ PyPI) | cần mạng + máy khác | NOT TESTED trên máy khác. Cùng VM, venv mới từ PyPI (D-205): Python 3.10 và 3.11 = `reproduce-sample` 3/3 REPRODUCED; 3.12 chưa hỗ trợ (không tái lập byte-for-byte), dùng Docker |

## Badge (USENIX AE) — trạng thái 2026-11-28 (D-205)
| Badge | Trạng thái (tự kiểm; badge do hội đồng AE trao, không tự ghi là đạt) | Chờ gì |
|---|---|---|
| Available | **CHƯA** | kho lâu dài có DOI (Zenodo…), không chấp nhận GitHub; owner làm sau khi nộp (D-105). v1.0.0 đã push vào repo GitHub **PRIVATE** (tag `v1.0.0` → `ed354f8`, Hermes); chuyển public là việc của owner |
| Functional | **BẰNG CHỨNG TỰ KIỂM ĐỦ** (D-204, D-205) | tài liệu + kịch bản + gói dữ liệu; Docker build / run PASS (`ed354f8`, image `48d5036a97b9`); clone sạch bản public `make test` OK (D-204: 1074 OK skipped=87; D-205: xem bảng D-205) |
| Reproduced | **BẰNG CHỨNG TỰ KIỂM ĐỦ, cùng một VM** (D-204, D-205) | `reproduce-sample` 3/3 REPRODUCED trong Docker `--network none` và trong clone sạch bản public; chưa chạy trên máy khác |
Giới hạn: mọi lượt chạy trên cùng một VM lab; chưa có người đánh giá độc lập.
