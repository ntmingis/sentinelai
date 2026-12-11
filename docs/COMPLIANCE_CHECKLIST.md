# COMPLIANCE CHECKLIST — SentinelAI (cập nhật mỗi phiên)

Cập nhật: **2026-11-15** (mục giấy phép thư viện Python và nghĩa vụ ATT&CK xác minh lại ngày này, A2; các mục khác giữ ngày gốc ghi trong từng dòng). Trạng thái: **ĐẠT** · **CHƯA** · **CẦN NGƯỜI XÁC NHẬN**.
Bảng này là kiểm kê kỹ thuật, KHÔNG phải kết luận pháp lý: mọi mục pháp lý luôn để **CẦN NGƯỜI XÁC NHẬN**.

## 1. Giấy phép và bản quyền
| Yêu cầu | Bằng chứng | Trạng thái |
|---|---|---|
| Giấy phép cho code của dự án | `LICENSE` = Apache-2.0 nguyên văn (bản chuẩn Ubuntu, khớp bản upstream falcosecurity-rules trừ dòng mẫu bản quyền); `pyproject.toml`, `CITATION.cff`, SBOM | ĐÃ CHỌN — owner 2026-11-15 (D-099) |
| Giấy phép cho dữ liệu phát hành | `LICENSE-DATA` = CC-BY-4.0 nguyên văn (bản đã đối chiếu ở `release/third_party_licenses/`); gói `release/data` kèm `LICENSE-DATA`, `NOTICE-DATA.md`, điều khoản MITRE ATT&CK | ĐÃ CHỌN — owner 2026-11-15 (D-099) |
| Liệt kê giấy phép mọi nguồn dùng lại (Falco rules, Falco docs, ATT&CK, Atomic Red Team, event-generator) | `THIRD_PARTY_NOTICES.md`; văn bản gốc `release/third_party_licenses/` + `SHA256SUMS.txt` (tải 2026-11-13, đúng commit/tag ghim) | ĐẠT (kỹ thuật) |
| Giấy phép thư viện Python | `docs/release/THIRD_PARTY_PYTHON.md`, `release/sbom.spdx.json` (`make sbom`; SBOM chỉ lấy giấy phép từ metadata nên 3 gói vẫn NOASSERTION trong SBOM, theo thiết kế); xác minh bằng file licence thật 2026-11-15 — xem §1a | ĐẠT (kỹ thuật) cho Jinja2, diskcache-stubs; scipy: NOASSERTION giữ nguyên (wheel tổng hợp nhiều giấy phép); hệ quả phân phối lại: CẦN NGƯỜI XÁC NHẬN |
| SBOM | `release/sbom.spdx.json` (SPDX 2.3, sinh từ `requirements.txt` + metadata, tất định) | ĐẠT (chưa kiểm bằng validator SPDX chính thức) |
| Nghĩa vụ ATT&CK (kèm dòng bản quyền + giấy phép MITRE trong mọi bản sao) | `release/third_party_licenses/mitre-cti_ATTACK-v20.1_LICENSE.txt`; ghi trong `THIRD_PARTY_NOTICES.md`; gói `release/data` kèm `LICENSES/ATTACK_MITRE_LICENSE.txt` nguyên văn + dòng © MITRE trong `NOTICE-DATA.md` (D-099; `tests/test_release_docs.py` `test_licences_copied_verbatim_and_mitre_line_exact`; `make reproduce-sample` MANIFEST OK 2026-11-15) | ĐẠT (kỹ thuật) — pháp lý: CẦN NGƯỜI XÁC NHẬN |
| LGPL (pySigma) khi phát hành image Docker | `THIRD_PARTY_NOTICES.md` mục Python | CẦN NGƯỜI XÁC NHẬN |
| Quyền tác giả / quy định của trường với sản phẩm học phần (dự án cá nhân một tác giả: Minh Nguyen) | — | CẦN NGƯỜI XÁC NHẬN |
| Tuân thủ pháp luật về bản quyền nói chung | — | CẦN NGƯỜI XÁC NHẬN |

## 1a. Xác minh giấy phép 3 gói Python còn NOASSERTION trong SBOM (2026-11-15, A2)
Nguồn: `METADATA` và file licence trong `.venv/lib/python3.10/site-packages/<gói>.dist-info/` (bản đã cài theo
`requirements.txt`). Không đoán: chỉ ghi mã SPDX khi văn bản licence xác định được duy nhất.

| Gói | Phiên bản | Metadata ghi | File licence đọc được | Kết luận | Trạng thái |
|---|---|---|---|---|---|
| Jinja2 | 3.1.6 | không có `License`; classifier "BSD License" (không nói biến thể) | `licenses/LICENSE.txt`: "Copyright 2007 Pallets" + đúng 3 điều kiện (giữ bản quyền khi phân phối nguồn / tái bản khi phân phối nhị phân / không dùng tên để quảng bá) + miễn trừ bảo hành | **BSD-3-Clause** | VERIFIED |
| diskcache-stubs | 5.6.3.6.20240818 | `License:` = đầu văn bản Apache; classifier "Apache Software License" | `licenses/LICENSE` giống văn bản Apache-2.0 chuẩn (`/usr/share/common-licenses/Apache-2.0`) trừ dòng mẫu bản quyền phụ lục đã điền "Copyright 2024 Choi Min-yeong" | **Apache-2.0** | VERIFIED |
| scipy | 1.10.1 | `License:` = dòng bản quyền; classifier "BSD License" | `LICENSE.txt` (910 dòng): mã SciPy theo BSD 3 điều kiện; wheel đóng gói kèm OpenBLAS ("3-clause BSD"), LAPACK, GCC runtime library `libgfortran` ("GPLv3 + runtime exception"); file tự ghi "that they are listed below does not necessarily imply the conditions apply to the present binary release" | mã SciPy: BSD-3-Clause; **bản phân phối đã cài: tổng hợp nhiều giấy phép → NOASSERTION giữ nguyên** (một mã SPDX đơn lẻ sẽ là đoán) | VERIFIED (thành phần); nghĩa vụ khi phân phối lại wheel (vd trong image Docker): CẦN NGƯỜI XÁC NHẬN |

## 2. Dữ liệu cá nhân (không có trong bản phát hành)
| Yêu cầu | Bằng chứng | Trạng thái |
|---|---|---|
| File đang theo dõi trong git không chứa danh tính trong `../config/anonymization_terms.PRIVATE.txt` | quét 2026-11-13: 97 file tracked + mới, 24 từ khoá → 0 kết quả | ĐẠT |
| File danh tính tác giả không bị commit | `.gitignore`: `docs/report/*.PRIVATE.*`, `docs/report/build/`; D-045 (viết lại lịch sử) | ĐẠT |
| Metadata commit không mang email cá nhân | `git log --all --format=%ae` = 38/38 email cá nhân (gmail) + các commit mới của phiên này | CHƯA — R17, chờ owner gửi email noreply |
| Dữ liệu thô (`out/`, `raw_recovery/`) không vào repo | `.gitignore`; `.dockerignore` | ĐẠT |
| Gói dữ liệu phát hành không còn định danh | `make release-data` → `release_pkg scan`: 0 residual (24 từ khoá + hostname/user máy, email, IP, home, secret), 0 container id gốc, 0 mẫu `container:<hex>` trên 102 373 dòng — CLEAN (D-053, `docs/release/RELEASE_DATA.md`) | ĐẠT (kỹ thuật) |
| Lịch chạy lab lộ qua `run_id` + mốc thời gian trong gói | `docs/release/RELEASE_DATA.md` mục Giới hạn | CẦN NGƯỜI XÁC NHẬN |
| Cơ sở pháp lý xử lý dữ liệu cá nhân (nếu có) | — | CẦN NGƯỜI XÁC NHẬN |

## 3. Công bố lỗ hổng
| Yêu cầu | Bằng chứng | Trạng thái |
|---|---|---|
| Chính sách bảo mật / kênh báo cáo | `SECURITY.md` (BẢN NHÁP, kênh liên hệ trống) | CHƯA — cổng owner |
| Công bố có trách nhiệm (tinh thần ISO/IEC 29147) cho phát hiện về Falco | `SECURITY.md`; gửi upstream chỉ khi owner duyệt | CẦN NGƯỜI XÁC NHẬN (cổng "gửi email cho Falco") |
| Payload vô hại, không vũ khí hoá | `../docs/limitations.md` mục 4; `docs/release/DATA_CARD.md` §3 | ĐẠT (theo hồ sơ lab) |
| Nguyên tắc Menlo Report trong báo cáo | `docs/report/CAPSTONE_REPORT.md` §2.4 (bảng 4 nguyên tắc → biện pháp → bằng chứng), trích [R1] đã đọc 2026-11-13 | ĐẠT (BẢN NHÁP — owner duyệt câu chữ) |

## 4. Khai báo AI
| Yêu cầu | Bằng chứng | Trạng thái |
|---|---|---|
| Bảng khai báo phần việc AI | `docs/report/AI_DECLARATION.md` (BẢN NHÁP — owner chưa xác nhận) | CẦN NGƯỜI XÁC NHẬN — owner sửa + ký (cổng) |
| Commit do AI tạo có dòng Co-Authored-By | `git log` | ĐẠT |

## 5. Tái lập
| Yêu cầu | Bằng chứng | Trạng thái |
|---|---|---|
| Một lệnh tái lập mọi số đã báo cáo | `make verify` → `REPRODUCED all reference subsets` ×2 + `CI-RUN: REPRODUCED` (2026-11-13); từ D-057 lệch tham chiếu làm lệnh fail (trước đó grep quá rộng) | ĐẠT trên máy lab |
| Môi trường ghim version | `requirements.txt` (pin), `Dockerfile` (tag + digest), `tests/test_version.py` | CHƯA — Docker chưa build (cần sudo) |
| `make reproduce-sample` chỉ từ gói phát hành | `VERIFY: REPRODUCED all reference subsets` ×2, 14 s (máy lab, 2026-11-13); `MANIFEST.json` tracked + `release_pkg check` | ĐẠT trên máy lab; Docker NOT TESTED |
| Data card | `docs/release/DATA_CARD.md` (sinh bằng `make datacard`) | ĐẠT (bản nháp, phần danh tính trống) |
| Trích dẫn | `CITATION.cff` (BẢN NHÁP, tác giả trống) | CẦN NGƯỜI XÁC NHẬN |
| Bảng kiểm artifact evaluation | `docs/release/ARTIFACT_EVALUATION.md` | CHƯA (0/4 badge sẵn sàng cho người ngoài) |

## 6. An toàn dữ liệu
| Yêu cầu | Bằng chứng | Trạng thái |
|---|---|---|
| Input lab chỉ đọc; output chỉ dưới `out/` | CLAUDE.md; Makefile (`view` = symlink) | ĐẠT |
| Không push / không remote | `.claude/settings.json` deny push/gh/remote add; `git remote` rỗng | ĐẠT |
| Không gửi dữ liệu lab ra dịch vụ ngoài | R4 KHÓA; tải công khai (licence, digest image) chỉ đọc, không kèm dữ liệu lab | ĐẠT |
| Bằng chứng gốc (`results/`, `analysis/`) không bị sửa | pipeline đọc qua symlink; `make verify` | ĐẠT |
| Chiến dịch không làm đầy ổ `/` | `campaigns/root_budget.sh` (dừng < 3 giờ còn lại, tối đa 2 giờ) | ĐẠT |
