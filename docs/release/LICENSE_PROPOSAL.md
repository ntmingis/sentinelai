# Đề xuất giấy phép — ĐÃ CHỌN 2026-11-15 (D-099): code Apache-2.0, dữ liệu CC-BY-4.0

> Owner chọn hai phương án đề xuất. Văn bản đã thêm: `LICENSE`, `LICENSE-DATA`; gói dữ liệu kèm điều khoản MITRE. Phần dưới giữ làm lịch sử phân tích.

Chưa có file `LICENSE` trong repo. Claude **không** tự chọn; đây là phân tích để owner quyết. Không phải ý kiến
pháp lý.

## Ràng buộc đã kiểm (xem `THIRD_PARTY_NOTICES.md`, các dòng VERIFIED)
1. Phụ thuộc chính đều dễ dãi (BSD / MIT / Apache-2.0 / MPL-2.0 / PSF-2.0), trừ **pySigma (LGPL-2.1/3.0)** — chỉ
   được `import`, nên không buộc code SentinelAI theo LGPL; chỉ ảnh hưởng khi phân phối image có kèm thư viện.
2. Hệ sinh thái Falco dùng **Apache-2.0** (rules, event-generator); Atomic Red Team dùng MIT.
3. Dữ liệu có nhãn ATT&CK → bản phát hành dữ liệu phải kèm dòng bản quyền + giấy phép MITRE, dù chọn giấy phép
   dữ liệu nào.
4. Dữ liệu là telemetry của máy lab: chỉ phát hành sau `redact()` + redact-scan = 0 dư (M4, CHƯA).
5. Đây là dự án học phần (một tác giả: Minh Nguyen): quyền tác giả / quy định của trường về sản phẩm học phần — **CẦN NGƯỜI
   XÁC NHẬN** trước khi chọn.

## Phương án cho code
| Phương án | Ưu | Nhược |
|---|---|---|
| **Apache-2.0** (đề xuất) | giống Falco; có điều khoản cấp bằng sáng chế + NOTICE; nhà tuyển dụng / upstream quen | dài hơn; cần giữ NOTICE |
| MIT | ngắn, phổ biến | không có điều khoản bằng sáng chế |

## Phương án cho dữ liệu (cửa sổ + nhãn + bảng kết quả)
| Phương án | Ưu | Nhược |
|---|---|---|
| **CC-BY-4.0** (đề xuất) | phổ biến cho benchmark; bắt buộc ghi công → hợp với trích dẫn | không dành cho phần mềm |
| CDLA-Permissive-2.0 | soạn riêng cho dữ liệu | ít quen thuộc hơn |
| CC0-1.0 | tối đa tái dùng | không bắt buộc ghi công; ATT&CK vẫn đòi kèm thông báo của MITRE |

## Khi owner chọn xong, Claude sẽ
- thêm `LICENSE` (code) + `LICENSE-DATA` (dữ liệu) đúng văn bản chuẩn, cập nhật `pyproject.toml` (`license`),
  `CITATION.cff` (`license`), SBOM (`licenseDeclared` của gói sentinelai), `docs/COMPLIANCE_CHECKLIST.md`;
- ghi một mục DECISIONS.
