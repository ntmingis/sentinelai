# Third-party notices — SentinelAI

Liệt kê mọi nguồn bên thứ ba mà SentinelAI dùng lại hoặc dựa vào. Văn bản giấy phép gốc lưu ở
`release/third_party_licenses/` (kèm `SHA256SUMS.txt`), tải ngày **2026-11-13** từ `raw.githubusercontent.com`
đúng commit/tag đã ghim. Trạng thái: **VERIFIED** = đã đọc file giấy phép của upstream ở đúng commit/tag đó.
Đây là bản kê kỹ thuật, **không phải ý kiến pháp lý** — đánh giá pháp lý cuối cùng: CẦN NGƯỜI XÁC NHẬN.

## Dữ liệu, rule và tài liệu

| Nguồn | Phiên bản ghim | Dùng ở đâu | Giấy phép | Trạng thái | Nghĩa vụ khi phân phối lại |
|---|---|---|---|---|---|
| `falcosecurity/rules` (`falco_rules.yaml`, incubating, sandbox) | tag `falco-rules-5.2.0` = `80880bd` | ruleset được đánh giá (config A/A'); index RAG (R3, D-042) | Apache-2.0 | VERIFIED | giữ LICENSE + ghi chú thay đổi nếu sửa file. Repo không chép các file rule (`rag/raw/` git-ignored) |
| `falcosecurity/falco-website` (docs rules, fields, macros) | `a163869` | index RAG (R3) | CC-BY-4.0 (file LICENSE gốc của repo) | VERIFIED | ghi công tác giả + link giấy phép + ghi rõ nếu đã sửa. Không chép vào repo |
| MITRE ATT&CK (`mitre/cti`, enterprise-attack STIX) | tag `ATT&CK-v20.1` = `e79c7c5` | gắn nhãn kỹ thuật, lint Sigma, index RAG | ATT&CK Terms of Use (không phải SPDX) | VERIFIED | mọi bản sao phải kèm dòng bản quyền MITRE và giấy phép đó (văn bản đầy đủ ở `release/third_party_licenses/mitre-cti_ATTACK-v20.1_LICENSE.txt`) |
| Atomic Red Team (`redcanaryco/atomic-red-team`) | `d0cc590bc44b0057562de9089f7f8e01f9d67a3f` | nguồn biến thể E8 độc lập (T1059.004, T1059.006, T1574.006) | MIT, © 2018 Red Canary, Inc. | VERIFIED | giữ thông báo bản quyền + giấy phép nếu chép test |
| `falcosecurity/event-generator` | `v0.13.0` | nguồn biến thể E8 độc lập | Apache-2.0 | VERIFIED | như trên |
| Rule lab (`../rules/custom_rules.yaml` v1 `8811248c`, `candidate_rules_v2.yaml`) | v1 | config A' và E8 | của dự án — chưa chọn giấy phép | CẦN NGƯỜI XÁC NHẬN | theo quyết định LICENSE của owner |

## Phần mềm chạy cùng (không phân phối lại trong repo)
| Thành phần | Phiên bản (từ dữ liệu lab) | Vai trò |
|---|---|---|
| Falco | 0.45.0 (modern eBPF) | sensor sinh alert; repo chỉ chứa alert đã parse (dữ liệu), không chứa Falco |
| Auditd, Docker 28.4.0, runc 1.3.3, kernel 6.8 | xem `../docs/limitations.md`, `versions.txt` của các run | môi trường thu thập |

Giấy phép của Falco, Auditd, Docker, runc: không kiểm trong phiên này (không phân phối lại) — NOT TESTED.

## Thư viện Python
Bảng sinh tự động từ metadata của gói đã cài: `docs/release/THIRD_PARTY_PYTHON.md`; SBOM SPDX 2.3:
`release/sbom.spdx.json` (`make sbom`). Lưu ý:
- **pySigma, pysigma-backend-splunk (LGPL-2.1-only), pySigma-backend-sqlite (LGPL-3.0-only):** SentinelAI chỉ
  `import` chúng như thư viện, không sửa và không chép mã nguồn của chúng vào repo. Nếu một image Docker phát hành
  kèm các gói này thì image phải kèm văn bản LGPL và cho phép thay thư viện — CẦN NGƯỜI XÁC NHẬN trước khi
  phát hành image.
- 3 gói có licence `NOASSERTION` (metadata không nêu rõ SPDX id): scipy, Jinja2, diskcache-stubs — phải đọc file
  licence trong gói trước khi phân phối lại.
