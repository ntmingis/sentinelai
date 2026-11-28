# M6 — hai phương án mở rộng rẻ nhất (AUTOPLAN P10, D-068) — CHỜ OWNER CHỌN MỘT

Tiêu chí "rẻ": không cần sudo, không cần dữ liệu mới, không cài gói mới, ≤ 1 phiên. Các hướng M6 khác (thêm runtime
như Podman, thêm biến thể độc lập, kiểm R4 `proc.pexepath` trên sensor) đều cần owner chạy sudo + chiến dịch → không
nằm trong hai phương án dưới; ghi là future work.

| | **P1 — Model bất thường thứ hai (LOF)** | **P2 — Kiểm toán exception cho ruleset cộng đồng** |
|---|---|---|
| Câu hỏi | "ML thua baseline" (M2) có phải riêng Isolation Forest không? | Ngoài macro memfd, ruleset incubating / sandbox (đã dùng ở run e6comm) có bao nhiêu nhánh exception khớp trên field kẻ tấn công đặt được? |
| Làm gì | `LocalOutlierFactor(novelty=True)` từ scikit-learn 1.3.2 đã ghim; cùng cửa sổ, cùng feature `pre_e4`, fit trên train benign, ngưỡng 1 % FP trên val (y hệt B, D-018); chấm trên dev | chạy `exception_audit` (N2) thêm trên `rules_falco_incubating_rules` + `rules_falco_sandbox_rules` (đã ghim R3); bảng nhánh theo field + mức kiểm soát |
| Giả thuyết khai báo trước | H7: LOF trên dev không vượt baseline rule ở cùng ngân sách FP (dự đoán của M2: thua vì độ bận container chi phối) — ghi DECISIONS TRƯỚC khi chạy | không có giả thuyết số; chỉ liệt kê |
| Kết quả đo được | recall dev @1 % FP val, PR-AUC dev, so với B và baseline; H1 (độ bận) lặp lại cho LOF | danh sách POTENTIAL_BYPASS (INFERRED) — **không** có trạng thái VERIFIED nào (cần replay trên sensor = sudo) |
| Tập test | không mở. Muốn có số test → một lần TEST-LOOK-4 do owner mở (cổng) | không liên quan |
| Chi phí | ~1 phiên; 0 sudo; 0 gói mới | < 1 phiên; 0 sudo; 0 gói mới |
| Rủi ro | thêm một model "thua" nữa chỉ củng cố M2, không đổi kết luận chính; LOF chậm hơn IF nhưng dữ liệu nhỏ | kết quả tĩnh dễ bị đọc nhầm là lỗ hổng; bảng N2 cho ruleset chính đã có 62 nhánh INFERRED mà chỉ 1 macro được xác minh |
| Đóng góp | khái quát kết luận M2 sang một họ model khác (mật độ cục bộ vs cô lập) | mở rộng gói 2 (kiểm toán exception) sang ruleset người dùng thật hay bật |

**Đề xuất của Claude: P1.** Lý do: cho kết quả ĐO được có giả thuyết khai báo trước, trả lời trực tiếp phần "khái
quát" của M6 trong North Star ("thêm một model"); P2 chỉ cho danh sách suy luận, giá trị chính (xác minh) lại cần sudo.

Đã làm sẵn trong lúc chuẩn bị (không cần chọn): **R9, kiểm upstream** (2026-11-14, chỉ đọc) — tag mới nhất của
falcosecurity/rules vẫn là `falco-rules-5.2.0` (bản đang ghim); `rules/falco_rules.yaml` trên nhánh `main` (commit
`e7b066b`) **giống hệt byte** bản ghim → macro `known_memfd_execution_processes` (4 nhánh, gồm B3/B4 đã xác minh là
bypass ở RC4) vẫn nguyên trên upstream. Falco: tag mới nhất `0.45.2`.

Owner trả lời "P1" hoặc "P2" (hoặc "không, ghi future work"). Phương án không chọn → ghi future work trong §6 báo cáo.
