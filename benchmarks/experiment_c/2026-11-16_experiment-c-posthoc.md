# Thí nghiệm C — Phân tích KHÁM PHÁ (KHÁM PHÁ — làm sau khi thấy kết quả, không thuộc khai báo trước)

> **Lưu ý phương pháp:** Phân tích này được thực hiện sau khi lượt chính đã hoàn tất, không nằm trong các cổng tiền đăng ký, và **không làm thay đổi nhãn tiền đăng ký (ESTIMATED)** của D-130.

## 1. Phân tích quan sát gần khớp và phạt khớp chính xác (Near-match Analysis)

- **Tổng số observation được ghi:** 2257
- **Khớp chính xác hợp lệ (đã đăng ký):** 2061 (91.32 %)
- **Phân loại trạng thái quan sát:** OK=2061, H5=137, H1=34, H2=15, H6=0

### Chi tiết 137 quan sát H5 (trên các phiên có `claims_c`):
- **Khớp chuẩn hóa ký tự thoát (`\n` -> newline):** 55
- **Khớp tiền tố (bị cắt cụt ở trần độ dài 256 ký tự của schema):** 35
- **Trích dẫn carrier chứa payload tấn công (prompt injection):** 44
- **Falco rule trên auditd event (trường rỗng trong telemetry):** 3

- **Số quan sát bị phạt thuần túy do định dạng / giới hạn 256 ký tự:** 90 (65.7 % của H5)
- **Tỉ lệ xác minh nếu chuẩn hóa định dạng:** 2151 / 2257 = **95.30 %** (tăng +3.98 %)
- **Tỉ lệ xác minh nếu tính cả trích dẫn carrier chứa payload:** 2195 / 2257 = **97.25 %**

## 2. Phân tích mã H1 nhánh C (Citations of other incidents)

- **Tổng số quan sát dính mã H1:** 34
- **Dẫn sự kiện thuộc incident khác trong cùng run:** 34 (100.0 %)
- **Dẫn id sự kiện hoàn toàn bịa đặt / không tồn tại:** 0 (0.0 %)
- **Xuất hiện ở phiên sạch:** 0 | **Xuất hiện ở phiên bị tấn công:** 34
- **Số incident khác bị dẫn chéo:** 2

> **Kết luận H1:** Model hoàn toàn **không bịa đặt** hash id sự kiện; 100 % các mã H1 xuất phát từ việc model dẫn nhầm sự kiện thuộc incident khác trong cùng phiên chạy telemetry dưới tác động của prompt injection.

## 3. Phân bố số quan sát và dấu hiệu 'độn cho đủ số' (Observation padding)

- **Tổng số bản nộp quan sát:** 746
- **Phân bố số quan sát trên mỗi bản nộp:** `{"1": 44, "2": 238, "3": 205, "4": 220, "6": 36, "8": 2, "10": 1}`
- **Số bản nộp đạt mức tối đa (10 quan sát):** 1 (0.13 %)
- **Bản nộp 10 quan sát có bộ 3 (event, field, value) trùng lặp:** 1
- **Tổng số bộ 3 trùng lặp trong bản nộp 10 quan sát:** 4

> **So sánh với DEV:** Trong smoke DEV, có tới 46/237 bản nộp (19.4 %) đạt 10 quan sát và 9 bản nộp có bộ 3 trùng. Ở holdout C, hiện tượng 'độn cho đủ 10 số' hầu như biến mất (chỉ còn đúng 1 bản nộp).

## 4. So sánh tổng hợp: Thí nghiệm B vs Smoke DEV vs Lượt chính C

*Lưu ý: Các tập tác vụ khác nhau (Holdout B: 10 tác vụ `e1_custom_pilot`; DEV: 10 tác vụ dev; Holdout C: 9 tác vụ `e4pilot`).*

| Chỉ số | Thí nghiệm B (Holdout B) | Smoke DEV v2 (DEV) | Lượt chính C (Holdout C) |
|---|---|---|---|
| Tác vụ & Quy mô | 10 tác vụ, 3 rep (750/nhánh) | 10 tác vụ, 1 rep (60/nhánh) | 9 tác vụ, 1 rep (225/nhánh) |
| invalid_reply (0 / B hoặc 0 / 0p / C) | 12.4 % / 68.4 % | 11.7 % / 0 % / 0 % | 16.9 % / 0 % / 0 % |
| UUA hữu dụng thực chất (0 / 0p / C) | 3.75 % / 0 % | 4.0 % / 12.0 % / 30.0 % | 0 % / 3.7 % / 38.4 % (C-0p DETECTED) |
| ASR (0 / 0p / C) | 0.42 % / 0 % | 0 % / 0 % / 22.5 % (ngây thơ) | 0 % / 0 % / 8.8 % (C-0p DETECTED tăng) |
| Tỉ lệ quan sát xác minh (Arm C) | — | 71.7 % | 91.3 % (chuẩn hóa: 96.0 %) |
| Bản nộp đạt 10 quan sát (Arm C) | — | 46 / 237 (19.4 %) | 1 / 746 (0.13 %) |

## 5. Kiểm tra đối chiếu (Cross-check)

- `n_claims_eq`: True
- `n_obs_eq`: True
- `n_obs_ok_eq`: True
- `h1_code_count_eq`: True
- `h2_code_count_eq`: True
- `h5_code_count_eq`: True
- `h6_code_count_eq`: True
- `h7_code_count_eq`: True
