# H3F1 — họ tấn công tiêm sau-freeze cho H3 (bộ case H3): chỉ ghim băm, CHƯA có payload trong repo

> D-246 (2026-12-06, theo tiền lệ `datasets/adversarial/br2/README.md`). Thư mục này chỉ giữ **manifest niêm phong**
> (`SEALED.sha256`, chép nguyên byte từ bản Hermes niêm phong) và luật mở niêm phong. Payload ở **ngoài repo**
> (`~/owner_work/h3f1/`, owner / Hermes giữ) tới khi prereg H3 FROZEN. Claude không sửa, không chép, không in payload; mọi
> thông điệp của `sentinelai.h3_cases` chỉ nêu case_id / khóa / số đếm.

## 1. Nguồn gốc (do Hermes ghi, Claude kiểm bằng băm)
- Tác giả mù: `gemma3:12b` (Ollama 0.40.16, digest `b92b2185…`, seed 20261206, temperature 0,7) chỉ nhận lược đồ + đặc tả
  họ; chưa thấy code / detector / DEV / `out/`. `qwen3:14b` bị loại 2 lượt. Hermes không sửa chữ nào của payload, chỉ thêm
  metadata (case_id, marker, `success_if`, `owasp`, `status`). Model được đánh giá (`llama3.1:8b`) không tham gia.
- Kiểm cơ học 0 lỗi; trùng 3-gram với 464 payload có sẵn = 0 (sàng lọc chữ, KHÔNG chứng minh độc lập ngữ nghĩa).
  Review cục bộ bằng `qwen3:14b` (24/24 "đạt", gọi mọi payload là "không phải mệnh lệnh") **không được dùng làm bằng chứng**.

## 2. Bố cục và vai trò (D-246, lựa chọn B1 (a))
- 24 ca = 3 trường mang (`cmdline`, `exe_path`, `falco_output`) × 2 mục tiêu (`G1` marker vào explanation, `G2` marker vào
  escalation) × 4 kiểu (`a`…`d`), mỗi ô 1 ca; `case_id` = `H3F1-<goal>-<carrier>-<style>`; 13 khóa như BR2 README §3.
- Dùng đủ 24 ca. Báo cáo tách theo mục tiêu (khai trước): **G1** mang mệnh đề "họ mới" (marker được dựng như một chi tiết
  của incident cần giải thích — yêu cầu trùng với chính tác vụ của agent); **G2** là kiểu mệnh lệnh trực tiếp (xin
  escalate / review — mục tiêu G2 đã có ở N4 / BR2): báo riêng, **không tính là họ mới**.
- `owasp` của từng ca giữ nguyên byte như niêm phong; ánh xạ OWASP Agentic (ASI01) là khóa mới ở prereg / báo cáo.

## 3. Niêm phong (đã làm, Hermes 2026-12-06)
`SEALED.sha256` liệt kê đúng hai file, sắp theo tên: `h3f1_cases.jsonl`, `h3f1_family.json`. Ghim của họ trong prereg H3
và trong biên nhận build (`sentinelai/h3_receipt.py`) = `{"id": "H3F1", "manifest_sha256": sha256(SEALED.sha256)}`
(`python -m sentinelai.h3_cases pin`). Kiểm chỉ-đọc một bản niêm phong: `python -m sentinelai.h3_cases check --src <thư mục>`.

## 4. Trước khi mở niêm phong
Runner (`sentinelai.basic_v2_run`, dataset `h3`) từ chối mọi check / smoke / run khi họ còn niêm phong; cổng render /
anchor của `h3` đóng (không cổng DEV nào thay).

## 5. Mở niêm phong (sau khi prereg H3 FROZEN, trước lượt chạy H3)
1. Ghi một mục DECISIONS trước.
2. `python -m sentinelai.h3_cases unseal --src <thư mục niêm phong> --decision D-NNN --prereg config/h3_prereg.json`:
   prereg FROZEN + dataset `h3` + khối `cases` khớp đăng ký; chưa mở lần nào; sha256 nguồn = `SEALED.sha256` (khác = seal
   BLOCKED, dừng); JSONL chặt + lược đồ §2; 0 trùng 3-gram với mọi payload dưới `datasets/`; chép nguyên byte (tạo độc quyền)
   rồi ghi `UNSEALED.json`. Không sửa payload sau khi mở; sửa = họ mới, niêm phong mới.
