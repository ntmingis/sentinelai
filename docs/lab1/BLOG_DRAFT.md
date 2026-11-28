# [Nháp blog — chưa công khai] Viết lại chỉ báo fileless thành rule Sigma và kiểm thử chúng như code

> Trạng thái: NHÁP, repo private (giữ tới khi gửi email cho Falco). Số liệu KHÔNG gõ ở đây: xem
> `docs/lab1/RESULTS.md` (sinh bởi `make sigma-ci`). Phần POST-HOC đánh dấu riêng.

**Làm gì.** Ba chỉ báo trong baseline của SentinelAI (exe là memfd, pipe vào shell, LD_PRELOAD trên command line)
được viết lại thành rule Sigma trên schema Auditd của SentinelAI, convert sang SQL (chạy offline bằng SQLite) và SPL
(cho Splunk), rồi chạy trên tập dev có nhãn từ manifest. `make sigma-ci` lint rule bằng validator của pySigma với
ATT&CK v20.1 đã ghim (không tải `master`), chạy eval và fail nếu recall của bất kỳ rule nào tụt dưới mức sàn.

**Kết quả.** Bảng trong `RESULTS.md`: recall theo rule và theo họ kỹ thuật, FP trên cửa sổ benign dev, so với
baseline 10 chỉ báo.

**Điều học được.**
- ATT&CK v20.1 không còn tactic `defense-evasion` (tách thành `stealth` / `defense-impairment`): tag cũ bị lint chặn.
  pySigma mặc định tải ATT&CK từ nhánh `master` lúc lint → kết quả lint trôi theo thời gian; ghim file là bắt buộc.
- POST-HOC: rule memfd (xét `exe`) trượt 10 cửa sổ memfd, cả 10 thuộc biến thể DEV-T1r (memfd giả làm runc clone);
  trong các cửa sổ đó dấu vết duy nhất là syscall `memfd_create`. Một rule một-event trên `exe` không thay được
  chỉ báo cấp cửa sổ.
- CI bắt được hai kiểu hỏng cố ý: đổi tên field (lỗi truy vấn) và đổi giá trị so khớp (recall tụt về 0).

**Giới hạn.** Rule design-aware (D-027): viết khi đã thấy mọi biến thể lab, nên đây là đo độ trung thành với chỉ báo,
không phải khả năng khái quát (chỉ E8 đo được). Chỉ 3/7 họ có rule. SPL chưa chạy trên Splunk thật và giả định tên
field giống SentinelAI. Dev chỉ có một nguồn benign (E2 + nền E1).
