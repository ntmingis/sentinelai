# [Tiêu đề — owner chốt] Falco, Auditd và mã độc không file trong container: rule viết tay, ML, và một agent chỉ được nói theo bằng chứng

> **BẢN NHÁP — Claude soạn (P7, D-065), owner chưa duyệt; không đăng.** Đăng bài là cổng owner (công khai).
> Quy tắc: không có số gõ tay. Mọi con số người đọc cần đều nằm trong báo cáo sinh tự động (liên kết ở cuối); khi
> đăng, owner chép số từ các file đó (hoặc chèn ảnh bảng), không gõ lại theo trí nhớ.

## Vấn đề
Kỹ thuật "fileless" (chạy payload từ `memfd`, `/dev/shm`, `/proc/self/fd`, nạp qua `LD_PRELOAD`, tiêm qua `ptrace`,
tải về rồi pipe vào shell…) tránh để lại file thực thi trên đĩa. Câu hỏi: trong container Docker, sensor host-level
(Falco eBPF, Auditd) bắt được tới đâu, và học máy có giúp gì không?

## Cách làm (ngắn)
- Lab cô lập, payload vô hại (chỉ in chuỗi đánh dấu hoặc chạy `/bin/echo`).
- Nhãn lấy từ manifest của harness, không lấy từ alert — để không tự chấm bài của chính sensor.
- Chia dữ liệu theo run và thời gian; tập test chỉ mở ở các mốc và mỗi lần mở được ghi lại.
- Một bộ biến thể **độc lập** (Atomic Red Team / event-generator) để đo khả năng khái quát, vì rule do nhóm viết đã
  "nhìn thấy" các biến thể của lab.

## Ba điều rút ra
1. **Một exception đóng false positive có thể mở đường bypass.** Macro ngoại lệ memfd của Falco được nới để tránh
   báo nhầm `runc`; một số nhánh của nó khớp trên giá trị mà tiến trình trong container tự đặt được. Đây là kết luận
   cơ chế, kiểm bằng thực nghiệm từng nhánh — không phải ước lượng tỉ lệ.
2. **ML không thắng một rule đơn giản trên dữ liệu này** — và lý do đo được: tín hiệu nằm ở vài chỉ báo rời rạc,
   còn mô hình bất thường bị chi phối bởi độ bận của container. Kết quả này phù hợp với các cảnh báo kinh điển về học
   máy trong phát hiện xâm nhập (Sommer & Paxson 2010; Arp và cộng sự 2022).
3. **Agent điều tra phải được chấm như một hệ thống bị tấn công.** Log là dữ liệu do kẻ tấn công kiểm soát một phần.
   Chúng tôi chấm agent đồng thời trên tính hữu ích và tỉ lệ tấn công thành công (theo thiết kế của AgentDojo), với
   câu chèn lệnh tiếng Việt (có dấu, không dấu, teencode, homoglyph) và tiếng Anh. Phát hiện thiết kế: lớp kiểm bằng
   chứng phát hiện được hành vi bị điều khiển, nhưng một hành động được phép (gửi yêu cầu review) vẫn có thể bị lạm
   dụng — phát hiện khác với ngăn chặn.

## Giới hạn
Một máy, một runtime, một kernel; mẫu biến thể độc lập nhỏ nên khoảng tin cậy rộng; agent đã chấm là agent giả lập
(chưa chạy LLM thật). Chi tiết: mục Giới hạn của báo cáo.

## Tái lập
`make verify` (mọi số của đánh giá), `make agent-eval` và `make eval-report` (báo cáo đánh giá ≤ 3 trang).

## Số liệu (owner chép khi đăng)
- Detection: `docs/eval_reports/falco_rulesets.md` (bản dựng: `out/eval_reports/falco_rulesets.md`), `docs/M2_FINDINGS.md`
- Agent: `out/eval_reports/agent_eval.md` (bộ ca N4 + tác vụ đã được duyệt, D-071; agent là giả lập)
- Tài liệu tham khảo: mục cuối `docs/report/CAPSTONE_REPORT.md`
