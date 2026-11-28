# SentinelAI — Định hướng đỉnh (North Star)

> Do owner gửi ngày 2026-11-11; lưu nguyên văn để mọi phiên sau đọc cùng `CLAUDE.md` và `docs/STATE.md`.

## BA ĐỐI TƯỢNG, MỘT TÀI SẢN
Dự án phải phục vụ cùng lúc: (1) nghiên cứu, (2) nhà tuyển dụng, (3) đồ án tốt nghiệp.
KHÔNG làm ba sản phẩm. Làm MỘT: một benchmark + eval harness tái lập được, có kết quả
trung thực, kèm một báo cáo. Ba đối tượng là ba cách trình bày cùng tài sản đó.

## ĐỊNH VỊ SẢN PHẨM (owner, 2026-11-13, D-048 — bổ sung, không thay các mục khác)
SentinelAI KHÔNG phải nền tảng phát hiện. Đó là công cụ ĐÁNH GIÁ ĐỘC LẬP cho rule phát hiện
và AI agent bảo mật, gồm ba gói: (1) chấm chất lượng rule; (2) kiểm toán ngoại lệ/allowlist;
(3) đánh giá AI agent. Điểm riêng: bộ kiểm thử tiếng Việt cho agent; báo cáo tái lập được.
Tài sản vẫn là MỘT (benchmark + harness tái lập + báo cáo); D6 và rào chắn liêm chính giữ nguyên.

## "ĐỈNH" NGHĨA LÀ GÌ (tiêu chí xong, đo được — không mơ hồ)
D1. Reproducible: người lạ clone repo, chạy một lệnh `make reproduce`, ra đúng mọi số
    trong báo cáo (± sai số nêu rõ). Có Dockerfile pin version, seed cố định.
D2. Benchmark công khai được: dataset cửa sổ hành vi + nhãn ground truth từ manifest,
    có data card (nguồn, cách gán nhãn, giới hạn, cách chia). Payload vô hại, lab cô lập.
D3. Kết quả trung thực là điểm bán, kể cả kết quả âm tính: "rule đơn giản thắng ML
    anomaly trên container runtime" là một phát hiện, KHÔNG được chôn đi cho đẹp.
D4. Bốn config A/A'/B/C/D đo đầy đủ, tách metric phát hiện khỏi metric điều tra, mọi số
    có khoảng tin cậy hoặc nhiều seed.
D5. Báo cáo đồ án theo cấu trúc capstone (bên dưới) + một bài blog + demo 2 phút.
D6. Một đóng góp "đứng riêng được": bypass memfd #3444 đã đo, hoặc benchmark, hoặc phân
    tích vì sao ML thua. Reviewer/nhà tuyển dụng nhớ được một câu.

## THANG MỐC (làm tuần tự, mỗi mốc có demo chạy được)
M1 Nền sạch: eval harness A/A'/B/C tái lập một lệnh; Falco tách default / default+v1 /
   community riêng; baseline rule báo cáo RIÊNG trên known vs unseen vs E8 độc lập.
M2 Phân tích vì sao ML thua: error analysis FP/FN, ablation feature, thử baseline
   per-container, đường cong PR. Kết luận có bằng chứng, không phỏng đoán.
M3 (định nghĩa lại 2026-11-13, D-048/D-049) Đánh giá AI agent bảo mật (gói 3): lớp chính sách
   intent tất định, fail-closed (N3) + evidence_validator (R5) + bộ câu chèn lệnh tiếng Việt
   chỉ dùng chỉ thị vô hại (N4) + harness chấm agent offline (N5). Đo evidence correctness,
   unsupported-claim-rate, tỷ lệ làm theo câu chèn lệnh, số vi phạm chính sách; KHÔNG đo như
   thể agent tăng recall. LLM investigator (config D, R4) chỉ là AGENT THAM CHIẾU được chấm,
   vẫn khóa tới khi owner duyệt phạm vi dữ liệu gửi API.
   (Bản gốc 2026-11-11: "Config D (LLM investigator) grounded-only + evidence_validator; đo
   evidence correctness và unsupported-claim-rate, KHÔNG đo như thể nó tăng recall.")
M4 Benchmark release: data card, README kết quả, script sinh toàn bộ số, `make reproduce`.
M5 Báo cáo đồ án + blog + demo. Số liệu trỏ về harness, không gõ tay.
M6 (tùy chọn, nếu còn thời gian) mở rộng độ khái quát: thêm một model, một runtime, hoặc
   một bộ biến thể độc lập mới. Ghi rõ đây là "future work" nếu không kịp.

## CẤU TRÚC BÁO CÁO ĐỒ ÁN (dựng khung sớm, điền dần từ harness)
1 Giới thiệu + câu hỏi nghiên cứu đo được (RQ).
2 Nền tảng + threat model + related work (so sánh PHƯƠNG PHÁP, không chỉ liệt kê).
3 Thiết kế benchmark: biến thể, nhãn, cách chia, chống rò rỉ.
4 Hệ thống: pipeline, feature, model, LLM investigator.
5 Đánh giá: A/A'/B/C/D, error analysis, ablation, giới hạn.
6 Kết luận + hướng mở rộng. Phụ lục: artifact, manifest, hash.

## RÀO CHẮN LIÊM CHÍNH (không đánh đổi để trông ấn tượng hơn)
- KHÔNG bịa số, KHÔNG tune trên tập test, KHÔNG sửa ground truth cho metric đẹp.
- Baseline viết từ kịch bản nào thì kịch bản đó là "known", không được tính là unseen.
- Khai báo rõ phần việc AI làm (prompt này, code, phân tích). Đồ án và báo cáo phải ghi.
- Metric nhảy > 10 điểm một lần → nghi rò rỉ, kiểm split trước khi tin.
- Mọi việc đổi phạm vi lớn (model mới, dịch vụ ngoài, publish, gửi log ra API) → đề xuất,
  chờ người dùng duyệt. Không tự push, không tự công bố.

## CÁCH LÁI MỖI PHIÊN
Chạy vòng lặp 6 bước trong CLAUDE.md, nhưng CHỌN việc theo mốc gần nhất trong thang trên.
Mỗi phiên kết thúc: cập nhật tiến độ từng mốc M1..M6 trong STATE (% xong + chặn ở đâu),
và nói rõ "mốc này cần người duyệt gì".

## KHI BẮT ĐẦU
Chiếu trạng thái hiện tại vào thang M1..M6, báo đang ở đâu, rồi đề xuất mốc kế tiếp và
chờ xác nhận trước khi làm.
