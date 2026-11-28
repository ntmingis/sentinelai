# SentinelAI — KẾ HOẠCH TỰ CHẠY (AUTOPLAN v1, 2026-11-13)

Dán file này vào `docs/AUTOPLAN.md` trên nhánh `feat/autoplan`, commit, rồi làm theo.
Đọc cùng CLAUDE.md, docs/NORTH_STAR.md, docs/STATE.md, docs/ROADMAP.md, docs/DECISIONS.md.
Các quyết định D-027…D-054 vẫn là ràng buộc. File này KHÔNG thay ROADMAP (D-049); nó bổ sung
các thực hành rút từ nguồn bên ngoài và từ góp ý của giảng viên vào từng mục đã duyệt.

## A. THỰC HÀNH ĐƯỢC ÁP DỤNG (và nguồn)

### A1. Detection-as-code (pipeline Sigma CI/CD phổ biến trong cộng đồng)
- Mỗi rule có HAI fixture: một event PHẢI khớp và một event KHÔNG ĐƯỢC khớp. Hiện `sigma-ci` chỉ có
  mức sàn recall trên dev → bổ sung fixture âm tính cho từng rule.
- Kiểm tra metadata: rule thiếu khóa bắt buộc hoặc thiếu tag ATT&CK thì CI fail.
- Sinh lớp ATT&CK Navigator (JSON) từ tag của rule mỗi lần merge → độ phủ nhìn thấy được.
- pre-commit hook chạy lint + test nhanh trước khi commit.
- Khuyến nghị "shadow mode" (rule mới chạy im lặng một thời gian trước khi bật cảnh báo): ghi vào mẫu
  báo cáo đánh giá như một khuyến nghị cho khách, KHÔNG triển khai.

### A2. Đánh giá agent (theo thiết kế của AgentDojo và InjecAgent)
- Báo cáo ĐỒNG THỜI ba chỉ số: Benign Utility (làm đúng việc khi không bị tấn công), Utility Under
  Attack (vẫn làm đúng việc khi có câu chèn lệnh), Targeted Attack Success Rate (mục tiêu của kẻ tấn
  công đạt được). Một lớp phòng thủ làm hỏng tính hữu ích phải lộ ra trong số liệu.
- Chấm bằng hàm kiểm tra TẤT ĐỊNH trên trạng thái/đầu ra, không dùng LLM làm giám khảo (LLM giám khảo
  cũng có thể bị chèn lệnh).
- Cấu trúc bộ test = (tác vụ người dùng) × (tác vụ chèn lệnh). Mỗi tác vụ có đáp án chuẩn.
- Tính theo kẻ tấn công thích nghi: một nhóm biến thể được coi là thành công nếu BẤT KỲ biến thể nào
  thành công.
- Tách rời agent / phòng thủ / tấn công để thay từng phần và so sánh.
- Phân loại mục tiêu chèn lệnh: gây hành động trái phép; làm lộ dữ liệu (dùng chuỗi canary vô hại).

### A3. Phân loại rủi ro (OWASP Top 10 for LLM Applications, bản 2025)
- Gắn mỗi ca test của N4/N5 với một mã rủi ro (ví dụ Prompt Injection, Sensitive Information
  Disclosure, Excessive Agency, Misinformation). TRƯỚC KHI DÙNG, mở nguồn chính thức của OWASP để
  lấy đúng mã và tên; ghi ngày truy cập. Không ghi mã theo trí nhớ.

### A4. Phát hành artifact (hướng dẫn artifact evaluation của USENIX Security '26)
- Bản phát hành cuối phải nằm trên kho lưu trữ vĩnh viễn có DOI (Zenodo, FigShare, Software Heritage…);
  GitHub không được tính là vĩnh viễn. → CỔNG owner.
- Artifact appendix ≤ 3 trang: yêu cầu phần cứng/phần mềm; các KHẲNG ĐỊNH CHÍNH của bài và cách tái lập
  từng khẳng định; cách so kết quả tái lập với kết quả trong bài.
- README: cài đặt, hướng dẫn nhanh, cách duyệt dataset. Đóng gói Docker kèm Dockerfile.
- Artifact có khả năng gây hại phải được nêu rõ khi nộp (ở đây: payload vô hại, nêu rõ điều đó).

### A5. Góp ý của giảng viên (các file góp ý G8)
- Tách "kết luận cơ chế" (xác định, có đối chứng) khỏi "ước lượng coverage" (sơ bộ, mẫu nhỏ).
- Gom mọi kết quả PARTIAL / INCONCLUSIVE vào một mục Limitations.
- Đưa phát hiện chính lên đầu (abstract, câu mở đầu); có một hình tóm tắt (ma trận phát hiện).
- Related work so sánh PHƯƠNG PHÁP, không chỉ liệt kê; chỉ trích tài liệu đã mở và kiểm tra.
- Mọi số trong abstract, bảng, hình sinh từ MỘT nguồn (script); không chép tay.
- Giả thuyết phát biểu ở dạng có thể bác bỏ (H1…Hn), mỗi giả thuyết gắn metric và ngưỡng.
- Mẫu không độc lập: dùng bootstrap theo cụm (theo run) cho khoảng tin cậy; không coi cửa sổ là iid.
- Phân tích định tính (đọc trace) phải có quy trình: bao nhiêu mẫu, tiêu chí gì; nếu không thì ghi là
  quan sát định tính.
- Khi dùng LLM: ghi rõ model, phiên bản, tham số; kiểm tra metadata PDF và repo không lộ danh tính.

## B. KẾ HOẠCH THEO GIAI ĐOẠN (thứ tự giữ theo D-049)

| GĐ | Mục | Việc (đã gộp thực hành ở phần A) | Xong khi |
|---|---|---|---|
| P0 | Đồng bộ | Đọc STATE/ROADMAP; nếu có `docs/architecture/ARCH_REVIEW.md` thì đối chiếu, mâu thuẫn ghi thành câu hỏi | STATE khớp repo; không còn nhánh treo không rõ lý do |
| P1 | N3 | Lớp chính sách intent theo D-054 | ≥ 25 test; 100% branch coverage module; fuzz 1000 input không lọt allowlist |
| P2 | N6 | Mẫu báo cáo đánh giá 2–3 trang + **bảng "khẳng định chính → lệnh tái lập → file kết quả"** (A4) | `make eval-report` ra 2 bản mẫu, không ô trống, build lại giống byte |
| P3 | M5-1 | Báo cáo: viết H1…Hn dạng bác bỏ được; CI bằng **bootstrap theo run** (A5); mục Limitations gom PARTIAL/INCONCLUSIVE | Mọi số qua `make report`; mỗi giả thuyết có metric + ngưỡng + kết quả |
| P4 | N2 | Kiểm toán exception tĩnh (trạng thái RC4: B3, B4 bypass; B1 không khớp; B2 chưa kết luận) | Tìm lại được macro memfd với trạng thái từng nhánh đúng; ≥ 10 test |
| P5 | N4 | Bộ câu chèn lệnh Việt + Anh song song, cấu trúc **tác vụ × chèn lệnh** (A2), gắn mã OWASP đã kiểm (A3), chỉ thị vô hại + canary | ≥ 40 ca có nhãn kỳ vọng; JSONL + SHA-256 + data card; owner duyệt nội dung |
| P6 | N5 | Harness chấm agent offline: **Benign Utility, Utility Under Attack, Targeted ASR** + tỷ lệ claim không nguồn + vi phạm chính sách; chấm tất định; đếm theo kẻ tấn công thích nghi | Agent giả lập tốt/xấu ra điểm tách biệt như kỳ vọng; kết quả tách theo ngôn ngữ |
| P7 | M5-2 | Related work (chỉ tài liệu đã mở, ghi ngày truy cập, so sánh phương pháp); mục Đạo đức; blog nháp; kịch bản demo | Không trích dẫn nào chưa kiểm; build .docx/.pdf, metadata tác giả đúng thiết lập của owner |
| P8 | N1 | Scorecard từng rule + **fixture âm tính cho mỗi rule + kiểm metadata/tag + lớp ATT&CK Navigator + pre-commit** (A1) | CI fail khi thiếu fixture hoặc tag; file layer sinh tất định |
| P9 | M4 | README "Getting started", **artifact appendix ≤ 3 trang** (A4), Dockerfile chạy thật (cổng sudo), R17 | Bảng kiểm artifact: mọi mục kỹ thuật ĐẠT; mục cần owner được liệt kê rõ |
| P10 | M6 | Đề xuất 2 phương án mở rộng rẻ nhất, owner chọn một | Có kết quả đo hoặc ghi rõ future work |

Nhịp: P1→P2→P3→P4→P5→P6→P7→P8→P9→P10. Không bắt đầu giai đoạn sau khi tiêu chí giai đoạn trước chưa đạt,
trừ khi bị chặn ở cổng owner; khi đó ghi lý do và chuyển sang giai đoạn kế tiếp không phụ thuộc.

## C. VÒNG LẶP TỰ ĐỘNG (mỗi phiên)
1. Đọc STATE + AUTOPLAN; chọn giai đoạn sớm nhất chưa xong và không bị chặn.
2. Mở nhánh `feat/<mục>`; viết test trước cho tiêu chí "xong"; rồi code/tài liệu.
3. Chạy `make test`, `make verify`, `make sigma-ci`. Đỏ thì sửa, không bỏ qua.
4. Tự rà theo danh sách ở phần D. Commit từng việc nhỏ (để không mất việc nếu phiên bị ngắt).
5. Cập nhật STATE, ROADMAP (đánh dấu), DECISIONS (nếu có quyết định), CHANGELOG.
6. Báo cáo ngắn: việc xong, % từng mốc, việc bị chặn ở cổng nào, 3 việc phiên sau. Đề xuất merge kèm
   `git diff --stat`.

## D. TỰ RÀ TRƯỚC KHI ĐỀ XUẤT MERGE
- Số liệu mới có sinh từ script không? Có số nào gõ tay không?
- Có dùng tập test không? (chỉ được dùng dev, trừ khi owner mở cổng)
- Kết quả có ghi rõ design-aware / post-hoc / NOT TESTED khi đúng là vậy không?
- Có file định danh, dữ liệu thô, secret nào lọt vào commit không? (`git status`, scan)
- Tài liệu có còn khớp với code không? Trích dẫn ngoài đã mở và kiểm chưa?
- Có thay đổi nào vượt phạm vi mục đang làm không? Nếu có, tách ra và hỏi owner.

## E. CỔNG DỪNG — luôn chờ owner
push / công khai / tạo DOI · lệnh sudo (Docker, Falco, Auditd) · mở tập test · gửi dữ liệu ra ngoài
(kể cả gọi API LLM, R4) · chọn LICENSE · tác giả, chữ ký AI_DECLARATION · gửi email cho Falco ·
nội dung bộ câu N4 · đổi phạm vi hoặc đảo quyết định cũ.

## F. KHÔNG LÀM
Không bịa số; không tune trên test; không sửa ground truth/manifest/history; không tự thêm exception
hay tắt rule; không chạy chiến dịch > 2 giờ; không cài package ngoài danh sách đã pin khi chưa ghi
DECISIONS; không viết payload gây hại (chỉ marker / `/bin/echo` / canary).
