# Quy trình dùng connector nghiên cứu (alphaXiv, Hugging Face, Consensus) — có hiệu lực từ 2026-11-16 (D-123)

> Soạn 2026-11-16 (D-122) theo prompt owner `~/agent_research_prompt.md` §6.1. Owner duyệt 2026-11-16 ("duyet theo
> khuyen nghi", D-123). Nếu có mâu thuẫn, `CLAUDE.md`, `../CLAUDE.md`, `docs/NORTH_STAR.md` và DECISIONS thắng.

## 1. Khi nào dùng
Chỉ dùng khi một quyết định, ADR, prereg hay câu chữ báo cáo cần căn cứ bên ngoài. Không tra cứu để "cho đủ". Mỗi
phiên ghi trước câu hỏi cần trả lời rồi mới truy vấn.

## 2. Chọn connector theo loại câu hỏi
| Câu hỏi | Connector ưu tiên | Ghi chú |
|---|---|---|
| Đánh giá agent, prompt injection, hallucination, đầu ra có cấu trúc, LLM cho SOC | alphaXiv (`discover_papers` → `answer_pdf_queries`) | Phần lớn bài mới là preprint: ghi rõ |
| Model, dataset, giấy phép, card, tài liệu thư viện ML | Hugging Face (`hub_repo_details`, `hf_fs cat` README) | Chỉ đọc metadata và card; không tải trọng số hay dữ liệu |
| Phương pháp thống kê, thiết kế thí nghiệm, độ đồng thuận người gán nhãn | Consensus (`search`) | Gói hiện tại chỉ trả tóm tắt: muốn dùng làm căn cứ phải mở toàn văn ở nơi khác |
| Hành vi của phần mềm đang ghim (Ollama, Falco, pySigma) | Tài liệu chính thức **tại đúng tag phiên bản đã ghim** | Không suy từ trí nhớ |

## 3. Quyền riêng tư của câu truy vấn (rào chắn — vi phạm thì dừng và hỏi owner)
- Câu truy vấn chỉ chứa thuật ngữ nghiên cứu chung.
- **Không gửi:** nội dung log, claim hay câu trả lời của model, payload, hash, IP, hostname, đường dẫn, tên run, tên
  máy, số liệu chưa công bố, đoạn code của repo, danh tính owner hay Group 8.
- Ngoại lệ duy nhất: số phiên bản công khai của phần mềm đang ghim, trong URL tài liệu chính thức.
- Mọi câu truy vấn được chép nguyên văn vào bảng truy vấn của tài liệu đầu ra (như `LIT_SCAN` §4).

## 4. Trích dẫn (M5-a)
- Chỉ dẫn nguồn đã thật sự mở. Mỗi nguồn có arXiv id hoặc URL, năm và **ngày truy cập**.
- Ghi mức đã đọc: **TV** (toàn văn), **MP** (một phần, liệt kê trang), **TT** (chỉ tóm tắt hay metadata, chưa đọc toàn
  văn). Nguồn TT không được làm căn cứ cho quyết định.
- Mỗi chủ đề tách **"Nguồn nói gì"** (kèm trang) và **"Ý nghĩa cho SentinelAI (suy luận)"**.
- Không bịa tên bài, tác giả, năm, số liệu hay venue. Chỉ ghi đồng tác giả khi nguồn có ghi; nếu không thì dùng
  "et al.". Ghi rõ bài nào là preprint và bài nào có xung đột lợi ích tự khai.
- Con số của SentinelAI dẫn bằng mã quyết định hoặc file do script sinh, không gõ tay.

## 5. Giới hạn mỗi phiên
- Tối đa khoảng **25 nguồn được mở và đọc**, và tối đa khoảng 40 truy vấn. Đọc sâu ít bài hơn liệt kê nhiều bài.
- Gặp lỗi giới hạn tốc độ thì chờ rồi thử lại **một** lần, và ghi cả lần lỗi vào bảng truy vấn.

## 6. Khi nào phải nói "không tìm thấy"
- Không có nguồn nào đã mở trả lời câu hỏi: ghi **"không tìm thấy trong các nguồn đã đọc"**, kèm danh sách truy vấn đã
  thử. Không lấp bằng trí nhớ.
- Tài liệu chính thức không nói một điều (ví dụ một tính năng có được hỗ trợ không): ghi **"tài liệu không nói"** và
  đề xuất một phép thử (smoke) cần owner duyệt. Không suy ra là có hay không.
- Chỉ có tóm tắt: ghi **"chưa đọc toàn văn"** và không dùng làm căn cứ.

## 7. Đầu ra
`docs/research/LIT_SCAN_<YYYY-MM>.md` (hoặc mục bổ sung trong đó): bảng nguồn, theo chủ đề, bảng so sánh, bảng truy vấn,
giới hạn. Ghi một mục DECISIONS. Mọi đề xuất đổi model, dataset, transport hay phương pháp chấm chỉ là **đề xuất**: cần
owner duyệt và một prereg mới nếu chúng chạm vào phép đo.
