# Hướng dẫn cho owner — dán rule do AI viết (demo kiểm toán, D-139)

1. Mở giao diện web của từng AI (ChatGPT, Gemini, DeepSeek, Grok, Claude). **Không dùng API.** Dán **nguyên văn** nội dung `PROMPT.md`
   (sha256 trong `PROMPT.SHA256`), một lần cho mỗi AI, không chỉnh sửa, không cho AI xem dữ liệu E8 hay kết quả của dự án.
2. Dán câu trả lời **không sửa** vào:
   - `datasets/ai_rules/<ai>/falco.yaml` (một file Falco)
   - `datasets/ai_rules/<ai>/sigma/<tên>.yml` (mỗi rule Sigma một file)
   - `datasets/ai_rules/<ai>/SOURCE.md` (theo `SOURCE.template.md`; dòng `prompt_sha256` phải khớp `PROMPT.SHA256`)
   với `<ai>` ∈ `chatgpt`, `gemini`, `deepseek`, `grok`, `claude`. Không cần dán đủ năm AI; AI nào chưa có thì báo "chờ owner dán rule".
3. Duyệt và đóng băng prereg khi đã dán xong: `python -m sentinelai.rule_audit_demo freeze --decision D-NNN` rồi commit
   `config/rule_audit_demo_prereg.json` không đổi. **Chỉ sau đó** `make audit-demo` mới chấm các bộ AI. Mỗi bộ rule chỉ được chấm **một lần**
   (sổ sha256 `benchmarks/rule_audit_demo/scored_ledger.json`); dán lại nội dung khác cho cùng một AI sẽ bị từ chối.
4. Rule do Claude viết được gắn nhãn "xung đột lợi ích: cùng hãng với công cụ chấm".
5. Đây không phải bảng xếp hạng AI, và recall trên dữ liệu lab không đo khả năng khái quát của AI (các AI có thể đã thấy rule công khai khi huấn luyện).
