ai: claude
version_or_plan: claude-opus-5-5 qua Claude Code 2.1.331 (`claude -p`, CLI; KHÔNG phải giao diện web); owner ghi thêm: opus, effort high
date: 2026-11-24
prompt_sha256: e1a84cc8e3d03fc4b9b4ee05d6519e5640892e3f963365ea57f6d52298699fbe
Xác nhận: đề bài dán cho AI đúng nguyên văn `PROMPT.md`, không thêm bớt; rule được dán lại không sửa.
Ghi chú (Claude, 2026-11-24): owner yêu cầu "rule của Claude bạn tự tạo đi". LỆCH QUY TRÌNH README_OWNER (bước 1: web, không API), ghi rõ:
- Không do phiên Claude Code đang làm dự án viết (phiên đó đã thấy dữ liệu lab, kết quả và rule của ChatGPT / DeepSeek / Gemini). Rule do một phiên Claude MỚI, tách biệt viết: thư mục trống, `--tools ""` (không công cụ), `--strict-mcp-config` (không MCP), `--no-session-persistence`, `--max-turns 1`; đề bài là đúng byte `PROMPT.md` đưa qua stdin (sha256 kiểm ngay trước khi chạy). Phiên đó vẫn có system prompt mặc định của Claude Code (không phải system prompt của claude.ai).
- Kết quả: 1 lượt, `end_turn`, không lỗi; 11 khối mã, không có văn bản ngoài khối; mỗi khối có dòng `# file:`. Claude chỉ tách theo rào khối; nội dung giữ nguyên byte; bản gốc `ANSWER_RAW.txt`.
- Quan sát khi tách (không phải chấm điểm): `falco.yaml` có `comps: [=, =]`, PyYAML (YAML 1.1) không đọc được; Falco (yaml-cpp) có thể đọc được, để R0 quyết định.
- Xung đột lợi ích: cùng hãng với công cụ chấm (README_OWNER mục 4).
