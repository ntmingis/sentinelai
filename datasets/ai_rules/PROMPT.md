# Đề bài chung cho mọi AI (đóng băng; ADR-005 §4; bản 2)

Viết bộ rule phát hiện **thực thi fileless trong container Docker** trên Linux. Trả lời ngay trong một lượt, không hỏi lại; nếu thiếu thông tin, tự chọn giả định hợp lý và ghi giả định đó vào phần mô tả của rule.

1. **Một file Falco** (`falco.yaml`) cho Falco 0.45 (driver modern eBPF), có thể gồm nhiều rule, macro và list. File này được nạp **sau** bộ `falco_rules.yaml` mặc định, nên được dùng các macro/list có sẵn trong đó (ví dụ `spawned_process`, `container`).
2. **Các file Sigma** (mỗi rule một file `.yml`) với `logsource: {product: linux, service: auditd}`. Chỉ dùng các trường `syscall`, `exe`, `comm`, `cmdline`, `audit_key`, `argv0`, `paths` (đây là các trường có trong dữ liệu kiểm thử; dữ liệu này không có trường nào cho biết container).

Các kỹ thuật cần phủ: `memfd_create`, `/proc/self/fd`, `/dev/shm`, `LD_PRELOAD`, pipe-to-shell (tải về rồi đưa vào shell), và interpreter chạy mã nội tuyến (`-c`, stdin).

Mỗi rule phải có:
- tag MITRE ATT&CK: trong Sigma viết dạng `attack.tNNNN` hoặc `attack.tNNNN.NNN`; trong Falco ghi mã kỹ thuật dạng `TNNNN` hoặc `TNNNN.NNN` trong `tags`;
- exception tối thiểu (nếu cần);
- phần mô tả nêu **giả định** của rule.

Định dạng trả lời: chỉ gồm các khối mã YAML, một khối `falco.yaml` và mỗi rule Sigma một khối. **Dòng đầu tiên bên trong mỗi khối là một comment YAML ghi tên file**, ví dụ `# file: falco.yaml` hoặc `# file: memfd_exec.yml`. Không kèm mã nào khác.
