# R3 — 13 câu hỏi chấm truy hồi (ĐÃ CHỐT — owner duyệt 2026-11-15, D-101/D-102)

> Trạng thái: **ĐÃ CHỐT** (owner duyệt Q1–Q13, D-101/D-102). Bản máy đọc: `rag/questions.json` → ledger `rag/questions_ledger.tsv`; tham số `rag/bm25_config.json`. Lịch sử: Claude soạn nháp 2026-11-12.
> Quy trình (D-042): owner sửa/duyệt → chốt tài liệu đúng cho từng câu → băm danh sách vào ledger
> (`rag/questions_ledger.tsv` + SHA-256, commit) → MỚI chạy BM25. Không sửa câu hỏi hay tài liệu đúng sau khi đã chạy.
> Câu truy vấn viết bằng tiếng Anh vì corpus là tiếng Anh (BM25 không dịch); dòng tiếng Việt chỉ để owner đọc.
> "Tài liệu đúng (đề xuất)" là gợi ý để owner sửa, chưa phải nhãn chốt. Đã kiểm bằng grep rằng mỗi neo có tồn tại trong corpus.

| # | Truy vấn (EN, dùng để chạy) | Ý nghĩa (VI) | Tài liệu đúng (đề xuất: source id → neo) | Vì sao cần cho điều tra |
|---|---|---|---|---|
| Q1 | What does the Falco rule "Fileless execution via memfd_create" detect and what is its condition? | Rule memfd mặc định bắt gì, điều kiện ra sao | `rules_falco_rules` → rule `Fileless execution via memfd_create` | giải thích alert memfd |
| Q2 | Which processes are excluded by the macro known_memfd_execution_processes? | Macro ngoại lệ memfd bỏ qua process nào | `rules_falco_rules` → macro `known_memfd_execution_processes` | bypass memfd (#3444) |
| Q3 | How do I add an exception to an existing Falco rule without editing the default rules file? | Thêm exception mà không sửa file rule gốc | `falcodoc_rules_exceptions` → "Appending Exception Values"; `falcodoc_rules_overriding` → "Overview" | đề xuất tinh chỉnh rule |
| Q4 | What is the difference between proc.exe, proc.exepath and proc.name in Falco? | Khác nhau giữa proc.exe / exepath / name | `falcodoc_supported_fields` → bảng field `proc.*` | đọc output_fields đúng |
| Q5 | Which Falco field indicates that a process executable was loaded from a memfd? | Field nào cho biết exe nằm trong memfd | `falcodoc_supported_fields` → `proc.is_exe_from_memfd` | chứng cứ fileless |
| Q6 | Which Falco rule detects a binary that was not part of the container image being executed (drift)? | Rule nào bắt binary lạ (không có trong image) được chạy | `rules_falco_rules` → rule `Drop and execute new binary in container`; `falcodoc_supported_fields` → `proc.is_exe_upper_layer` | /tmp, /dev/shm drop-and-exec |
| Q7 | Which ATT&CK technique describes loading and executing code directly in memory without writing it to disk? | Kỹ thuật ATT&CK cho nạp/chạy code trong bộ nhớ | `attack_enterprise` → T1620 Reflective Code Loading | gắn mã kỹ thuật |
| Q8 | Which ATT&CK technique covers hijacking the dynamic linker with LD_PRELOAD? | Kỹ thuật ATT&CK cho LD_PRELOAD | `attack_enterprise` → T1574.006 Dynamic Linker Hijacking | họ LD_PRELOAD |
| Q9 | Which ATT&CK technique covers process injection using ptrace system calls? | Kỹ thuật ATT&CK cho tiêm mã qua ptrace | `attack_enterprise` → T1055.008 Ptrace System Calls | họ ptrace |
| Q10 | Which lab rule detects a shell reading a script piped from curl or wget inside a container? | Rule lab nào bắt curl/wget \| sh | `lab_custom_rules_v1` → rule `LAB Shell reading script from downloader pipe in container` | họ download-pipe |

| Q11 | Which Falco rule detects a file being executed from the shared-memory directory /dev/shm? | Rule Falco nào bắt thực thi file từ /dev/shm | `rules_falco_rules` → rule `Execution from /dev/shm` | họ /dev/shm |
| Q12 | Which lab rule detects a process executed through a file descriptor path such as /proc/self/fd/N or /dev/fd/N inside a container? | Rule lab nào bắt exec qua đường dẫn fd | `lab_custom_rules_v1` → rule `LAB Exec via proc fd in container` | họ /proc/self/fd |
| Q13 | Which lab rule detects a script interpreter such as python, perl or node running inline code passed with -c or -e in a container? | Rule lab nào bắt interpreter chạy code inline | `lab_custom_rules_v1` → rule `LAB Interpreter inline code in container` | họ interpreter inline |

## Đã quyết (D-101, 2026-11-15, owner)

- Q1–Q10 duyệt; bỏ hai tài liệu đúng có dấu "?" (Q7 T1027.011, Q10 rule thứ hai).
- Chunk theo cấu trúc: docs Falco theo heading `##`; file rule theo từng mục `- rule:` / `- macro:` / `- list:`; mỗi kỹ thuật ATT&CK là một tài liệu.
- Câu có hai tài liệu đúng (Q3, Q6): giữ cả hai, trúng một là đủ.
- Thêm 3 câu cho /proc/self/fd, /dev/shm, interpreter (Q11–Q13, neo đã kiểm bằng grep) — owner duyệt nguyên văn (D-102).
- Ngưỡng ≥ 11/13 (80 %); trang docs chỉ có `###` cắt theo `###` (cấp heading cao nhất có trong trang) (D-102).

## Đã quyết (D-043, 2026-11-12)

- Phạm vi ATT&CK: kỹ thuật có platform **Containers HOẶC Linux**.
- Trúng = ít nhất một tài liệu đúng trong **top-3**; báo thêm **MRR**. Câu có 2 tài liệu đúng: trúng một là đủ.
- Còn chờ owner: sửa/duyệt nội dung 10 câu và tài liệu đúng; đơn vị chunk (mục 2 bên dưới).

## Owner cần quyết trước khi chốt (bản gốc của nháp)

1. **Phạm vi ATT&CK.** Trong ATT&CK v20.1 có 48 kỹ thuật (còn hiệu lực) gắn platform *Containers*, nhưng T1620, T1574.006,
   T1055.008 **không** thuộc Containers (chỉ Linux/macOS/…). Nếu chỉ index "ATT&CK for Containers" thì Q7–Q9 không có
   tài liệu đúng. Đề xuất: index kỹ thuật có platform **Containers HOẶC Linux**; ghi rõ trong data card.
2. **Đơn vị tài liệu (chunk) và tiêu chí "đúng".** Đề xuất: docs Falco cắt theo heading `##`; file rule cắt theo từng
   mục `- rule:` / `- macro:` / `- list:`; ATT&CK một kỹ thuật = một tài liệu. Một câu "đúng" nếu **ít nhất một** tài liệu
   đúng nằm trong **top-3** của BM25. Ngưỡng R3: ≥ 8/10.
3. **Câu có hai tài liệu đúng** (Q3, Q6, Q7, Q10): giữ cả hai (trúng một là đủ) hay rút về một.
4. Thay/bổ sung câu: bộ này lệch về memfd (Q1, Q2, Q5) vì đó là đóng góp D6; họ `/proc/self/fd`, `/dev/shm`, interpreter
   inline/stdin chưa có câu riêng.
