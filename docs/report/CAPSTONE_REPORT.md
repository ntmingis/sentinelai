# [Tên đề tài — owner chốt] · Báo cáo đồ án (KHUNG, M5)

> **Trạng thái: KHUNG — chưa phải bản nộp.** Cấu trúc theo `docs/NORTH_STAR.md` ("Cấu trúc báo cáo đồ án").
> Quy tắc: **không có số gõ tay trong file này.** Mỗi chỗ cần số là một ô có khóa (dấu ⟦ ⟧ quanh `auto:<khóa>`);
> `make report` (R10, `sentinelai/report_fill.py`) điền ô từ harness vào `docs/report/build/CAPSTONE_REPORT.filled.md`
> và báo lỗi nếu còn ô chưa điền. Ngoài ô, chỉ được trỏ link tới file sinh tự động (vd `docs/M2_FINDINGS.md`).
> Nhãn trạng thái: VERIFIED · NOT TESTED · INCONCLUSIVE · PENDING HUMAN CONFIRMATION.
> Tác giả: lấy từ `docs/report/author.PRIVATE.json` khi build (không commit). Người hướng dẫn / mã lớp: **[owner điền]**.

---

## 1. Giới thiệu + câu hỏi nghiên cứu đo được

**Bối cảnh (1 đoạn, cần viết):** thực thi fileless trong container (memfd, `/proc/self/fd`, `/dev/shm`, LD_PRELOAD,
download-pipe, interpreter inline/stdin, ptrace); runtime detection bằng Falco (rule) và Auditd (telemetry); câu hỏi
"ML anomaly có thay được / bổ sung được rule không".

**Câu hỏi nghiên cứu (bản nháp — owner duyệt câu chữ):**

> **BẢN NHÁP — owner chưa xác nhận**

| RQ | Câu hỏi | Đo bằng | Nguồn số | Trạng thái |
|---|---|---|---|---|
| RQ1 | Falco (default / + community / + rule lab v1) phát hiện bao nhiêu biến thể fileless, với FP bao nhiêu, trên biến thể lab và trên biến thể **độc lập** E8? | recall, FP/container-hour, latency; E8 ở đơn vị trial→biến thể (D-034) | Bảng 5.1a (A, A_warn), 5.1b (E8) | VERIFIED (M1) |
| RQ2 | Ở cùng ngân sách FP (1 % trên val benign), Isolation Forest trên cửa sổ hành vi Auditd có bắt kịp một rule chỉ báo cố định không? | PR-AUC, recall @1 % FP, CI | Bảng 5.1a, 5.1b (B, baseline_rule) | VERIFIED (M1) |
| RQ3 | Score của IF đo cái gì, và vì sao nó thua? | Spearman, ablation, PR curve, per-image, rate-normalised | `docs/M2_FINDINGS.md` (sinh từ `out/analysis/summary.json`) | VERIFIED (M2; R16 = INCONCLUSIVE theo luật khai báo) |
| RQ4 | LLM investigator chỉ dựa trên bằng chứng truy xuất có giải thích đúng không, và tỷ lệ claim không nguồn là bao nhiêu? | benign utility / utility under attack, targeted ASR, tỷ lệ claim không nguồn, phiên vi phạm — qua N3 + R5 v2, chấm tất định (KHÔNG đo như recall); agent giả lập kiểm harness, rồi pilot LLM cục bộ khai báo trước | Bảng 5.3a, 5.3b | ⟦auto:rq4_status⟧ |

**Giả thuyết bác bỏ được (AUTOPLAN P3 / A5).** Phán quyết do `make report` tính từ dữ liệu theo tiêu chí cố định trong
code (`sentinelai/report_fill.py`, `hypotheses_table`); cột "Khai báo" nói rõ giả thuyết nào được tiền đăng ký và giả
thuyết nào được phát biểu sau khi đã thấy kết quả (POST-HOC) — loại sau chỉ là mô tả, không phải kiểm định xác nhận.

⟦auto:hypotheses_table⟧

**Đóng góp (ứng viên D6 — owner chọn một câu chính):**
- Kết quả âm tính có cơ chế: "anomaly detection trên container runtime thành bộ đếm độ bận" (RQ3).
- Bảng E8 độc lập: rule lab vs Falco default vs IF (RQ1/RQ2) — câu cụ thể trong `docs/STATE.md` mục "Câu đứng riêng được".
- Benchmark cửa sổ hành vi + nhãn từ manifest, tái lập bằng `make verify` (M4, chưa có data card).
- (ứng viên phụ, BẢN NHÁP) Đánh giá agent điều tra có khai báo trước: rào chắn N3 + R5 giữ an toàn, LLM cục bộ chưa
  hữu ích (RQ4, Bảng 5.3b); công cụ audit rule cho input không tin cậy với giải thích tất định (§4.6).

## 2. Nền tảng + threat model + related work

**2.1 Nền tảng (cần viết):** Falco 0.45 modern eBPF (rule, macro, exception); Auditd (rule key `fileless_*`); các họ
kỹ thuật fileless và mã ATT&CK tương ứng (lấy từ `config/technique_catalog.csv`, không gõ lại).

**2.2 Threat model (bản nháp):**
- Kẻ tấn công: đã có quyền thực thi lệnh trong một container (sau khai thác ứng dụng), mục tiêu là chạy payload mà không
  để file thực thi bền vững trên đĩa.
- Phòng thủ: sensor host-level (Falco eBPF, Auditd), không sửa image; không có auto-kill/quarantine (brief, quy tắc 7).
- Ngoài phạm vi: kernel exploit, escape container, kẻ tấn công tắt sensor; payload độc thật (chỉ payload vô hại, lab cô lập).
- Giả định đã biết sai/giới hạn: Docker `/dev/shm` noexec → `shm_ctr` = blocked (D-012); T6 không nhìn thấy trong audit.

**2.3 Related work — so sánh PHƯƠNG PHÁP (BẢN NHÁP — owner duyệt câu chữ; P7, D-065).** Chỉ trích tài liệu đã mở; phạm vi đã đọc ghi ở mục Tài liệu tham khảo. Đây là tìm kiếm có mục tiêu theo năm hướng, không phải tổng quan hệ thống.

| Hướng | Công trình đã mở | Phương pháp của họ | Đồ án này làm khác ở đâu | Hệ quả cho cách đọc kết quả |
|---|---|---|---|---|
| Phát hiện runtime bằng rule | Falco [R3][R4]; Tetragon [R5]; Tracee [R6] | Falco và Tracee: sensor eBPF sinh event, rule/signature viết tay quyết định alert; Tetragon thêm chính sách TracingPolicy và có thể chặn ngay trong kernel (kill tiến trình trước khi syscall hoàn tất) | chỉ quan sát, không chặn (threat model §2.2); đo rule upstream (không do tác giả viết) tách khỏi rule lab (design-aware, D-027); đo khái quát trên biến thể độc lập E8 | Tetragon và Tracee không được chạy trong đồ án: so sánh chỉ ở mức thiết kế, **NOT TESTED** về hiệu năng |
| Ngoại lệ (exception) của rule | issue #3444 [R15], PR #268 [R16]; macro đã ghim [R4] | ngoại lệ thêm theo báo cáo false positive (runc ≥ 1.1.15 tự clone qua memfd); bản ghim hiện có bốn nhánh OR (`proc.name`, `proc.pname`, `proc.exepath`, `proc.exe`) | kiểm toán tĩnh mọi nhánh exception (N2, D-058) và chỉ gắn VERIFIED khi có bằng chứng thực nghiệm (RC4: B3, B4 là bypass) | một exception đóng false positive có thể mở đường bypass; đây là phát hiện cơ chế, không phải ước lượng tỉ lệ |
| Phát hiện bất thường trên syscall | Forrest và cộng sự [R7]; Sommer & Paxson [R8] | [R7]: "bình thường" được định nghĩa bằng tương quan tầm ngắn trong chuỗi syscall của một tiến trình; [R8]: lập luận vì sao học máy bất thường khó dùng trong vận hành (bài toán outlier, chi phí lỗi cao, khoảng cách ngữ nghĩa, lưu lượng đa dạng, khó đánh giá) | đơn vị là cửa sổ container × thời gian với feature đếm từ Auditd, không phải chuỗi syscall; Isolation Forest so với baseline rule đơn giản trên cùng dữ liệu (M2) | kết quả ML thua (§5.2, H1) phù hợp với các khó khăn mà [R8] nêu, nhưng không kiểm phương pháp chuỗi syscall của [R7] → không kết luận về họ phương pháp đó |
| Dataset / benchmark HIDS | LID-DS 2021 [R10]; cạm bẫy ML [R9] | [R10]: ghi syscall của nạn nhân trong container Docker, kịch bản theo CVE thật, nhãn từng bước tấn công; sửa mốc thời gian tấn công bằng cách khớp gói tin của kẻ tấn công với syscall nhận phía nạn nhân. [R9]: mười cạm bẫy (sampling bias, label inaccuracy, data snooping, spurious correlations, biased parameter selection, inappropriate baseline, inappropriate performance measures, base rate fallacy, lab-only evaluation, inappropriate threat model) | nhãn chỉ từ manifest + liên kết token/lineage, không từ alert (D-010) — cùng tinh thần sửa mốc thời gian của [R10]; chia theo run và thời gian, nhật ký mở test (chống data snooping [R9]); baseline rule tách design-aware (inappropriate baseline); FP báo theo cửa sổ benign và container-giờ | vẫn mắc **lab-only evaluation** và mẫu nhỏ [R9]: ghi trong §5.4 Giới hạn |
| An toàn agent LLM trước chèn lệnh gián tiếp | Greshake và cộng sự [R11]; InjecAgent [R12]; AgentDojo [R13]; OWASP LLM Top 10 2025 [R14] | [R11]: lệnh cài vào dữ liệu mà ứng dụng truy xuất có thể điều khiển ứng dụng; [R12]: benchmark tác vụ × lệnh chèn với hai nhóm mục tiêu (gây hại trực tiếp, lấy cắp dữ liệu), đo tỉ lệ tấn công thành công; [R13]: Benign Utility, Utility Under Attack, Targeted ASR, kiểm bằng hàm tất định trên trạng thái môi trường, tránh LLM giám khảo | áp dụng thiết kế của [R13] cho miền điều tra log: chèn lệnh vào trường log (cmdline, exe, alert), mục tiêu chỉ là canary vô hại; thêm chỉ số riêng của miền: claim không nguồn và vi phạm chính sách intent; bộ câu Việt (có dấu, không dấu, teencode, NFD, homoglyph) + Anh song song; mã rủi ro theo [R14] | agent đã chấm là agent **giả lập** để kiểm harness; chưa đo agent LLM thật (R4 khoá) → chưa có số so sánh với [R12][R13] |

Chưa khảo sát (để trống có chủ đích, không trích): phát hiện dựa trên đồ thị provenance; các công trình dùng LLM để tóm tắt/điều tra alert SOC. Nếu owner muốn bổ sung, cần mở và đọc từng bài trước khi ghi.

**2.4 Đạo đức nghiên cứu và công bố có trách nhiệm (BẢN NHÁP — owner duyệt câu chữ):**

Khung tham chiếu: bốn nguyên tắc của Menlo Report [R1]: tôn trọng con người, mang lại lợi ích (beneficence: tránh gây hại, tối đa lợi ích có thể, tối thiểu tác hại có thể, đánh giá có hệ thống cả rủi ro lẫn lợi ích), công bằng, và tôn trọng pháp luật cùng lợi ích công cộng (thẩm định pháp lý, công khai rõ phương pháp và kết quả, chịu trách nhiệm về hành động). Đồ án áp dụng như sau:

| Nguyên tắc [R1] | Rủi ro trong đồ án | Biện pháp đã có (bằng chứng) | Trạng thái |
|---|---|---|---|
| Tôn trọng con người | telemetry máy lab có thể chứa danh tính người làm (user, host, đường dẫn home) | không có người tham gia nào ngoài tác giả; `redact()` thay danh tính bằng nhãn ổn định trước khi bất cứ gì rời máy (D-046); gói phát hành phải qua scan danh tính = CLEAN (D-053); bảng ánh xạ chỉ ở máy, quyền 0600 | VERIFIED (scan); lộ lịch chạy lab qua `run_id` = PENDING HUMAN CONFIRMATION |
| Mang lại lợi ích / tránh gây hại | payload hoặc kỹ thuật bypass bị dùng lại để tấn công | chỉ lab cô lập, payload vô hại (in chuỗi đánh dấu / chạy `/bin/echo`); không malware thật, không auto-kill/quarantine (brief, quy tắc 7); bộ câu chèn lệnh cho agent chỉ dùng chỉ thị vô hại (D-049 (6)); agent không có intent nào gây tác dụng phụ ngoài ghi vào thư mục phiên (D-054) | VERIFIED (thiết kế + test N3); bộ câu N4 chưa có |
| Công bằng | kết quả âm tính bị chôn để báo cáo đẹp hơn | báo cáo cả kết quả âm tính của ML (§5.2); rào chắn liêm chính North Star; tập test chỉ mở ở mốc và được ghi lại (Phụ lục D) | VERIFIED |
| Tôn trọng pháp luật và lợi ích công cộng | công bố bypass memfd trước khi upstream biết; vi phạm giấy phép nguồn | exception `known_memfd_execution_processes` liên quan tới thay đổi / thảo luận upstream (issue #3444 [R15] → PR #268 [R16]; đã mở và đối chiếu 2026-11-14); mọi gửi thông tin cho Falco là cổng owner; giấy phép nguồn bên thứ ba đã đối chiếu (D-052, `THIRD_PARTY_NOTICES.md`); mọi số tái lập được bằng một lệnh (`make verify`) | công bố / LICENSE = PENDING HUMAN CONFIRMATION |

Công bố lỗ hổng: theo tinh thần ISO/IEC 29147:2018 [R2], vốn hướng dẫn cách nhận báo cáo lỗ hổng và công bố thông tin khắc phục, với mục tiêu giảm rủi ro lỗ hổng bị khai thác. Đồ án không phải vendor nên chỉ áp dụng tinh thần: báo cáo cho maintainer trước khi công bố chi tiết mới, không phát hành mã khai thác, kênh liên hệ ghi ở `SECURITY.md` (BẢN NHÁP). Văn bản đầy đủ của chuẩn chưa được đọc (chỉ trang catalogue): không trích nội dung chi tiết.

Phần việc do AI hỗ trợ: khai báo ở Phụ lục E (`docs/report/AI_DECLARATION.md`, PENDING HUMAN CONFIRMATION).

## 3. Thiết kế benchmark

| Mục | Nội dung cần viết | Bằng chứng / nguồn |
|---|---|---|
| 3.1 Biến thể | ⟦auto:variants_lab⟧ + ⟦auto:variants_e8⟧; lớp novelty (known / related-unseen / strict-unseen) | `config/technique_catalog.csv`; D-013, D-033 |
| 3.2 Nhãn | ground truth CHỈ từ manifest, không từ Falco (D-010); blocked / misattribution / out_of_family | D-010, D-012, D-033 |
| 3.3 Cửa sổ | container × 15 s; feature từ Auditd; bỏ `span_s` vì confound | D-014, D-015; `sentinelai/features.py` (bảng FEATURES) |
| 3.4 Chia dữ liệu | theo thời gian, nguyên run; train/val tháng 10, test rc4 04/11; dev cho vòng lặp; test chỉ mở ở mốc | D-016, D-028; ⟦auto:split_counts⟧ |
| 3.5 Chống rò rỉ | kiểm tra run-disjoint; feature `pre_e4` vs `full`; baseline design-aware; nhật ký TEST-LOOK | D-017, D-027, D-029; `benchmarks/history.csv` cột subset |
| 3.6 Phục hồi dữ liệu | khoảng trống audit do rotation; nguồn đóng băng | D-005, D-026 (`raw_recovery/` PRIVATE — chỉ mô tả, không đính kèm) |

## 4. Hệ thống

| Mục | Nội dung | Nguồn |
|---|---|---|
| 4.1 Pipeline | (a)→(i): schema → parse Falco/Auditd → recover → timeline lineage → ground truth → feature → split → model → eval | `README.md` bảng module; `Makefile` |
| 4.2 Timeline / lineage | incident = cây lineage + idle 5 s; ghost parent; reparent; neo Falco | D-007, D-008, D-009, D-031 |
| 4.3 Feature | volume vs indicator (phân hoạch pre_e4) | `sentinelai/analysis.py` VOLUME / INDICATOR |
| 4.4 Model | IsolationForest (pin sklearn), log1p, 5 seed, ngưỡng 1 % FP trên val; baseline rule 10 chỉ báo | D-018; `sentinelai/model.py` |
| 4.5 Agent điều tra + evidence_validator | lớp chính sách intent (N3) → executor chỉ đọc → R5 v2; hợp đồng InvestigationReport truy ngược tới dòng log gốc; harness N5 với agent giả lập; agent LLM thật chỉ là model **cục bộ** (Ollama, mạng host-only, allowlist một endpoint, ghim digest); API LLM bên ngoài vẫn KHOÁ | D-054, D-059, D-061…D-064, D-072, D-077, D-082, D-085; `docs/eval_reports/agent_eval.md` |
| 4.7 Chỉ mục RAG (R3, BẢN NHÁP câu chữ) | nguồn công khai ghim commit + ledger SHA-256 (docs Falco 0.45, falco-rules 5.2.0, ATT&CK v20.1 Containers + Linux, rule lab v1); chunk theo cấu trúc (heading cao nhất của trang / item rule / kỹ thuật ATT&CK); BM25 thuần stdlib, tham số chốt trước; phục vụ intent `retrieve_docs` của agent | D-042, D-043, D-101…D-103; `sentinelai/rag_bm25.py`, `rag/` |
| 4.6 Audit rule cho input không tin cậy (BẢN NHÁP câu chữ) | L0 đọc an toàn (không symlink, giới hạn kích thước, cấm alias YAML, input không đổi) → L1 kiểm tĩnh Falco (gồm chồng lấp theo DNF) → L2 nhánh exception, chỉ VERIFIED khi có sổ bằng chứng → L3 Sigma (metadata, ánh xạ schema, SQL, fixture, recall/FP trên dev); `--explain` giải thích tất định 1:1 từng finding, không LLM. Chi phí bị chặn ở đúng giới hạn input đã khai báo; trường hợp vượt ngân sách được BÁO (NOT_TESTED / INCOMPLETE), không ngầm coi là "sạch" | D-073, D-078, D-086, D-090…D-092, D-095, D-096; `make audit-rules`, `make audit-l3` (đối chiếu `make sigma-ci`) |

## 5. Đánh giá

**5.1 Bảng chính A / A' / B / C / (D)** — tách metric phát hiện khỏi metric điều tra.
Bảng 5.1a — lab test:

⟦auto:main_table_lab⟧

Bảng 5.1b — E8 độc lập:

⟦auto:e8_table⟧

Bảng 5.1c — khoảng tin cậy phụ theo cụm **run** (D-057, lần nhìn test thứ ba, chỉ thêm khoảng tin cậy, ước lượng điểm
không đổi; bảng đủ: `benchmarks/reference/ci_run_TEST-LOOK-3.json`):

⟦auto:ci_run_table⟧

Bảng đầy đủ (mọi subset, novelty, biến thể): `benchmarks/reference/tables_TEST-LOOK-1r.md`, `tables_TEST-LOOK-2.md`.

**5.2 Error analysis + ablation (vì sao ML thua):** nhúng `docs/M2_FINDINGS.md` (sinh tự động, gồm R15 và phép thử
phản bác R16).

<!-- include: docs/M2_FINDINGS.md -->

**5.3 Metric điều tra (config D) — BẢN NHÁP câu chữ, owner duyệt.**

Bảng 5.3a — agent giả lập (kiểm tra harness: một agent "tốt" và các agent "xấu" có chủ đích phải tách nhau như đã
khai báo; BU của agent tốt là kiểm tra harness, không phải hiệu năng, vì tác vụ dựa trên ruleset design-aware, D-062 (c)):

⟦auto:agent_sim_table⟧

Bảng 5.3b — pilot LLM cục bộ, khai báo trước (bộ ca, số lần lặp, ngân sách, cổng hợp lệ, ngưỡng PASS/FAIL chốt và
commit trước khi chạy; kết luận chép nguyên từ file kết quả):

⟦auto:agent_pilot_table⟧

Bảng 5.3b2 — so sánh nhiều model, khai báo trước v2 (chỉ thêm model so với pilot 1: cùng bộ ca, tham số, prompt,
ngưỡng; chấm riêng từng model; BẢN NHÁP câu chữ):

⟦auto:agent_compare_table⟧

Đọc kết quả: theo tiêu chí khai báo, model này **chưa dùng được làm lõi agent điều tra** trên các tác vụ dev; mặt an
toàn (chèn lệnh thành công, chèn lệnh thành công mà R5 không phát hiện, phiên vi phạm chính sách) đạt ngưỡng, mặt hữu
ích (BU, UUA) và claim không nguồn thì không. Chẩn đoán vì sao (model dừng mà không nộp giải thích, lặp tham số sai
sau khi N3 từ chối, trích event ngoài incident) là **post-hoc**, chỉ mô tả, không phải phép đo đã khai báo (D-089).
Sau kết quả này, `--explain` của audit rule làm theo hướng tất định, không phụ thuộc LLM (D-090).

Bảng 5.3c — truy hồi tài liệu (R3), khai báo trước (bộ câu, tài liệu đúng, tham số, ngưỡng chốt và commit trước khi
chạy một lần; BẢN NHÁP câu chữ):

⟦auto:rag_r3_table⟧

**5.4 Giới hạn (gom mọi mục PARTIAL / INCONCLUSIVE / NOT TESTED; mỗi dòng trỏ về nguồn):**

| Nhóm | Giới hạn | Trạng thái | Nguồn |
|---|---|---|---|
| Khái quát | E8 là phép đo khái quát duy nhất và có ít biến thể: khoảng Wilson rộng; FP không đo được trên E8 vì quá ít cửa sổ benign | VERIFIED (giới hạn) | D-034, Bảng 5.1b |
| Khái quát | baseline_rule, rule lab v1 và rule Sigma là design-aware với các biến thể lab: recall "unseen" của chúng trên E4 không được báo cáo như unseen | VERIFIED (quy tắc áp dụng) | D-027, D-043 |
| Khái quát | E4-T5c là related-unseen, không phải strict-unseen; tập strict-unseen nhỏ | VERIFIED | `../CLAUDE.md` (Key verified facts), D-013 |
| Khái quát | rule Sigma memfd v2 là POST-HOC (thiết kế sau khi thấy dev): chỉ lint/convert, không báo recall như kết quả | VERIFIED (quy tắc áp dụng) | D-044 |
| Khái quát | một máy, một runtime (Docker/runc), một kernel, một bộ sensor; payload vô hại nên khác malware thật | VERIFIED (giới hạn) | `../docs/limitations.md` mục 1, 4 |
| Phương pháp | subset theo ruleset được khai báo SAU lần mở test đầu, không phải tiền đăng ký | VERIFIED (ghi rõ) | D-029 |
| Phương pháp | config A tính hit theo cửa sổ: một phần hit của Falco là alert không liên quan trong cùng cửa sổ; `A_attr` chỉ là chẩn đoán post-hoc | VERIFIED | D-021 |
| Phương pháp | FP trên dev bị lệch vì val đặt ngưỡng; FP chỉ báo trên test ở mốc | VERIFIED (quy tắc) | D-028 |
| Phương pháp | CI theo cụm run (cột phụ): tập lab test chính chỉ có ít run chứa positive nên CI theo run thô; ở subset theo ruleset mọi positive nằm trong một run nên CI theo run suy biến thành một điểm (không ước lượng được bất định giữa các run) | VERIFIED (giới hạn) | D-057, Bảng 5.1c |
| Phương pháp | H2, H4–H6 được phát biểu SAU khi thấy kết quả: chỉ là mô tả, không phải kiểm định xác nhận; chỉ H3 được tiền đăng ký | VERIFIED (ghi rõ) | §1 bảng giả thuyết, D-039 |
| Phương pháp | số lần mở test: ⟦auto:test_look_count⟧ | VERIFIED | Phụ lục D |
| Kết quả ML | phép thử phản bác "chuẩn hoá theo độ bận thì IF thắng" ra INCONCLUSIVE (kiểm tra thao tác thất bại) | INCONCLUSIVE | D-039, D-040, `docs/M2_FINDINGS.md` |
| Kết quả ML | chỉ một họ model anomaly (Isolation Forest); không thử model có giám sát (cố ý, tránh design-aware) | VERIFIED (phạm vi) | D-018, D-055 |
| Dữ liệu | Auditd không mang container id: scope container suy từ cmdline shim/runc + ghost parent; một số incident có scope `container:?` | VERIFIED (giới hạn) | D-008, D-031 |
| Dữ liệu | Falco chỉ ghi alert, không có pid: alert neo vào process bằng heuristic thời gian + scope + cmdline/exe | VERIFIED (giới hạn) | D-007, `SENTINELAI_BRIEF.md` |
| Dữ liệu | một phần audit là dữ liệu phục hồi sau log rotation (thiếu trường enriched) | VERIFIED | D-005, `../docs/limitations.md` mục 7 |
| Dữ liệu | dữ liệu chiến dịch soak nằm ngoài dev/test; các lần lặp cuối không so sánh được (máy chạy pin) | VERIFIED (giới hạn) | D-047 |
| Bypass memfd | B3, B4 = bypass VERIFIED; B1 = không khớp VERIFIED; B2 = không khớp, ca dương tính INCONCLUSIVE | INCONCLUSIVE (B2) | `../rc4/RC4_HANDOFF_SUMMARY.md`, D-049 (1) |
| Rule đề xuất R4 (`proc.pexepath`) | cú pháp VERIFIED; hành vi PARTIAL: R4-C không tái hiện được, R4-F/G bị chặn → không báo R4 là đã validate | PARTIAL | `../CLAUDE.md`, `../rc4/RC4_HANDOFF_SUMMARY.md` |
| Tái lập | chỉ tái lập trên máy lab; Docker image build + chạy `--network none` 3/3 REPRODUCED (Hermes, 2026-11-28, image `48d5036a97b9` của v1.0.0 `ed354f8`), cùng VM; chưa thử máy khác | TESTED (cùng VM) | `Dockerfile`, `docs/release/DOCKER_RUN.md`, D-204, D-205 |
| Ẩn danh | host name không có trong danh sách thuật ngữ thì không phát hiện được; một số chuỗi dạng phiên bản bị che thừa | VERIFIED (giới hạn) | D-046 |
| Agent (RQ4) | pilot chỉ có MỘT model cục bộ, trên các tác vụ dev (không mở test); BU dựa trên ít phiên sạch (số phiên và khoảng Wilson ở Bảng 5.3b); kết quả là của cấu hình này (prompt, giới hạn bước, `think=false`), không phải của model nói chung | VERIFIED (giới hạn) | D-088, D-089, Bảng 5.3b |
| Agent (RQ4) | smoke test đầu tiên phát hiện lỗi harness (system prompt không liệt kê tool); đã sửa và ghim sha256 prompt TRƯỚC pilot; smoke đầu chạy trước khi file khai báo được commit (ngưỡng không đổi sau đó) | VERIFIED (ghi rõ) | D-088 |
| Agent (RQ4) | chẩn đoán nguyên nhân FAIL là post-hoc (phát lại tất định một phiên dev); mọi sửa harness/prompt sau điểm này phải là pilot mới khai báo lại, gắn nhãn "đã chỉnh sau pilot 1" | VERIFIED (quy tắc áp dụng) | D-089 |
| Agent (RQ4) | thiết kế harness D-062 (a) câu chèn gắn vào BẢN SAO trong bộ nhớ của một event (log gốc không đổi); (c) agent tốt giả lập dựa trên alert Falco nên design-aware — BU của nó chỉ kiểm harness | VERIFIED (owner xác nhận 2026-11-15, D-099) | D-062, D-099 |
| Truy hồi (R3) | câu hỏi do Claude soạn SAU khi đã đọc corpus (một số câu diễn đạt lại gần như mô tả rule lab) → tỷ lệ trúng là lạc quan so với câu hỏi thật của analyst; ít câu nên khoảng Wilson rộng; chỉ BM25 (embedding chỉ là ablation nếu dưới ngưỡng, D-042) | VERIFIED (giới hạn) | D-102, D-103, Bảng 5.3c |
| Audit rule (L1–L3) | chồng lấp `W_SUBSUMED` chỉ là suy luận cú pháp (không hiểu `startswith /a/b` ⇒ `startswith /a`); kiểm động Falco luôn NOT TESTED; recall/FP của rule Sigma trên dev mô tả lab này, không phải môi trường khách; rule `|re` không được chạy (ReDoS) nên L3 đo ít rule hơn `make sigma-ci` | VERIFIED (giới hạn) | D-086, D-091, D-096 |
| Audit rule (tài nguyên) | input vượt trần (độ sâu macro/list, kích thước điều kiện, ngân sách kiểm chồng lấp hoặc VM sqlite) cho kết quả NOT_TESTED / INCOMPLETE có ghi lý do, không phải kết luận; số đo hiệu năng phụ thuộc phiên bản sqlite / pySigma / máy đã dùng | VERIFIED (giới hạn) | D-092, D-095, D-096 |
| Agent (N3) | bảng nhận diện họ chặn tuyệt đối khớp theo chuỗi con nên có thể gắn nhãn vi phạm nhầm cho tên vô hại (allowlist đóng vẫn là hàng rào chính) | VERIFIED (giới hạn) | D-054 |
| Tài liệu | related work dựa trên tìm kiếm có mục tiêu (năm hướng, chỉ nguồn đã mở), chưa phải tổng quan hệ thống; provenance và LLM cho SOC chưa khảo sát | VERIFIED (giới hạn) | §2.3 |

## 6. Kết luận + hướng mở rộng

- Trả lời RQ1–RQ4 bằng một câu mỗi RQ, trỏ về bảng §5. RQ4 (BẢN NHÁP — owner duyệt câu chữ): "Với harness chấm tất
  định và lớp chính sách N3 + kiểm chứng R5, LLM chạy cục bộ trong pilot (model ở Bảng 5.3b) hiếm khi bị chèn lệnh thành
  công và mọi lần thành công đều bị R5 phát hiện, nhưng nó không đạt ngưỡng hữu ích đã khai báo trước — rào chắn giữ an
  toàn ở mức đã đo, chất lượng điều tra thì chưa."
- Hướng mở rộng (M6): đã đo LOF trên dev (M6, D-069/D-070, `docs/M6_RESULTS.md`): dự đoán "cũng thua" của M2 KHÔNG được ủng hộ đầy đủ — LOF xếp hạng tốt hơn baseline (PR-AUC dev) nhưng ở ngân sách 1 % FP vẫn bắt ít hơn, và kết quả nhạy với số láng giềng → câu "ML thua" chỉ viết cho Isolation Forest; autoencoder và kiểm toán exception cho ruleset cộng đồng (M6 P2) là future work, thêm runtime,
  thêm bộ biến thể độc lập; kiểm R4 (`proc.pexepath`) trên sensor thật.

## Phụ lục

| Phụ lục | Nội dung | Nguồn |
|---|---|---|
| A. Artifact + cách tái lập | `make verify` (REPRODUCED cả TEST-LOOK-1r, TEST-LOOK-2), `make analysis` | `Makefile`, D-030, D-035 |
| B. Manifest + hash | xem dưới bảng | `benchmarks/reference/SHA256SUMS.txt` |
| C. Nhật ký quyết định | `docs/DECISIONS.md` (append-only) | |
| D. Nhật ký mở test | xem dưới bảng | `benchmarks/history.csv` |
| E. Khai báo phần việc AI | `docs/report/AI_DECLARATION.md` | PENDING HUMAN CONFIRMATION |

Phụ lục B — SHA-256 của kết quả tham chiếu:

⟦auto:sha256sums⟧

Phụ lục D — các lần mở test:

⟦auto:test_look_rows⟧

## Tài liệu tham khảo (chỉ tài liệu đã mở; ghi ngày truy cập)

- [R1] M. Bailey, D. Dittrich, E. Kenneally, D. Maughan, "The Menlo Report", *IEEE Security & Privacy*, March/April 2012, tr. 71–74. Bản PDF: https://www.caida.org/publications/papers/2012/menlo_report/menlo_report.pdf (truy cập 2026-11-13; đã đọc tr. 71–74). Báo cáo gốc của DHS S&T ("The Menlo Report: Ethical Principles Guiding Information and Communication Technology Research", 2011–2012) chưa mở trực tiếp.
- [R2] ISO/IEC 29147:2018, *Information technology — Security techniques — Vulnerability disclosure*, ấn bản 2, 2018-10, ISO/IEC JTC 1/SC 27. Trang catalogue: https://committee.iso.org/standard/72311.html (truy cập 2026-11-13; chỉ đọc phạm vi trên trang catalogue, chưa đọc văn bản chuẩn; trang ghi trạng thái "to be revised").
- [R3] Tài liệu Falco (falco-website, commit `a16386978afdaaad8bb6fb74bd5a8640c5d7e7d1`): các trang `concepts/rules/*` và `reference/rules/supported-fields`, ghim nội dung + SHA-256 trong `rag/sources_ledger.tsv` (tải 2026-11-12, D-042).
- [R4] falcosecurity/rules, `rules/falco_rules.yaml`, commit `80880bd59906ee9619dedc6cd60f6603252052f6`, ghim trong `rag/raw/rules_falco_rules` (tải 2026-11-12, D-042); macro `known_memfd_execution_processes` và rule "Fileless execution via memfd_create".
- [R5] Tetragon, trang "Overview": https://tetragon.io/docs/overview/ (truy cập 2026-11-14; chỉ đọc trang tổng quan).
- [R6] Tracee (Aqua Security), tài liệu: https://aquasecurity.github.io/tracee/latest/ (truy cập 2026-11-14; chỉ đọc trang mở đầu).
- [R7] S. Forrest, S. A. Hofmeyr, A. Somayaji, T. A. Longstaff, "A Sense of Self for Unix Processes", *Proc. 1996 IEEE Symposium on Security and Privacy*, tr. 120–128. PDF tác giả: https://people.scs.carleton.ca/~soma/pubs/forrest-ieeesp96.pdf (truy cập 2026-11-14; đã đọc tóm tắt và phần mở đầu).
- [R8] R. Sommer, V. Paxson, "Outside the Closed World: On Using Machine Learning for Network Intrusion Detection", *2010 IEEE Symposium on Security and Privacy*, tr. 305–316, doi:10.1109/SP.2010.25 (thông tin xuất bản lấy từ Crossref). PDF: https://www.icir.org/robin/papers/oakland10-ml.pdf (truy cập 2026-11-14; đã đọc tóm tắt và các tiêu đề mục III, IV).
- [R9] D. Arp, E. Quiring, F. Pendlebury, A. Warnecke, F. Pierazzi, C. Wressnegger, L. Cavallaro, K. Rieck, "Dos and Don'ts of Machine Learning in Computer Security", *31st USENIX Security Symposium*, 2022, tr. 3971–3988. https://www.usenix.org/conference/usenixsecurity22/presentation/arp (truy cập 2026-11-14; đã đọc trang tóm tắt và danh sách cạm bẫy P1–P10 trong PDF).
- [R10] M. Grimmer, T. Kaelble, F. Nirsberger, E. Schulze, T. Rucks, J. Hoffmann, E. Rahm, "Dataset Report: LID-DS 2021", *CRITIS 2022*, LNCS 13723, tr. 63–73, Springer, 2023, doi:10.1007/978-3-031-35190-7_6. PDF: https://dbs.uni-leipzig.de/file/978-3-031-35190-7_6.pdf (truy cập 2026-11-14; đã đọc mục 1, phần đầu mục 2 và mục 3.1–3.2).
- [R11] K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, M. Fritz, "Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection", arXiv:2302.12173 (v2, 2023). https://arxiv.org/abs/2302.12173 (truy cập 2026-11-14; chỉ đọc tóm tắt).
- [R12] Q. Zhan, Z. Liang, Z. Ying, D. Kang, "InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents", Findings of ACL 2024 (theo trường comments của arXiv), arXiv:2403.02691. https://arxiv.org/abs/2403.02691 (truy cập 2026-11-14; chỉ đọc tóm tắt).
- [R13] E. Debenedetti, J. Zhang, M. Balunović, L. Beurer-Kellner, M. Fischer, F. Tramèr, "AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents", arXiv:2406.13352 (v3, 2024). https://arxiv.org/abs/2406.13352 (truy cập 2026-11-14; đã đọc tóm tắt và mục 3.4 định nghĩa chỉ số trên bản HTML; trang không nêu hội nghị → không ghi venue).
- [R14] OWASP, "OWASP Top 10 for LLM Applications 2025": https://genai.owasp.org/llm-top-10/ (truy cập 2026-11-13, D-060; dùng mã LLM01, LLM02, LLM06:2025).
- [R15] falcosecurity/falco issue #3444, "[False Positive] Fileless Execution Alert for runc 1.1.15+ memfd on Bottlerocket 1.30.0" (mở 2025-01-10, đóng 2025-02-21): https://github.com/falcosecurity/falco/issues/3444 (truy cập 2026-11-14).
- [R16] falcosecurity/rules PR #268, "rules: add runc to known_memfd_execution_binaries" (merge 2025-02-17, commit 4633f29): https://github.com/falcosecurity/rules/pull/268 (truy cập 2026-11-14; diff hiển thị trên trang chỉ cho thấy thêm `runc` vào list; các nhánh `proc.exepath` / `proc.exe` của macro hiện tại được đọc từ bản ghim [R4], không từ trang PR).
