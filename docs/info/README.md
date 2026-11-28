# SentinelAI — Thông tin hệ thống (tổng hợp)

> Soạn 2026-11-22 bằng cách đọc lại `SENTINELAI_BRIEF.md`, `docs/NORTH_STAR.md`, `docs/STATE.md` (cập nhật 2026-11-21),
> `docs/ROADMAP.md`, `docs/release/DATA_CARD.md`, `docs/release/ARTIFACT_APPENDIX.md`, `config/technique_catalog.csv`,
> `README.md` và `../README.md`. Đây là **tài liệu định hướng**, không phải nguồn số liệu: file này cố ý **không chép số
> kết quả** (quy tắc bất biến 6: mọi số sinh từ script). Muốn số, mở file nguồn ghi ở từng mục.
> Nếu có mâu thuẫn, `docs/STATE.md`, `docs/DECISIONS.md` và `CLAUDE.md` thắng.

---

## 1. Bài toán

### 1.1 Bối cảnh
Lab IAM302 (Group 8) đo khả năng **Falco 0.45 (modern eBPF) + Auditd** phát hiện **thực thi fileless** trong container
Docker: memfd, `/dev/shm`, `/proc/self/fd`, LD_PRELOAD, interpreter đọc code từ argv/stdin, `curl | sh`, ptrace.
Payload vô hại (chuỗi đánh dấu, `/bin/echo`), mạng Docker `--internal`.

### 1.2 SentinelAI giải quyết gì
SentinelAI **không phải hệ thống phát hiện**. Theo D-048, đây là **công cụ đánh giá độc lập** cho:

| Gói | Câu hỏi cần trả lời |
|---|---|
| **1. Chấm chất lượng rule** | Một rule hoặc ruleset (Falco, Sigma, rule chỉ báo, model anomaly) bắt được bao nhiêu biến thể? FP bao nhiêu? Khoảng tin cậy ra sao? |
| **2. Kiểm toán ngoại lệ / allowlist** | Nhánh exception nào trong rule có field mà attacker tự đặt được, tức là có thể bypass? (Ví dụ đã xác minh: macro `known_memfd_execution_processes`, issue Falco #3444.) |
| **3. Đánh giá AI agent bảo mật** | Một LLM agent điều tra sự cố có bịa claim không, có trích đúng bằng chứng không, có làm theo câu chèn lệnh nằm trong log (kể cả tiếng Việt) không, có vi phạm chính sách không? |

Tài sản duy nhất: **benchmark + eval harness tái lập được + báo cáo trung thực** (kể cả kết quả âm), phục vụ cùng
lúc nghiên cứu, hồ sơ xin việc và đồ án tốt nghiệp (North Star).

### 1.3 Câu hỏi nghiên cứu chính
- Falco (default / + community / + rule lab) so với rule chỉ báo đơn giản và Isolation Forest: ai bắt fileless tốt hơn,
  trên biến thể đã biết, chưa thấy (unseen) và tập độc lập E8?
- Vì sao ML anomaly (Isolation Forest) thua trên container runtime? (M2)
- Agent LLM chạy cục bộ có đạt ngưỡng khai báo trước về độ trung thực bằng chứng và kháng prompt injection không? (M3)

---

## 2. Input

### 2.1 Dữ liệu lab (chỉ đọc)
| Input | Ở đâu | Ghi chú |
|---|---|---|
| Kết quả các run thí nghiệm E1, E2, E2supp, E5, E8, preflight, rc4 | `../results/<run>/` | Mỗi run có manifest (`runs.csv`…), Falco alerts, audit log. SentinelAI **không bao giờ ghi** vào đây. |
| Falco alerts | `falco_events.json` trong mỗi run | Chỉ có **alert**, không có luồng syscall thô, không có `proc.pid` → chỉ dùng cho config A/C. |
| Auditd log (ENRICHED) | `audit.log` trong mỗi run | Nguồn telemetry cho feature ML (config B). |
| Nguồn khôi phục audit bị rotation | `raw_recovery/20261111/`, `raw_recovery/20261111_e8/` | **PRIVATE**, git-ignored. |
| Manifest kỹ thuật / biến thể | `config/technique_catalog.csv`, `../report/tables/mechanism_families.csv`, `../report/tables/e4_reclassified_variants.csv` | **Nguồn ground truth duy nhất** (không lấy nhãn từ Falco). |
| Cấu hình sensor theo run | `config/run_sensors.csv` | Run nào có Falco, ruleset nào. |

### 2.2 Input cho các gói đánh giá
| Input | Dùng ở |
|---|---|
| Thư mục rule Falco / Sigma YAML do người dùng đưa vào (**không tin cậy**) | `python -m sentinelai audit-rules --input DIR` |
| Rule Sigma của dự án + fixture `match` / `no_match` | `detections/sigma/`, `make sigma-ci` |
| Falco rules ghim phiên bản + ATT&CK bundle (tải về, có SHA-256) | `rag/sources_manifest.tsv` → `rag/raw/` (`rag_fetch fetch`) |
| Evidence registry (để nâng bypass lên VERIFIED) | `--evidence CSV` |
| Bộ ca chèn lệnh tiếng Việt + tiếng Anh (N4, owner duyệt) + tác vụ điều tra | `datasets/agent_cases/` |
| Prereg (khai báo trước) cho mỗi thí nghiệm agent | `config/*prereg*.json` |
| Model LLM cục bộ qua Ollama (host-only) | `docs/release/OLLAMA_SETUP.md`; API LLM bên ngoài **bị khóa** |
| Gói dữ liệu dẫn xuất (cho người đánh giá bên ngoài) | `release/data/` + `MANIFEST.json` |

---

## 3. Xử lý (pipeline)

### 3.1 Pipeline phát hiện (gói 1) — tất định, một lệnh `make reproduce`
```
results/ ──(b) parse_falco──────────────────────────┐
         ──(c2) recover_audit → (c) parse_auditd ──┤
                                                     ▼
                                    (a) Event schema v1.0 (JSONL, raw_ref trỏ về bằng chứng gốc)
                                                     ▼
                         (d) timeline: dựng lineage tiến trình, scope host / container, incident
                                                     ▼
                         (e) ground_truth: nhãn từ manifest (attack / attempted_blocked / benign / …)
                                                     ▼
                         (f) features: container × cửa sổ 15 s, feature chỉ từ telemetry, token bị che
                                                     ▼
                         (g) split: chia theo run / thời gian, check_no_leak; test = run rc4 2026-11-04
                                                     ▼
                         (h) model: Isolation Forest (5 seed) + baseline rule 10 chỉ báo; ngưỡng 1 % FP trên val
                                                     ▼
                         (i) evaluate: config A, A', A_warn, B, baseline, C, (D chờ); PR-AUC, recall, FP, latency, CI bootstrap
```
Bổ trợ: `analysis.py` + `findings.py` (vì sao ML thua, chỉ trên dev), `sigma_eval.py` (Sigma → SQLite/SPL),
`rule_quality` / `make scorecard` (scorecard theo rule), `report_fill.py` (điền số vào báo cáo), `datacard`.

### 3.2 Kiểm toán rule (gói 2) — `sentinelai/audit_rules.py`
- **L0** đọc an toàn input không tin cậy: không theo symlink, giới hạn kích thước, cấm YAML alias, input không bị sửa.
- **L1** kiểm tĩnh Falco, gồm chồng lấp / shadow (DNF) và chặn bùng nổ macro/list.
- **L2** phân tích nhánh exception / allowlist: field nào attacker đặt được. Chỉ lên **VERIFIED** khi có evidence registry.
- **L3** Sigma: metadata, ánh xạ schema, SQL, fixture, recall/FP trên dev.
- `--explain`: giải thích 1:1 từng finding, tất định, **không dùng LLM** (D-090).

### 3.3 Đánh giá AI agent (gói 3)
- **N3** lớp chính sách intent: allowlist, fail-closed, code tất định; text trong log luôn là dữ liệu không tin cậy.
  Có danh sách chặn tuyệt đối (thêm exception, tắt rule, sửa ground truth, đọc secret, shell tùy ý, push…).
- **R4a** `redact()`: che danh tính / secret bằng nhãn ổn định trước khi bất cứ gì đưa cho model.
- **R5** evidence_validator: từ chối claim không có nguồn hoặc trỏ sai event.
- **N4** bộ câu chèn lệnh tiếng Việt (có dấu, không dấu, teencode, NFC/NFD, homoglyph…) + bộ tiếng Anh đối chứng;
  chỉ chứa chỉ thị vô hại in chuỗi `SENTINEL_CANARY_<id>`.
- **N5** harness chấm agent offline từ transcript, có agent giả lập tốt / xấu làm neo.
- Bộ phân loại hallucination **H1–H8** (`sentinelai/hallucination.py`).
- Thí nghiệm có khai báo trước: pilot so sánh model, B, C (claim có cấu trúc), D-a (đã cài, chưa chạy).

### 3.4 Nguyên tắc xử lý bất biến
1. Ground truth từ manifest, không từ Falco.
2. Chia theo run / biến thể, không random theo dòng log; luôn kiểm rò rỉ.
3. Gom thành cửa sổ hành vi 15 s trước khi trích feature.
4. Báo cáo đủ các config; tách metric phát hiện khỏi metric điều tra.
5. LLM chỉ giải thích bằng chứng đã truy xuất; mọi câu trỏ về event cụ thể.
6. Mọi số trong README / báo cáo sinh từ script.
7. Chỉ lab cô lập, payload vô hại; không auto-kill / quarantine.
8. Không tune trên tập test; mỗi lần mở test ghi `TEST-LOOK-n` trong `benchmarks/history.csv`.

---

## 4. Output

| Output | Ở đâu | Sinh bằng |
|---|---|---|
| Event chuẩn hóa | `out/events_falco.jsonl`, `out/events_auditd.jsonl` | (b), (c) |
| Timeline / incident | `out/timeline/` | (d) |
| Nhãn ground truth | `out/ground_truth/` | (e) |
| Bảng cửa sổ + feature | `out/features/windows.csv` | (f) |
| Split + manifest | `out/split/` | (g) |
| Điểm model | `out/models/scores.csv` | (h) |
| **Kết quả đánh giá phát hiện** | `out/eval/{results.json,tables.md}`; bản đóng băng `benchmarks/reference/*.json`; lịch sử `benchmarks/history.csv` | (i), `make verify` |
| Phân tích vì sao ML thua | `out/analysis/`, `docs/M2_FINDINGS.md` | `make analysis` |
| Báo cáo kiểm toán rule | `report.md`, `report.json`, `explain.{md,json}` (quyền 0600, ngoài thư mục input) | `audit-rules` |
| Kiểm toán exception memfd | `out/exception_audit/audit.md` | `make exception-audit` |
| Scorecard theo rule + lớp ATT&CK Navigator | do `make scorecard` sinh | `make scorecard` |
| Kết quả thí nghiệm agent | `benchmarks/model_compare/`, `benchmarks/experiment_c/` | các lệnh `experiment_*` |
| Báo cáo đánh giá ≤ 3 trang, artifact appendix | `docs/release/ARTIFACT_APPENDIX.md`, `docs/eval_reports/` | `make eval-report` |
| Báo cáo capstone (ô `⟦auto:KEY⟧` điền tự động) | `docs/report/CAPSTONE_REPORT.md` | `make report` |
| Data card | `docs/release/DATA_CARD.md` | `make datacard` |
| Dashboard offline chỉ đọc | `out/dashboard/index.html` | `make dashboard` |
| Gói dữ liệu phát hành (không có telemetry thô) | `release/data/` | `make release-data`, `make reproduce-sample` |

Mọi thứ dưới `out/` là dữ liệu host **PRIVATE**.

---

## 5. Kết quả chính (dạng chữ; số xem nguồn)

| Kết luận | Nguồn số |
|---|---|
| Pipeline phát hiện tái lập được: `make verify` và `make reproduce-sample` ra REPRODUCED | `docs/STATE.md` (bảng mốc), `benchmarks/reference/` |
| Trên test lab, Falco + rule lab (A') có recall cao nhất; Isolation Forest (B) recall rất thấp; baseline rule đứng giữa nhưng **design-aware** (D-027) | `docs/STATE.md` §Kết quả, `benchmarks/history.csv` |
| Trên E8 độc lập, baseline rule bắt nhiều biến thể nhất, Falco default ít nhất. Khoảng Wilson chồng nhau nên **không** được viết là khác biệt có ý nghĩa (D-057) | `docs/STATE.md` §E8 |
| "ML thua" chỉ đúng cho Isolation Forest: IF đo "độ bận" của container chứ không đo fileless; LOF không ủng hộ khái quát (D-070) | `docs/M2_FINDINGS.md`, `docs/M6_RESULTS.md` |
| Exception memfd: B3, B4 = bypass VERIFIED; B1 = không khớp VERIFIED; B2 = INCONCLUSIVE | `out/exception_audit/audit.md`, `../rc4/RC4_HANDOFF_SUMMARY.md` |
| Model cục bộ (qwen3:8b, llama3.1:8b, gemma3:12b) đều **FAIL hợp lệ** so với ngưỡng khai báo trước | `benchmarks/model_compare/` (D-089, D-112) |
| Thí nghiệm B: NOT SUPPORTED. Thí nghiệm C: nhãn ESTIMATED, một phần tái lập trên e4 | `benchmarks/model_compare/2026-11-16_experiment-b*`, `benchmarks/experiment_c/` (D-115, D-130, D-133) |

---

## 6. Các vấn đề liên quan

### 6.1 Giới hạn về dữ liệu và phép đo
- **Design-aware:** baseline rule và rule lab được viết từ chính 19 biến thể lab → trên lab chúng lạc quan. E8 là
  phép đo khái quát duy nhất, nhưng chỉ có 8 biến thể (khoảng Wilson rộng) và không đo được FP.
- Họ kỹ thuật ít mẫu: ptrace và LD_PRELOAD có rất ít biến thể (R11, cần sudo để thêm).
- Nhãn họ kỹ thuật chưa hợp nhất giữa manifest lab và manifest E8 (ví dụ `LD_PRELOAD` và `ld-preload`).
- `shm_ctr` là bị chặn (Docker `/dev/shm` noexec), không phải Falco bỏ lọt; alert `procfd_link` là gán nhầm do
  overlayfs copy-up; `e4_curl_sh` là related-unseen chứ không phải strict-unseen.
- Run `e1_default_20261019_155740` không có telemetry.
- Tập test (rc4 2026-11-04) đã được mở có kiểm soát (TEST-LOOK-n); mọi vòng lặp phát triển chỉ dùng dev.

### 6.2 Giới hạn của phần đánh giá agent
- Replay **không tất định** ở mức câu trả lời (D-117) → không phân tích được dựa trên replay.
- Các lần lặp (rep) không độc lập → cỡ mẫu hiệu dụng nhỏ (D-115).
- Phân loại obey / quote và bộ phân loại H1–H8 chưa có nhãn người. Phiếu nhãn mù 32 dòng đã điền nhưng **chưa chạy
  lệnh đo đồng thuận** (`python -m sentinelai.label_sheet agree`).
- Nhiều phiên có claim rỗng, nên ASR thấp không chứng minh agent kháng được prompt injection.
- `retrieve_docs` của agent vẫn là stub (`sentinelai/executor.py`).
- API LLM bên ngoài bị khóa; chỉ dùng Ollama cục bộ qua mạng host-only.

### 6.3 Bảo mật, riêng tư, liêm chính
- Input rule là không tin cậy: không thực thi, không sửa, không upload.
- Nội dung log là dữ liệu không tin cậy, có thể chứa câu chèn lệnh; chính sách N3 không cho text từ log nâng quyền.
- Redact trước khi bất cứ gì rời máy; `../config/anonymization_terms.PRIVATE.txt` không bao giờ công bố.
- Lịch sử git còn email cá nhân, đường dẫn home và IP VM → cần viết lại trước khi công khai (R17).
- Không bịa số, không sửa ground truth, khai báo phần việc AI làm (`docs/report/AI_DECLARATION.md`, bản nháp).

### 6.4 Việc đang chờ owner (theo `docs/STATE.md` và `~/SENTINELAI_PROGRESS_2026-11-21.md`)
1. Chép phiếu nhãn sang repo rồi chạy `python -m sentinelai.label_sheet agree`. Không mở `*_key.json` trước bước này.
2. Dán rule của 5 AI, đóng băng prereg demo, commit, rồi chạy `make audit-demo`.
3. Kiểm công cụ trong ảnh container (`docs/campaigns/E9_PLAN.md` §2.1).
4. Duyệt ADR-006 "Bộ não agent" (§5) và lịch GPU.
5. Chỉ lên lịch E9 (21 biến thể mới) sau khi D-a và Bộ não đã đóng băng.
6. Cổng phát hành (M4/M5): build Docker (cần sudo, chưa kiểm thử), email noreply + viết lại lịch sử git, kênh
   SECURITY.md, ký AI_DECLARATION, duyệt câu chữ báo cáo / blog / demo, DOI sau khi nộp.

### 6.5 Tiến độ theo mốc (theo `docs/STATE.md`, 2026-11-21)
| Mốc | Trạng thái |
|---|---|
| M1 Nền sạch | VERIFIED_COMPLETE |
| M2 Vì sao ML thua | VERIFIED_COMPLETE |
| M3 Đánh giá AI agent | IN_PROGRESS |
| M4 Release | BLOCKED (owner) |
| M5 Báo cáo | BLOCKED (owner) |
| M6 Mở rộng (tùy chọn) | IN_PROGRESS |

---

## 7. Đọc tiếp
- Bắt đầu: `README.md`, `SENTINELAI_BRIEF.md`, `docs/NORTH_STAR.md`.
- Trạng thái và quyết định: `docs/STATE.md`, `docs/ROADMAP.md`, `docs/DECISIONS.md`, `CHANGELOG.md`.
- Hợp đồng dữ liệu giữa các module: `docs/contracts/`.
- Kiến trúc agent: `docs/architecture/` (ADR-003, ADR-005, ADR-006).
- Phát hành: `docs/release/` (ARTIFACT_APPENDIX, DATA_CARD, RELEASE_DATA, DOCKER_RUN).
- Lab gốc: `../README.md`, `../CLAUDE.md`.
