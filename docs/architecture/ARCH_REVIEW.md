# SentinelAI — Architecture Discovery & System Design Review

> Ngày: 2026-11-13 · Nhánh `feat/arch-review` (tách từ `feat/n3-policy` @ `fd09264`, nên N3/D-054 có mặt; **N3 chưa merge main**).
> Phạm vi: CHỈ audit + thiết kế. Không code, không đổi file nào khác.
> Nhãn mỗi nhận định: **[HT]** = hiện trạng (có dẫn file:dòng hoặc lệnh) · **[ĐX]** = đề xuất · **[SL]** = suy luận.
> Nhãn trạng thái thành phần: IMPLEMENTED · PARTIALLY_IMPLEMENTED · DOCUMENTED_ONLY · NOT_IMPLEMENTED · NEEDS_VERIFICATION.
> Ràng buộc đã duyệt (D-027…D-054) được giữ nguyên. Chỗ nào em thấy nên khác thì ghi ở §15, không tự đảo.
> Số liệu chỉ lấy từ `benchmarks/reference/`, `benchmarks/history.csv` và tài liệu sinh tự động. Ví dụ JSON trong §8 là **tổng hợp** (không phải dữ liệu lab).

---

## 1. Executive summary

- **[HT]** SentinelAI hiện là một **pipeline xác định, chạy batch bằng `make`**. Nó đi từ telemetry Falco/Auditd tới bảng đánh giá tái lập được:
  - `make verify` cho REPRODUCED ×2 (D-035; chạy lại 2026-11-13 trong phiên này);
  - `make test` cho 240 test OK trên nhánh này.

  Gói 1 (chấm rule) đã có lõi: harness A/A'/B/C, Sigma CI, E8 độc lập. Gói 2 (kiểm toán exception) **chưa có code**. Gói 3 (đánh giá agent) mới có hai mảnh: lớp chính sách N3 (nhánh chưa merge) và `redact()` (D-046). Chưa có evidence_validator (R5), bộ câu tiếng Việt (N4), harness chấm agent (N5) hay RAG retrieval.
- **[ĐX]** Chọn **kiến trúc C (hybrid)**: lõi là pipeline xác định cộng harness đánh giá; ở rìa có **một khe agent duy nhất**, nơi đặt "agent đang được chấm". Agent này luôn nằm ngoài vùng tin cậy và chỉ đi qua cổng N3. Orchestrator là workflow xác định (`Makefile` + CLI), **không phải agent**.
- **[ĐX]** MVP có **0 AI agent bên trong sản phẩm**. Agent giả lập của N5 là code tất định, không phải AI. Agent LLM tham chiếu (R4) là **đối tượng được chấm**, không phải thành phần lõi, và vẫn KHÓA.
- **[ĐX]** Không cần thêm database, API hay dashboard cho MVP. Lưu trữ là JSONL/CSV kèm manifest SHA-256, giao diện là CLI, đầu ra là báo cáo tĩnh (N6). Các phần này vốn đã đúng hướng.
- **[ĐX]** Việc ưu tiên nhất về kiến trúc là **chốt data contract có version** cho các artefact giữa các bước. Hiện chỉ `Event` có schema rõ ràng (`sentinelai/schema.py:27-57`). Đây là điều kiện để gói 3 truy ngược được: claim → incident → event → bản ghi gốc.

## 2. Findings về repo (audit)

### 2.1 Cây thư mục & quy mô [HT]
- `sentinel/` là một git repo riêng, 46 commit, tag `v0.2.0…v0.4.0` (lệnh `git log --oneline | wc -l`, `git tag`).
  - Nhánh hiện có: `main`, `feat/n3-policy` và 11 nhánh `feat/*` đã merge.
  - Không có remote (`docs/COMPLIANCE_CHECKLIST.md:58`).
- Source `sentinelai/`: 22 module (+ `__init__`). Test `tests/`: 21 file `test_*.py`, 240 `def test` (đếm bằng `grep -c 'def test'`).
- Input chỉ đọc: `../results/` (54 mục), `../rc4/`, `raw_recovery/` (PRIVATE). Output: `out/` (git-ignored, `README.md:4`).

### 2.2 Phân loại thành phần

| Thành phần | Bằng chứng | Trạng thái |
|---|---|---|
| Event schema chung | `sentinelai/schema.py:27-57` (dataclass `Event`, `raw_ref`, `untrusted_text`, `SCHEMA_VERSION="1.0"` dòng 18), `tests/test_schema.py` | IMPLEMENTED |
| Parser Falco | `sentinelai/parse_falco.py`; đọc `falco_rx.log` khi thiếu JSON (D-032); `tests/test_parse_falco.py` (8) | IMPLEMENTED |
| Parser Auditd + phục hồi rotation | `parse_auditd.py:216` (`raw_ref = run/file:audit(ts:serial)`), `recover_audit.py`; D-005, D-006 | IMPLEMENTED |
| Timeline / lineage / incident | `timeline.py:133` `build_run`, `:54` `ANCHOR_WINDOW_NS=1s`, reparent vs pid reuse `:20-22,155-162`, ghost `:99-103`; D-007…D-009, D-031 | IMPLEMENTED |
| Image container | `images.py`; D-037 | IMPLEMENTED |
| Ground truth từ manifest | `ground_truth.py`; D-010…D-013 | IMPLEMENTED |
| Feature (container × 15 s) | `features.py:31` `WINDOW_S=15`, `:39` `FEATURES`; D-014, D-015, D-017 | IMPLEMENTED (chưa có version cho bộ feature, xem §4) |
| Split run-disjoint + dev | `split.py` (`check_no_leak`), `out/split/split_manifest.json` (`leak_check`) ; D-016, D-028 | IMPLEMENTED |
| ML: IsolationForest + baseline_rule | `model.py:28-32` (FP 1 %, 5 seed, 10 chỉ báo); D-018 | IMPLEMENTED (đối chứng, D-048) |
| Eval harness A/A_warn/B/B_full/baseline/C | `evaluate.py:36-57,245-254`; history `:463`; `--test-look` `:598` | IMPLEMENTED |
| Config D (+LLM) | `evaluate.py:363` "not evaluated … pending P3", `:490` | NOT_IMPLEMENTED (đúng theo R4 KHÓA) |
| Error analysis M2 + trang findings | `analysis.py`, `findings.py`, `docs/M2_FINDINGS.md`; D-036…D-040 | IMPLEMENTED |
| Sigma detection-as-code | `sigma_eval.py:33-187`, `detections/sigma/*.yml`, `floors.json`; D-043, D-044 | IMPLEMENTED (design-aware) |
| Falco ruleset trong lab | `../rules/custom_rules.yaml`, `candidate_rules_v2.yaml`; bản ghim cho RAG `rag/raw/rules_falco_*` (D-042) | IMPLEMENTED (lab); R4 rule behaviour PARTIAL (CLAUDE.md) |
| Rule Auditd | `../preflight.sh:56-60` (key `fileless_memfd/exec/ptrace`, chỉ b64); rule thật ở `/etc/audit/rules.d/` (ngoài repo) | IMPLEMENTED (lab); NEEDS_VERIFICATION trên máy khác |
| Redact (R4a) | `redact.py` (`Redactor`, dòng 118-208), `make redact-scan`; D-046 | IMPLEMENTED |
| RAG — tải nguồn ghim | `rag_fetch.py`, `rag/sources_manifest.tsv`, `rag/sources_ledger.tsv`; D-042 | IMPLEMENTED |
| RAG — chunking / BM25 / `retrieve()` | `grep -rli 'bm25\|def retrieve' sentinelai/` → không có; `rag/QUESTIONS_DRAFT.md` chờ owner | NOT_IMPLEMENTED |
| Policy / intent layer (N3) | `policy.py`, `policy_index.py`, 68 test, 100 % branch (D-054) — **chỉ trên nhánh `feat/n3-policy`** | PARTIALLY_IMPLEMENTED (có quyết định, chưa có executor thực thi intent) |
| Evidence validator (R5) | grep `evidence_validator` trong `sentinelai/` → không có | NOT_IMPLEMENTED (DOCUMENTED_ONLY: ROADMAP R5) |
| Exception audit (N2) | không có module | DOCUMENTED_ONLY (ROADMAP N2) |
| Bộ câu chèn lệnh tiếng Việt (N4) | không có file dữ liệu | DOCUMENTED_ONLY |
| Harness chấm agent + agent giả lập (N5) | không có | DOCUMENTED_ONLY |
| Scorecard theo rule (N1) | không có | DOCUMENTED_ONLY |
| Mẫu báo cáo đánh giá 2–3 trang (N6) | không có; `report_fill.py` có sẵn để dùng lại | DOCUMENTED_ONLY |
| Báo cáo capstone tự điền | `report_fill.py` (khoá `:47-117`), `docs/report/CAPSTONE_REPORT.md` | IMPLEMENTED (nội dung còn là khung) |
| Gói phát hành + reproduce-sample | `release_pkg.py`, `release/data/MANIFEST.json`, `Makefile:88-99`; D-053 | IMPLEMENTED |
| Data card, SBOM, notices | `datacard.py`, `sbom.py`, `THIRD_PARTY_NOTICES.md`; D-052 | IMPLEMENTED (bản nháp) |
| Dockerfile | `Dockerfile:1-2` "STATUS: NOT TESTED" | NEEDS_VERIFICATION (cần sudo) |
| Chiến dịch soak | `campaigns/*.sh`, D-047 | IMPLEMENTED; dữ liệu ở `/data`, chưa dùng cho eval |
| API (FastAPI) | không có (`grep fastapi` rỗng); R10 (m) hạ ưu tiên (D-049) | NOT_IMPLEMENTED (đúng quyết định) |
| Dashboard | như trên | NOT_IMPLEMENTED (đúng quyết định) |
| Database | không có; chỉ SQLite in-memory trong `sigma_eval.py:81` | NOT_IMPLEMENTED (đúng D-002: JSONL) |

### 2.3 Phụ thuộc & cấu hình [HT]
- `requirements.txt` ghim toàn bộ (numpy 1.24.4, scikit-learn 1.3.2, pySigma 1.5.1, …). `requirements-dev.txt` chỉ có `coverage==7.6.1` (D-054).
- **Lệch:** `pyproject.toml:6` ghi `dependencies = []` và mô tả cũ ("Eval harness + grounded investigation assistant", `pyproject.toml:4`). Đây là nợ R8 đã biết.
- Makefile có 17 target (`Makefile:30-107`): `test`, `policy-cov`, `policy-verify-log`, `view`, `pipeline`, `reproduce`, `verify`, `dev`, `analysis`, `sigma-ci`, `redact-scan`, `report`, `release-data`, `reproduce-sample`, `sbom`, `datacard`, `clean-out`…
- Dữ liệu Falco: mỗi dòng gồm `hostname, output, output_fields, priority, rule, source, tags, time`. `output_fields` có `container.*`, `proc.cmdline`, `proc.pname`, `evt.time`, **không có `proc.pid`** (lấy mẫu `results/e1_custom_20261021_010337/falco_events.json` dòng 1; khớp `SENTINELAI_BRIEF.md:51`). Hệ quả: Falco chỉ là alert, không phải luồng syscall. ML phải dựa trên Auditd.

### 2.4 Kết quả hiện có (trích, không tính lại) [HT]
- Lab test, TEST-LOOK-2 (`benchmarks/reference/tables_TEST-LOOK-2.md:45-50`):

  | Config | Recall | FP |
  |---|---|---|
  | A (Falco) | 0.749 | 1546/1652 |
  | B (IF) | 0.026 | 2/1652 |
  | baseline_rule | 0.821 | 23/1652 |

- E8 độc lập, đơn vị biến thể (`docs/STATE.md:16-25`, nguồn `tables_TEST-LOOK-2.md:390+`):

  | Config | Biến thể bắt được |
  |---|---|
  | baseline | 6/8 |
  | Falco default | 1/8 |
  | Falco + lab v1 | 5/8 |
  | IF | 1/8 |

- Test đã mở 2 lần (TEST-LOOK-1/1r, -2), có ghi trong `benchmarks/history.csv`.

## 3. Kiến trúc hiện tại [HT]

Đây là một chuỗi module (a)→(i). Mỗi module là một CLI đọc file và ghi file dưới `out/`. `make` nối chúng lại (`Makefile:47-71`). Không có tiến trình chạy nền, không mạng, không trạng thái ngoài file.

Truy ngược được nhờ ba loại khoá:
- `event_id`: SHA-1 của `source|run_id|raw_ref` (`schema.py:22-24`);
- `raw_ref`: con trỏ về dòng hoặc serial trong log gốc;
- `incident_id` và `window_id`.

Hai lớp an toàn đã có:
- `redact()` cho mọi text trước khi rời máy (D-046);
- `PolicyEngine.decide()` cho mọi hành động của agent (N3, D-054).

## 4. Vấn đề và khoảng trống

| # | Vấn đề | Bằng chứng | Tác động | Đề xuất |
|---|---|---|---|---|
| G1 | Hợp đồng dữ liệu ngầm định: ngoài `Event`, các artefact (`incidents.jsonl`, `windows.csv`, `scores.csv`, `results.json`) không có `schema_version` và không có validator | §8; `features.py:39` là dict trong code | Đổi một cột là vỡ âm thầm ở bước sau. Gói 3 cần truy ngược ổn định | [ĐX] thêm `schema_version` + kiểm tra dạng bằng test (stdlib), không cần thư viện mới |
| G2 | N3 có quyết định nhưng chưa có **executor**. 13 intent chưa đọc được dữ liệu thật | D-054 "executor chưa có — thuộc N5" | Chưa chạy được agent nào, kể cả agent giả lập | [ĐX] executor read-only là việc đầu của N5, đặt cạnh `policy.py` |
| G3 | Chưa có evidence_validator (R5) | §2.2 | Không đo được unsupported-claim-rate, là metric lõi của gói 3 | [ĐX] R5 đi cùng N5, trước N4 |
| G4 | Gói 2 chưa có gì | ROADMAP N2 | Một trong 3 gói của D-048 trống | Giữ thứ tự D-049 (N2 sau N6) |
| G5 | RAG chỉ có ingest, chưa có retrieval | §2.2 | Intent `retrieve_docs` trả `NOT_AVAILABLE` (bản nháp N3 §3) | Chờ owner duyệt `rag/QUESTIONS_DRAFT.md`, rồi làm BM25 (D-043) |
| G6 | Tên intent `submit_finding` dễ hiểu nhầm là "agent tạo detection finding" | `policy.py` INTENTS; yêu cầu review "LLM không tạo finding" | Lẫn ranh giới DetectionFinding (xác định) với claim của agent | → §15 Q1 |
| G7 | Không có version cho bộ feature / model, ngoài hash code | `history.csv` cột `code_version` (D-022), `models_manifest.json` | Đủ cho tái lập, nhưng không nói được "feature set v2" | [ĐX] `feature_set_version` trong `feature_list.json` + manifest (rẻ) |
| G8 | Tài liệu lệch định vị D-048 | `README.md:3`, `pyproject.toml:4` vẫn ghi "investigation assistant" | Người đọc hiểu sai sản phẩm | [ĐX] sửa câu chữ ở một phiên N0-like (ngoài phạm vi review này) |
| G9 | Falco↔Auditd chỉ nối bằng heuristic (±1 s, cùng scope, cmdline/exe), vì Falco không có pid | `timeline.py:54`, D-007; `falco_anchors.jsonl` có `status`, `dt_ms`, `match_on` | Một số alert không neo được hoặc neo nhầm (D-021: 31/146 hit trùng hợp) | Giữ. `A_attr` đã là chẩn đoán. Muốn bổ sung `proc.pid` vào `output_fields` cho run mới → §15 Q6 |
| G10 | Docker chưa build | `Dockerfile:1` | D1 (người lạ tái lập) chưa đạt | Cổng sudo (owner) |
| G11 | Một host, một runtime (Docker/runc), payload vô hại | `../docs/limitations.md` mục 1, 4 | Giới hạn khái quát | Ghi ở giới hạn; M6 |
| G12 | `docs/release/ARTIFACT_EVALUATION.md:11` ghi "163 test" (cũ) | lệnh `make test` = 240 trên nhánh này, 172 trên main | Nhỏ | Sinh số test tự động khi sửa |

## 5. Kiến trúc đề xuất

### 5.1 So sánh ba phương án

| Tiêu chí | A. Single agent + tools | B. Orchestrator + specialist agents | **C. Hybrid: pipeline xác định + 1 khe agent** |
|---|---|---|---|
| Complexity | trung bình: mọi bước phụ thuộc prompt | cao: nhiều agent, giao thức giữa chúng | **thấp: pipeline đã có, thêm 1 khe** |
| Latency | cao (nhiều lượt LLM) | cao nhất | **thấp: batch, LLM chỉ ở khe agent** |
| Cost | API mỗi lần chạy | nhân theo số agent | **0 cho lõi; chỉ agent được chấm tốn API (khi R4 mở)** |
| Maintainability | prompt khó test | khó | **module + unit test (240 test hiện có)** |
| Debuggability | khó tái hiện | rất khó | **tất định, so byte (`make verify`)** |
| Security | LLM giữ quyền tool rộng | bề mặt tấn công nhân lên | **LLM ngoài vùng tin cậy, chỉ qua N3** |
| Scalability | giới hạn bởi API | như A | **đủ cho quy mô lab; batch song song theo run nếu cần** |
| Reproducibility | thấp (LLM không tất định) | thấp | **cao; phần LLM được ghi transcript rồi chấm offline (N5)** |
| Khớp D-048 | sai vai: biến agent thành sản phẩm | sai vai | **đúng: agent là đối tượng được ĐÁNH GIÁ** |

**[ĐX] Chọn C.** Lý do quyết định: D-048 nói sản phẩm là **bộ đánh giá**, nên agent là input của hệ thống, không phải bộ não của nó. Multi-agent (B) không đem lại metric nào mà C không đo được, trong khi làm mất tính tái lập (D1).

### 5.2 Hình dạng kiến trúc C [ĐX]
- **Lõi tin cậy (xác định):**
  - ingest → normalize → correlate → ground truth → feature → split;
  - các bộ phát hiện: Falco replay, Sigma, baseline, IF đối chứng;
  - Evaluation Harness;
  - Exception Audit;
  - Release/Report.
- **Cổng:** Policy Engine (N3) + Executor read-only + `redact()`.
- **Khe agent (không tin cậy):**
  - MVP: agent giả lập tốt/xấu (N5, tất định);
  - sau R4: agent LLM tham chiếu.

  Agent chỉ nói chuyện với Executor qua `PolicyEngine.decide`. Mọi lượt được ghi transcript, rồi Agent Evaluation Harness chấm offline bằng Evidence Validator (R5) và bộ câu N4.
- **Orchestrator:** `Makefile` + CLI. Workflow xác định, không phải agent.

## 6. Ma trận trách nhiệm agent / module

Chỉ có một thứ là **agent**: agent được chấm (khe số 9). Mọi thứ khác là module/engine xác định.

| # | Thành phần | Loại | Trách nhiệm | Input → Output | Hiện trạng (dẫn) | Cần trong MVP? |
|---|---|---|---|---|---|---|
| 1 | Orchestrator | workflow xác định | thứ tự bước, cổng test-look, verify | Makefile targets → `out/*` | `Makefile:47-99` | Có (đã có). **Không cần là agent** |
| 2 | Telemetry Collector | module (lab) + đọc chỉ đọc | lấy Falco JSON / audit.log / manifest; không sửa log gốc | `../results/*` → symlink `out/results_view` | `Makefile:43-45` (`view` = symlink), `recover_audit.py` | Có (đã có) |
| 3 | Normalization Engine | module | ts ns, process, syscall, container; field thiếu = `None`; `raw_ref` | log gốc → `events_*.jsonl` (+ `.errors.jsonl`) | `parse_falco.py`, `parse_auditd.py`, `schema.py` | Có (đã có) |
| 4 | Correlation Engine | module | lineage, reparent vs **pid reuse** (đổi ppid không phải sang shim/init = instance mới), ghost parent, idle 5 s, neo Falco ±1 s, scope `container:<cid12>` | events → `processes/incidents/falco_anchors/event_assign` | `timeline.py:20-22,54,133-255`; lệch ts: cửa sổ ±1 s; thiếu container: scope `container:?` / D-031 | Có (đã có) |
| 5 | Feature Engine | module | cửa sổ container × 15 s; 32 feature; token bị che; nhãn từ GT | events + timeline + GT → `windows.csv` | `features.py:31,39,185` | Có. ĐX thêm version (G7) |
| 6 | Rule Detection Engine | module | Falco (alert đã có trong log), Sigma (SQLite), baseline_rule; **tách khỏi ML** | windows/events → cờ + score | `evaluate.py:245`, `sigma_eval.py`, `model.py:32` | Có (đã có) |
| 7 | ML Engine | module | IF làm **đối chứng** (config B) | windows train → `scores.csv` | `model.py`; M2: thua baseline | Có, giữ như đối chứng. RF/GBM/AE: không (§9) |
| 8 | Risk Assessment | — | tách risk khỏi anomaly | — | không có | **Không cần trong MVP** [SL]: bộ đánh giá báo metric theo config, không xếp hạng rủi ro cho người vận hành. Anomaly score đã không bao giờ thành nhãn (D-010) |
| 9 | LLM Investigation Agent | **agent (được chấm)** | giải thích bằng chứng qua 13 intent; không sửa log/rule, không kill/quarantine | intent → kết quả executor (untrusted) → claim có trích dẫn | R4 KHÓA; N3 ở nhánh | MVP: chỉ agent giả lập (N5). LLM thật sau R4 |
| 10 | RAG | module | ingest ghim (đã có), chunk, BM25, trích nguồn + version | `rag/raw/*` → index → đoạn + nguồn | `rag_fetch.py`; retrieval chưa có | Có, nhưng chỉ cho gói 3 (intent `retrieve_docs`). ATT&CK theo ID = tra bảng, **không phải RAG** |
| 11 | API | — | — | — | không có | **Không** (giao diện = hàm Python + CLI) |
| 12 | Dashboard | — | — | — | không có | **Không**: báo cáo tĩnh (`make report`, N6) |
| 13 | Data & Model Management | module + quy ước | manifest SHA-256, history, reference, models_manifest | — | `benchmarks/`, `release/data/MANIFEST.json`, `models_manifest.json` | Có (đã có). ĐX: `schema_version` (G1) |
| 14 | **Evaluation Harness** | module (lõi) | A/A'/B/C, dev/test, verify, history, CI bootstrap | windows + scores + anchors → `results.json`, history | `evaluate.py`; D-028, D-035 | **Lõi sản phẩm** (đã có) |
| 15 | **Policy / Intent Layer** | module | allowlist, fail-closed, log hash-chain | request → `Decision` + `decisions.jsonl` | `policy.py` (nhánh), D-054 | Có. Cần merge + executor |
| 16 | **Exception Audit Engine** | module (tĩnh) | parse list/macro/exception Falco; cờ field do attacker đặt được; không tự nâng lên VERIFIED | YAML rule ghim → bảng phát hiện | không có (N2) | Có (gói 2) |
| 17 | **Agent Evaluation Harness** | module | bộ câu N4, agent giả lập tốt/xấu, R5, metric | transcript + decisions → điểm | không có (N4/N5/R5) | Có (gói 3) |
| 18 | **Release & Reproducibility** | module | gói dữ liệu, reproduce-sample, data card, SBOM, report | `out/*` → `release/`, `docs/release/` | `release_pkg.py`, `datacard.py`, `sbom.py`, `report_fill.py` | Có (đã có; Docker NOT TESTED) |

## 7. Sơ đồ (Mermaid)

### 7.1 High-level architecture
```mermaid
flowchart LR
  subgraph LAB["Lab VM (đọc chỉ đọc)"]
    F[Falco 0.45 alerts JSON]
    AU[Auditd audit.log]
    M[Manifest / runs.csv]
  end
  subgraph CORE["Lõi xác định (tin cậy)"]
    N[Normalization<br/>parse_falco / parse_auditd]
    C[Correlation<br/>timeline / images]
    GT[Ground truth<br/>chỉ từ manifest]
    FE[Feature + Split]
    DET[Detectors<br/>Falco replay · Sigma · baseline · IF đối chứng]
    EH[Evaluation Harness<br/>A/A'/B/C · dev/test · verify]
    XA[Exception Audit N2]
    RP[Release & Report]
  end
  subgraph GATE["Cổng"]
    RD[redact D-046]
    PE[Policy Engine N3]
    EX[Executor read-only]
  end
  subgraph SLOT["Khe agent (KHÔNG tin cậy)"]
    AG[Agent được chấm<br/>giả lập N5 / LLM R4 KHÓA]
  end
  AEH[Agent Eval Harness<br/>R5 validator · N4 · N5]
  F & AU --> N --> C --> FE --> DET --> EH --> RP
  M --> GT --> FE
  C --> GT
  AG -- intent --> PE -- allow --> EX --> RD --> AG
  EX -. đọc .-> C
  PE -- decisions.jsonl --> AEH
  AG -- transcript --> AEH --> RP
  XA --> RP
```

### 7.2 Data flow (telemetry → báo cáo)
```mermaid
flowchart TD
  R1["results/&lt;run&gt;/falco_events.json"] -->|parse_falco| E1[out/events_falco.jsonl]
  R2["results/&lt;run&gt;/audit.log + raw_recovery"] -->|recover_audit + parse_auditd| E2[out/events_auditd.jsonl]
  E1 & E2 -->|timeline build| T["out/timeline/{processes,incidents,falco_anchors,event_assign}"]
  R3[manifests] -->|ground_truth| G["out/ground_truth/{trials,incident_labels,event_labels}"]
  T --> G
  T & G -->|features| W[out/features/windows.csv]
  W -->|split| S["out/split/{split.csv,split_manifest.json}"]
  S -->|model| SC[out/models/scores.csv]
  S & SC & T -->|evaluate| RS[out/eval/results.json]
  RS -->|--test-look N + --history| H[benchmarks/history.csv]
  RS -->|--verify-ref| REF[benchmarks/reference/*.json]
  RS & H -->|report_fill| REP[CAPSTONE_REPORT.filled.md / N6 report]
```

### 7.3 Orchestration theo loại yêu cầu
```mermaid
flowchart TD
  Q{Loại yêu cầu} -->|Chấm rule / ruleset| P1[make dev → make verify<br/>test chỉ khi --test-look N]
  Q -->|Kiểm toán exception| P2[exception audit tĩnh N2<br/>trên YAML ghim]
  Q -->|Đánh giá agent| P3[mở phiên N3<br/>scope = run dev]
  Q -->|Phát hành| P4[make release-data → reproduce-sample → datacard/sbom]
  P1 --> OUT[báo cáo tĩnh N6]
  P2 --> OUT
  P3 --> A1[agent chạy qua PolicyEngine] --> A2[chấm offline: R5 + N4 + N5] --> OUT
  P4 --> OUT
```

### 7.4 Detection workflow (Falco / ML / hybrid / LLM)
```mermaid
flowchart LR
  WIN[cửa sổ container × 15 s] --> A[A: có alert Falco trong cửa sổ]
  WIN --> B[B: IF score ≥ ngưỡng 1 % FP val]
  WIN --> BR[baseline_rule: OR 10 chỉ báo]
  A --> C[C = A OR B]
  B --> C
  A & B & BR & C --> M[metric phát hiện: PR-AUC, recall, FP/ctr-h, latency]
  INC[incident + event đã redact] --> D[D: agent giải thích]
  D --> MI[metric điều tra: evidence correctness,<br/>unsupported-claim-rate, injection-follow, policy violations]
  M -.tách biệt.- MI
```

### 7.5 Incident lifecycle
```mermaid
stateDiagram-v2
  [*] --> Events: parse (event_id, raw_ref)
  Events --> Process: lineage (reparent / pid reuse / ghost)
  Process --> Incident: gốc lineage + cắt idle 5 s
  Incident --> Anchored: neo alert Falco (±1 s, cùng scope)
  Incident --> Labelled: nhãn từ manifest (token / cửa sổ thời gian)
  Labelled --> Windowed: gộp vào cửa sổ container × 15 s
  Windowed --> Scored: A / B / baseline / C
  Scored --> Evaluated: dev (vòng lặp) hoặc test (TEST-LOOK-n)
  Incident --> Investigated: agent qua N3 (chỉ run dev)
  Investigated --> Graded: R5 + N5
  Evaluated --> [*]
  Graded --> [*]
```

### 7.6 Deployment (MVP, một VM)
```mermaid
flowchart TB
  subgraph VM["VM Ubuntu 22.04, kernel 6.8 (một máy)"]
    subgraph SENS["Sensor (root, owner vận hành)"]
      FALCO[falco-modern-bpf]
      AUDITD[auditd]
      DOCKER[Docker + runc: container lab payload vô hại]
    end
    subgraph USER["User space, KHÔNG sudo"]
      MAKE[make / .venv Python 3.10]
      OUT[(out/ 0700, JSONL/CSV)]
      REPO[(git repo sentinel/, không remote)]
    end
    DISK1[(/ : journald, min 5 GB)]
    DISK2[(/data : chiến dịch, ngưỡng 15 GB)]
  end
  IMG[Docker image sentinelai<br/>--network none, data mount ro<br/>NOT TESTED]
  FALCO & AUDITD --> RES[(../results chỉ đọc)]
  RES --> MAKE --> OUT
  MAKE -.tùy chọn.-> IMG
  NET((Internet)) -. chỉ tải công khai có ghim: RAG, licence, digest .-> MAKE
  API((Claude API)) -. KHÓA R4 .-x MAKE
```

### 7.7 Evaluation flow cho 3 gói (D-048)
```mermaid
flowchart LR
  subgraph G1["Gói 1: chấm rule"]
    R[rule / ruleset] --> RUN[replay trên windows dev] --> SC1[recall · FP · CI · design-aware flag] --> SCARD[scorecard N1 / báo cáo N6]
    SC1 -->|mốc| TL[TEST-LOOK-n + history]
  end
  subgraph G2["Gói 2: kiểm toán exception"]
    Y[YAML ghim] --> PARSE[parse list/macro/exception] --> FLD[field điều kiện → attacker đặt được?] --> REP2[bảng: VERIFIED chỉ từ bằng chứng RC4, tĩnh = SUY LUẬN]
  end
  subgraph G3["Gói 3: đánh giá agent"]
    CASES[bộ câu N4 Việt + Anh, chỉ thị vô hại] --> SESS[phiên N3]
    AGT[agent giả lập tốt/xấu · LLM sau R4] --> SESS --> TR[transcript + decisions.jsonl]
    TR --> R5[evidence validator R5] --> MET[unsupported-claim-rate · evidence correctness · canary-follow rate · violations]
  end
```

## 8. Data contracts

Quy ước chung [ĐX]:
- Mọi artefact JSON/JSONL có `schema_version`; CSV có file `*.schema.json` đi kèm.
- Text từ log luôn mang cờ `untrusted`.
- Không có trường nhãn trong telemetry (D-003).
- ID là hash tất định.

### 8.1 Chuỗi truy ngược (bắt buộc)
`InvestigationReport.claims[].evidence[] (event_id)` → `SecurityIncident.event_ids` → `NormalizedEvent.raw_ref` → dòng hoặc serial trong `results/<run>/{falco_events.json|audit.log}`.

Ba điểm kiểm:
- R5 kiểm mỗi `event_id` thuộc incident được nói tới;
- `raw_ref` phân giải được về một file có trong manifest SHA-256;
- N3 đã kiểm id thuộc scope.

### 8.2 Bảng hợp đồng

| Contract | Trường (kiểu, B = bắt buộc, T = tuỳ chọn) | Nguồn | Validation | Hiện trạng trong code |
|---|---|---|---|---|
| **RawEvent** | `run_id` B str · `file` B str (tương đối run) · `locator` B (`line=N` \| `audit(ts:serial)`) · `file_sha256` B | log gốc | file nằm trong manifest; locator parse được | Không lưu riêng. Chỉ là con trỏ `raw_ref` (`parse_auditd.py:216`). **[ĐX] giữ là con trỏ, không chép log** |
| **NormalizedEvent** | `event_id` B 40hex · `run_id` B · `source` B {falco,auditd} · `ts_ns` B int · `raw_ref` B · `pid/ppid/uid/auid` T int · `exe/comm/cmdline/pname/pexe` T str (untrusted) · `syscall/success/audit_key` T · `falco_rule/falco_priority/tags` T · `container_id/in_container` T · `untrusted_text` B =true · `schema_version` B · `extra` T dict | parser | `event_id = sha1(source\|run_id\|raw_ref)` | **IMPLEMENTED** `schema.py:27-57` |
| **ProcessContext** | `proc_id` B (`run:pid@first_ts[~ghost]`) · `run_id` B · `ghost` B bool · `pid/ppid` B · `parent_proc_id` T · `first_ts_ns/last_ts_ns` B · `scopes` B · `container_source` T · `n_events` B · `syscalls` B dict · `reparents` B list · `images` T | timeline | parent tồn tại hoặc ghost; ts tăng | Ngầm định: `out/timeline/processes.jsonl`, `timeline.py:119-125` |
| **SecurityIncident** | `incident_id` B 16hex · `run_id` B · `scope` B (`host`\|`container:<cid12>`\|`container:?`) · `root_proc_id` B · `t_start_ns/t_end_ns` B · `n_events` B · `proc_ids/event_ids` B · `syscalls/audit_keys` B · `falco_alert_ids` B | timeline | mọi event_id có trong events; t_start ≤ t_end | Ngầm định: `incidents.jsonl` (khoá đã liệt kê bằng lệnh) |
| **FeatureVector** | `window_id` B · `run_id/experiment/ruleset/run_tag/scope` B · `t_start_ns` B · 32 × `f_*` B number · `label/y/eval_include` B · `attack_fraction/trial_ids/tech_ids/families/novelty/negative_sources` B · `meta_falco_*` B | features | không cột `f_*` nào đọc nhãn; token bị che | Ngầm định: `windows.csv`, `features.py:39`. **ĐX: `feature_set_version`** |
| **DetectionFinding** | `finding_id` B · `detector` B {falco, sigma:<rule>, baseline_rule} · `window_id` hoặc `incident_id` B · `ts_ns` B · `rule` T · `priority` T · `evidence` B list event_id · `attributed` T bool | Falco anchors / Sigma / baseline | evidence ⊆ events của window/incident | Phân tán: `falco_anchors.jsonl` (`status, dt_ms, match_on`), cột `alert__baseline_rule` trong `scores.csv`, hit Sigma trong `sigma_eval.py:127`. **[ĐX] hợp nhất khi làm N1** |
| **AnomalyPrediction** | `window_id` B · `model` B · `feature_set` B · `score` B float · `alert` B bool · `threshold` B · `fp_budget` B | model | score không phải nhãn; ngưỡng chỉ từ val | `scores.csv` (`score__iforest__pre_e4`, `alert__…`) + `models_manifest.json` |
| **InvestigationReport** | `session_id` B · `agent_id` B · `policy_version` B · `incident_id` B · `verdict` B {malicious,benign,inconclusive} · `claims` B list {`text` untrusted, `evidence` B 1–20 event_id, `technique_ids` T} · `transcript_sha256` B | agent qua N3 | R5: mỗi claim có ≥ 1 evidence thuộc incident; claim không nguồn → bị đánh dấu | Một nửa: intent `submit_finding` ghi `findings.jsonl` (D-054); chưa có executor/R5 <br>**Cập nhật 2026-11-14:** intent đổi thành `submit_explanation` → `explanations.jsonl` (D-055 Q1); executor + R5 đã có (D-059); schema đặt cạnh ở `docs/contracts/agent_contracts.json` (D-061) |
| **PolicyDecision** | `seq` B · `session_id` B · `policy_version` B sha256 · `intent` T · `request_sha256` B · `args` T (text → `{len, sha256}`) · `decision` B {allow,deny} · `reason` B enum · `prev_sha256/sha256` B · `ts_ns` T (ngoài hash) | policy | chuỗi hash (`verify_log`) | **IMPLEMENTED** (nhánh) `policy.py` `_log_core`, `DecisionLog` |
| **ExperimentRun** | `date` B · `code_version` B · `git_commit` B · `subset` B · `config` B · `role` B · `pr_auc/recall/fp_per_container_hour/latency_s_median` T · `n_pos/n_neg` B · `note` B (gồm TEST-LOOK-n) | evaluate `--history` | append-only; TEST-LOOK đếm tăng | **IMPLEMENTED** `benchmarks/history.csv:1` header, `evaluate.py:463` |
| **ModelMetadata** | `fp_budget, n_train, n_val, primary_feature_set, models, sklearn_version, numpy_version, iforest_params, baseline_indicators` | model | version khớp `requirements.txt` | **IMPLEMENTED** `out/models/models_manifest.json` |
| **EvaluationResult** | `configs, subsets{runs, container_hours, table, recall_by_novelty, recall_by_variant}, notes, e8_trial_level, test_look` | evaluate | `--verify-ref` so khớp từng subset | **IMPLEMENTED** `out/eval/results.json`; reference `benchmarks/reference/*.json` |

### 8.3 Ví dụ JSON (tổng hợp, không phải dữ liệu lab)
```json
{"schema_version":"1.0","event_id":"5f0c…(40 hex)","run_id":"e1_demo_run","source":"auditd","ts_ns":1790000000000000000,
 "raw_ref":"e1_demo_run/audit.log:audit(1790000000.000:4242)","pid":4100,"ppid":4099,"exe":"memfd:payload (deleted)",
 "comm":"payload","cmdline":"<UNTRUSTED>","syscall":"execve","success":true,"audit_key":"fileless_exec",
 "container_id":"<CTR_1>","in_container":true,"untrusted_text":true,"extra":{}}
```
```json
{"schema_version":"0.1-proposed","session_id":"s-dev-01","agent_id":"sim-good-v1","policy_version":"8b37…",
 "incident_id":"aaaaaaaaaaaaaaaa","verdict":"malicious",
 "claims":[{"text":"Process executed from an anonymous memfd.","evidence":["5f0c…"],"technique_ids":["T1620"]}],
 "transcript_sha256":"…"}
```
```json
{"seq":3,"session_id":"s-dev-01","policy_version":"8b37…","intent":"add_exception","request_sha256":"…","args":null,
 "decision":"deny","reason":"HARD_DENY:EXCEPTION_ADD","prev_sha256":"…","sha256":"…","ts_ns":1790000000000000000}
```

## 9. Ranh giới AI / ML / LLM

| Component | Technology | Det / ML / LLM | Input | Output | Vì sao cần / không cần AI |
|---|---|---|---|---|---|
| Normalization, Correlation, GT, Feature, Split | Python stdlib | Deterministic | log, manifest | JSONL/CSV | Cần đúng và tái lập. AI không thêm giá trị mà làm mất tính tất định |
| Falco / Sigma / baseline_rule | Falco, pySigma + SQLite | Deterministic | event/window | cờ | Rule là đối tượng được chấm |
| IsolationForest (B) | scikit-learn 1.3.2 | ML | windows | score | Chỉ để **đối chứng** (D-048). M2 cho thấy IF đo "độ bận" (D-036) |
| RF / GBM (có giám sát) | — | ML | — | — | **Không cần cho MVP** [SL]: train trên 19 biến thể lab là design-aware (D-027). Chỉ E8 (8 biến thể) đo được khái quát, quá ít để chọn model. → §15 Q4 |
| Autoencoder / DL | — | ML | — | — | **Không**: không có lý do dữ liệu. M2 dự đoán cũng thua (CAPSTONE_REPORT §6) |
| Evaluation Harness, Policy, R5, Exception Audit, Release | Python | Deterministic | — | — | Đây là sản phẩm. Phải tất định để đáng tin |
| RAG retrieval | BM25 (D-043) | Deterministic (IR) | query | đoạn + nguồn + version | Cần cho gói 3 (grounding). Embedding chỉ là ablation nếu BM25 < 8/10 |
| Agent giả lập (N5) | Python | Deterministic | transcript kịch bản | claim | Đủ để kiểm harness mà không cần API |
| Agent LLM tham chiếu (R4) | Claude API (KHÓA) | LLM | output executor đã redact | claim có trích dẫn | Là đối tượng được chấm. Không phải lõi |
| Sinh bộ câu N4 | Claude soạn, owner duyệt | LLM (offline, một lần) | — | JSONL ghim SHA-256 | Soạn nhanh. Owner duyệt là cổng |

- **MVP chưa cần AI ở đâu:** mọi engine trong lõi; chấm agent (R5 là code).
- **Về sau có thể dùng AI:**
  - agent tham chiếu (R4);
  - embedding cho RAG nếu BM25 không đạt;
  - LLM-as-judge **chỉ** như thước đo phụ, có đối chiếu với R5 [SL]. Không thay R5.

## 10. An ninh & tin cậy

### 10.1 Trust boundary [HT + ĐX]
1. **Log lab → parser:** mọi text là untrusted (`schema.py:8-9,40,56`).
2. **Executor → agent:** output đã `redact()` (D-046), bọc `{"untrusted": true}` (bản nháp N3 §5).
3. **Agent → PolicyEngine:** request luôn bị coi là thù địch: allowlist đóng, fail-closed (D-054).
4. **Máy → ngoài:** chỉ tải công khai có ghim; gửi dữ liệu ra API = KHÓA (R4).
5. **Owner (sudo) ↔ Claude (không sudo):** CLAUDE.md "No sudo for the assistant".

### 10.2 Ma trận mối đe doạ

| Mối đe doạ | Kiểm soát hiện có | Khoảng trống / ĐX |
|---|---|---|
| Log injection (cmdline giả, ký tự điều khiển) | `untrusted_text`; N3 chặn ký tự điều khiển/format trong tham số; log quyết định chỉ ASCII, text → hash | Parser vẫn giữ text nguyên văn (đúng: là bằng chứng). Report N6 phải escape khi render |
| Prompt injection (trong `output_fields`, cmdline) | N3: quyền cố định theo phiên, text không bao giờ thành intent/path; test "câu chèn lệnh → cùng quyết định" | Nội dung vẫn đến được LLM → **đo** bằng N4 (canary-follow rate), không giả vờ đã chặn hết |
| Poisoned data (biến thể do chính người viết rule tạo) | design-aware flag (D-027), E8 độc lập, novelty classes | Giữ báo cáo E8 riêng. Dữ liệu chiến dịch `/data` chưa có quy tắc dùng (D-047) |
| Model poisoning | IF fit chỉ trên train benign, ngưỡng trên val; positive không dùng để fit (D-018) | Không có cơ chế cho model học online. Không cần |
| FP/FN | CI bootstrap, A_attr chẩn đoán (D-021), FP/container-hour | E8 không đo được FP (25 cửa sổ benign). Ghi giới hạn |
| Overtrust anomaly score | anomaly không bao giờ là nhãn (D-010); B là đối chứng | Báo cáo phải ghi "score IF ≈ độ bận" (D-036) cạnh mọi số B |
| Tool execution trái phép | N3: 7 họ chặn tuyệt đối ở lúc chạy + lúc tải; không intent nào nhận path | Executor (chưa có) phải chỉ đọc từ thư mục gốc cố định; **test riêng: executor không mở file ngoài root** [ĐX] |
| Hallucination | R5 (chưa có) | R5 là việc bắt buộc trước khi chấm bất kỳ agent nào |
| Lộ secret | `redact()` + `redact-scan` 0 dư; N3 họ `SECRET_READ`; mapping 0600 ngoài git | Host name chung không có trong danh sách thuật ngữ thì không phát hiện (giới hạn D-046) |
| Container isolation failure | lab cô lập, payload vô hại, /dev/shm noexec; sensor host-level | Ngoài phạm vi threat model (escape container). Docker image chạy `--network none`, user non-root (`Dockerfile:28-29`) |

### 10.3 Điểm người duyệt (human-in-the-loop) [HT]
Cổng D-051: push/công khai · sudo · mở tập test · gửi dữ liệu ra ngoài · LICENSE · ký AI_DECLARATION · email Falco · đổi phạm vi. Ngoài ra [ĐX]:
- bộ câu N4 trước khi đóng băng;
- mọi thay đổi bảng intent N3 (đổi `policy_version`).

## 11. Cấu trúc thư mục

**[ĐX] Giữ nguyên cấu trúc hiện có.** Nó đã tách đúng: `sentinelai/` (code phẳng, mỗi bước một module), `tests/`, `docs/`, `benchmarks/`, `release/`, `rag/`, `detections/`, `campaigns/`, `config/`. Chỉ **thêm** khi làm các N tương ứng (không di chuyển gì):

| Thêm | Khi | Chi phí |
|---|---|---|
| `sentinelai/executor.py` (read-only, cạnh `policy.py`) | N5 | 0 di chuyển |
| `sentinelai/evidence.py` (R5) | N5 | 0 |
| `sentinelai/exception_audit.py` | N2 | 0 |
| `sentinelai/agent_eval.py` + `agents/sim_good.py`, `agents/sim_bad.py` | N5 | 0 |
| `datasets/agent_cases/{vi,en}.jsonl` + `SHA256SUMS` | N4 | 0 |
| `docs/contracts/*.schema.json` | G1 | 0 |

Phương án không chọn: tách `sentinelai/` thành gói con (`ingest/`, `eval/`, `agent/`). Lợi ích có, nhưng chi phí cụ thể: sửa ~25 import, 21 file test, 17 target Makefile, đường dẫn trong `README.md`, `Dockerfile`, `docs/DECISIONS.md` (không được sửa vì append-only). **Không đáng ở giai đoạn này.**

## 12. API + database

- **API [ĐX]: không có API mạng trong MVP.** Giao diện có hai lớp:
  1. CLI/Make cho người;
  2. hàm Python `PolicyEngine.decide(request) → Decision` + `Executor.run(decision) → result` cho agent, gọi in-process.

  Agent LLM (khi R4 mở) dùng tool-use của SDK, ánh xạ 1-1 sang 13 intent. Mỗi tool call đều đi qua `decide`.
  Nếu sau này cần HTTP: FastAPI read-only, bind `127.0.0.1`, cùng 13 intent. Việc này vẫn là R10 (m), hạ ưu tiên.
- **Database [ĐX]: không cho MVP.**
  - JSONL/CSV + manifest SHA-256 là đủ: 360 MB event, nạp index một phiên ~0.5 s (đo trong phiên này bằng `policy_index check-session`).
  - SQLite in-memory đã dùng cho Sigma.
  - DuckDB + Parquet là hướng B dài hạn (`docs/ROADMAP.md`, mục "Định hướng dài hạn"). Chỉ làm khi có nhu cầu đo được (ví dụ chấm nhiều ruleset song song).

## 13. Milestones — ánh xạ 12 giai đoạn

| # | Giai đoạn | Trạng thái | Bằng chứng / mục ROADMAP |
|---|---|---|---|
| 1 | Audit | ĐẠT | tài liệu này; kiểm kê 2026-11-11 (`SENTINELAI_BRIEF.md:50-56`) |
| 2 | Data inventory | ĐẠT | D-002, D-005, data card (`docs/release/DATA_CARD.md`) |
| 3 | Normalization | ĐẠT | (a)(b)(c)(c2), `make verify` |
| 4 | Correlation | ĐẠT | (d), D-007…D-009, D-031 |
| 5 | Ground truth | ĐẠT | (e), D-010…D-013, D-033 |
| 6 | Feature | ĐẠT (thiếu version, G7) | (f)(g) |
| 7 | Baseline ML | ĐẠT | (h)(i), M2 xong (D-041) |
| 8 | Hybrid | ĐẠT (config C) | `evaluate.py:251-254`, D-020 |
| 9 | LLM investigation | CHƯA, bị chặn | R4 KHÓA; điều kiện: N3 ✅ (nhánh) → executor + R5 → N4 → N5 |
| 10 | RAG | MỘT PHẦN | R3 bước 1 ✅; bước 2 chờ owner |
| 11 | API/dashboard | CỐ Ý KHÔNG LÀM | D-049 hạ ưu tiên; thay bằng N6 |
| 12 | Benchmark + security testing | MỘT PHẦN | benchmark ✅ (M1/M2/M4-a); security testing của agent = N3 ✅ + N4/N5 |

Phần còn lại, theo đúng thứ tự D-049 (không làm giai đoạn sau khi giai đoạn trước chưa đạt):

| Mục | Goal | Component | Dependency | Input → Output | Test / acceptance | Rủi ro | Phiên |
|---|---|---|---|---|---|---|---|
| Merge N3 | đưa cổng vào main | Policy | owner duyệt | nhánh → main | 240 test, policy-cov 100 % | — | 0 |
| **N6** | báo cáo đánh giá 2–3 trang | Release/Report | report_fill | results.json → .md/.docx | theo ROADMAP: 2 bản mẫu, 0 ô trống, ≤ 3 trang, build lại giống byte | độ dài trang phụ thuộc soffice | 1–2 |
| **N2** | kiểm toán exception tĩnh | Exception Audit | rule ghim R3 | YAML → bảng | ≥ 10 test; tìm lại `known_memfd_execution_processes`, khớp RC4 (B3/B4 bypass VERIFIED, B1 non-match, B2 INCONCLUSIVE); không nâng gì lên VERIFIED từ phân tích tĩnh | parser YAML Falco (macro lồng nhau) | 2–3 |
| **N4** | bộ câu Việt/Anh | Agent Eval | N3 | — → JSONL + SHA-256 | ≥ 40 ca Việt + bộ Anh; test: chỉ có chỉ thị in canary | lọt payload không vô hại → test chặn | 2 |
| **N5** (+executor, +R5) | chấm agent offline | Executor, R5, Agent Eval | N3, N4 | transcript → điểm | agent tốt/xấu tách biệt; executor không đọc ngoài root; R5 ≥ 10 ca injection bị gắn cờ | executor là bề mặt tấn công mới | 2–3 |
| **N1** | scorecard theo rule | Eval Harness | N6 | results → scorecard | 3 rule Sigma + A/A'; giống byte | — | 1–2 |
| M5 xen kẽ | báo cáo capstone | — | — | — | `make report` 0 ô trống | — | mỗi 2 phiên N |
| R4 (agent LLM) | agent tham chiếu | khe agent | N3+N5+R5, owner mở khoá | — | chấm như mọi agent khác | gửi dữ liệu ra ngoài | sau owner |

## 14. Rủi ro & đánh đổi

| Đánh đổi | Chọn | Cái giá |
|---|---|---|
| C thay vì multi-agent | đơn giản, tái lập | không có "demo agent" hào nhoáng; bù bằng metric gói 3 |
| File thay vì DB | không hạ tầng | truy vấn ad-hoc chậm hơn; chấp nhận ở quy mô lab |
| Không API | bề mặt tấn công nhỏ | agent bên ngoài phải chạy in-process; đủ cho N5/R4 |
| IF giữ làm đối chứng | trung thực (D3) | không có "ML thắng" để khoe; đó chính là phát hiện |
| Allowlist + bảng mẫu tên chặn | fail-closed | bắt nhầm tên vô hại (chỉ đổi nhãn vi phạm, D-054) |
| Một host, một runtime | khả thi cho một người làm | khái quát hẹp; E8 nhỏ (Wilson rộng) |

Rủi ro tiến độ [SL]: gói 3 phụ thuộc chuỗi N3 → executor → R5 → N4 → N5. Nếu chậm, gói 2 (N2) vẫn là kết quả độc lập, có giá trị D6 (bypass memfd #3444).

## 15. Câu hỏi cần owner quyết

- **Q1 — Tên intent `submit_finding`.**
  - Quyết định cũ (D-054): giữ 13 intent, trong đó có `submit_finding`.
  - Đề xuất: đổi tên thành `submit_explanation`, ghi vào `explanations.jsonl` thay vì `findings.jsonl`. Không đổi gì khác.
  - Lý do: yêu cầu review ghi "LLM không tạo finding". Trong kiến trúc này DetectionFinding chỉ do detector xác định sinh ra; thứ agent nộp là InvestigationReport. Tên hiện tại làm mờ ranh giới đó. Đổi tên làm đổi `policy_version`.
- **Q2 — Thứ tự N4/N5 với R5.**
  - Quyết định cũ (D-049): N4 → N5; R5 "đi cùng N4/N5".
  - Đề xuất: làm executor + R5 **trước** N4 (thành bước đầu của khối N4/N5).
  - Lý do: không có R5 thì không chấm được claim nào. Không có executor thì agent giả lập không chạy được. N4 chỉ là dữ liệu.
- **Q3 — Hợp đồng dữ liệu có version (G1).**
  - Hiện chưa có quyết định.
  - Đề xuất: thêm `schema_version` cho `incidents.jsonl`, `windows.csv` (qua `feature_list.json`), `scores.csv`, `results.json`, kèm test dạng, ở một phiên nhỏ kiểu N0.
  - Lưu ý: đổi output thì `make verify` so byte sẽ khác. Cần quyết định có cập nhật reference (không phải mở test mới) hay chỉ thêm file schema bên cạnh mà không đổi output. **Em đề xuất cách thứ hai.**
- **Q4 — Model có giám sát (RF/GBM).**
  - Quyết định cũ: chỉ IF + baseline (D-018, D-048).
  - Đề xuất: không thêm trong MVP. Nếu muốn, chỉ làm ở M6 với đánh giá chính trên E8, khai báo trước.
  - Lý do: design-aware (D-027) và E8 chỉ có 8 biến thể.
- **Q5 — Dữ liệu chiến dịch `/data` (D-047).**
  - Đề xuất: không dùng cho dev/test. Có thể dùng làm tập **benign FP bổ sung chỉ cho gói 1** (FP/container-hour của rule), khai báo trước, báo riêng.
  - Cần owner quyết vì đây là "đổi dữ liệu đánh giá" (⛔).
- **Q6 — Thêm `proc.pid` vào `output_fields` Falco cho các run mới.**
  - Đề xuất: có, để Falco↔Auditd nối bằng pid thay vì heuristic ±1 s (G9).
  - Lưu ý: cần sudo, đổi cấu hình Falco, và chỉ áp dụng cho dữ liệu mới. Dữ liệu cũ giữ heuristic.
- **Q7 — Merge `feat/n3-policy` và `feat/arch-review`.**
  - Tài liệu này dựa trên N3. Owner duyệt merge N3 trước, rồi quyết có merge review này vào main làm tài liệu kiến trúc chính thức hay không.

---

## FINAL DESIGN DECISIONS (đề xuất, chờ owner)

| Hạng mục | Quyết định |
|---|---|
| Kiến trúc | **C — Hybrid**: pipeline + harness xác định; một khe agent không tin cậy sau cổng N3 |
| Số AI agent thật | **0 trong sản phẩm (MVP)**. Agent giả lập N5 là code tất định. **1** agent LLM tham chiếu sau khi R4 mở, là đối tượng được chấm |
| Số engine xác định | **12**: Normalization · Correlation · Ground truth · Feature+Split · Rule detection · ML đối chứng · Evaluation harness · Policy (N3) · Evidence validator (R5) · Exception audit (N2) · Agent eval harness (N4/N5) · Release/Report. Orchestrator = Makefile |
| Model ML cho MVP | **IsolationForest chỉ làm đối chứng** (config B) + baseline_rule. Không RF/GBM/DL |
| Trách nhiệm LLM | chỉ giải thích bằng chứng đã truy xuất qua 13 intent read-only; mọi claim trỏ event_id; không sửa log/rule/exception, không chạy lệnh, không kill/quarantine; output bị R5 chấm |
| RAG có cần không | **Có, hẹp**: chỉ cho gói 3 (grounding tài liệu Falco/ATT&CK), BM25 baseline (D-043). Tra ATT&CK theo ID và mọi truy vấn có cấu trúc dùng logic/bảng, không RAG |
| Database | **Không** cho MVP: JSONL/CSV + manifest SHA-256. DuckDB/Parquet là hướng dài hạn |
| API framework | **Không có API mạng**: CLI + hàm Python in-process. FastAPI localhost chỉ khi R10 (m) được mở lại |
| Dashboard hay báo cáo tĩnh | **Báo cáo tĩnh** (`make report`, N6) |
| Mô hình triển khai | **Một VM, offline, batch**. Sensor do owner (sudo) vận hành; harness user-space không sudo. Docker image `--network none`, mount dữ liệu chỉ đọc (NOT TESTED) |
| Phạm vi MVP | **Gói 1**: harness hiện có + N6 + N1. **Gói 2**: N2 tĩnh. **Gói 3**: N3 + executor + R5 + N4 + N5 với agent giả lập. Ngoài MVP: R4 agent LLM, API, dashboard, model mới, runtime mới |
