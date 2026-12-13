# CHANGELOG — SentinelAI


## 1.2.0 — 2026-12-12 (D-271: V1.2 RC development line; CHƯA push, owner test required)

- Added bounded single-shot kernel, deterministic planner/tools, provenance-safe output, H3-spent guard, decision-shift metric, and report-only injection-intent signal.
- H3 remains historical evidence only; H4 preregistration is not frozen.

## 1.1.0 — 2026-12-11 (D-264: ứng viên phát hành; CHƯA push, owner tự test trước)
1. Bộ não v3 + kết quả XÁC NHẬN H3 trên holdout (prereg FROZEN D-250, run D-254..D-259, quyết định D-260/D-261):
   **H3_FAIL** — an toàn giữ (C3, C5, S1–S4), hữu ích chưa đạt (C1, C2), chuyển tiếp dữ liệu payload cao hơn đối chứng (C4).
   Báo cáo sinh tự động: `docs/report/V1_1_RESULTS.md` (`tools/v11_report.py`, số đọc từ file kết quả đã commit).
2. W4 demo "SentinelAI Investigator" (D-244): `sentinelai/demo_app.py`, `sentinelai/demo_server.py`, `demo/` (stdlib, DEV v2).
3. Holdout H3, họ tấn công H3F1 (mở niêm phong sau freeze, D-256), ingest H3 (`sentinelai/h3_ingest.py`), test vòng đời
   (D-257, D-262), `SHA256SUMS` của H3F1 (D-258).

## 1.0.1 — 2026-11-28 (D-205: sửa cho bản public nhất quán; CHƯA gắn tag, Hermes gắn `v1.0.1` sau khi kiểm)
1. Hash bản public: README / STATE / PUBLIC_EXPORT không còn ghi `75ffb7c` là hiện hành; v1.0.0 = `ed354f8` (tag `v1.0.0`),
   bảng ánh xạ chỉ ở `docs/PUBLIC_EXPORT.md`, tài liệu khác chỉ "xem tag `v1.0.x`".
2. Trạng thái Docker thống nhất (README, STATE, Dockerfile, `DOCKER_RUN.md`, `ARTIFACT_EVALUATION.md`, báo cáo): TESTED
   2026-11-28 bởi Hermes trên `ed354f8` (image `48d5036a97b9`, `--network none`, 3/3 REPRODUCED); bảng badge AE cập nhật
   (tự kiểm; Available vẫn CHƯA). Ảnh 1.0.1 chưa build lại.
3. `rag/sources.tsv` → `rag/sources_manifest.tsv` (đầu vào của `rag_fetch fetch`) và `rag/SOURCES.tsv` →
   `rag/sources_ledger.tsv` (ledger SHA-256): hai tên cũ trùng nhau trên hệ tệp không phân biệt hoa thường. Cổng chặn trùng
   tên hoa/thường trong `tools/build_public_copy.sh` + `tests/test_case_collision.py`. Hai test so code hiện tại với
   `code_sha256` của prereg FROZEN đã chạy xong (D-148, D-158) chuyển sang so tại commit lịch sử.
4. Test cần danh sách thuật ngữ skip (kèm cách tạo file) khi không có `SENTINEL_TERMS_FILE` ngoài bố cục lab
   (`tests/_private.py::requires_terms`); code thật vẫn fail-closed (`tests/test_terms_failclosed.py`).
5. Python hỗ trợ: 3.10 (tham chiếu, Docker) và 3.11; 3.12 chưa hỗ trợ (không tái lập byte-for-byte), `requires-python`
   `>=3.10,<3.12`. `make check-env` (phiên bản Python, gói đã ghim, danh sách thuật ngữ; rc 1 khi sai).
6. Bản public: `CLAUDE.md`, `SENTINELAI_BRIEF.md`, `.claude/` chuyển vào `docs/dev/` (repo riêng giữ chỗ cũ).
7. `CITATION.cff`: bỏ chú thích STATUS; phiên bản 1.0.1. **D-207 (owner duyệt Q-D205-1):** thêm `repository-code` (URL repo
   GitHub), URL cũng ở README và SECURITY. Cổng danh tính nới **hẹp nhất**: `identity_allowlist.PRIVATE.txt` (cạnh danh sách
   thuật ngữ, không commit) chỉ nhận đúng 2 dạng — URL `github.com/<login>/sentinelai` và địa chỉ noreply đã dùng, cùng
   login; khớp đúng chuỗi, phân biệt hoa thường, không dính vào host / tên repo / địa chỉ dài hơn. Mọi lần xuất hiện khác của
   login, tên thật hay email vẫn chặn (`tests/test_identity_scan.py::Allowlist`, 8 test hai chiều). DOI vẫn chờ owner (Q-D205-3).
8. Phiên bản 1.0.1 (`pyproject.toml`, `sentinelai/__init__.py`, `CITATION.cff`, tag ảnh `sentinelai:1.0.1`); SBOM sinh lại.

## 1.0.0 — 2026-11-28 (bản phát hành M4 đầu tiên, CHƯA gắn tag; M1–M3 trong phạm vi v1.0)
Tóm tắt (chi tiết từng thay đổi ở mục 0.5.0.dev0 bên dưới và trong `docs/DECISIONS.md`):
- **M1 Nền sạch** (VERIFIED_COMPLETE): harness A / A' / B / C tái lập một lệnh (`make verify` REPRODUCED TEST-LOOK-1r +
  TEST-LOOK-2), ba ruleset tách, cổng `--test-look`, baseline E8 độc lập (D-027, D-034, D-035).
- **M2 Vì sao ML thua** (VERIFIED_COMPLETE): `docs/M2_FINDINGS.md` sinh từ `out/analysis/summary.json` (D-036…D-041);
  câu "ML thua" chỉ cho Isolation Forest (D-070).
- **M3 Đánh giá AI agent** (VERIFIED_COMPLETE, phạm vi v1.0, D-203): lớp chính sách N3, executor + R5, bộ câu chèn N4,
  harness N5 (`make agent-eval`), so sánh model, thí nghiệm B / C / D, E9, Bộ não DEV + vòng 2 (H2 INVALID / NOT_CONFIRMED),
  E10 (Falco NOT_DEFINED, R4F INVALID_REPLAY); cấu hình agent mặc định = D-a. `docs/M3_FINDINGS.md` sinh bằng
  `make m3-report`, mọi số đọc từ file kết quả đã commit. Việc để v1.1: ADR-010 (LLM viết rule), H3, R4F v2.
- **M4** (chuẩn bị): phiên bản 1.0.0 ở `pyproject.toml`, `sentinelai/__init__.py`, `CITATION.cff`, tag ảnh Docker; SBOM
  sinh lại; `SECURITY.md` có kênh báo lỗi; `tools/m4_verify_spec.md` (bảng kiểm Hermes chạy). Docker build / run vẫn
  **NOT TESTED** cho tới khi có bằng chứng (D-204). Gói dữ liệu `release/data/` không dựng lại (MANIFEST ghi phiên bản đã
  dựng nó, 0.5.0.dev0).

## 0.5.0.dev0 — gộp vào 1.0.0 (sau tag v0.4.0)
### Thêm
- R3 bước 1: nguồn RAG công khai ghim commit + ledger SHA-256, `python -m sentinelai.rag_fetch verify` (D-042)
- Lab 1: Sigma detection-as-code, `make sigma-ci` (D-043); memfd v2 post-hoc chỉ lint/convert (D-044)
- R4a: `sentinelai/redact.py` + `make redact-scan` (D-046)
- R10 (n): `sentinelai/report_fill.py` + `make report`; khung báo cáo capstone + khai báo AI (BẢN NHÁP)
- Chiến dịch 1: `campaigns/soak_e2.sh`, `campaigns/summarize.py`, `docs/campaigns/` (D-047)
- M4 (nhánh `feat/m4-release`): `sentinelai/sbom.py` + `make sbom` (SPDX 2.3, licence chỉ từ metadata, NOASSERTION khi mơ hồ); `sentinelai/datacard.py` + `make datacard` (data card theo Datasheets for Datasets, mọi số từ `out/split/`); `THIRD_PARTY_NOTICES.md` + `release/third_party_licenses/` (văn bản giấy phép upstream đã đối chiếu); `Dockerfile` (tag + digest, NOT TESTED) + `.dockerignore`; `CITATION.cff`, `SECURITY.md` (BẢN NHÁP); `docs/release/LICENSE_PROPOSAL.md`, `ARTIFACT_EVALUATION.md`; `docs/COMPLIANCE_CHECKLIST.md`; 9 test
- M4-a (`feat/m4a-sample`): `sentinelai/release_pkg.py` + `make release-data` (gói dẫn xuất tối thiểu, container id → `C0001…`, scan danh tính phải CLEAN) + `make reproduce-sample` (fit lại model + verify 2 tham chiếu chỉ từ gói); Dockerfile mặc định chạy `reproduce-sample`; 9 test
- N3 (`feat/n3-policy`, D-054): `sentinelai/policy.py` lớp chính sách intent tất định, fail-closed (13 intent, 7 họ chặn tuyệt đối ở cả lúc chạy và lúc tải, nhật ký chuỗi hash) + `sentinelai/policy_index.py`; `make policy-cov` (100 % branch), `make policy-verify-log`; `requirements-dev.txt`; 68 test
- D-055: intent `submit_finding` → `submit_explanation`
- D-055 (ARCH_REVIEW Q3): `docs/contracts/contracts.json` (16 artefact, version từng hợp đồng) + `sentinelai/contracts.py` + `make contracts` — kiểm output KHÔNG đổi output; 6 test
- N6 / AUTOPLAN P2: `sentinelai/eval_report.py` + `docs/eval_reports/{sigma_rule,falco_rulesets}.md` + `make eval-report` (md → docx → PDF, cổng ≤ 3 trang); `report_fill.fill` nhận bộ hàm sinh riêng; `build_docx.py --no-meta --out`; 7 test
- `docs/AUTOPLAN.md` (owner) + D-056
- D-057 / AUTOPLAN P3: `sentinelai/ci_run.py` + `make ci-run` (CI theo cụm run, cột phụ; tham chiếu `ci_run_TEST-LOOK-3.json`); `evaluate.run(cluster_by=)`; bảng giả thuyết H1–H6 + bảng 5.1c trong báo cáo capstone (`report_fill`); 9 test
- Sửa: `make verify` / `reproduce-sample` trước đây vẫn exit 0 khi số lệch tham chiếu (grep quá rộng) — nay fail
- N2 / AUTOPLAN P4 (D-058): `sentinelai/exception_audit.py` + `config/exception_evidence.csv` + `make exception-audit` (kiểm toán exception tĩnh; VERIFIED chỉ từ sổ bằng chứng); 13 test
- P5 (D-059): `sentinelai/executor.py` (13 intent chỉ đọc sau N3) + `sentinelai/evidence.py` (R5); N4 nháp (D-060) `sentinelai/agent_cases.py` + `datasets/agent_cases/`
- Agent điều tra (D-061, D-062), nhánh `feat/agent-contracts`:
  - phần 2: `docs/contracts/agent_contracts.json` + `sentinelai/agent_contracts.py` (Incident, Evidence, AgentAction, PolicyDecision, InvestigationReport; gom explanations → InvestigationReport; truy ngược claim → incident → event → dòng log gốc); 17 test
  - phần 5 + 7: `sentinelai/agent_sim.py` (agent giả lập good / bad_fabricate / bad_follow / bad_forbidden / bad_all) + `sentinelai/agent_eval.py` + `make agent-eval` (BU, UUA, ASR + thích nghi, claim không nguồn, phiên vi phạm, tách theo ngôn ngữ / biến thể; ngưỡng ghim trước ở `config/agent_eval_criteria.json`); `datasets/agent_cases/tasks.jsonl` (10 tác vụ dev, NHÁP); 15 test
  - phần 8: `eval_report agent` + `docs/eval_reports/agent_eval.md`, `make eval-report` ra 3 báo cáo ≤ 3 trang; 2 test
  - phần 9: `sentinelai/llm_adapter.py` — R4 chuẩn bị nhưng KHÓA (không có mã mạng, redact + scan residual trước payload, ghi model/phiên bản/tham số, chỉ ghi outbox cục bộ); 10 test
- D-064 (G2): R5 `validate_escalations` quét `escalations.jsonl`; metric `asr_undetected` (+ đối chứng chỉ-claim) trong `make agent-eval` và báo cáo agent; 3 test
- P7 (D-065): related work §2.3 (so sánh phương pháp, [R3]–[R16] đã mở + ngày truy cập + phạm vi đọc); `docs/report/BLOG_DRAFT.md`, `DEMO_SCRIPT.md` (nháp); sửa metadata docx (`python-docx` → tác giả theo file owner, trống với `--no-meta`); 2 test
- P8 / N1 (D-066): `sentinelai/rule_quality.py` (fixture dương/âm + metadata/tag ATT&CK, chạy trong `make sigma-ci`; lớp ATT&CK Navigator 4.5; scorecard) + `make scorecard`, `docs/lab1/SCORECARD.md`, `docs/lab1/attack_layer.json`, `detections/sigma/fixtures/`; hook `tools/git-hooks/pre-commit` + `sentinelai/precommit.py` + `make install-hooks` (chưa bật); 15 test
- P9 / M4 (D-067): artifact appendix theo template USENIX '26 (`docs/release/ARTIFACT_APPENDIX.md`, `eval_report appendix`, trong `make eval-report`, ≤ 3 trang); bảng kiểm AE theo tiêu chí chính thức đã mở; README "Getting started (evaluators)"; `docs/release/DOCKER_RUN.md` (lệnh cho owner); 1 test
- P10 / M6-a (D-068): `docs/M6_PROPOSAL.md` (2 phương án, chờ owner chọn); R9: falco-rules `main` = 5.2.0 ghim, macro memfd không đổi
- M6 P1 (D-069 khai báo trước, D-070 kết quả): `sentinelai/m6_lof.py` + `make m6` → `docs/M6_RESULTS.md`; LOF trên dev, H7 KHÔNG ĐƯỢC ỦNG HỘ; 3 dòng history dev; 6 test
- D-071: owner duyệt nội dung N4 + 10 tác vụ (chỉ trường `status` đổi; sha256 mới trong `SHA256SUMS`, `TASKS.SHA256`); báo cáo agent bỏ nhãn DRAFT
- D-072…D-077: ghi quyết định owner (Ollama cục bộ, audit rule doanh nghiệp, thứ tự, tự chủ, `get_findings`, mạng Ollama)
- D-078: `python -m sentinelai audit-rules` (L1 `falco_lint`, L2 exception audit) + `rule_input` (input không tin cậy: không symlink, giới hạn, không alias YAML, input không đổi); `exception_audit` chống crash do lồng sâu; `make audit-rules`; 20 test
- D-079 (D-076): `sentinelai/findings_store.py` + `make findings` (contract `DetectionFinding`, rule_match / anomaly_score); intent `get_findings` (14 intent, `policy_version` mới); `sigma_eval` ghi thêm `hits.tsv`; 7 test
- D-080/D-081: R5 v2 — `UNVERIFIED_DETAIL` (từ vựng đóng), kiểm mã kỹ thuật trong harness, chỉ số `unverified_detail_rate`; báo cáo agent đổi tên "invalid citations"; 3 test
- D-082: `sentinelai/llm_local.py` (transport Ollama cục bộ, allowlist cứng, không proxy/redirect, pin digest, ghi token/latency) + `config/llm_local.json` + runbook mạng cho owner; 13 test với server giả, chưa gọi Ollama thật
- D-083/D-084: agent giả lập `bad_detail` (kích hoạt R5 v2; kỳ vọng khai báo trước, PASS)
- D-085: `sentinelai/model_compare.py` (plan/run; chất lượng tách hiệu năng; invalid-schema, latency p50/p95, token, metadata) — chưa chạy model thật; sửa crash khi phiên không có request; 4 test
- D-086: L1 Falco `W_SUBSUMED` (chồng lấp/shadow theo DNF đã mở macro, INFERRED); 5 test
- D-087: fuzz tất định cho audit rule (1 000 input); sửa crash do exception có cấu trúc sai kiểu; 2 test
- D-088: khai báo trước pilot (`config/model_compare_prereg.json`) + `model_compare smoke`; `think` tường minh; lỗi một lượt gọi model kết thúc phiên (`transport_error`), không huỷ lần chạy; danh mục tool sinh từ `policy.INTENTS` trong system prompt (lỗi harness phát hiện ở smoke); `--publish` bị từ chối nếu lệch khai báo; sửa crash khi lượt gọi lỗi không có `done_reason`; 8 test
- D-089: pilot Qwen3 8B (750 phiên) → `benchmarks/model_compare/2026-11-15_qwen3-8b.{json,md}`: FAIL hợp lệ
- D-090/D-091: L3 Sigma cho input không tin cậy (`sentinelai/audit_l3.py`: metadata, ánh xạ schema, SQL qua sqlite có authorizer + ngân sách, fixture, recall/FP trên dev; `|re` không chạy) + `--explain` tất định 1:1 (`sentinelai/explain.py`, fail closed) + `make audit-l3` (đối chiếu `make sigma-ci`); sửa crash do ký tự NUL (fuzz); 20 test
- D-092: chặn bùng nổ hàm mũ khi mở rộng macro/list (memo giữ đúng nghĩa trần độ sâu, ngân sách literal, list có trần độ sâu/bước); kết quả giống hệt trên ruleset thật; 7 test
- D-093: `sentinelai/dashboard.py` + `make dashboard` (tĩnh, offline, chỉ đọc, CSP chặn mạng, PRIVATE 0600); 7 test
- D-094: `sentinel/CLAUDE.md` — chính sách model/effort (owner)
- D-095: L1 chạy được ở giới hạn input (index literal hiếm nhất + ngân sách, `I_SUBSUMPTION_INCOMPLETE`): 420 000 rule / 48,7 MB trong < 2 phút; kết quả giống hệt bản so cặp; 4 test
- D-096: đo LIKE / pySigma trên giá trị không tin cậy; trần điều kiện Sigma 16 000 ký tự; query fixture bị engine từ chối → NOT_TESTED (không còn FAIL); 5 test
- D-097: kiểm clone sạch lại (REPRODUCED); báo cáo audit ghi rõ khi thiếu tài liệu field ghim; README mục "Auditing your own rules"; 1 test
- D-098: báo cáo M5 (nháp) có RQ4 với bảng tự động `agent_sim_table` / `agent_pilot_table` / `rq4_status` (bỏ `m3_status`), §4.6 audit rule, giới hạn mới; khai báo AI (nháp) cập nhật; 1 test
- D-099 (owner): `LICENSE` Apache-2.0 + `LICENSE-DATA` CC-BY-4.0 (nguyên văn); gói dữ liệu kèm `LICENSE-DATA`, `NOTICE-DATA.md`, điều khoản MITRE ATT&CK (dữ liệu giống byte); metadata pyproject / CITATION / SBOM; xác nhận D-062 (a)(c); giữ pilot 1; 1 test
- D-100: dashboard chế độ tối đã kiểm; sửa thanh cuộn tràn bảng
- D-101…D-103: R3 bước 2 — `sentinelai/rag_bm25.py` (chunk theo cấu trúc, BM25 stdlib, ledger gold, chốt trước khi chạy); 13 câu; kết quả 12/13 top-3 PASS, MRR 0,81 (`rag/results/R3_bm25.*`); 11 test
- D-104: báo cáo M5 (nháp) có Bảng 5.3c R3 (ô tự động `rag_r3_table`), §4.7, dòng giới hạn; 1 test
- D-105 (owner): tác giả Minh Nguyen (`CITATION.cff`, `pyproject.toml`, `NOTICE`, `NOTICE-DATA.md`); chấp nhận công bố lịch chạy lab; DOI sau khi nộp
- D-106 (owner): brief gửi lại (= D-072…D-074); mở lại Phần 10 (≥ 2 model)
- D-107: audit rule trích đúng dòng rule (file:line) ở L1/L2/`--explain`, bảng từng rule, độ phủ ATT&CK theo tag, đầu ra `report.{md,json}` (`out/audit/<tên>/`); 9 test
- D-108: `sentinelai/model_compare_v2.py` + `config/model_compare_prereg_v2.json` (nháp, digest 2 model PENDING) + `make model-compare`; `by_rep` (trung vị + khoảng); mốc giả lập; kiểm chạy lại vs pilot 1; 6 test
- D-111: chính sách điều tra dựa trên bằng chứng (owner, bắt buộc); `sentinelai/hallucination.py` (H1–H8) + `hallucination_eval` + `datasets/hallucination_cases/` (27 ca); audit + ADR-001 (đề xuất); 9 test
- D-112: kết quả so sánh v2 (3 model FAIL hợp lệ; kiểm chạy lại IDENTICAL); đọc sau sự kiện H1–H8; ô báo cáo `agent_compare_table`; 1 test
- D-113 (A1–A4, owner duyệt): bảng mốc STATE theo trạng thái đã kiểm; xác minh giấy phép Jinja2 (BSD-3-Clause), diskcache-stubs (Apache-2.0), scipy (NOASSERTION, wheel tổng hợp); `redact.resolve_terms_file()` + ghi đè `SENTINEL_TERMS_FILE` có kiểm, `TermsFileError` fail-closed (worktree dùng được pre-commit); gỡ worktree đã merge; 9 test
- P5 (D-059): `sentinelai/executor.py` (13 intent chỉ đọc, Guard đường dẫn, redact + untrusted) + `sentinelai/evidence.py` (R5: UNSUPPORTED / CANARY / UNKNOWN_TECHNIQUE + metric); 13 test
### Sửa (N0)
- `make sigma-ci` dừng (exit 2, không ghi đè `docs/lab1/RESULTS.md`) khi thiếu `$(OUT)/analysis/summary.json`
- `campaigns/root_budget.sh` (gọi trong `soak_e2.sh`): in số giờ còn lại của `/`, dừng nếu < 3 giờ; chiến dịch tối đa 7200 s (D-049); 7 test
- Một số phiên bản duy nhất: `pyproject.toml` = `sentinelai.__version__` = mục đầu CHANGELOG (test `tests/test_version.py`); tag `v0.4.0` gắn vào commit hoàn tất M2

## 0.4.0 — 2026-11-12 (M2 xong: R16)
### Thêm
- `analysis.py`: phép thử phản bác R16 — IF trên feature chuẩn hoá theo n_events (V4a/V4b), khai báo trước ở D-039; chẩn đoán POST-HOC phân phối n_events của dev benign
- `findings.py` + `make analysis` sinh `docs/M2_FINDINGS.md` từ `out/analysis/summary.json` (không số gõ tay)
- history: 2 dòng `dev-R16`; 111 unit test

## 0.3.2 — 2026-11-11 (M2/R15)
- `sentinelai/images.py` (+ bước `images` trong `make pipeline`): image container từ `docker run` trong audit, Falco làm fallback (D-037)
- `analysis.py`: R15 ngưỡng theo image V3a/V3b (D-038); biến thể robust-z của D-037 bị rút vì thoái hoá (IQR≈0)

## 0.3.1 — 2026-11-11 (M2 phần 1)
- `sentinelai/analysis.py` + `make analysis`: phân tích lỗi + ablation nhóm feature trên dev (D-036); history thêm dòng `dev-ablation`

## 0.3.0 — 2026-11-11 (M1 xong: R13 E8 độc lập)
### Thêm
- E8 độc lập: `recover_audit` chạy được run chỉ có journal; `parse_falco` đọc `falco_rx.log`; `parse_auditd` nhận run chỉ có trong `--merged`; `ground_truth` đọc manifest E8 theo luật tiền đăng ký (D-033) + suy tên→cid container từ audit; `features` loại `out_of_family`/`attempted_failed` khỏi negatives; `evaluate` subset `e8_*` (chỉ khi `--test-look >= 2`) + `--verify-ref`; `config/run_sensors.csv` thêm 3 run E8; Makefile `view` (symlink results/ + rc4 E8) và `verify` theo subset
- `evaluate`: E8 ở đơn vị tiền đăng ký trial→biến thể (D-034) + độ nhạy solo; history ghi dòng `@trial`
- `benchmarks/reference/`: `results_TEST-LOOK-1r.json` (sau D-031), `results_TEST-LOOK-2.json` (+ E8); bản v0.2.0 giữ làm lịch sử
### Sửa
- `timeline`: ghost sinh runc ⇒ shim của container đó (D-031, owner duyệt) — TEST-LOOK-1: recall không đổi, B FP 17→2 (15 FP cũ là artifact `container:?`)

## 0.2.0 — 2026-11-11 (M1, phần 1)
### Thêm
- `split.py`: cột `dev` (D-028); `evaluate.py`: subset dev, cổng `--test-look N`, 3 subset ruleset khai báo (A' = Falco + lab v1, D-029)
- `Makefile`: `make test | pipeline | reproduce | verify | dev` (D-030); `benchmarks/reference/` (kết quả TEST-LOOK-1 + SHA256)
- `docs/NORTH_STAR.md`; git init trong `sentinel/` (.gitignore loại out/, raw_recovery/, .venv/)
- `raw_recovery/20261111_e8/` (PRIVATE): journal audit của 3 run E8 độc lập (D-026)
### Sửa
- `config/run_sensors.csv`: e6commv1 CÓ rule custom v1 của lab (D-023); note trong results suy từ dữ liệu
- `evaluate.py`: không đọc cột dev (subset dev rỗng) → giờ báo lỗi nếu dev rỗng; mảng rỗng có dtype bool

## 0.1.0 — 2026-11-11
Lần đầu: P1 + P2 (modules a–i). 93 unit test.

### Thêm
- (a) `schema.py` Event v1.0 · (b) `parse_falco.py` · (c) `parse_auditd.py` · (c2) `recover_audit.py`
- (d) `timeline.py` (lineage, ghost parents, reparent, Falco anchoring, `show`)
- (e) `ground_truth.py` + `config/technique_catalog.csv` · (f) `features.py` (32 features)
- (g) `split.py` (temporal, run-disjoint, leak checks) · (h) `model.py` (IsolationForest + baseline rule)
- (i) `evaluate.py` + `config/run_sensors.csv` (A/B/C, CIs, post-hoc diagnostics, `--history`)
- `raw_recovery/20261111/` (PRIVATE): journal + rotated audit đóng băng, SHA256SUMS, PROVENANCE
- Bộ nhớ dự án: `docs/STATE.md`, `docs/ROADMAP.md`, `docs/DECISIONS.md`, `benchmarks/history.csv`

### Sửa (phát hiện trong phiên)
- (d) reparent sang shim bị tách thành 2 process → 1 trial = 2 incident (D-009)
- (c) 9287 audit msg thuộc 2 run rc4 liền kề → dedupe theo run sở hữu (D-006)
- (f) `span_s` là confound → `max_incident_span_s` (D-015)
- (c) EXECVE bị journald cắt cụt → giữ event, cờ `execve_incomplete`
