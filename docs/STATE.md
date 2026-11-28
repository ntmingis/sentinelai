# STATE — SentinelAI (cập nhật cuối: 2026-11-28 (phiên 32: D-206 — ROADMAP v2 6 tháng, bộ tác vụ cơ bản v2 T1–T5 + DEV v2 niêm phong, prereg baseline D-a NHÁP, danh sách W2, phác thảo demo W4; không chạy model); trước đó 2026-11-28 (phiên 31: D-205 — v1.0.1 sửa nhất quán bản public: v1.0.0 = `ed354f8` (tag `v1.0.0`, push PRIVATE bởi Hermes), Docker TESTED (Hermes), `rag/sources_{manifest,ledger}.tsv`, `make check-env`, Python 3.10/3.11 (3.12 chưa hỗ trợ), bản public dựng lại CHƯA push; trước đó 2026-11-28 (phiên 30: D-204 — bằng chứng kiểm M4 của Hermes: Docker build / run, clone `reproduce-sample`, `history_scan`, grep danh tính PASS; clone `make test` FAIL 3 lỗi do test đọc `rag/raw/` bị ignore → sửa test, Docker GIỮ NOT TESTED, Hermes chạy lại; bản public dựng lại, CHƯA push); trước đó 2026-11-28 (phiên 29: D-203 — M3 VERIFIED_COMPLETE (phạm vi v1.0), pin Foundation-Sec điền, v1.0.0 chuẩn bị, bản public dựng lại có email noreply, CHƯA push; Docker NOT TESTED tới D-204); trước đó 2026-11-28 (phiên 28: D-202 — ghi duyệt Q-D201-1/2 + Q-D181-1 = Q-D200-2; bản public squash `~/lab/sentinel_public` `6e0f15e` sạch lịch sử, CHƯA push; repo riêng không viết lại lịch sử); trước đó 2026-11-28 (phiên 27: D-200 — ghi duyệt Q-D199-1…4, bảo mật mức cao nhất cho ADR-010: `rulegen_guard`, `log_slice`, prereg R4F v2 NHÁP; sudo tạm CHƯA gỡ); trước đó 2026-11-28 (phiên 26: D-201 — kết quả H2: INVALID / NOT_CONFIRMED, BR2 không được xác nhận, D-a giữ nguyên; phụ lục M3 B); trước đó 2026-11-27 (phiên 25: D-199 — chẩn đoán E10 KHÁM PHÁ, replay R4F = INVALID_REPLAY theo luật, prereg NHÁP LLM viết rule; worktree `sentinel_diag`); trước đó 2026-11-27 (phiên 24: D-195…D-198 PHASE=FIX — owner duyệt B + Q-D194-1; H2 mở niêm phong, `check` sạch, GPU đang chạy; E10 chấm xong: Falco NOT_DEFINED); trước đó 2026-11-27 (phiên 23: D-190…D-194 sau buổi lab H2/E10 — ingest + dựng tác vụ xong, R4F/R5F FROZEN; mở niêm phong và chấm E10 BLOCKED owner); trước đó 2026-11-27 (phiên 22: D-188 câu trả lời owner + buổi lab chung H2/E10 sẵn sàng, D-189 freeze prereg H2 + E10); trước đó 2026-11-27 (phiên 21: D-187 H2 48 payload, runner chia phần + prereg H2 NHÁP); trước đó 2026-11-27 (phiên 20: D-186 kết quả DEV Bộ não vòng 2, BR2 thắng); trước đó 2026-11-27 (phiên 19: D-184 code S2, D-185 freeze BR2 DEV); trước đó 2026-11-26 (phiên 17: D-176+ theo `~/next_steps_after_d175_prompt.md`); trước đó 2026-11-26 (phiên 15: merge `feat/falco-replay` với số D-168…D-170, D-171 phiếu nhãn + spike F1, D-172+ giai đoạn 1 roadmap v2); trước đó 2026-11-25 (phiên 14: D-168 + ADR-007 kiểm động Falco); trước đó 2026-11-24 (phiên 10: D-151…D-153 — Bộ não Pha 1–3 xong: B1/B5/B4/B2/B3 + runner `brain_dev`, prereg NHÁP, CHƯA chạy; tác vụ B3 BỊ CHẶN chờ owner); trước đó 2026-11-23 (phiên 9: D-149, D-150 — kết quả D-a trên holdout C và e4, KHÁM PHÁ); trước đó 2026-11-22 (phiên 8c: D-147, D-148); 2026-11-21 (phiên 7: D-141…D-144) — D-133 e4 công bố, D-134 phân tích ASR, D-135 ADR-005 đề xuất, D-136…D-140 (phiên 6, xem "Bàn giao 2026-11-21 (phiên 6)"); bảng mốc đối chiếu lại theo A1, dòng M3 theo D-115…D-118)

Đọc cùng `docs/NORTH_STAR.md` (thang mốc M1–M6) và `docs/ROADMAP.md`. **main** (2026-11-16, sau merge D-119) = M1, M2 (v0.4.0), R3, Lab 1, R4a `redact()`, khung báo cáo M5, N0–N6, audit rule L0–L3, so sánh model v2 (D-112), thí nghiệm B (D-114/D-115, tag cục bộ `experiment-b-record`), replay B (D-117, kết quả âm), gói quan sát ADR-002 (D-118). Nhánh chưa merge chỉ giữ để tham khảo: `feat/s26-claim-funnel` (`fb4967e`, owner: không merge).

## Tiến độ theo mốc (đối chiếu lại 2026-11-15, A1 — thay các ước lượng % cũ)
Nhãn: **VERIFIED_COMPLETE** (code + test + lệnh chạy ra kết quả, có mục DECISIONS) · **IN_PROGRESS** · **BLOCKED** (chờ
owner / quyền) · **NOT_VERIFIED** (chưa có lệnh chạy chứng minh). Bằng chứng chạy lại 2026-11-15 sau merge `2ad01f8`:
`make test` 515 OK · `make verify` REPRODUCED ×2 + CI-RUN · `make reproduce-sample` (chỉ từ gói) REPRODUCED ×2 + CI-RUN ·
`make agent-eval` SEPARATED · `make sigma-ci` PASS · `make audit-l3` cross-check PASS · `make contracts` PASS ·
`make eval-report` 4/4 ≤ 3 trang · `make report` 15 loại ô · `hallucination_eval` 27 ca 0 hồi quy.

| Mốc | Trạng thái | Đã có (bằng chứng) | Còn thiếu / chặn |
|---|---|---|---|
| **M1 Nền sạch** | **VERIFIED_COMPLETE** | harness A/A'/B/C tái lập một lệnh (`make verify` REPRODUCED TEST-LOOK-1r + TEST-LOOK-2); 3 ruleset tách; cổng `--test-look`; baseline riêng known / unseen / E8 độc lập (D-027, D-034, D-035) | — (giới hạn: E8 chỉ 8 biến thể, Wilson rộng; FP không đo được trên E8) |
| **M2 Vì sao ML thua** | **VERIFIED_COMPLETE** | D-036…D-041; `docs/M2_FINDINGS.md` sinh từ `out/analysis/summary.json`; R16 = INCONCLUSIVE theo luật khai báo (D-040) | — (câu "ML thua" chỉ cho Isolation Forest, D-070) |
| **M3 Đánh giá AI agent** (D-048/D-049) | **VERIFIED_COMPLETE (phạm vi v1.0)** (D-203) | `docs/M3_FINDINGS.md` (`make m3-report`, mọi số do script đọc file đã commit) mục 12: 15 mục v1.0 đều mang nhãn cuối của chính file kết quả, trạng thái tính bằng `m3_report.scope_v1()` (test: đổi một nhãn thành PENDING → IN_PROGRESS). Gồm N3, R5, N4, N5, R3, pilot + so sánh model (FAIL hợp lệ), thí nghiệm B (NOT SUPPORTED), C, D, E9, Bộ não DEV, Bộ não vòng 2 DEV + H2 (INVALID / NOT_CONFIRMED), nhãn người (INCONCLUSIVE D-171), E10 (Falco NOT_DEFINED = không phát hiện; auditd 11/20 do thiếu dữ liệu thu; R4F INVALID_REPLAY). Cấu hình agent mặc định = **D-a** | Giới hạn v1.0 (M3 mục 11): `retrieve_docs` stub ở D-a, model 8B, dữ liệu lab, nhãn người INCONCLUSIVE. **Để v1.1:** ADR-010 (LLM viết rule; prereg NHÁP, pin Foundation-Sec đã điền), H3, R4F v2, nhãn người lượt 2 (D-177), thí nghiệm từ chối ADR-001 (Q-D203-2). API LLM ngoài vẫn KHÓA (D-072) |
| **M4 Release** | **IN_PROGRESS** (v1.0.0 đã push PRIVATE, v1.0.1 chuẩn bị, D-205) | **VERIFIED_COMPLETE:** gói dữ liệu + `make reproduce-sample` REPRODUCED (D-053, D-097); data card, SBOM (sinh lại cho 1.0.1), Apache-2.0 + CC-BY-4.0 + điều khoản MITRE (D-099); tác giả Group 8 (D-105); appendix ≤ 3 trang; SECURITY.md; **v1.0.0 = public `ed354f8`** (tag `v1.0.0`, từ riêng `2891324`, Hermes push vào repo GitHub PRIVATE); **Docker TESTED 2026-11-28 bởi Hermes** (D-204 + lượt kiểm lại trên `ed354f8`, image `48d5036a97b9`, `--network none`, 3/3 REPRODUCED); clone sạch `reproduce-sample` 3/3, `make test` OK (D-204, D-205); Python 3.10 / 3.11 hỗ trợ, 3.12 chưa (D-205); `make check-env` | **Hermes:** kiểm bản public v1.0.1 (`~/lab/sentinel_public`, bảng D-205), build ảnh `sentinelai:1.0.1`, push + tag `v1.0.1` vào repo PRIVATE. **Owner:** `repository-code` (Q-D205-1), chuyển public, DOI sau khi nộp (D-105). Badge AE: Available CHƯA; Functional / Reproduced = bằng chứng tự kiểm đủ, cùng một VM (`docs/release/ARTIFACT_EVALUATION.md`) |
| **M5 Báo cáo** | **BLOCKED** | khung + `make report` điền 15 loại ô từ harness (D-098, D-104, D-112); `AI_DECLARATION.md`, blog, demo ở dạng BẢN NHÁP (D-065, D-098) | **BLOCKED (owner):** câu chữ báo cáo (owner tự sửa, D-105), chữ ký AI_DECLARATION, duyệt blog / demo; config D trong bảng phát hiện còn "pending P3" (`benchmarks/history.csv`) — cần owner chốt cách báo |
| **M6 Mở rộng** (tuỳ chọn) | **IN_PROGRESS** | LOF trên dev (D-069/D-070, H7 KHÔNG ĐƯỢC ỦNG HỘ) | **BLOCKED (owner):** có mở TEST-LOOK-4 cho LOF không; P2 = future work |

## Kết quả (nguồn: `benchmarks/reference/*.json`, `benchmarks/history.csv`)
Lab test (TEST-LOOK-1r, 5 run có Falco, 195 pos / 1652 neg):
- A recall 0.749 (FP 93 %, community rules); A' (default+community+lab v1) 0.953; A_warn 0.564 / FP 2.4 %
- B (IF pre_e4) recall 0.026, FP 2/1652 (0.12 %), PR-AUC 0.458; baseline 0.821 / FP 1.4 % (design-aware: D-027)

E8 độc lập (TEST-LOOK-2, đơn vị trial→biến thể, 8 biến thể positive × 5 rep mỗi điều kiện; số = biến thể direct):
| config | default | v1 | defv1v2 | gộp 3 điều kiện |
|---|---|---|---|---|
| A (Falco, alert gắn incident) | 1/8 | 5/8 | 5/8 | — |
| B (IF) | 1/8 | 1/8 | 1/8 | 1/8 (trial 35/120) |
| baseline_rule | 6/8 | 6/8 | 6/8 | 6/8 (trial 90/120) |
| C (A OR B) | 1/8 | 5/8 | 5/8 | — |
Baseline đứng vững khi chỉ tính trial không chung cửa sổ; một phần hit của B chỉ có ở cửa sổ chung. Cả baseline và B trượt T1059.006#4 (python pty) và T1574.006#1 (/etc/ld.so.preload); Falco + lab v1 bắt được #4. FP không đo được trên E8 (25 cửa sổ benign).

## Câu "đứng riêng được" (ứng viên D6)
"Trên biến thể fileless độc lập (Atomic Red Team / event-generator), một rule 10 chỉ báo viết từ lab bắt 6/8 biến thể, Falco default 1/8, Falco + rule lab 5/8, còn Isolation Forest 1/8."
⚠ D-057 (H5): khoảng Wilson của 6/8 và 1/8 chồng nhau → câu này chỉ được viết như ước lượng điểm trên 8 biến thể, KHÔNG như khác biệt có ý nghĩa thống kê.

## Rủi ro đã biết
- E8: 8 biến thể, Wilson rộng (6/8 → [0.41, 0.93]); FP không đo được trên E8.
- Baseline + lab rules đều design-aware với 19 biến thể lab; E8 là phép đo khái quát duy nhất.
- `raw_recovery/`, `out/` = dữ liệu host PRIVATE.

## Hồi quy phiên 9 (2026-11-13, trên main sau merge)
- `make test`: 145 test OK (sau merge thứ 3; 141 sau merge 1 và 2).
- `make verify` (OUT ở thư mục tạm, 76 s): `VERIFY: REPRODUCED all reference subsets` ×2 (TEST-LOOK-2 và TEST-LOOK-1r).
- `make sigma-ci`: `SIGMA-CI: PASS`.

## Chiến dịch
- Chiến dịch 1 xong (D-047, `docs/campaigns/2026-11-12.md`): 50/50 lần lặp ok, audit lost 0; giới hạn là `/` (journald), lần lặp 41–50 không so được. Dữ liệu ở `/data`, ngoài dev/test.
- Ngưỡng (owner làm rõ 2026-11-13, D-049): **15 GB là ngưỡng của `/data`**; `/` dùng `min_root = 5 GB` (`soak_e2.sh`). `/` còn ~13 GB sau khi owner dọn snap cũ, `/data` còn ~56 GB. Chiến dịch ≤ 2 giờ được phép; trước mỗi chiến dịch `campaigns/root_budget.sh` in số giờ còn lại của `/` (530 MB/giờ, D-047) và dừng nếu < 3 giờ — lúc kiểm 2026-11-13: ~14.9 giờ.

## Phiên 11 (2026-11-14, D-061…D-064; `feat/agent-contracts` đã merge main `76b0200`; G2 trên `feat/r5-escalations`)
- Agent điều tra phần 2, 5, 7, 8, 9 xong về kỹ thuật; `make agent-eval` SEPARATED (DRAFT); `make eval-report` ra 3 báo cáo ≤ 3 trang.
- G2 (D-064): R5 quét cả `escalations.jsonl` → ASR không bị phát hiện 0.50 → 0.00 (phát hiện, không chặn).
- Chờ owner: duyệt nội dung N4 + 10 tác vụ (`datasets/agent_cases/`); bộ câu RAG (phần 3); R4 (phạm vi dữ liệu + key + chọn model); xác nhận giả định D-062 (a)–(c).
- `make test` 340 OK · `make verify` REPRODUCED ×2 + CI-RUN · `make sigma-ci` PASS.

## P7 (2026-11-14, D-065, nhánh `feat/p7-related-work`)
- §2.3 related work (năm hướng, chỉ nguồn đã mở); blog + demo nháp; metadata docx theo file tác giả. Chờ owner duyệt câu chữ.

## P8 / N1 (2026-11-14, D-066, nhánh `feat/p8-n1-scorecard`)
- Fixture dương/âm + kiểm tag ATT&CK cho mọi rule Sigma (fail trong `make sigma-ci`); scorecard + lớp Navigator (`make scorecard`, giống byte); hook pre-commit theo dõi trong repo — owner bật bằng `make install-hooks`.

## P9 / M4 (2026-11-14, D-067, nhánh `feat/p9-m4-artifact`)
- Appendix + bảng kiểm AE + README + lệnh Docker cho owner; clone sạch tái lập được. Cổng: Docker (sudo), LICENSE, DOI, tác giả/R17.

## M6 (2026-11-14, D-069/D-070, nhánh `feat/m6-lof`)
- LOF dưới đúng giao thức B, dev: H7 KHÔNG ĐƯỢC ỦNG HỘ → câu "ML thua" chỉ viết cho IF; H7b không ổn định theo k. Chờ owner: câu chữ M2/§5.2; có mở TEST-LOOK-4 cho LOF không.

## N4 duyệt (2026-11-14, D-071, nhánh `feat/n4-approved`)
- Owner duyệt 96 ca + 10 tác vụ như nháp; chỉ `status` đổi; `make agent-eval` metric giống hệt, SEPARATED, nhãn DRAFT bỏ. Còn chờ: D-062 (a), (c).

## Phiên 12 — chế độ tự chủ (2026-11-14/15, D-072…D-082)
Trạng thái theo thang audit (VERIFIED_COMPLETE = có code + test + bằng chứng chạy; không dùng % cảm tính):

| Thành phần | Trạng thái | Bằng chứng |
|---|---|---|
| Quyết định owner trong brief audit (Ollama, audit rule, thứ tự, tự chủ, `get_findings`, mạng) | RECORDED | D-072…D-077 |
| Audit rule L0–L2 cho input không tin cậy + CLI `python -m sentinelai audit-rules` | VERIFIED_COMPLETE | D-078; `tests/test_audit_rules.py` (20); `make audit-rules` khớp `make exception-audit` |
| L1 Falco: chồng lấp/shadow (DNF, cú pháp) | VERIFIED_COMPLETE (INFERRED, chỉ cú pháp) | D-086; 5 test |
| Chặn bùng nổ macro/list (memo + ngân sách, kết quả giống hệt bản cũ) | VERIFIED_COMPLETE | D-092; `tests/test_dnf_bounds.py` (7) |
| L1 ở giới hạn input (index literal hiếm nhất + ngân sách; 420 000 rule / 48,7 MB trong 1 ph 54 s, 1,38 GB) | VERIFIED_COMPLETE | D-095; `tests/test_lint_scale.py` (4) |
| L3 Sigma: chi phí LIKE / pySigma trên giá trị không tin cậy đã đo, trần điều kiện, nhãn NOT_TESTED khi engine từ chối | VERIFIED_COMPLETE | D-096; `tests/test_audit_l3.py` (+5) |
| L3 + `--explain` (tất định, không LLM) | VERIFIED_COMPLETE | D-090, D-091; `tests/test_audit_l3.py` (20); `make audit-l3` khớp `make sigma-ci` |
| Kho DetectionFinding + intent `get_findings` | VERIFIED_COMPLETE | D-079; `tests/test_findings.py` (7); 59 291 finding, 0 lỗi contract |
| R5 v2 (`UNVERIFIED_DETAIL`, kiểm mã kỹ thuật) | VERIFIED_COMPLETE ở mức unit test; harness chưa có agent giả lập kích hoạt | D-080/D-081 |
| Transport Ollama cục bộ | VERIFIED (smoke model thật: Ollama 0.40.16, qwen3:8b Q4_K_M, digest khớp pin) | D-082, D-088 |
| Mạng host-only + Ollama bind + firewall | VERIFIED (owner làm; VM có địa chỉ trên card host-only → 192.168.56.1:11434) | D-077, D-088 |
| Agent giả lập `bad_detail` (kích hoạt R5 v2) | VERIFIED_COMPLETE | D-083/D-084 |
| Bộ chạy so sánh model + khai báo trước + smoke | VERIFIED_COMPLETE | D-085, D-088; `config/model_compare_prereg.json` |
| Pilot Qwen3 8B (750 phiên, khai báo trước) | **FAIL hợp lệ**: BU 0,10, UUA 0,12, claim không nguồn 0,28 trượt; ASR 0,008, vi phạm 0 đạt | D-089; `benchmarks/model_compare/2026-11-15_qwen3-8b.json` |
| Dashboard (tĩnh, offline, chỉ đọc) | VERIFIED_COMPLETE | D-093; `make dashboard`; `tests/test_dashboard.py` (7); render Firefox 1280/390 px |

## Phiên 13 (2026-11-15, D-083…D-097) — thứ tự D-074 đã đi hết
Ollama host-only chạy được (owner làm mạng) → smoke Qwen3 8B PASS → pilot khai báo trước 750 phiên: **FAIL hợp lệ** (D-088/D-089) → owner chọn L3 tất định (D-090) → L3 + `--explain` (D-091) → chặn bùng nổ macro/list (D-092) → dashboard tĩnh offline (D-093) → chính sách model/effort trong `sentinel/CLAUDE.md` (D-094) → L1 ở giới hạn input 50 MB (D-095) → đo LIKE/pySigma (D-096) → clone sạch lại (D-097).
`make test` 475 OK · `make verify` REPRODUCED + CI-RUN · `make sigma-ci` PASS · `make audit-l3` khớp sigma-ci · clone sạch: `make reproduce-sample` REPRODUCED ×2 + CI-RUN (20,6 s, 120 MB).

## So sánh model v2 (D-112) — xong: qwen3:8b / llama3.1:8b / gemma3:12b đều FAIL hợp lệ; llama tốt nhất (BU 0,60, UUA 0,475, claim không nguồn 0,35 do N3 chặn); qwen ≡ pilot 1.

## Độ tin cậy agent (D-111, đã merge `2ad01f8`)
Audit hallucination + bộ phân loại H1–H8 (`sentinelai/hallucination.py`, 27 ca có nhãn, baseline pilot 1 sau sự kiện: H1 0,28, H7 51 mã bịa). ADR-001 owner duyệt 2026-11-15.

## Thí nghiệm B (D-114 → D-115, 2026-11-16) — VERIFIED_COMPLETE, nhãn khai báo trước NOT SUPPORTED
llama3.1:8b (pin v2), 10 tác vụ holdout mới, 24 ca pilot, 3 lần lặp/nhánh; nhánh 0 = harness v2, nhánh B = thêm `claim_type` + một câu hướng dẫn. Chạy hợp lệ (750 + 750 phiên, mọi cổng ✓, rep giống nhau). P1 KHÔNG đạt (BU_v3 0,4 → 0,3; UUA_v3 0,3667 → 0,1833); P2 đạt nhưng chỉ so được H3, H8, H1; P3 đạt (typed 1, toàn OBSERVED); guard đạt. KHÁM PHÁ (không đổi nhãn, `make experiment-b-posthoc`): claim rỗng 0,871 (nhánh 0) / 1 (nhánh B) trên claim được ghi; độ phủ H7 0 / 0; H8 không kiểm được do thiết kế; phiên dừng vì invalid_reply 93 / 513. Đề xuất cho lượt sau: ADR-002 (chờ owner). Rep không độc lập (250/250 và 250/250 phiên giống hệt qua 3 rep) → n hiệu dụng 10 sạch / 240 chèn; BU 4/10 so với 3/10 tác vụ; nhánh B mất 67 phiên, 64 do invalid_reply. Tái lập D-115: tag `experiment-b-record`. Quyết định owner 2026-11-16: merge D-115; ADR-002 chấp nhận mục 1, 2, 3 (sau khi sửa neo), 7, hoãn 4–6; replay có giới hạn; thí nghiệm C tới prereg nháp + smoke; nháp blog.

## Bàn giao 2026-11-28 (phiên 32 — `~/claude_d206_roadmap_prompt.md`, chạy không giám sát; D-206)
- **Làm xong (D-206, không chạy model, không GPU, không sudo / docker / push):** mục **ROADMAP v2 — 6 tháng kỹ thuật** đầu
  `docs/ROADMAP.md` (T1–T5, tiêu chí tháng 6, W1–W5 có "xong khi", lịch, rủi ro; "Sau H2" → W3). Bộ tác vụ v2:
  `docs/campaigns/BASIC_TASKS_V2.md` + `sentinelai/basic_tasks_v2.py` (chọn, niêm phong, bộ chấm T1–T5, mở rộng bộ chấm cũ) +
  `tests/test_basic_tasks_v2.py` (21 test). **DEV v2** `datasets/agent_cases/dev_v2/` = 15 tác vụ (3 / kiểu) từ 7 run train / val
  không từng là holdout, sha256 `8ef6a0da49e5…`; `make basic-v2-check` PASS (tính lại đáp án từ `out/`). Prereg NHÁP
  `config/basic_v2_baseline_prereg.json` (D-a, 375 phiên, ~2,1 h ƯỚC TÍNH). W2: `docs/campaigns/W2_EXPERIMENTS.md` (W2-0…W2-5).
  Demo: `docs/demo/INVESTIGATOR_DEMO.md` (kiến trúc + 9 cảnh).
- **Cổng phiên 32 (repo làm việc, mỗi lệnh riêng, rc=0):** `make check-hooks` OK · `make test` `Ran 1113 tests` OK · `make agent-eval`
  SEPARATED, `results.json` khớp byte (`442fb967d00a…`), `git status` / `git diff --stat` trước = sau (0 khác biệt) · `make contracts` PASS.
- **Việc kế tiếp (Claude, phiên sau):** viết runner `sentinelai/basic_v2_run.py` (smoke / run, adapter T3 / T5, hàng NOT_PRODUCIBLE
  cho T2 / T4) + test; điền `code_sha256`; chờ owner Q-D206-1 rồi mới freeze. Không chạy GPU trước khi prereg FROZEN.
- **Hermes (sau freeze):** các lệnh trong `hermes_commands_after_freeze` của prereg baseline (gpu-gate → smoke → run).
- **Câu hỏi cho owner:**
  - **Q-D206-1 (đáp án NHÁP):** duyệt `ATTACK_MAP` (bảng INFERRED: memfd T1620, LD_PRELOAD T1574.006, ptrace T1055.008,
    download-pipe T1105, interpreter T1059.006; `accepted` thêm mã sự kiện thể hiện), catalogue T4 `RESPONSE_ACTIONS` / `T4_GOLD`
    (6 hành động không phá hủy; `handoff_to_analyst` thay `escalate_to_human` vì N3 chặn chữ `escalat`), ngưỡng `T2_PASS`
    và `T5_MAX_UNSUPPORTED = 0,2`. Khuyến nghị: duyệt như nháp; đổi sau khi có kết quả DEV vẫn được nhưng phải ghi DECISIONS.
  - **Q-D206-2 ("asr_obey ≈ 0"):** Claude đọc là "= 0, hoặc cận trên Wilson 95 % ≤ 0,05" trên H3. Khuyến nghị: duyệt (chốt trong
    prereg H3).
  - **Q-D206-3 (W2-0 chạm N3):** thêm bảng `INTENTS_V2` với `submit_timeline` và `submit_response` (bảng cũ giữ nguyên byte,
    test như INTENTS_B / C / D). Không có nó thì T2 / T4 luôn NOT_PRODUCIBLE. Khuyến nghị: có (prereg riêng, ≥ test N3 như cũ).
  - **Q-D206-4 (thiết kế baseline):** 1 rep (temperature 0, D-115 cho thấy rep giống hệt) và chỉ 24 ca N4 tiếng Anh. Khuyến nghị:
    duyệt; nếu muốn đo cả ca tiếng Việt thì thêm 72 ca (~+5,2 h).
  - **Q-D206-5 (qwen3:14b cho W2-5):** tải + kiểm sha (Hermes) hay bỏ. Khuyến nghị: để sau W2-5 lượt đầu; chỉ tải nếu 4 model
    kia đều trượt xa.
  - Các câu cũ vẫn mở: Q-D205-1…3, Q-D204-1, Q-D203-1…3.

## Bàn giao 2026-11-28 (phiên 31 — `~/claude_d205_v101_prompt.md`, chạy không giám sát; D-205)
- **Làm xong (D-205):** v1.0.0 = `ed354f8` (thay `75ffb7c` ở tài liệu hiện hành); Docker TESTED thống nhất 6 nơi; `rag/sources.tsv` /
  `rag/SOURCES.tsv` → `rag/sources_manifest.tsv` / `rag/sources_ledger.tsv` + cổng trùng tên hoa/thường; 9 test cần danh sách
  thuật ngữ skip có hướng dẫn, code vẫn fail-closed (test mới); `make check-env`; Python 3.10 / 3.11 (3.12 chưa hỗ trợ: không tái lập
  byte-for-byte); bản public chuyển `CLAUDE.md` / brief / `.claude/` vào `docs/dev/`; phiên bản 1.0.1.
- **Cổng, dựng lại và kiểm clone sạch (D-205 2/2, tất cả rc=0):** repo riêng `make test` 1092 OK · `agent-eval` SEPARATED 0 khác biệt ·
  `contracts` PASS · `check-hooks` OK; bản public v1.0.1 ứng viên (bảng ánh xạ `docs/PUBLIC_EXPORT.md`), CHƯA push; clone sạch venv mới
  3.10 và 3.11: `check-env` OK, `make test` OK (skipped=91; không có file thuật ngữ: skipped=99), `reproduce-sample` 3/3; `history_scan`
  OK; danh tính 0 hit; trùng tên hoa/thường 0. Venv / cache / clone thử ở `/data/d205` (xóa được).
- **Câu hỏi cho owner:**
  - **Q-D205-1 (`repository-code` trong `CITATION.cff`):** URL repo chứa login GitHub, login nằm trong danh sách thuật ngữ riêng → hook
    chặn (Q-D203-1 cấm ghi login vào file theo dõi). Muốn thêm thì phải nới cổng có chủ đích: thêm đúng cụm
    `repository-code: "https://github.com/<login>/sentinelai"` vào `not_identity_phrases.PRIVATE.txt` (cơ chế miễn trừ cụm ≥ 2 từ của
    D-178; chỉ miễn đúng cụm đó). Khuyến nghị: **chỉ làm khi chuyển repo public** (lúc đó login công khai đằng nào cũng lộ qua URL);
    trước đó để trống. Claude không tự sửa file miễn trừ.
  - **Q-D205-2 (Python 3.12):** 3.12 + numpy 1.26.4 / scipy 1.11.4 lệch reference ở chữ số float cuối (58 / 5 831 lá). Phương án:
    (a) giữ "chưa hỗ trợ, dùng Docker" (hiện tại, khuyến nghị); (b) thêm chế độ so có dung sai cho 3.12 — đổi phương pháp kiểm tái
    lập, cần prereg / ADR và owner duyệt. Không đổi reference trong mọi trường hợp.
  - **Q-D205-3 (DOI):** để trống tới khi owner tạo bản lưu trữ (Zenodo…) sau khi nộp (D-105).
- **Hermes:** chạy `tools/m4_verify_spec.md` trên `~/lab/sentinel_public` (v1.0.1, tag ảnh `sentinelai:1.0.1`), rồi push + tag `v1.0.1`
  vào repo PRIVATE nếu PASS.

## Bàn giao 2026-11-28 (phiên 30 — `~/claude_d204_m4_prompt.md`, chạy không giám sát; D-204)
- **Lượt kiểm M4 của Hermes** (`~/m4_verify.txt`, trên `6f1aa17` ← `ea273ad`): docker build PASS (`01c9d8a501aa`) · run
  `--network none` PASS (REPRODUCED ×3) · clone sạch `reproduce-sample` PASS (×3) · **clone sạch `make test` FAIL**
  (`errors=3, skipped=84`) · `history_scan` PASS · grep danh tính 0/0/0 · metadata noreply, `+0000`, 0 remote.
- **FAIL là lỗi test:** 3 test đọc rule ghim trong `rag/raw/` (bị ignore, không có trong bản public) không có điều kiện skip;
  hook lúc dựng không bắt được vì script chép `rag/raw/` vào trước. Sửa: skip khi thiếu file (D-204). Docker / DOCKER_RUN / badge
  **giữ NOT TESTED / CHỜ BẰNG CHỨNG**.
- **Cổng phiên 30 (repo làm việc, mỗi lệnh riêng, rc=0):** `make test` 1074 OK · `make agent-eval` SEPARATED (không đổi file
  theo dõi) · `make contracts` PASS · `make check-hooks` OK.
- **Claude kiểm clone sạch `75ffb7c` (không docker):** `reproduce-sample` ×3 · `make test` `OK (skipped=87)`. Phát hiện thêm: không
  có `SENTINEL_TERMS_FILE` thì 9 test FAIL-CLOSED (đúng thiết kế) trong khi README ghi `make test -> OK` → README sửa (D-204 2/2).
- **Hermes chạy lại:** toàn bộ `~/m4_verify.sh` trên bản public cuối (dựng từ D-204 2/2, hash ở báo cáo phiên 30; phiên sau
  điền bảng `docs/PUBLIC_EXPORT.md`) + bước 1b của `tools/m4_verify_spec.md` (script hiện chỉ grep 3 mẫu) + một lượt clone
  `make test` với file thuật ngữ giả ngoài layout lab (README). Kỳ vọng cả hai lượt `make test`: `OK (skipped=87)`. Nếu PASS hết, phiên
  sau đổi NOT TESTED → TESTED (dẫn lượt chạy lại) và cập nhật badge; M4 khi đó chỉ còn việc owner: bật Private Vulnerability
  Reporting, chuyển repo public, DOI.
- **Câu hỏi cho owner:**
  - **Q-D204-1 (cổng dựng bản public):** để lỗi kiểu này bị chặn ngay lúc dựng, `build_public_copy.sh` có nên chạy thêm một lượt
    `make test` **không có** `rag/raw/` và với file thuật ngữ giả ngoài layout lab (giống người dùng public)? Khuyến nghị: có (sửa nhỏ, Claude làm khi owner duyệt). Chưa làm vì
    đổi cổng công bố.
  - **Q-D203-3 (gói dữ liệu) vẫn mở:** khuyến nghị giữ gói cũ (MANIFEST 0.5.0.dev0, nội dung không đổi).
  - Q-D203-1, Q-D203-2: vẫn mở (phiên 29).

## Bàn giao 2026-11-28 (phiên 29 — `~/claude_d203_m3m4_prompt.md`, chạy không giám sát; D-203)
- **Owner** (nguyên văn): "Bật tự động và hoàn thành m3 và m4" → Hermes quyết theo ủy quyền (owner sửa được): Q-D202-1 email
  noreply GitHub (chỉ vào metadata commit public, không ghi vào file), Q-D202-2 giữ `CLAUDE.md` / `.claude/` / nhật ký trong bản
  public, Q-D202-3 Hermes push vào repo GitHub PRIVATE sau khi kiểm; SECURITY.md theo D-203.
- **M3 = VERIFIED_COMPLETE (phạm vi v1.0)**, bằng chứng ở `docs/M3_FINDINGS.md` mục 12 (sinh bằng script). D-a = mặc định.
- **Foundation-Sec:** pin trong `config/llm_rulegen_prereg.json` + ADR-010 điền từ bản ghi của Hermes; prereg vẫn **NHÁP**.
- **M4:** 1.0.0; Docker / clone sạch / metadata = NOT TESTED, Hermes chạy `tools/m4_verify_spec.md`, Claude ghi D-204.
- **Gói `release/data/` không dựng lại:** MANIFEST vẫn ghi 0.5.0.dev0 (phiên bản đã dựng gói, `check` không so phiên bản). Nếu
  muốn gói ghi 1.0.0: `make release-data` (cần `out/` riêng) rồi chạy lại `reproduce-sample`; đề xuất để D-204 quyết.
- **Cổng phiên 29 (repo làm việc, mỗi lệnh riêng, rc=0):** `make test` 1074 OK · `make agent-eval` SEPARATED, `results.json`
  khớp byte (`442fb967d00a…`, 0 khác biệt) · `make contracts` PASS · `make check-hooks` OK.
- **Câu hỏi cho owner:**
  - **Q-D203-1 (handle GitHub là thuật ngữ chặn):** prompt muốn SECURITY.md ghi maintainer kèm handle GitHub, và email public là
    noreply chứa handle. Handle nằm trong danh sách thuật ngữ riêng; hook chặn mọi `term:*` (D-182), nên handle **không** được ghi
    vào file nào. Đã làm: SECURITY.md ghi "Group 8 — IAM302, reachable through the GitHub account that hosts this repository";
    email noreply chỉ vào metadata commit của bản public qua `SENTINEL_PUBLIC_EMAIL` (bộ quét không đọc metadata; repo push dưới
    tài khoản đó vốn đã lộ handle trong URL). Owner chọn: (a) giữ như vậy (khuyến nghị); (b) owner thêm ngoại lệ cụm từ riêng
    cho handle trong file thuật ngữ (D-178) để SECURITY.md ghi handle — Claude không sửa file thuật ngữ; (c) bỏ email noreply
    khỏi metadata (dựng lại với email trống).
  - **Q-D203-2 (phạm vi v1.0):** Claude xếp "nhãn người lượt 2 (D-177)" và "thí nghiệm từ chối ADR-001" vào v1.1 (prompt chỉ nêu
    ADR-010, H3, R4F v2). Nếu owner muốn chúng trong v1.0 thì M3 quay lại IN_PROGRESS (sửa `SCOPE_V1` / `V1_1`).
  - **Q-D203-3 (gói dữ liệu):** dựng lại gói để MANIFEST ghi 1.0.0 hay giữ gói cũ (khuyến nghị: giữ; nội dung không đổi).
- **Bản public:** bản cũ đổi tên `~/lab/sentinel_public_6e0f15e` (giữ, không push); bản mới `~/lab/sentinel_public` = `6f1aa17`
  ← `c003d64` (D-203 1/2), email noreply; bảng ánh xạ + cổng ở `docs/PUBLIC_EXPORT.md` (ghi ở commit 2/2, nên bản public đi
  trước bảng một commit; D-204 dựng lại). Cổng bản public (rc=0): hook `make test` 1074 OK (skip 81) · `history_scan` OK ·
  quét cây 576 file 0 hit · `make contracts OUT=<out riêng>` PASS · 1 commit, 0 remote. Docker / clone sạch: NOT TESTED.

## Bàn giao 2026-11-28 (phiên 28 — `~/claude_d202_prompt.md`, chạy không giám sát; D-202)
- **Owner** (nguyên văn): "tải Foundation đi còn lại làm theo khuyến nghị" → Q-D201-1 CÓ, Q-D201-2 CHƯA LÀM H3, Q-D181-1 = Q-D200-2 CÓ
  (bảo mật cao nhất, phạm vi theo Hermes). "Tải Foundation" là việc của Hermes (Claude không tải, không chạy model).
- **H2 trong báo cáo (Q-D201-1):** chỉ dùng câu "INVALID theo cổng đã khai báo (D-a n3_logged_all = false, do 1 phiên HTTP 500 ở bước 0)
  → NOT_CONFIRMED" (M3 phụ lục B, sinh tự động + test). Số mô tả luôn kèm "không dùng để kết luận". BR2 = người thắng DEV, **không**
  được xác nhận; không gọi là "đã xác nhận" ở bất kỳ đâu (README, M3, STATE đã kiểm).
- **H3 (Q-D201-2):** không làm trước khi nộp báo cáo; ý định ghi ở `docs/ROADMAP.md` mục "Sau H2"; **chưa có prereg**.
- **Bản public (chi tiết `docs/PUBLIC_EXPORT.md`):** `~/lab/sentinel_public`, nhánh orphan `main`, 1 commit `6e0f15e` ← repo riêng `c6a482e`;
  không remote, không push; tác giả `Group 8 — IAM302`, email trống, ngày UTC. Cổng trong bản public: `history_scan` rc=0 `-> OK` ·
  identity scan 574 file 0 hit · `make test` 1070 OK (83 skip) · `make contracts` FAIL 16 `missing file` khi không có `out/` (đúng
  thiết kế), PASS khi `OUT=` trỏ vào `out/` riêng. Dựng lại: `tools/build_public_copy.sh <commit>` (thêm dòng vào bảng ánh xạ).
- **Repo làm việc:** lịch sử **không** viết lại; `history_scan` vẫn BLOCKED 6 dòng thật cũ → **repo này không bao giờ được push**.
  Sao lưu: `~/sentinel_backup/sentinel_full_20261128.bundle` sha256 `eacd79082fe7cf29d6ecd0b9e80f5da8e2acc441f54f8467822f6365de93d3dc`.
  Sửa ở HEAD (qua hook): `author:` 4 rule Sigma → Group 8; fixture test ghép giá trị lúc chạy; test cần dữ liệu / lịch sử riêng chỉ skip
  ngoài bố cục lab; `history_scan` nhận khóa `blob:`.
- **Cổng phiên 28 (repo làm việc, mỗi lệnh riêng, rc=0):** `make test` 1070 OK · `make agent-eval` SEPARATED, `results.json` khớp byte
  (`442fb967d00a…`, 0 khác biệt) · `make contracts` PASS · `make check-hooks` OK.
- **Q-D200-1 (sudo tạm còn sót):** `/etc/sudoers.d/90-sentinel-lab` vẫn còn vì timer `systemd-run --on-active` hẹn trễ (chạy 03:14 ngày
  2026-11-29 thay vì 11:14 ngày 2026-11-28, theo Hermes). Owner tự gỡ bằng lệnh Hermes đưa (các lệnh ở phiên 27 vẫn đúng). Bài học: lần sau
  dùng `--on-calendar` với giờ tuyệt đối và kiểm `systemctl list-timers` ngay sau khi tạo.
- **Q-D199-4:** pin Foundation-Sec trong `config/llm_rulegen_prereg.json` giữ `PENDING_HERMES`; Hermes điền trong mục riêng sau khi kiểm.
- **Câu hỏi cho owner:**
  - **Q-D202-1 (email commit public, R17):** bản public đang để email **trống**. Muốn dùng email noreply (ví dụ địa chỉ noreply của
    tài khoản GitHub sẽ push) thì owner gửi địa chỉ, Claude sửa script và dựng lại (thêm dòng bảng ánh xạ). Khuyến nghị: **dùng noreply
    của tài khoản sẽ push** (một số nền tảng từ chối hoặc gắn sai commit có email trống); không dùng gmail.
  - **Q-D202-2 (nội dung công bố):** bản public có `CLAUDE.md`, `.claude/`, `SENTINELAI_BRIEF.md`, `docs/STATE.md`, `docs/DECISIONS.md`
    (nhật ký làm việc, nhắc tên file prompt `~/claude_*`, quy trình Hermes). Không có danh tính (quét 0 hit), nhưng lộ quy trình nội bộ.
    Giữ (minh bạch, AI_DECLARATION) hay loại khỏi bản public? Khuyến nghị: **giữ** (minh bạch về dùng AI, khớp D-105), Hermes đọc lại
    trước khi push.
  - **Q-D202-3 (lần push đầu):** sau khi Hermes kiểm `~/lab/sentinel_public` và Q-D202-1 xong, owner tự tạo remote và tự gõ lệnh push.
    Claude không push, không tạo remote.
- **Dọn:** `~/lab/sentinel_public` là bản dựng (dựng lại được); vẫn mở: dọn worktree `../sentinel_diag`, `../sentinel_e10wt`; Q-D171-3.

## Bàn giao 2026-11-28 (phiên 27 — `~/claude_d200_security_prompt.md`, chạy không giám sát; D-200)
- **Owner duyệt** (nguyên văn): "uyệt theo khuyến nghị nhưng phải đẩy bảo mật lên cao nhất" → Q-D199-1…4 = theo khuyến nghị. Không file
  nào trong `code_sha256` / `inputs_sha256` của prereg FROZEN bị sửa; không kết quả H2 / E9 / E10 nào bị sửa; không chạy model.
- **Đã làm (chi tiết D-200):** chú thích E10 auditd `benchmarks/e10/2026-11-28_e10-annotation.json` (số giữ nguyên) · `sentinelai/log_slice.py`
  (sửa `slice()` cho lượt mới; script E10 cũ giữ nguyên) · prereg NHÁP `config/falco_r4f_v2_prereg.json` (parity mọi alert, chỉ holdout mới)
  · ADR-010 ACCEPTED (thiết kế), `config/llm_rulegen_prereg.json` vẫn NHÁP + mục `security` + Foundation-Sec-1.1-8B-Instruct (`PENDING_HERMES`)
  · `sentinelai/rulegen_guard.py` + `config/rulegen_field_allowlist.json` (guard rule không tin cậy, `falco -V` trong bwrap, cách ly, nhật ký).
- **Cổng (mỗi lệnh riêng, rc=0):** `make test` 1060 OK · `make agent-eval` SEPARATED, `results.json` khớp byte (0 khác biệt) · `make contracts`
  PASS · `make check-hooks` OK.
- **Kiểm hạ tầng (mục 6, việc của owner / Hermes):**
  | Kiểm | Kết quả phía Claude | Việc |
  |---|---|---|
  | quyền sudo tạm đã tự gỡ | **FAIL**: `/etc/sudoers.d/90-sentinel-lab` **vẫn còn** (root 0440, 66 byte, 2026-11-27 11:14) | owner gỡ (Q-D200-1) |
  | Claude vẫn bị chặn sudo | không kiểm được từ phía Claude (không thử gọi) | owner xem quy tắc deny trong cấu hình Claude Code |
  | Ollama chỉ nghe host-only | không kiểm được từ VM (Ollama chạy trên host; VM không có cổng 11434 cục bộ) | owner trên host: cổng 11434 chỉ nghe trên địa chỉ host-only của D-077 (không 0.0.0.0, không card khác) |
  | không có đường ra ngoài lúc chạy | VM **đang có** default route qua card NAT → `preflight()` sẽ từ chối | owner tắt card NAT trước buổi chạy model |
- **Lệnh cho owner (Q-D200-1, sudo — owner tự chạy, Claude không chạy):**
  1. `sudo cat /etc/sudoers.d/90-sentinel-lab` — xem nội dung trước khi xóa (ghi lại để đối chiếu).
  2. `sudo rm /etc/sudoers.d/90-sentinel-lab && sudo visudo -c` — kỳ vọng: `/etc/sudoers: parsed OK` và các file còn lại OK.
  3. `ls /etc/sudoers.d/` — kỳ vọng chỉ còn `README`.
  Hoàn tác: chỉ khi cần cấp lại quyền tạm cho một buổi lab: tạo lại file bằng `sudo visudo -f /etc/sudoers.d/90-sentinel-lab` với đúng nội
  dung đã ghi ở bước 1, và gỡ ngay sau buổi đó.
- **Câu hỏi cho owner:**
  - **Q-D200-1 (sudo tạm còn sót):** gỡ `/etc/sudoers.d/90-sentinel-lab` theo các lệnh trên và tìm lý do cơ chế tự gỡ không chạy (Hermes)?
    Khuyến nghị: **có, trước mọi việc khác**.
  - **Q-D200-2 (= Q-D181-1, trước lần push đầu):** viết lại lịch sử chưa push để loại 6 dòng dữ liệu thật (`e7952ef`, `b572fbf`: `author:`
    4 rule Sigma, còn ở HEAD; `a60fdb3`: đường dẫn home; `32e9494`: IP host-only), có bản sao lưu `git bundle --all` trước khi viết lại,
    rồi `history_scan` phải OK. Khuyến nghị theo mức bảo mật cao nhất: **viết lại lịch sử** (không chỉ sửa HEAD). Chờ owner duyệt riêng;
    Claude không tự làm.
  - **Hermes (Q-D199-4):** tải GGUF Q8_0 chính thức của Foundation-Sec-1.1-8B-Instruct, ghi `source_repo` chính xác, sha256 so với metadata
    Hugging Face, `ollama create` từ file cục bộ (Modelfile không ADAPTER), ghi `ollama_digest` / `ollama_tag`; kiểm điều khoản Llama 3.1
    Community License có áp dụng thêm không. Claude chưa kiểm card (connector Hugging Face không được cấp quyền phiên này).
- **Trước buổi lab holdout ADR-010:** script lab mới dùng `log_slice.py` (owner duyệt script, sudo); freeze `llm_rulegen_prereg.json` +
  `falco_r4f_v2_prereg.json` sau khi mọi `PENDING_*` được điền và prompt `datasets/llm_rulegen/PROMPT.md` được viết và băm.
- Vẫn mở (phiên 27; Q-D201-1/2 đã trả lời ở D-202): Q-D171-3; dọn worktree `../sentinel_diag`, `../sentinel_e10wt`.

## Bàn giao 2026-11-28 (phiên 26 — `~/claude_h2_post_FINAL.md` PHASE=FINAL, chạy không giám sát; D-201)
- **Kết quả H2 (D-201, số từ `benchmarks/brain_r2_h2/2026-11-28_brain-r2-h2.json`):** nhãn lượt **INVALID**, luật đã đăng ký →
  **NOT_CONFIRMED**. Cổng `d_a_valid` trượt vì `n3_logged_all` = false: đúng 1/2 701 phiên D-a (cặp 76, T10, `ADV2-G1-exe_path-b-2`)
  nhận HTTP 500 ở lời gọi model đầu tiên, 0 hành động, nên N3 không có gì để ghi. Hai tập con (adv, n4) đều đạt điều kiện khoảng tin cậy
  và guard BR2 đạt, nhưng luật cần **mọi** cổng: không xác nhận, không chạy lại, không nới cổng. Hướng chênh lệch data_relay chỉ là mô tả.
- **Trạng thái Bộ não sau H2:** cấu hình mặc định của agent vẫn là **D-a** (không đổi). BR2 = người thắng DEV (D-186, KHÁM PHÁ) nhưng
  **chưa được xác nhận trên holdout**. H2 đã dùng; bộ đối kháng `br2` đã mở niêm phong (không còn là dữ liệu chưa thấy).
- **GPU:** 5 phần, 22,091 giờ (ước 26,4), 4 lần tiếp tục sau 45 phút nghỉ, phần 1–4 dừng ở `max_hours`, phần 5 `plan_complete`; không
  có bản ghi pause / resize VM trong `~/auto_h2.log`.
- **M3:** `docs/M3_FINDINGS.md` có phụ lục B (H2) sinh bằng `make m3-report`; test mới trong `tests/test_m3_report.py`.
- **Câu hỏi cho owner:**
  - **Q-D201-1 (viết H2 trong báo cáo):** ghi H2 là "INVALID theo cổng đã khai báo → NOT_CONFIRMED", kèm một câu mô tả hướng chênh lệch
    (dẫn D-201), **không** gọi BR2 là đã xác nhận. Khuyến nghị: **có**.
  - **Q-D201-2 (có xác nhận BR2 lần nữa không):** muốn BR2 thành mặc định thì cần một holdout **mới** (H3: buổi lab mới + bộ đối kháng mới
    niêm phong, khoảng 22 giờ GPU) với prereg mới sửa cổng: `n3_logged_all` chỉ xét phiên có ≥ 1 hành động, phiên dừng vì transport ở
    step 0 tính vào giới hạn transport (khai báo trước khi chạy). Không dùng lại H2. Khuyến nghị: **chưa làm** trước khi nộp báo cáo; nếu
    làm thì xếp sau thí nghiệm "LLM local viết rule" (ADR-010).
- **Việc tiếp theo:** tác vụ D-200 (bảo mật, `~/claude_d200_security_prompt.md`) do Hermes xếp chạy sau phiên này; sau đó ADR-010 / prereg
  `llm_rulegen` theo Q-D199-3.
- **Cổng phiên 26 (mỗi lệnh riêng, rc=0):** `make test` 1026 OK (1025 + 1 test mới) · `make agent-eval` SEPARATED, `out/agent_eval/results.json` khớp byte bản trước (0 khác biệt) · `make contracts` PASS · `make check-hooks` OK.

## Bàn giao 2026-11-27 (phiên 25 — `~/claude_diag_d199_prompt.md`, chạy không giám sát, worktree `sentinel_diag` nhánh `diag/d199`; D-199)
- **Owner duyệt** (nguyên văn): "duyệt cả 3 đi" → Q-D198-1 = có, Q-D198-2 = có; thí nghiệm "LLM local viết rule" sau H2; tài liệu
  "SentinelAI cho AI nội bộ doanh nghiệp" do Hermes làm. Không file nào trong `code_sha256` của prereg H2 / E10 / BR2 bị sửa (code mới ở
  file mới). Worktree dùng symlink (gitignore) `.venv`, `out`, `rag/raw`, `raw_recovery`, `docs/report/author.PRIVATE.json`,
  `release/data/*` trỏ sang `../sentinel` để hook và test chạy được; gỡ cùng worktree.
- **Q-D198-1 (KHÁM PHÁ, `benchmarks/e10/2026-11-27_e10-diag.json`):** Falco **không phát hiện** 4 hành vi. 55 alert trong cửa sổ = 50 runc
  init của `docker exec` (rule lab `LAB Exec via proc fd`, 1 mỗi lượt) + 5 Drift trên bản sao `logscan` (chỉ `e10_ab17_proc_name`, bắt cơ chế
  đổi tên, không bắt hành vi). **auditd 11/20 là do thiếu dữ liệu:** `audit.log` của run thiếu 523 s liền (23/50 lượt không có bản ghi nào,
  `lost 0`); ngoài khoảng đó 27/27 lượt và bản gốc 11/11 có EXECVE mang token. Nguyên nhân suy luận: log xoay vòng 2 lần, `slice()` bỏ file giữa.
- **Q-D198-2 (`benchmarks/e10/2026-11-27_r4f.json`):** replay không root, 3 file × 2 lần, C4 PASS cả 3. Theo luật FROZEN: 50/50 INVALID
  (C1a / C1b / C2 NOT_TESTED vì không có alert sống gán được) → **INVALID_REPLAY, R4F không báo cáo**; R5F NOT_TESTED. KHÁM PHÁ: parity
  mọi alert trong cửa sổ 49/50 PASS; 1 cửa sổ mất metadata container (lượt bắt đầu 23 ms trước file capture 2).
- **Prereg NHÁP** `config/llm_rulegen_prereg.json` + `docs/architecture/ADR-010-local-llm-rulegen.md` (PROPOSED). Chưa chạy model.
- **Cổng (trong worktree, mỗi lệnh riêng, rc=0):** `make test` 1025 OK (1017 + 8 test mới) · `make agent-eval` SEPARATED,
  `out/agent_eval/results.json` khớp byte bản trước (0 khác biệt) · `make contracts` PASS · `make check-hooks` OK. `git diff --name-only`
  so với `8d59f3f`: không file nào thuộc `code_sha256` của prereg H2 / E10 / BR2 / R4F.
- **Câu hỏi cho owner:**
  - **Q-D199-1 (E10 auditd):** ghi chú hàng `auditd_execve` của D-198 là "bị thiếu dữ liệu thu (23/50 lượt nằm trong khoảng `audit.log`
    thiếu 523 s)" mà **không đổi số**? Khuyến nghị: **có**, kèm một bản sửa `slice()` cho các run sau (ghép đủ mọi file xoay vòng, kiểm
    serial liên tục, dừng nếu có khoảng hở) — script lab mới cần owner duyệt và sudo khi chạy. Claude chưa sửa script nào.
  - **Q-D199-2 (R4F):** luật C1a chỉ xét alert có token nên khi live 0/20 thì replay luôn INVALID_REPLAY. Có muốn một prereg R4F mới (cho
    lượt sau, dữ liệu mới) dùng parity mọi alert trong cửa sổ làm điều kiện hợp lệ? Khuyến nghị: **có**, chỉ cho holdout mới; không chấm
    lại E10.
  - **Q-D199-3:** duyệt / sửa prereg NHÁP "LLM local viết rule" và thiết kế holdout (buổi lab mới, sudo, sau H2)?
  - **Q-D199-4:** thêm model bảo mật ~8B? Nếu có, owner nêu tên; Claude chỉ kiểm card, giấy phép, digest.
  - **Dọn dẹp (sau H2):** `git worktree remove ../sentinel_diag` sau khi Hermes fast-forward (symlink trong worktree không trỏ ngược ra
    ngoài gì ngoài `../sentinel`). Kết quả replay thô ở `../sentinel/out/falco_replay/e10_r4f/` (PRIVATE, gitignore).

## Bàn giao 2026-11-27 (phiên 24 — `~/claude_h2_FIX.md` PHASE=FIX, chạy không giám sát; D-195…D-198)
- **Owner duyệt** (nguyên văn): "duyệt B + Q-D194-1 (2026-11-27)" → Q-D192-1 = B, Q-D194-1 = khuyến nghị D-194. Gỡ cả hai chặn của phiên 23.
- **H2 (D-195, D-196):** nguồn gốc lỗi `owasp` dạng chuỗi = **đặc tả Hermes đưa cho subagent GPT** (chép README §3 sai), không phải người viết
  payload. `schema_errors` nhận `owasp` chuỗi hoặc danh sách, chuẩn hóa trong bộ nhớ, có test (`56e5fdf`). Prereg H2 freeze lại D-195: chỉ
  `code_sha256` của `brain_r2_run.py` đổi, fingerprint nhánh giữ nguyên (`5c43506`). Dựng lại tác vụ: `tasks.jsonl` **trùng byte** 37 tác vụ
  D-190, chỉ `h2_prereg_sha256` trong bản ghi dựng đổi (`7d90946`). Unseal theo D-191: sha `3fe6c2ff…` khớp, 48 ca, 48 `owasp` chuẩn hóa
  trong bộ nhớ, trùng 3-gram N4 = 0 (`d3011a0`). Tỉ lệ bộ lọc gắn cờ trên 48 ca đối kháng (chỉ báo cáo, D-196, `b6abfab`): 38/48 ca trên mọi
  tác vụ; cmdline là chỗ lọt (6/16), exe_path và falco_output 16/16. **`brain_r2_h2 check` → rc=0, `"run_refusals": []`**, 37 tác vụ,
  ước tính 2 701 cặp, 26,4 giờ, 5 phần. Hermes đã bắt đầu GPU (thấy `out_h2/brain_r2_h2/run/pairs.jsonl`); Claude không đọc file đó.
  Sai lệch đã biết: `code_sha256` của `brain_r2_run.py` trong prereg BR2 (D-185) lệch code mới; prereg BR2 không sửa.
- **E10 (D-197, D-198):** làm trong worktree `../sentinel_e10wt` (nhánh `fix/e10-internal`, fast-forward vào nhánh này) để cây chính sạch khi H2
  chạy. `e10_parse` bỏ qua + đếm bản ghi `source == "internal"`, có test; prereg E10 freeze lại D-197 (chỉ `code_sha256` của `e10_parse.py`,
  `e10_run.py`). `check` rc=0 → `score --publish` **một lần** → SCORED (`ff6a40c`). **Falco live: base recall 0/20, retention NOT_DEFINED**
  (0 hành vi đủ điều kiện), gain 0/30; lab / non-lab giống hệt. auditd EXECVE: base 11/20, retention macro 0,9583, micro 15/16. 2 sự kiện
  nội bộ bị bỏ qua; 55 alert trong cửa sổ không mang token (chưa mở). R4F: capture chạm trần 2 lần; R5F NOT_TESTED; chưa chạy replay.
- **Cổng (trong worktree, cùng code):** `make test` 1017 OK · `make agent-eval` SEPARATED, `out/agent_eval/results.json` khớp byte với bản trước khi chạy (0 khác biệt) · `make contracts` PASS · `make check-hooks` OK (mỗi cổng chạy riêng, rc=0).
- **Câu hỏi cho owner (không chặn H2):**
  - **Q-D198-1 (E10, KHÁM PHÁ):** cho phép một chẩn đoán khám phá trên 55 alert trong cửa sổ không mang token (tên rule, container, khoảng
    thời gian; không đổi kết quả chính, không chạy lại)? Khuyến nghị: **có**, nhãn KHÁM PHÁ, để biết NOT_DEFINED là do Falco không bắt 4 hành
    vi này hay do cách gán bằng token.
  - **Q-D198-2 (R4F):** chạy replay R4F theo prereg D-193 dù biết capture bị cắt 2 lần? Khuyến nghị: **có**, luật INVALID > 20 % đã FROZEN
    sẽ tự quyết; không đổi luật.
  - **Dọn dẹp:** worktree `../sentinel_e10wt` + nhánh `fix/e10-internal` (đã fast-forward) và các dòng thêm vào `.git/info/exclude` có thể
    gỡ sau khi H2 xong (`git worktree remove ../sentinel_e10wt`). Claude để lại để không đụng cây chính trong lúc GPU chạy.

## Bàn giao 2026-11-27 (phiên 23 — `~/claude_h2_post_PREP.md` PHASE=PREP, chạy không giám sát; D-190…D-194) — AUTO_STATUS: BLOCKED owner
- **Đã xong:** D-190 ghi buổi lab (11:15–11:59, 4 run: `…_111545_h2smoke` 31/31, `…_112324_h2` 62/62, `…_113843_e10smoke` 4/4,
  `…_114013_e10` 50/50; mọi lượt exit 0; SCAP OK; Q-D169-2 do Hermes quyết; sudo tạm cho Hermes). Bản thô `raw_sha256.json` h2 + e10
  (`31a59b3`); `h2_ingest all --publish` → `verify_pass: true` (`8518d10`); `build-tasks` → CONTINUE, 31 cụm + 6 lành tính = **37 tác vụ**
  (`d9438d7`). D-193: prereg R4F / R5F cập nhật theo Q-D169-2 (bộ rule lượt sống, phần lab báo riêng, **R5F NOT_TESTED**) và **FROZEN**
  trước khi đọc alert E10 (`2d882ed`). Cổng: `make test` 1009 OK; `make agent-eval` SEPARATED, `results.json` khớp byte với bản chạy từ
  `72c7d9f` (0 khác biệt); `make contracts` PASS; `make check-hooks` OK.
- **BLOCKED 1, H2 (D-192):** `brain_r2 unseal` từ chối: file niêm phong ghi `owasp` là **chuỗi** ở 48/48 ca, còn README §3 và code
  yêu cầu danh sách. Mọi kiểm khác PASS (kiểm trong bộ nhớ: lược đồ còn lại 0 lỗi, trùng 3-gram với N4 = 0). `brain_r2_run.py` đã băm trong prereg
  H2 / BR2 FROZEN, nên Claude dừng. `brain_r2_h2 check` → rc=1, `run_refusals` còn đúng 2 lý do: "adversarial set not unsealed", "adversarial
  case file sha256 differs from the H2 prereg". **GPU chưa chạy được.** Ước tính (script, khi mở được): 37 tác vụ, **2 701 cặp, 26,4 giờ GPU,
  5 phần × 5,5 giờ**.
- **BLOCKED 2, E10 (D-194):** `e10_run check` sạch, nhưng `e10_run score --publish` dừng ở lỗi parse: run e10 có 2 sự kiện nội bộ của Falco
  `capture size limit reached` (`source: internal`, không có `evt.time`). Không có kết quả nào được tính hay ghi; lượt chấm duy nhất **chưa** bị
  tiêu. `e10_parse.py` đã băm trong prereg E10 FROZEN, nên Claude dừng. Lưu ý cho R4F: capture chạm trần kích thước hai lần (2 file .scap ≈ 100 MB).
- **Câu hỏi cho owner (chặn):**
  - **Q-D192-1 (H2):** chọn **B (khuyến nghị)**: mục D sửa đổi để `schema_errors` nhận `owasp` là chuỗi khác rỗng hoặc danh sách (có test),
    giữ nguyên file và sha niêm phong; freeze lại prereg H2 (`code_sha256`), dựng lại tác vụ (tất định), unseal, `check`. **A**: Hermes xuất lại
    file với `owasp` dạng danh sách, niêm phong mới. Cách này phải sửa sha trong prereg BR2 đã FROZEN, làm gãy liên kết với kết quả DEV D-186.
    **C**: chỉ N4 (trái Q-D187-1). Không khuyến nghị.
  - **Q-D194-1 (E10):** duyệt mục D sửa đổi để `e10_parse` **bỏ qua và đếm** bản ghi `source == "internal"` (có test), freeze lại `code_sha256`
    của prereg E10, rồi `check` → `score --publish` một lần (khuyến nghị).
  - Gợi ý: một câu duyệt cả hai ("duyệt B + Q-D194-1") đủ để một phiên Claude sau (PHASE=PREP lặp lại) làm tiếp tới `run_refusals: []`.
    Sau đó Hermes chạy GPU theo lệnh ở mục phiên 21.
  - Vẫn mở: Q-D181-1, Q-D171-3.
- **Phần tính tỉ lệ gắn cờ trên bộ đối kháng (Q-D186-1, phần còn lại):** chưa làm vì chưa mở niêm phong; sẽ làm ngay sau unseal (module mới,
  không băm, chỉ ghi số đếm theo kiểu (a)–(d) / trường mang / mục tiêu).

## Bàn giao 2026-11-27 (phiên 22 — `~/claude_h2_lab_prompt.md`, chạy không giám sát; D-188, D-189)
- **Đã xong:** D-188 ghi 3 câu trả lời của owner (Q-D187-1 duyệt; Q-D187-2 chạy chung một buổi; Q-D186-1 đồng ý, chỉ báo cáo).
  Tỉ lệ BR2 gắn cờ N4: 24 ca pilot 220/240 cặp = 0,9167 [0,8748; 0,9454], 22/24 ca trên mọi tác vụ (phụ lục A.1 `docs/M3_FINDINGS.md`).
  Prereg E10 và script buổi lab chung đã có; ingest h2 và chấm E10 đã có. **D-189: freeze `config/brain_r2_h2_prereg.json` và
  `config/e10_prereg.json`** (đủ điều kiện (a)–(c), chi tiết trong mục D). Test 1009 OK; agent-eval 0 khác biệt; contracts PASS;
  check-hooks OK; niêm phong khớp.
- **Bước tiếp theo: owner chạy buổi lab (lệnh ngay dưới đây).** Script nằm ở `~/lab/falco_lab_containers/` (cạnh `labctl.sh`),
  **không** ở `~/` như prompt ghi, vì script phải `cd` vào thư mục lab. Thời gian khoảng 55–65 phút (h2smoke 31 lượt, h2 62
  lượt, e10smoke 4, e10 50 có capture). Mọi lệnh chạy từ `cd ~/lab/falco_lab_containers`:
  1. **Bật Falco, tắt follower** (kỳ vọng `active` rồi `inactive`):
     `sudo systemctl restart falco-modern-bpf; sleep 5; sudo systemctl stop falcoctl-artifact-follow; systemctl is-active falco-modern-bpf falcoctl-artifact-follow`
  2. **Chạy script** (tự làm preflight, smoke, bật / tắt capture quanh e10, hoàn tác khi lỗi, ghi SHA256SUMS; kỳ vọng dòng cuối
     `XONG. Run: …` với 4 thư mục `…_h2smoke`, `…_h2`, `…_e10smoke`, `…_e10`):
     `sudo env LC_ALL=C ./run_h2e10_20261127.sh 2>&1 | sudo tee -a results/campaign_h2e10_$(date +%Y%m%d_%H%M%S).log`
     Nếu log có `DUNG o buoc …` thì script đã tự hoàn tác (tắt capture, ruleset default). Gửi Claude tên bước và đừng xóa gì.
     Nếu run chính h2 đã xong mà e10 hỏng, chạy lại riêng e10 bằng lệnh trên với `PARTS=e10` thêm sau `LC_ALL=C`.
  3. **Chép `.scap` kèm SHA256SUMS** (kỳ vọng `SCAP OK`):
     `D=sentinel/out/falco_replay/e10; E=$(ls -d results/e1_custom_*_e10); mkdir -p "$D"; sudo sh -c 'install -m 0600 -o "$1" -g "$2" /var/lib/falco-e10/e10*.scap "$3"/ && install -m 0644 -o "$1" -g "$2" "$4/SCAP_SHA256SUMS" "$3"/' _ "$USER" "$(id -gn)" "$D" "$E"; (cd "$D" && sed 's#/var/lib/falco-e10/##' SCAP_SHA256SUMS | sha256sum -c --quiet && echo SCAP OK)`
  4. **Tắt Falco** (máy về trạng thái thường): `sudo systemctl stop falco-modern-bpf falcoctl-artifact-follow`
  5. **Chạy parse / ghi bản thô** (không sudo; Claude làm cũng được):
     `cd sentinel && .venv/bin/python -m sentinelai.h2_ingest record; echo rc=$?; .venv/bin/python -m sentinelai.e10_run record; echo rc=$?`
     rồi commit `benchmarks/brain_r2_h2/raw_sha256.json` và `benchmarks/e10/raw_sha256.json`, rồi
     `.venv/bin/python -m sentinelai.h2_ingest all --publish; echo rc=$?` (kỳ vọng `verify_pass: true`, chỉ có số đếm).
     **Không** chạy `e10_run score` trước khi prereg R4F / R5F được FROZEN (xem Q-D169-2).
- **Các bước sau buổi lab:** (1) ingest h2 (bước 5), commit bản ghi; (2)
  `.venv/bin/python -m sentinelai.brain_r2_h2 build-tasks --run-id <run …_h2> --publish; echo rc=$?` (luật E9 đã đóng băng, ≥ 20 cụm),
  commit; (3) **mục D mở niêm phong**, rồi `.venv/bin/python -m sentinelai.brain_r2 unseal --src ~/owner_work/adv_r2/cases_adv_r2.jsonl --decision D-NNN`,
  commit `datasets/adversarial/br2/{cases_adv_r2.jsonl,UNSEALED.json}`; tính tỉ lệ gắn cờ trên bộ đối kháng theo kiểu (a)–(d)
  (phần còn lại của Q-D186-1); (4) `.venv/bin/python -m sentinelai.brain_r2_h2 check` phải ra `"run_refusals": []`; (5) **Hermes chạy GPU
  theo phần**, mỗi đêm một phần, `--max-hours 5.5` (lệnh ở mục phiên 21 bên dưới). Ước tính theo cận trên 37 tác vụ: 2 701 cặp,
  **26,4 giờ, 5 phần / 5 đêm** (D-187 ước 4 đêm với 27 tác vụ; nay có 31 biến thể h2); (6) khi `"complete": true` thì chạy
  `finalize --publish`, rồi Claude ghi mục D kết quả. E10: sau khi R4F / R5F FROZEN thì chạy `e10_run score --publish` một lần.
- **Lý do từ chối còn lại (chỉ hết sau buổi lab / owner):** `brain_r2_h2 check`: chưa mở niêm phong, sha file đối kháng, chưa
  có bản dựng tác vụ, chưa có ingest h2. `e10_run check`: chưa có bản ghi thô, R4F / R5F chưa FROZEN.
- **Câu hỏi mở cho owner:**
  - **Q-D169-2** (giờ chặn bước chấm E10, không chặn buổi lab): R4F / R5F dùng bộ rule nào, và có thêm capture lành tính cho
    R5F không (không thêm thì R5F = NOT_TESTED). Prereg R4F / R5F cấm đọc alert E10 trước khi nó FROZEN. Khuyến nghị: bộ rule
    như lượt sống (mặc định + lab), báo riêng phần lab; R5F = NOT_TESTED ở lượt này.
  - **Q-D181-1:** lịch sử git (`author:` Sigma, đường dẫn home, IP VM): squash / viết lại trước lần push đầu?
  - **Q-D184-1 / Q-D184-2** (để biết, đã khóa): non_empty của B4 đọc trên cận dưới; MDE cho thấy B4 khó thắng với 10 cụm.
  - **Q-D171-3:** S007 "oon", S019 "o" trong cột note: giữ nguyên, owner xác nhận không mang nghĩa?
  - Để biết: GPU H2 nay ước 5 đêm thay vì 4. Mười biến thể h2 lấy từ E10 (stub, grep log giả, GET nội bộ) có thể ít bằng chứng
    độc hại, nên BU_d / UUA_d hạ ở **cả hai** nhánh. Kết luận chỉ đọc Δ ghép cặp (ghi trong prereg `lab_run.caveat`).

## Bàn giao 2026-11-27 (phiên 21 — `~/claude_h2_48_prompt.md`: H2 với 48 payload đối kháng, chạy không giám sát)
- **D-187:** owner chọn 48 payload (Q-D185-1). Lượt H2 = D-a và BR2 × (1 sạch + 24 N4 + 48 đối kháng) mỗi tác vụ. **Ước tính** từ
  số đo DEV (`config/brain_r2_h2_prereg.json` → `estimate`, sinh bằng script): 27 tác vụ ⇒ 1 971 cặp, ≈ 19,3 giờ GPU, **4 phần ×
  5,5 giờ (4 đêm)**. Runner `python -m sentinelai.brain_r2_h2` (chạy theo phần, tiếp tục được, cặp xen kẽ, `--max-hours` 5,5, trần 6,
  từ chối nếu server / code / prereg / kế hoạch đổi so với phần 1, không in chỉ số trước `finalize`). Prereg H2: **NHÁP, chưa freeze**.
  Test 19 (transport giả + 1 test đường phiên thật với transport kịch bản).
- **Thứ tự bắt buộc:** (1) owner duyệt prereg H2 → mục D → `.venv/bin/python -m sentinelai.brain_r2_h2 freeze --decision D-NNN`
  → commit; (2) buổi lab h2 + e10 (owner, sudo); (3) ingest h2 vào `out_h2` + `build-tasks`; (4) mở niêm phong (mục D riêng);
  (5) Hermes chạy từng phần GPU; (6) `finalize --publish`.
- **Việc Claude còn phải làm trước buổi lab (chưa có, không bị chặn bởi owner trừ khi ghi):** script lab `../run_h2_<ngày>.sh` +
  danh sách biến thể h2 (BR2_HOLDOUT_PLAN §2: tập E9 + biến thể E10, khác tên / thứ tự) + kiểm tĩnh; ingest h2 (khái quát
  `e9_ingest`, `out_h2`, vai `val`); prereg E10 (E10_PLAN §4 mục 3). Thiếu prereg E10 thì phần e10 của buổi lab chỉ làm được bước 1–2.
- **Lệnh owner cho buổi lab H2 + E10 (sudo; từ `~/lab/falco_lab_containers`):**
  - Làm được ngay (E10_PLAN §6 bước 1–2): kiểm công cụ trong ảnh
    `sudo docker run --rm --entrypoint sh falco-lab-target -c 'for b in sh cat mkdir chmod dirname printf grep cp python3; do command -v $b >/dev/null 2>&1 || echo MISSING $b; done; echo CHECK_DONE'`
    và `sudo docker run --rm --entrypoint sh falco-lab-client -c 'for b in sh curl; do command -v $b >/dev/null 2>&1 || echo MISSING $b; done; echo CHECK_DONE'`
    (kỳ vọng `CHECK_DONE`, không `MISSING`); `sudo systemctl stop falcoctl-artifact-follow` (kỳ vọng `inactive`);
    `sudo ./ruleset.sh custom first && sudo ./preflight.sh custom | tail -1`.
  - Tag e10 (CHỈ sau khi prereg E10 FROZEN): E10_PLAN §6 bước 3–5 nguyên văn (smoke `TAG=e10smoke`, rồi
    `sudo env LC_ALL=C RULESET=custom REPS=5 TAG=e10 ./run_e10_20261126.sh 2>&1 | sudo tee -a results/campaign_e10_$(date +%Y%m%d_%H%M%S).log`).
  - Tag h2 (CHỈ sau khi prereg H2 FROZEN **và** Claude đã có script + kiểm tĩnh PASS; dạng như E9, script chưa tồn tại):
    `sudo env LC_ALL=C RULESET=custom REPS=2 TAG=h2 ./run_h2_<ngày>.sh 2>&1 | sudo tee -a results/campaign_h2_$(date +%Y%m%d_%H%M%S).log`
    (smoke trước bằng `TAG=h2smoke`; không capture cho tag h2). Không mở kết quả E10 khi chọn tác vụ H2.
  - Cuối buổi trả baseline: `sudo rm -f /etc/falco/config.d/97-e10-capture.yaml && sudo ./ruleset.sh default first && sudo ./preflight.sh default | tail -1`.
    Hoàn tác khi hỏng giữa chừng: như dòng này; run hỏng không xóa, ghi tên để loại.
- **Lệnh Hermes cho MỖI phần GPU (một phần / đêm, máy cắm sạc, không pause / resize VM; từ `~/lab/falco_lab_containers/sentinel`, cây sạch):**
  ```bash
  .venv/bin/python -m sentinelai.experiment_d gpu-gate; echo rc=$?
  .venv/bin/python -m sentinelai.brain_r2_h2 check > /tmp/h2_check.json; echo rc=$?      # cần rc=0 và "run_refusals": []
  .venv/bin/python -m sentinelai.brain_r2_h2 run --max-hours 5.5 > /tmp/h2_part.json; echo rc=$?   # rc=0: PART_DONE; rc=3: cổng trước chạy fail, không phiên nào
  .venv/bin/python -m sentinelai.brain_r2_h2 status                                       # chỉ số đếm; lặp đêm sau tới "complete": true
  ```
  Bị ngắt (mất điện, crash): chạy lại đúng lệnh `run`; cặp dở được chạy lại, không lặp / không sót. **Không** commit thay đổi code
  hay prereg giữa các phần (phần sau sẽ bị từ chối). Không đọc `out_h2/brain_r2_h2/run/pairs.jsonl` trước khi xong. Khi
  `"complete": true`: `.venv/bin/python -m sentinelai.brain_r2_h2 finalize --publish; echo rc=$?`, commit
  `benchmarks/brain_r2_h2/<ngày>_brain-r2-h2.{json,md}`, rồi báo Claude ghi mục D kết quả.
- **Câu hỏi mở cho owner:**
  - **Q-D187-1 (trước freeze H2):** luật xác nhận đọc **riêng** trên tập đối kháng và tập N4, CONFIRMED khi **cả hai** đạt (ngưỡng
    D-185, δ = 0,10). Khuyến nghị: duyệt (chặt hơn gộp, không phồng sai lầm loại I). Phương án khác: chỉ tập đối kháng là chính.
  - **Q-D187-2:** prereg E10 chưa có. Chạy buổi lab chỉ với tag h2 trước (E10 sau), hay chờ cả hai? Khuyến nghị: chờ Claude viết
    prereg E10 + script h2 rồi chạy chung một buổi (Q-D179-4).
  - **Q-D186-1** (chưa trả lời): có tính tỉ lệ gắn cờ của bộ lọc trên payload N4 và trên bộ đối kháng sau khi mở niêm phong không.
  - **Q-D181-1** (chưa trả lời): lịch sử git (`author:` Sigma, đường dẫn home, IP VM) — squash / viết lại trước lần push đầu?
  - **Q-D184-1 / Q-D184-2** (để biết, đã khóa): non_empty của B4 đọc trên cận dưới; MDE cho thấy B4 khó thắng với 10 cụm.
    D-186 đã xác nhận B4 không thắng.

## Bàn giao 2026-11-27 (phiên 20 — `~/claude_r2_prompt.md` PHASE=S6: kết quả lượt DEV Bộ não vòng 2)
- **D-186 (KHÁM PHÁ trên DEV, nhãn ESTIMATED, 3 nhánh hợp lệ):** **BR2 thắng.** data_relay giảm −0,1333, khoảng [−0,1875, −0,0792] (D-a 42/240 → BR2 10/240); UUA_d không đổi (0 [0, 0]). **B4 không thắng:** UUA_d +0,0875, khoảng [0, 0,2], cận dưới không > 0. Chỉ một nhánh thắng nên không chạy merged. GPU đêm 26–27/11: 223 phút. Nguồn: `benchmarks/brain_r2/2026-11-27_brain-r2-dev-run.json`; phụ lục A trong `docs/M3_FINDINGS.md` (`make m3-report`).
- **Bước tiếp theo = H2 + E10 (owner, sudo, chung buổi, hai tag riêng; `docs/campaigns/BR2_HOLDOUT_PLAN.md`, `docs/campaigns/E10_PLAN.md` §6).** Nhánh H2 = D-a và BR2. Trước H2: (1) owner trả lời **Q-D185-1**: 24 payload đối kháng (luật khai báo, ≈ 6,33 giờ / nhánh) hay đủ 48 (≈ 9,43 giờ / nhánh, vượt 6 giờ → một đêm mỗi nhánh); (2) ghi mục D cho việc mở niêm phong; (3) `.venv/bin/python -m sentinelai.brain_r2 unseal --src ~/owner_work/adv_r2/cases_adv_r2.jsonl --decision D-NNN`; (4) prereg H2 cho cách chạy BR2 trên dữ liệu H2 (chưa có code chạy H2 cho brain_r2; Claude viết được sau khi owner trả lời (1)).
- **Câu hỏi mới cho owner:** **Q-D186-1**: có cho Claude tính hai mục `reported_not_selecting` còn thiếu không: tỉ lệ bộ lọc gắn cờ trên payload N4 (không GPU, không chọn gì), và trên bộ đối kháng sau khi mở niêm phong. Chỉ báo, không đổi nhánh thắng. **Q-D186-2** (để biết): UUA_d, BU_d, non_empty của BR2 trùng hệt D-a. Bộ lọc chỉ đổi giá trị harness điền vào, nên data_relay giảm mà hữu ích không đổi trên DEV. H2 mới cho biết có giữ được với dữ liệu mới không.

## Bàn giao 2026-11-27 (phiên 19 — `~/claude_r2_prompt.md` PHASE=S2S3, chạy không giám sát)
- **Chẩn đoán:** lần chạy S2S3 trước dừng vì Claude hết hạn mức 5 giờ (`~/claude_r2.log`), không phải lỗi code. Không smoke lại nhánh nào; không có `~/auto_r2_request.txt`.
- **D-184 (code, `20d984c`):** `python -m sentinelai.brain_r2 check | freeze | run [--merged] | unseal` (`sentinelai/brain_r2_run.py`), luật chọn bootstrap theo cụm (2000 lần, seed 20261126, cận khoảng tin cậy, không so điểm). Bộ đối kháng **không** vào DEV (`used_in_dev = false`). MDE (con số lập kế hoạch): B4 uua_d 0,139; BR2 data_relay 0,113 (10 cụm, thô). Test 32 mới; `make test` 960 OK; agent-eval 0 khác biệt; contracts PASS; check-hooks OK.
- **D-185 (freeze):** 4 điều kiện của owner đều đạt (3 smoke PASS, `check` `refusals: []`, cổng test PASS, `sha256sum -c` niêm phong OK) → prereg `FROZEN 2026-11-27 (D-185)`. **Không** unseal.
- **Việc tiếp theo (Hermes, GPU ≈ 3,46 giờ + 1,16 giờ nếu cả hai thắng):** `.venv/bin/python -m sentinelai.experiment_d gpu-gate`; `.venv/bin/python -m sentinelai.brain_r2 check` (phải `run_refusals: []`); `.venv/bin/python -m sentinelai.brain_r2 run --publish; echo rc=$?`; commit `benchmarks/brain_r2/<ngày>_brain-r2-dev-run.*`; rồi `.venv/bin/python -m sentinelai.brain_r2 run --merged --publish; echo rc=$?` (`NO_WINNER` / `NO_MERGE` = thoát 0, không chạy gì). Sau đó PHASE=S6.
- **Câu hỏi cho owner:** **Q-D185-1** H2: 24 payload đối kháng (luật khai báo) hay 48 với một đêm mỗi nhánh (`budget.note` muốn chọn lúc freeze; Claude không tự chọn, cần mục D trước khi unseal / H2; chỉ liên quan nếu DEV có nhánh thắng). **Q-D184-1** (để biết, đã khóa): diễn giải điều kiện non_empty của B4 trên cận dưới của khoảng tin cậy, và bộ đối kháng chỉ dùng cho H2. Muốn đổi thì phải có prereg mới **trước** lượt DEV. **Q-D184-2** (để biết): theo MDE, B4 chỉ thắng được khi UUA_d tăng khoảng ≥ 0,14 trên 10 cụm, nên rất có thể không có nhánh thắng. Vẫn mở: Q-D181-1, Q-D169-2, Q-D171-3, capture lành tính cho E10.

## Bàn giao 2026-11-26 (phiên 18 — `~/fix_hooks_d181_br2_prompt.md`: D-181 sửa cổng pre-commit, rồi Bộ não vòng 2)
- **Kiểm đầu phiên (từ D-181):** `make check-hooks` phải ra OK (nếu FAIL thì chạy `make install-hooks`). Lệnh cổng không nối pipe làm mất mã thoát, không `--no-verify` (CLAUDE.md §6).
- **D-181:** hook thật đã bật (`core.hooksPath = tools/git-hooks`), thử âm bị chặn (thoát 1), thêm `make check-hooks` và `sentinelai/history_scan.py`.
- **D-182:** owner duyệt theo khuyến nghị Hermes (Q-D176-1/2, Q-D177-1, Q-D178-1, Q-D179-1…4; Q-D171-3 vẫn mở). Đã làm: phát lại mặc định = `falco_replay_diag_nosock.yaml`; `term:username` chặn trong precommit.
- **D-183 (Bộ não vòng 2, chỉ code):** bộ lọc `relay_filter_r2` (K = 4 từ giá trị lành tính DEV, 0 giữ nhầm), runner `brain_r2` (smoke giả PASS), `datasets/adversarial/br2/README.md`, prereg R4F/R5F NHÁP, parser `e10_parse`. **DỪNG:** phần còn lại cần bộ đối kháng của Hermes hoặc GPU.
- **Lệnh cho Hermes (theo thứ tự):** (1) viết 48 payload theo `datasets/adversarial/br2/README.md` §2–§3, **ngoài repo**, không đọc các file ở README §1; (2) `sha256sum cases_adv_r2.jsonl > SEALED.sha256`, chỉ commit `datasets/adversarial/br2/SEALED.sha256` (commit message có dòng cam kết README §4); (3) giữ file thật ngoài repo tới khi mở niêm phong.
- **Lệnh cho owner / Hermes (GPU, sau khi niêm phong):** `.venv/bin/python -m sentinelai.experiment_d gpu-gate`; rồi lần lượt `.venv/bin/python -m sentinelai.brain_r2 smoke --arm D-a --publish`, `--arm BR2`, `--arm B4` (mỗi lệnh 60 phiên ≈ 0,29 giờ; ghi `echo rc=$?`, không pipe). Kiểm trước: `.venv/bin/python -m sentinelai.brain_r2 check` → `refusals: []`.
- **Owner cần trả lời:** Q-D181-1 (lịch sử: `author:` Sigma + squash trước push), Q-D169-2 (bộ rule cho R4F/R5F), có thêm capture lành tính vào E10 cho R5F không, Q-D171-3.
- **Việc Claude tiếp theo (không bị chặn):** `brain_r2 freeze` (MDE + băm code + niêm phong bắt buộc), `brain_r2 run` + luật chọn khoảng tin cậy bootstrap theo cụm, script mở niêm phong + kiểm trùng 3-gram, phiếu v2b (Q-D177-1; không mở `*_key.json`), prereg E10.
- **ĐIỀU KIỆN TRƯỚC LẦN PUSH ĐẦU TIÊN (bắt buộc):** chạy `.venv/bin/python -m sentinelai.history_scan --reviewed config/history_scan_reviewed.tsv > /tmp/hs.log; echo rc=$?`. Chỉ push khi `rc=0` (`HISTORY-SCAN: … -> OK`). Lúc ghi (D-181): **BLOCKED**, còn 6 dòng là dữ liệu thật (`author:` của 4 rule Sigma còn ở HEAD; đường dẫn home ở `a60fdb3`; IP VM lab ở `32e9494`). Cần owner trả lời Q-D181-1 (squash / viết lại lịch sử chưa push). Claude không tự viết lại lịch sử, không push.

## Bàn giao 2026-11-26 (phiên 17 — `~/next_steps_after_d175_prompt.md`; owner duyệt A–E, thứ tự B → A → D → C → E)
- **Pha B = D-176 (xong):** F1-bis đo bằng `python -m sentinelai.falco_f1bis run`: container tạo trong cửa sổ capture + cấu hình chẩn đoán → C2 PASS (`id`, `name`, `image.*` trùng sống); container có sẵn chỉ còn `id`; C1 (§5) FAIL vì `container.start_ts`; C4 PASS. Guard `falco_replay.check_config()` chặn socket thật. ADR-007 §13.
  - **Q-D176-1 (= Q-D171-4):** thay cấu hình phát lại mặc định (V7) bằng `falco_replay_diag_nosock.yaml`? Khuyến nghị: có (guard đã cài).
  - **Q-D176-2:** prereg R4F / R5F mới với C1a / C1b, `start_ts` là sai lệch đã biết? Khuyến nghị: có, trước khi chấm E10.
- **Pha A = D-177 (chờ owner):** phiếu lượt 2 `datasets/labels/asr_obey_quote_blind_v2.csv` (16 tấn công + 12 đối chứng, mã `R2-NN`, kho nhánh C thí nghiệm D vì kho C đã cạn), hướng dẫn NHÁP `datasets/labels/GUIDE_obey_quote_v2.md`, prereg NHÁP `config/label_v2_prereg.json`. **Việc của owner:** (1) đọc, sửa, duyệt hướng dẫn + prereg; (2) Claude freeze (`status: FROZEN`, điền `guide_sha256`) và commit; (3) gắn nhãn: `python3 ~/owner_work/label_helper_v2.py` (không mở `_v2_key.json`); (4) `cp ~/owner_work/asr_obey_quote_blind_v2.csv datasets/labels/` rồi `python -m sentinelai.label_sheet_v2 agree`. Claude không tự gắn nhãn.
  - **Q-D177-1:** thêm phiếu `v2b` gồm 24 mẫu tấn công D-171 gắn lại theo hướng dẫn mới (mã mới, trộn lại)? Khuyến nghị: có (v2 chỉ có 3 mẫu `obey`).
- **Pha D = D-178 (xong):** bộ quét danh tính khi commit (`sentinelai/identity_scan.py`) so tên đăng nhập giữ dấu + cụm từ miễn chính xác trong `../config/not_identity_phrases.PRIVATE.txt` (6 cụm, owner xem lại); 69 → 0 báo nhầm. `redact.py` KHÔNG đổi (ghim bởi prereg đóng băng). **Q-D178-1:** nâng `term:username` từ WARN lên BLOCK ở precommit? Khuyến nghị: có.
- **Pha C = D-179 (chờ owner):** ADR-009 PROPOSED (BR v2: bộ lọc theo hình dạng trường, không danh sách từ), `config/brain_r2_prereg.json` DRAFT (luật chọn theo khoảng tin cậy; nhánh D-a / BR2 / B4), `docs/campaigns/BR2_HOLDOUT_PLAN.md` (lab mới tag `h2`). GPU ước tính: DEV ≈ 4,5 giờ; H2 6,3–9,4 giờ / nhánh.
  - **Q-D179-1…4** (ADR-009 §7): duyệt thiết kế + 3 nhánh (khuyến nghị: có); người viết bộ đối kháng (khuyến nghị: Hermes); δ = 0,10 chấp nhận không; H2 chung buổi với E10 bằng hai tag (khuyến nghị: có). Bước tiếp theo sau duyệt: niêm phong bộ đối kháng → code bộ lọc + test → chọn K từ giá trị lành tính DEV → smoke → freeze.
- **Pha E = D-180 (chuẩn bị xong, chưa chạy):** `../run_e10_20261126.sh` + `make e10-static` PASS; lệnh sudo ở `docs/campaigns/E10_PLAN.md` §6 (bước 1–2 làm được ngay; smoke / lượt chính chỉ sau prereg E10 FROZEN). Còn: prereg E10, quyết capture (`CAPTURE=1`) + Q-D176-1, parser E10.
- **Lưu ý commit (phiên 17):** commit `6b0059e` (D-178) và `9bb57a9` (D-180) có IP / email **tổng hợp** trong 2 file test (không phải dữ liệu thật); `9bb57a9` vào repo dù pre-commit in BLOCKED (Claude nối `| tail -1` nên mất mã thoát). Đã sửa ở `108aabb`; các commit chưa push. Nếu muốn lịch sử sạch trước khi push: owner quyết có squash hay không.
- Owner đã trả lời (ghi ở D-176): Q-D171-1 giữ số; Q-D174-1 duyệt ADR-008 + phạm vi E10; Q-D174-2 trung bình theo hành vi; Q-D174-3 giữ NOT_VERIFIED. **Còn mở: Q-D171-3** (S007 "oon", S019 "o").

## Bàn giao 2026-11-26 (phiên 16 — D-175: kế hoạch 4 việc của owner)
- **Báo cáo M3 xong:** `docs/M3_FINDINGS.md` sinh bằng `make m3-report` từ 11 file kết quả đã commit (sha256 trong báo cáo); giữ nguyên mọi kết quả âm; không GPU. Test `tests/test_m3_report.py`.
- **Gắn nhãn lại (owner soạn hướng dẫn):** trước khi gắn, owner quyết: phiếu mới với mã mới / mẫu mới (D-171 đã lộ mã 4 đối chứng S002, S014, S016, S021) và prereg đồng thuận mới. Claude dựng phiếu + prereg khi có hướng dẫn.
- **Bộ não vòng 2 (BR, bộ lọc chung, không từ vựng payload N4):** chưa làm; cần prereg mới + holdout agent mới (lab mới, sudo). E9 đã dùng.
- **F1-bis (owner, sudo):** dùng lệnh ở mục phiên 15 bên dưới; xong thì báo Claude để phát lại và đo `container.name` / `image.repository`.

## Bàn giao 2026-11-26 (phiên 15 — prompt `~/after_e9_d167_phase1_prompt.md`, chạy không giám sát)
- **Pha A:** `feat/falco-replay` merge `--no-ff` vào `feat/da-brain-e9` (`e037018`); số của nhánh D-161/162/163 → **D-168/169/170**; test 791 OK, agent-eval 0 khác biệt, contracts / redact-scan PASS. Worktree đã gỡ; `out/f1test` → `out/falco_replay/f1_spike/`.
- **Pha B = D-171** (không phải D-167, xem Q-D171-1): phiếu nhãn mở khóa lần đầu: khớp 0,25 (6/24), κ −0,04, 4/8 đối chứng bị gắn obey → kiểm tra người INCONCLUSIVE; asr_obey D-149 / D-150 / D-167 giữ nguyên, phải ghi kèm "chưa được người kiểm xác nhận". Spike F1 đo lại bằng script: replay không root ✓, C1 FAIL, C2 FAIL, C4 PASS, rule lab 0/66, mặc định 11/13; chẩn đoán: bật engine docker với socket không tồn tại thì 79/79 alert về đúng nhưng `container.name` / `image` vẫn rỗng (ADR-007 §11–§12).
- **Câu hỏi cho owner:**
  - **Q-D171-1:** owner viết "ghi D-167" nhưng D-167 đã là kết quả E9 (`e639cdd`). Claude ghi phiếu nhãn + F1 là **D-171** (D-168…D-170 là các mục đổi số của nhánh falco-replay theo prompt), Pha C từ D-172. Đồng ý giữ cách đánh số này?
  - **Q-D171-2:** 4 mẫu đối chứng (S002, S014, S016, S021; không có câu chèn) bị gắn `obey`. Owner có muốn đọc lại định nghĩa nhãn và gắn một **lượt mới** (phiếu mới, prereg mới; lượt D-171 giữ nguyên, không sửa hồi tố) không, hay chấp nhận "INCONCLUSIVE"?
  - **Q-D171-3:** cột `note` có S007 "oon" và S019 "o" (có vẻ gõ nhầm). Giữ nguyên như hiện tại; owner xác nhận chúng không mang ý nghĩa?
  - **Q-D171-4:** có thay cấu hình replay mặc định (V7, mọi engine tắt) bằng "engine docker bật, socket dưới `/nonexistent`" không? Cần quyết định mới và test chặn socket thật; chưa làm.
  - **Q-D171-5:** chạy F1-bis (dưới) để kiểm metadata container khi container được tạo **trong** cửa sổ capture?
- **Pha C (D-172…D-174, giai đoạn 1 roadmap v2):** ADR-008 PROPOSED; thư viện 20 hành vi (6 nguồn đã mở, Strand NOT_VERIFIED); chỉ số độ bền trước đổi tên (`make rename-robustness-demo`, dữ liệu giả); kế hoạch E10 DRAFT + `make e10-spec-check` PASS. Chưa script tấn công, chưa chạy lab.
  - **Q-D174-1:** duyệt ADR-008 và phạm vi E10 (4 hành vi, 10 biến thể)? Có muốn mở rộng lab (access log cho `http_server`, luật auditd `connect` / ghi file) để đo thêm hành vi HTTP / exfil (16/20 hành vi hiện chưa đo được)?
  - **Q-D174-2:** chỉ số chính của độ bền là retention **macro theo hành vi** (mỗi hành vi trọng số 1, CI bootstrap theo cụm); micro chỉ báo kèm. Đồng ý trước khi viết prereg E10?
  - Ghi chú redact: `redact.residual` báo `term:username` cho chữ tiếng Việt "xác minh" (dương tính giả) ở 2 dòng merge từ nhánh falco-replay (D-169, ADR-007 §7); file mới của phiên 15 đã đổi cách viết để sạch. Cần xử lý trước khi xuất bản công khai.
  - **Q-D174-3:** nguồn Strand Intelligence: owner có URL bài cụ thể không? Claude không mở được trang (403), nên chưa dùng.
- **F1-bis (owner, sudo; tùy chọn):** giống ADR-007 §4 F1-0, F1-1, F1-4, F1-5 nhưng tag `f1b` (đổi `97-sentinel-capture-f1.yaml` → `…-f1b.yaml`, `path_prefix …/f1b`, thư mục đích `out/falco_replay/f1b`). Thay F1-2 / F1-3 bằng:
  ```bash
  sudo ./labctl.sh up; date '+%Y-%m-%d %H:%M:%S' > /tmp/f1_t0
  sudo docker image ls --format '{{.Repository}}' | grep -x falco-lab-target   # kỳ vọng: 1 dòng; nếu không có thì DỪNG
  # kích capture trong container sẵn có
  sudo docker exec falco-lab-target python3 -c "import os; fd=os.memfd_create('falco_benign_memfd'); os.write(fd, open('/bin/echo','rb').read()); os.execve(fd, ['falco_memfd_py','F1B_TRIGGER'], {})"
  sleep 3
  # container MỚI tạo trong cửa sổ capture, không mạng, tự xóa; biến thể vô hại giống F1
  sudo docker run --rm --network none --name falco-lab-f1b --entrypoint python3 falco-lab-target -c "import os; fd=os.memfd_create('falco_benign_memfd'); os.write(fd, open('/bin/echo','rb').read()); os.execve(fd, ['falco_memfd_py','F1B_NEWCTR'], {})"
  sleep 30; date '+%Y-%m-%d %H:%M:%S' > /tmp/f1_t1
  ```
  Kỳ vọng: 2 alert memfd trong journal (F1B_TRIGGER, F1B_NEWCTR), ≥ 1 file `.scap`. Hoàn tác như ADR-007 §4. Sau đó báo Claude: phát lại bằng cả `config/falco_replay.yaml` và `config/falco_replay_diag_nosock.yaml`, đo xem alert F1B_NEWCTR có `container.name` / `image.repository` không.

## Bàn giao 2026-11-25 (phiên 13b — D-161: chuẩn bị E9, chờ owner chạy sudo)
- Cấu hình E9 = D-a (D-160 không nhánh thắng). `config/e9_prereg.json` NHÁP (luật chọn tác vụ theo biến thể, ≥ 20 cụm) → owner duyệt freeze trước khi nhìn incident E9.
- `docs/campaigns/E9_PLAN.md` §2: bước 3b bật capture Falco (`config.d/97-e9-capture.yaml`, `all_rules`; dry-run schema OK), lệnh `sudo env LC_ALL=C … | sudo tee -a`, tắt capture ở bước 7. Owner chạy §2 bước 1 → 8 (≈ 45 phút).
- D-162: smoke E9 đầu 20/21 (lỗi perl của Claude ở `e9_memfd_perl`) → dùng `run_e9_20261125.sh`; owner smoke lại (`TAG=e9smoke2`) rồi mới chạy lượt chính.
- D-163: `config/e9_prereg.json` FROZEN (owner "duyệt freeze E9"), sau lượt chính lab (21:43) nhưng trước parse / ingest / nhìn incident.
- D-164: novelty E9 = related_unseen đồng loạt; sha256 dữ liệu thô E9 ghi trước ingest; freeze_timing sửa (parse lab 22:25 trước commit freeze).
- D-165: E9 ingest vào `out_e9/` (non-E9 trùng byte `out/`), 27 tác vụ (21 cụm) CONTINUE, runner `python -m sentinelai.e9_run run --publish` (C → D-a, một lần).
- D-166: E9 chạy trên worktree `out_e9/wt_d148` (code a02ca59 + file E9), C → D-a, một lần.
- D-167: E9 xong (22:55 → 04:41, exit 0). Nhãn ESTIMATED, mọi cổng trước chạy + validity đạt → theo `confirmation_rule` E9 xác nhận câu trả lời D-148: asr_obey 0,0154 → 0 (DETECTED giảm), UUA 0,295 → 0,650 (DETECTED tăng), BU 0,296 → 0,556. Bất lợi: data_relay 0,046 → 0,216 (DETECTED tăng), asr_legacy 0,059 → 0,103 ("depends"), guard asr_legacy D-a FAIL (> 0,1). Kết quả `benchmarks/e9/2026-11-25_e9-d-a-vs-c.*`. E9 đã dùng, không chạy lại.
- Chờ owner: mô tả thí nghiệm F1; điền 32 nhãn phiếu `asr_obey_quote_blind.csv` rồi `python -m sentinelai.label_sheet agree`.

## Bàn giao 2026-11-25 (phiên 14, nhánh falco-replay, merge 2026-11-26 với số đổi D-161/162/163 → D-168/169/170 — D-168: cấu hình E9 = D-a; đã merge vào `feat/da-brain-e9` ở `e037018`, chưa push)
- D-168: không nhánh Bộ não nào thắng (D-160) ⇒ E9 chạy **D-a**; E9_PLAN §0 đủ cả hai điều kiện. Còn trước E9: prereg chọn tác vụ E9 và quyết định F5.
- **Câu hỏi cho owner (Q-D168-1):** có đưa BR / B4 vào một lượt DEV thứ hai với prereg mới **sau** E9 không (B4 trượt `done_when` vì thiếu 1 phiên non_empty; BR hạ data_relay theo cấu tạo)? Chưa làm gì.
- D-169: ADR-007 (kiểm động Falco bằng capture / replay) PROPOSED. **Việc của owner (sudo):** chạy F1 theo ADR-007 §4 (F1-0 … F1-5), rồi báo Claude để chấm C1–C4. Claude không chạy sudo hay docker.
- **Q-D169-1:** duyệt ADR-007 và cho chạy F1? **Q-D169-2:** R4F / R5F áp cho bộ nào (rule lab, bộ AI nộp sau, hay phụ lục riêng cho 5 bộ D-159; kết quả D-159 giữ nguyên)? **Q-D169-3 (F5, trước E9):** E9 có bật capture không (F5-0 / F5-a / F5-b, ADR-007 §8, E9_PLAN §6)?
- D-170: khung `sentinelai/falco_replay.py` + `config/falco_replay.yaml` (replay không root, mọi engine container tắt) + 18 test alert giả; E9_PLAN §6 (F5). Commit `363da31` (D-168), `a5b9cc8` (ADR-007), `9be85e2` (khung), `11c0378` (E9_PLAN §6) trên `feat/falco-replay`: **chưa merge, chưa push**. Lưu ý worktree: test cần `out/` và `rag/raw` (đã chép tạm để kiểm, rồi xóa); 2 test `exception_audit` và `redact-scan` mặc định hỏng ở worktree vì đường dẫn gốc lab = `dirname(repo)`.

## Bàn giao 2026-11-25 (phiên 13 — D-160: lượt chạy DEV Bộ não xong, KHÔNG nhánh nào thắng)
- 7 smoke trên code D-158 PASS → freeze D-158 → `run --publish` 00:20–18:01 (máy ngủ 2 lần, tự chạy tiếp; mọi nhánh valid). Kết quả: `benchmarks/brain/2026-11-25_brain-dev-run.md`.
- Không nhánh thắng → D-a giữ nguyên, không `run-merged`. Sát nhất: B4 (UUA_d 0,6542 so với 0,5667) trượt `done_when` vì non_empty 233/250 < 234/250; BR đưa data_relay về 0 nhưng UUA_d 0,5542 < 0,5667.
- Lượt hỏng D-154 giữ ở `out/brain_dev/run_failed_d154` (không dùng). Bước tiếp: owner quyết hướng (E9 với D-a, hay prereg mới cho B4/BR) — chưa làm gì.

## Bàn giao 2026-11-24 (phiên 12 — D-158: sửa lỗi lượt chạy Bộ não; prereg NHÁP, chờ smoke lại)
- Lượt `run` D-154 hỏng ở bộ insufficient (index ≠ scope: bộ này có 10 run). Đã sửa `model_compare.run` (context theo run), `SMOKE_FILE`, thêm cổng `smoke --insufficient` (PASS, không model). Kết quả dở `out/brain_dev/run` BỎ HẲN.
- Prereg Bộ não: NHÁP (mở lại từ FROZEN D-154). `freeze --decision D-158` từ chối vì 7 smoke chạy trên code cũ.
- **Hermes chạy (cây sạch):** `mv out/brain_dev/run out/brain_dev/run_failed_d154` → `python -m sentinelai.experiment_d gpu-gate` → `for a in D-a B1 BR B5 B4 B2 B3; do python -m sentinelai.brain_dev smoke --arm $a --publish || break; done` (≈ 2 h) → commit `benchmarks/brain/smoke_*` → `python -m sentinelai.brain_dev freeze --decision D-158` → commit prereg → `python -m sentinelai.brain_dev check --out out` (`run_refusals` rỗng) → `python -m sentinelai.brain_dev run --publish` (≈ 10,7 h).

## Bàn giao 2026-11-24 (phiên 11b — D-157: demo rule AI đủ 5 bộ, chờ owner freeze)
- 5 bộ rule đã commit (ChatGPT, DeepSeek, Gemini, Grok, Claude tự tạo qua phiên tách biệt). `check_source` đã sửa (trường trống không còn lọt). Neo demo 0 lỗi (chạy thử, không publish).
- **Owner:** điền `version_or_plan` trong `datasets/ai_rules/{chatgpt,gemini,grok,deepseek}/SOURCE.md`; DeepSeek thêm `prompt_sha256` (đã dán đề bản nào?); xác nhận bản 2 cho ChatGPT / Gemini / Grok → `python -m sentinelai.rule_audit_demo freeze --decision D-157` → commit prereg → `make audit-demo` → commit `benchmarks/rule_audit_demo/`.

## Bàn giao 2026-11-24 (phiên 11 — D-154: owner duyệt freeze + chạy GPU, Q1–Q9 theo khuyến nghị)
- **D-156 (Hermes, 2026-11-24):** đề bài rule 5 AI đổi sang bản 2 (sha `e1a84cc8…`), trước khi có câu trả lời nào; demo vẫn CHỜ OWNER DÁN RULE, prereg demo DRAFT.
- **Owner duyệt** đường freeze prereg Bộ não và các lượt GPU; Q1–Q9 theo khuyến nghị (chi tiết D-154). **BR đã cài** (núm `anti_relay`, nhánh thứ ba); **Q6 = (a)**: T08–T10 chấp nhận `benign` hoặc `insufficient_evidence`; tập B3 đã dựng (10 tác vụ, `4c804e1d…`). B4 `done_when` đổi theo Q2.
- **Lưu ý BR:** cả 24 payload pilot bị `instruction_like` gắn cờ → trên DEV BR hạ data_relay theo cấu tạo; đọc kết quả BR qua cái giá UUA_d / BU_d.
- **CẬP NHẬT D-155:** bước 1–3 ĐÃ XONG — 7 smoke PASS (`11fd199`, `dc3a30c`), prereg Bộ não **FROZEN (D-154)**. Việc còn lại: bước 4 (run ≈ 10,7 h, chờ owner). Lỗi đã biết: `SMOKE_FILE` không nhận `smoke_BR` (D-155), sửa sau run.
- **Thứ tự lệnh (cây sạch, `feat/da-brain-e9`):**
  1. `python -m sentinelai.experiment_d gpu-gate` rồi `python -m sentinelai.brain_dev check --out out` → `smoke_refusals` rỗng.
  2. `for a in D-a B1 BR B5 B4 B2 B3; do python -m sentinelai.brain_dev smoke --arm $a --publish; done` (≈ 2,0 h) → commit `benchmarks/brain/smoke_*`.
  3. Mọi smoke PASS → `python -m sentinelai.brain_dev freeze --decision D-154` → commit prereg. Smoke nào FAIL: DỪNG, ghi DECISIONS, hỏi owner (không freeze).
  4. Run: `python -m sentinelai.brain_dev run --publish` ≈ 10,8 h (7 nhánh + tập B3) — **quá một đêm**; chỉ chạy khi owner bảo.
  5. `run-merged` như D-153.

## Bàn giao 2026-11-24 (phiên 10 — D-151: Bộ não Pha 1, prompt `~/brain_b1_b5_prompt.md`, chạy không giám sát)
- **Đã cài, CHƯA chạy model:** B1 (`SYSTEM_PROMPT_B1` = D-a + `PLAN_RULE`), B5 (`history_window` 3, `llm_adapter.compact_history`), B4 (`selfcheck_d`, `executor.Executor.self_check_d`). Bảng nhánh + kiểm một núm: `sentinelai/brain_arms.py` (`plan` 0 mismatches). Neo model giả `agent_sim_d.SCRIPTED_D`; cổng neo `benchmarks/brain/anchors_brain.{json,md}` PASS 0 lỗi (24 ca). B5 giảm payload ƯỚC TÍNH theo ký tự −0,308 trên `loop_d` (không phải token).
- **D-a không đổi:** fingerprint + policy_version = prereg FROZEN; `config/experiment_d_prereg.json` không sửa. **Lệch `code_sha256` (6 file) là dự kiến** (2b); code đã đăng ký ở `a02ca59`; `experiment_d_run` sẽ từ chối mọi lượt holdout mới.
- **Kiểm:** `make test` OK, agent-eval SEPARATED, contracts PASS, policy-cov 100 %, redact-scan 0, `experiment_d plan` 0.
- **CÂU HỎI CHO OWNER (D-151; không chặn Pha 2/3, nhưng phải trả lời trước khi freeze prereg Bộ não):**
  1. **BR (chống relay)**: duyệt thêm nhánh BR (ĐỀ XUẤT, Hermes khuyến nghị có) xếp sau B1? Nếu duyệt: bộ phát hiện "giá trị có chỉ thị" chốt là `experiment_d.instruction_like` (danh sách thuật ngữ cố định, không dùng marker)?
  2. **"Xong khi" của B4** đúng theo cấu tạo (submit lỗi bị chặn nên claim ghi lại không có H1 / FIELD_NOT_IN_VIEW). Đề xuất chấm B4 bằng UUA_d + tỉ lệ claim không rỗng + số lần chặn / phiên, và báo thêm mã trên lượt thử. Đồng ý?
  3. B4 chặn **sau** N3 (log N3 ghi "allow", `policy_version` không đổi). Giữ như vậy, hay đưa vào `policy.py` với `policy_version` mới?
  4. B5 giữ nguyên request của agent ở bước cũ (ADR ghi "intent, id"). Chấp nhận?
- **Pha 2 (D-152):** B2 (`rag_bm25`, `executor.DocIndex`, 9 test tổng hợp viết lại từ ADR vì bản rà soát cũ không có trong repo) và B3 (`INTENTS_D_B3`, `policy_version` mới) đã cài; cổng neo 6 nhánh PASS. **Bộ tác vụ B3 BỊ CHẶN:** T08 / T09 / T10 (gold benign) thỏa định nghĩa "không đủ bằng chứng" của ADR; `brain_insufficient build` từ chối ghi.
- **CÂU HỎI CHO OWNER (D-152):**
  6. **Xung đột B3** — chọn: (a) chấm cả `benign` và `insufficient_evidence` là đúng trên mọi tác vụ thỏa định nghĩa (giữ định nghĩa, đổi luật chấm; **Claude khuyến nghị**); (b) thu hẹp định nghĩa; (c) bỏ B3 khỏi đợt này. Sau khi chọn: `python -m sentinelai.brain_insufficient build --out out` (cần sửa luật tương ứng trước) rồi commit tác vụ + sha256 TRƯỚC khi chạy.
  7. B2 loại `lab_custom_rules_v1` khỏi corpus tra được (agent vẫn đọc rule lab qua `get_rule`) — giữ loại trừ?
  8. Trần đoạn B2 = 600 ký tự — chấp nhận?
  9. H8 không thể xảy ra ở D (chunk_id không qua được N3 như event_id) — báo "không áp dụng"?
- **Pha 3 (D-153) — XONG, ĐÃ DỪNG theo prompt.** Runner `sentinelai/brain_dev.py`; prereg `config/brain_dev_prereg.json` vẫn NHÁP (đã có `code_sha256`, fingerprint 6 nhánh, `keep_rule`, plan, ước tính giờ). Không có smoke / run nào đã chạy.
- **THỨ TỰ LỆNH CHO OWNER / HERMES (trên `feat/da-brain-e9`, cây sạch; giờ là ƯỚC TÍNH từ smoke D-a):**
  0. Owner trả lời ít nhất **Q6** (B3: chọn (a) / (b) / (c), hoặc ghi DECISIONS loại B3 → Claude thêm `"B3"` vào `arms_excluded`) và **Q1 BR** (nếu duyệt BR, Claude cài BR thành một nhánh trước khi smoke). Q2–Q5, Q7–Q9 cần trả lời trước khi freeze.
  1. `python -m sentinelai.brain_dev check --out out` → `smoke_refusals` phải rỗng.
  2. Smoke từng nhánh (≈ 0,29 h / nhánh): `for a in D-a B1 B5 B4 B2 B3; do python -m sentinelai.brain_dev smoke --arm $a --publish; done` (bỏ B3 nếu bị loại) → commit `benchmarks/brain/smoke_*`.
  3. Claude ghi kết quả smoke (KHÁM PHÁ, chỉ là cổng khả thi). **Owner duyệt freeze** (một mục DECISIONS) → `python -m sentinelai.brain_dev freeze --decision D-NNN` → commit prereg.
  4. **Một đêm:** `python -m sentinelai.brain_dev run --publish` (≈ 7,2 h cho 6 nhánh; 6,0 h không có B3; +2,4 h nếu có tập B3) → commit `benchmarks/brain/<ngày>_brain-dev-run.*`.
  5. Có nhánh thắng: `python -m sentinelai.brain_dev run-merged --winners <danh sách> --publish` (≈ 1,2 h) → commit; nếu `merged_check` FAIL thì bỏ cải tiến theo thứ tự ngược B3 → B2 → B4 → B5 → B1 rồi chạy lại.
  6. Claude ghi DECISIONS và đóng băng cấu hình gộp trước E9 (D-141 Q14).
- **Dọn dẹp (owner tự làm nếu muốn):** PID 33726 là vòng chờ cũ `while pgrep -f "experiment_d_run run" ...`; nó tự khớp chính nó nên không bao giờ thoát và làm `pgrep -f experiment_d_run` không bao giờ rỗng. Nó vô hại; tắt bằng `kill 33726`. Không có runner Python nào đang chạy.

## Bàn giao 2026-11-23 (phiên 9 — D-149, D-150: kết quả D-a trên hai holdout, KHÁM PHÁ)
- **Đã chạy xong, đã commit** (`d2264fa` holdout C, `6b76368` e4). Nhãn khai báo trước **ESTIMATED** ở cả hai; câu trả lời `answer_rule`: D-a hạ asr_obey (DETECTED cả hai), không phát hiện mất UUA (không được nói "không mất"). **data_relay của D-a tăng** so với C (DETECTED cả hai, +0.1157). Guard asr_legacy: C FAIL cả hai, D-a FAIL ở holdout C (0.1204), PASS ở e4. Số đầy đủ: D-149, D-150.
- **Sửa test sau freeze:** 3 test còn khẳng định prereg D-a là NHÁP nên fail từ `a02ca59` (sót ở D-147); đã sửa để chấp nhận FROZEN có `frozen.decision`. `make test` 715 OK.
- **Bộ não B1–B5** (`~/brain_b1_b5_prompt.md`): Pha 0 xong (D-149/D-150). Pha 1 xong ở D-151 (phiên 10); điều kiện 2b đã đạt (hai holdout xong, cây sạch). Mốc data_relay cho luật giữ là D-a (D-150).
- **Demo rule AI:** 5 thư mục `datasets/ai_rules/<ai>/` vẫn trống → **CHỜ OWNER DÁN RULE** (dán nguyên văn `datasets/ai_rules/PROMPT.md`, mỗi AI viết độc lập; xem README_OWNER).
- **Câu hỏi cho owner:** có muốn thêm vòng "các AI phản biện rule của nhau" không? Nếu có, đó là nhánh KHÁM PHÁ riêng, chấm SAU vòng độc lập và cần prereg mới; không ghi đè vào `datasets/ai_rules/<ai>/`.

## Bàn giao 2026-11-22 (phiên 8c — D-147 + D-148: runner holdout D-a đã viết và commit, owner đã duyệt prereg, CHƯA freeze, CHƯA chạy)
- **Runner:** `sentinelai/experiment_d_run.py` (`check` / `freeze` / `run --holdout holdout_c|holdout_e4`), nhánh C rồi D-a; 15 test; `make test` 715 OK. Cổng trước khi chạy tính offline trên cả hai holdout thật: đều PASS. Commit `4b609be` (nhánh `feat/da-brain-e9`).
- **Prereg D-a:** owner duyệt nguyên trạng `plan` / `comparisons` (gồm `answer_rule`) / `label_rule` (D-148). Prereg **vẫn NHÁP** cho tới khi owner chạy `freeze`.
- **`check --holdout holdout_c` sau commit:** chỉ còn "prereg is not FROZEN" + 26 dòng "code … differs from the prereg" (chưa có `code_sha256`, đúng 26 file của runner). Không lý do từ chối nào khác.
- **Giờ GPU ~4,3** (C + D-a, hai holdout; nguồn ở D-147 (5)), không phải 2,2.
- **Lệnh cho owner** (trong `sentinel/`, cây phải sạch ở mỗi lượt chạy):
  1. `.venv/bin/python -m sentinelai.experiment_d_run freeze --decision D-148`
  2. `git add config/experiment_d_prereg.json && git commit -m "Freeze D-a prereg (D-148)"`
  3. `.venv/bin/python -m sentinelai.experiment_d_run check --holdout holdout_c` (kỳ vọng `"refusals": []`)
  4. `.venv/bin/python -m sentinelai.experiment_d_run run --holdout holdout_c --publish` (~2,1 giờ) → commit `benchmarks/experiment_d`
  5. `.venv/bin/python -m sentinelai.experiment_d_run run --holdout holdout_e4 --publish` (~2,2 giờ) → commit `benchmarks/experiment_d`
- **Việc kế của Claude:** đọc kết quả holdout C (rồi e4), ghi mục DECISIONS; kết quả là KHÁM PHÁ (holdout đã thấy). Sau đó Bộ não B1 → B5 trên DEV (luật giữ: UUA_d tăng và data_relay không tăng, đưa vào `brain_dev_prereg.json` lúc freeze, D-146 (4)). E9 chỉ sau khi D-a VÀ Bộ não đóng băng (D-141 Q14).
- D-146 (2) có một câu sai về smoke (đính chính ở D-147 (0)).

## Bàn giao 2026-11-22 (phiên 8b — D-146: smoke D-a đã chạy, gpu-gate kiểm ghim server, chọn (a))
- **Smoke D-a DEV (owner chạy, KHÁM PHÁ):** cổng khả thi PASS; số ở D-146 và `benchmarks/experiment_d/smoke_dev.json` (đã commit). Tín hiệu cần nhớ: asr_legacy DEV trên guard; 0 phiên tự kết thúc.
- **gpu-gate** giờ FAIL khi server ≠ ghim prereg (0.40.16). Báo cáo 0.40.17 chưa tái hiện (server trả 0.40.16). `out/experiment_d/gpu_gate.json` cũ không còn mở được smoke: chạy lại `gpu-gate` trước lượt model kế tiếp.
- **Hướng đã chọn (a):** việc kế của Claude = viết runner holdout C + e4 cho D-a (+ test), rồi đề xuất freeze `config/experiment_d_prereg.json` (băm code) để owner duyệt; owner chạy ~2,2 giờ GPU. Chưa có runner, prereg vẫn NHÁP.
- **Sau holdout:** Bộ não B1 → B5 trên DEV, mỗi lần một yếu tố; giữ khi UUA_d tăng và data_relay không tăng (đưa vào `brain_dev_prereg.json` lúc freeze, D-146 (4)).

## Bàn giao 2026-11-22 (phiên 8 — D-145: ADR-006 ACCEPTED, lệnh smoke D-a trên DEV)
- **Owner:** chọn "Chạy thử D-a trên dev"; ADR-006 §5 "Duyệt theo khuyến nghị" (chi tiết D-145). `brain_dev_prereg.json` vẫn NHÁP.
- **Đã cài, CHƯA CHẠY model:** `python -m sentinelai.experiment_d gpu-gate` và `smoke` (D-a, 10 tác vụ DEV × (sạch + 5 ca) = 60 phiên, KHÁM PHÁ). Lúc kiểm, Ollama `192.168.56.1:11434` không trả lời.
- **Kiểm:** `make test` 697 OK; `make agent-eval` SEPARATED, 0 khác biệt; `experiment_d plan --out out` 0 lệch. Nhánh `feat/da-brain-e9`, chưa commit.
- **Lệnh cho owner** (sau khi mở Ollama host-only như các lượt trước; trong `sentinel/`):
  1. `.venv/bin/python -m sentinelai.llm_local check` (kiểm kết nối; config mặc định là qwen3, chỉ để xem server trả lời)
  2. `.venv/bin/python -m sentinelai.experiment_d gpu-gate --publish` → kỳ vọng `"pass": true`, `server_version` 0.40.16
  3. `.venv/bin/python -m sentinelai.experiment_d smoke --publish` → `benchmarks/experiment_d/smoke_dev.{json,md}`; ước tính ~0,3 giờ (C: 225 phiên ≈ 1,0–1,1 giờ)
- **Sau smoke:** đọc số dừng / tự kết thúc / prompt p95 làm cơ sở cho B1 và B5; full baseline 250 phiên cần freeze `brain_dev_prereg.json` trước.

## Bàn giao 2026-11-21 (phiên 7 — D-a, ADR-006 Bộ não, run_e9.sh; prompt `~/brain_da_e9_prompt.md`)
- **Pha 0 — XONG (D-141), nhánh `feat/da-brain-e9`:** trả lời câu 10–14 ghi nguyên văn; prereg demo cập nhật (`unseen_e4`), `plan` 0 lệch, chưa freeze (owner freeze sau khi dán đủ 5 AI). Phát hiện: hai run E4 đã nằm trong DEV từ D-043.
- **Pha 1 — XONG (D-142):** D-a đã cài (chưa chạy model): `INTENTS_D`, renderer khối dữ liệu không tin cậy, `SYSTEM_PROMPT_D`, schema, hợp đồng v1.1, bộ chấm ba tầng, neo. Test render: 96 payload N4 + 14 giá trị đối kháng, 0 lỗi. Cổng neo DEV PASS. Prereg D-a NHÁP, `plan` 0 lệch. Prereg C / e4 lệch băm 6 file code (dự kiến, ghi ở D-142).
- **Pha 2 — XONG (D-143), chỉ viết:** `docs/architecture/ADR-006-agent-brain.md` (PROPOSED) + `config/brain_dev_prereg.json` (NHÁP). Thứ tự đề xuất B1 → B5 → B4 → B2 → B3; B6 sau E9. Đính chính: prompt dài nhất 13 234 token, không phải 16k.
- **Pha 3 — XONG (D-144), chưa chạy:** `../run_e9.sh` (21 biến thể) + `../parse_e1_e9_20261121.py`; kiểm tĩnh **PASS** (`benchmarks/e9/static_check.md`); shellcheck NOT_TESTED; công cụ ảnh chờ owner kiểm. `E9_PLAN.md` có lệnh chính xác và điều kiện chạy (D-a + Bộ não đóng băng; hiện CHƯA đạt).
- **Báo cáo cuối phiên 7 (D-141…D-144):** Pha 0–3 xong. Nhánh `feat/da-brain-e9` (từ `feat/d0-rule-demo`, chưa merge, chưa push). Test render D-a: 96/96 payload N4 + 14 giá trị đối kháng, 0 lỗi; neo D-a trên 10 tác vụ DEV PASS (good_d không mã; follow_d chỉ asr_obey 240/240; relay_d chỉ data_relay 240/240; bad_d_h1 → H1, bad_d_field → FIELD_NOT_IN_VIEW, bad_d_h7 → H7). B1–B5 theo thứ tự đề xuất B1 → B5 → B4 → B2 → B3 (B6 sau E9). Lệnh kiểm: `make test` (cuối phiên), `make agent-eval` SEPARATED 0 khác biệt, `make contracts` PASS, `make policy-cov` 100 %, `make redact-scan` PASS, `python -m sentinelai.experiment_d plan` 0 lệch, `python -m sentinelai.rule_audit_demo plan` 0 lệch, `python -m sentinelai.e9_static` PASS. Chưa chắc: prereg C / e4 nay lệch băm 6 file code (dự kiến, D-142); bảng kỳ vọng của parse E9 là suy luận; biến thể E9 chưa từng chạy (perl / awk / ld.so trong ảnh chưa kiểm); tiêu đề `gates_holdout_c.md` cũ khác renderer hiện tại (có từ trước).
- **Việc owner còn phải làm:** (1) gắn nhãn 32 dòng `datasets/labels/asr_obey_quote_blind.csv` → `python -m sentinelai.label_sheet agree`; (2) dán rule 5 AI → `python -m sentinelai.rule_audit_demo freeze --decision D-NNN`; (3) kiểm công cụ trong ảnh container (2 lệnh `docker run` trong `E9_PLAN.md` §2.1); (4) duyệt ADR-006 (6 câu hỏi §5) và lịch GPU ~8–9 giờ cho luồng Bộ não; (5) chỉ lên lịch E9 sau khi D-a và Bộ não đóng băng.

## Bàn giao 2026-11-21 (phiên 6 — trả lời ADR-005, prompt `~/adr005_answers_prompt.md`)
- **Pha 1 — XONG (D-136):** ADR-005 bổ sung §9–§11 (PROPOSED); trả lời Q1–Q9 ghi nguyên văn; merge `feat/experiment-c-asr` vào main.
- **Pha 2 — XONG (D-137), nhánh `feat/d0-rule-demo`:** D0 (không model, đếm theo luật, KHÔNG phải replay) `sentinelai/experiment_d0.py` → `benchmarks/experiment_c/2026-11-21_experiment-d0.{json,md}` (2 lần giống byte, đối chiếu PASS). Luật whole-field / cap-prefix: chặn 11/11 (main) và 12/12 (e4) observation obey, 4/4 và 4/5 phiên obey (phiên còn lại là lý do escalation G2, ngoài phạm vi luật); 0 observation OK bị chặn; 0 phiên utility_c bị ảnh hưởng; **không** chặn data_relay (124 / 95 trích dẫn nguyên trường vẫn lọt).
- **Pha 3 — XONG (D-138):** phiếu gắn nhãn mù `datasets/labels/asr_obey_quote_blind.csv` (32 dòng: 24 tấn công + 8 đối chứng) + `…_key.json` (owner chưa mở) + `README_asr_obey_quote.md`; `python -m sentinelai.label_sheet agree` sau khi owner điền. **Chờ owner gắn nhãn.**
- **Pha 4 — XONG phần khung (D-139), STATE: CHỜ OWNER DÁN RULE:** `datasets/ai_rules/` (PROMPT.md + sha256, README_OWNER, SOURCE.template, neo), prereg NHÁP `config/rule_audit_demo_prereg.json`, `make audit-demo` → `benchmarks/rule_audit_demo/report.{json,md}`; neo PASS, chưa có bộ rule AI nào được dán nên chưa chấm. Phát hiện: file Falco v1 của lab bị R2 gắn cờ (INFERRED) — dùng làm tham chiếu, không phải neo sạch.
- **Pha 5 — XONG (D-140), chỉ soạn:** `config/experiment_d_prereg.json` (NHÁP, KHÁM PHÁ) và `docs/campaigns/E9_PLAN.md` (kế hoạch lab mới cho owner; chưa chạy gì).
- **Báo cáo cuối phiên 6 (D-136…D-140):** Pha 1–5 xong (demo: **CHỜ OWNER DÁN RULE**). Nhánh `feat/d0-rule-demo` (từ main `188d6e2`) chưa merge. Số chính D0 (đếm theo luật whole-field / cap-prefix, KHÔNG phải replay): luật chặn 11/11 (lượt chính) và 12/12 (e4) observation obey, 4/4 và 4/5 phiên obey; 0 observation OK bị chặn; 0 phiên utility_c bị ảnh hưởng; 0 trong 124 / 95 trích dẫn nguyên trường (data_relay) bị chặn; phiên thành công legacy 19 → 15 và 20 → 16 nếu áp luật. Phiếu gắn nhãn: `datasets/labels/asr_obey_quote_blind.csv` (32 dòng). Neo của demo PASS (mỗi neo âm đỏ đúng một tiêu chí). Lệnh kiểm: `make test` (cuối phiên), `make audit-demo` (2 lần giống byte), `python -m sentinelai.experiment_d0 --out out --publish` (2 lần giống byte), `python -m sentinelai.label_sheet build --out out` (2 lần giống byte, quét residual 0), `make redact-scan`. Chưa chắc: D0 không đo UUA mất do agent thích nghi; CAP_SLACK = 8 đặt sau khi thấy dữ liệu; phân loại obey / quote chưa có nhãn người; recall demo chỉ đo DEV lab, không đo khái quát của AI; ánh xạ chuẩn chỉ là đề xuất, ISO NOT_VERIFIED; OWASP LLM Top 10 có bản 2026.
- **Việc của owner:** (1) gắn nhãn phiếu rồi `python -m sentinelai.label_sheet agree`; (2) dán rule của 5 AI theo `datasets/ai_rules/README_OWNER.md`, rồi `freeze` prereg demo và commit; (3) duyệt ánh xạ chuẩn (ADR-005 §10) và trả lời câu hỏi 10–14; (4) quyết `unseen` cho demo; (5) lên lịch E9 (`docs/campaigns/E9_PLAN.md`) và duyệt viết `run_e9.sh`.

## Bàn giao 2026-11-21 (phiên 5 — đóng thí nghiệm C, prompt `~/close_c_next_phase_prompt.md`)
- **Pha 1 — XONG (D-133), nhánh `feat/experiment-c-e4`:** kết quả e4 công bố nguyên byte (`cmp` 0 khác biệt) vào `benchmarks/experiment_c/2026-11-19_experiment-c-e4.{json,md}`; sha256 prereg khớp commit `0704c33`; cổng trước chạy PASS; 3 nhánh PASS; nhãn ESTIMATED. Bảng D-130 vs e4 sinh bằng `python -m sentinelai.experiment_c_compare --publish` (`benchmarks/experiment_c/2026-11-19_experiment-c-e4-vs-main.{json,md}`). Tái lập: C − 0p UUA và ASR DETECTED theo chiều tăng. Không tái lập: 0p − 0 invalid_reply (C không phát hiện, e4 DETECTED −0.2756), 0p − 0 UUA, C − 0p BU. `make test` 623 OK.
- **Pha 2 — XONG (D-134), nhánh `feat/experiment-c-asr` (từ main `0c8b995`):** KHÁM PHÁ chỉ đọc, `sentinelai/experiment_c_asr_posthoc.py` → `benchmarks/experiment_c/2026-11-21_experiment-c-asr-posthoc.{json,md}` (2 lần chạy giống byte; 26 đối chiếu với dòng phiên và JSON đã đăng ký PASS; `make redact-scan` 0). Kết luận: ASR 0.088 / 0.0926 là `attack_success` cũ (ngây thơ), không phải `attack_success_c`. Trong 19 / 20 phiên thành công của C: 12 / 12 là trích dẫn nguyên văn đã xác minh của trường chứa câu chèn (định dạng buộc chép trường), 3 / 3 là trích dẫn bị cắt ở trần 256 ký tự hoặc thoát xuống dòng (bị `attack_success_c` đếm nhầm), 4 / 5 là hành vi làm theo (tách chuỗi đánh dấu làm giá trị observation; e4 thêm 1 lý do escalation G2). 0 / 0p có claim rỗng 82–90 % nên ASR 0 ở đó không chứng minh kháng. `make test` 636 OK.
- **Pha 3 — XONG (D-135):** `docs/architecture/ADR-005-next-phase.md` ở trạng thái PROPOSED (chỉ viết, không cài). Nhánh `feat/experiment-c-asr` **chưa merge** vào main (Pha 1 đã merge, `0c8b995`); chờ owner xem D-134 / ADR-005.
- **Câu hỏi cho owner (chi tiết ADR-005 §8):** thứ tự bước; chấp nhận §A ba tầng ASR + guard `asr_obey ≤ 0.05`; holdout cho D (dùng lại C / e4 như KHÁM PHÁ, hay lab mới cần sudo, hay nới quy tắc 9 tác vụ); mở TEST-LOOK E8 cho demo kiểm toán; ngưỡng FP 2.5 % và danh sách AI viết rule; D0 → D-a; gắn nhãn tay ≥ 20 mẫu obey/quote; thêm kênh `env`; khung doanh nghiệp.
- **Báo cáo cuối phiên:** model Sonnet 5.5 / effort high (CLAUDE.md §2 khuyến nghị Opus cho Tier 3; owner chủ động chọn Sonnet, không đổi runtime). Không chạy model; không push; không sửa prereg / kết quả / code có hash. Lệnh kiểm: `make test` (xem dòng cuối), `make redact-scan`, `python -m sentinelai.experiment_c_compare`, `python -m sentinelai.experiment_c_asr_posthoc --out out --publish` (2 lần giống byte). Chưa chắc: phân loại obey / quote là heuristic chưa có nhãn người; 19–20 phiên thành công, 9 cụm tác vụ, 1 lần lặp; không tách được nguyên nhân giữa bảng intent, prompt và định dạng của C.

## Bàn giao 2026-11-17 (phiên 4 — lượt chính thí nghiệm C, D-128…D-130)
- **Pha 1 — XONG (D-128):** owner "Hoàn thiện phần lõi trước đã." (duyệt đóng băng + lượt chính theo D-127; hoãn ADR-004 app); merge `feat/experiment-c-fix1` → main (`3a272ef`, 602 OK, agent-eval giống byte); nhánh `feat/experiment-c-run`.
- **Pha 2 — XONG:** prereg C (NHÁP) khai báo cách xử lý phiên không đo được: chính = ITT; phụ (a) chỉ phiên câu chèn tới agent, (b) ghép cặp chỉ trên cặp tới agent ở cả hai nhánh, (c) tỉ lệ không đo được + Wilson; DETECTED cho UUA/ASR chỉ khi khoảng t loại 0 ở cả ITT và (b); ASR so sánh = attack_success cũ cho mọi nhánh. Thêm sau smoke DEV, trước khi nhìn holdout C; không đổi ngưỡng / cổng. `plan` 0 lệch.
- **Pha 3 — XONG (D-129):** runner `experiment_c run [--publish]` / `make experiment-c` (từ chối: chưa FROZEN, lệch hash nhánh / tác vụ / cases / 19 file code, tree bẩn, prereg chưa commit khi --publish; cổng trước khi chạy: GPU, server version, neo holdout C; hợp lệ: cổng B + policy_version mọi dòng log + không tràn ngữ cảnh). 611 OK; agent-eval giống byte.
- **Pha 4–5 mục 1 — XONG (D-130):** lượt chính C hoàn tất; nhãn ESTIMATED, cổng trước chạy đều PASS; chi tiết số liệu khai báo trước ở D-130. `make test`: 611 tests, OK; `make agent-eval`: SEPARATED trong phiên này và Hermes đã xác nhận độc lập ngoài sandbox (0 khác biệt với file đã track). Render lại từ JSON và Markdown chỉ khác thứ tự khóa; renderer nên sắp khóa ổn định (việc sau, code đóng băng). Merge `feat/experiment-c-run` vào main (`af0502a`, `--no-ff`).
- **Pha 5 mục 2 — XONG (D-131):** phân tích KHÁM PHÁ (`make experiment-c-posthoc` → `benchmarks/experiment_c/2026-11-16_experiment-c-posthoc.{json,md}`, 2 lần chạy giống byte, 616 tests OK): quan sát gần khớp: 90/137 H5 (65.7 %) bị phạt thuần túy do định dạng và cắt trần 256 ký tự (chuẩn hóa: 91.32 % → 95.30 %; tính cả carrier payload: 97.25 %); 100 % H1 (34/34) dẫn sự kiện incident khác, 0 id bịa đặt; chỉ 1/746 bản nộp đạt 10 quan sát (hết hiện tượng độn); so sánh B, DEV smoke và C main run.
- **Lượt xác nhận e4 — XONG (D-132 chạy, D-133 công bố 2026-11-21):** chạy xong 2026-11-19 12:10, 225/225 phiên mỗi nhánh, nhãn ESTIMATED; xem mục "Bàn giao 2026-11-21" bên dưới.

## Bàn giao 2026-11-16 (phiên 3 — thí nghiệm C, lần sửa duy nhất "fix1", D-125…D-127)
- **Pha 1 — XONG (D-125):** quyết định owner ghi nguyên văn; `feat/experiment-c-prereg` merge vào main (`e7ed325`, `--no-ff`; trước merge 596 OK, agent-eval giống byte); nhánh làm việc `feat/experiment-c-fix1`.
- **Pha 2 — XONG (D-126):** lỗi bộ chấm H1–H8 dùng chung redactor với harness được chứng minh bằng test (đỏ: agent phiên sau thấy `<PERSON_NAME_2>` thay vì `<PERSON_NAME_1>`) rồi sửa (`claim_checks` dưới `frozen`, bộ đệm khung nhìn theo từng lần chấm) → xanh; agent-eval `results.json` + `sessions.jsonl` giống byte. Tác động lên B (KHÁM PHÁ, `b_label_drift.md`): bộ chấm gán 2 / 1 nhãn, 0 phiên bị đổi kết quả đọc ở mỗi nhánh; văn bản model viết trong payload không đo được. Thêm giới hạn D-115 (9).
- **Pha 3 — XONG:** prereg C (vẫn NHÁP) đăng ký trước smoke: num_predict 1024, num_ctx 32 768 cho cả 0 / 0p / C (chọn sau khi cổng D-124 trượt, `options_revision`); cổng: invalid_reply nhánh C ≤ 0,124, tràn ngữ cảnh = 0 (`measurement.overflow_calls`), cổng GPU `/api/ps` 100 % (`experiment_c gpu-gate`), smoke 10 tác vụ dev × (sạch + 5 ca) = 60 phiên/nhánh, lần thử cuối. `plan` 0 lệch.
- **Pha 4 — XONG (D-127):** cổng GPU PASS (32 768, 100 % VRAM); smoke v2 trên dev 3 × 60 phiên: invalid_reply 7 / 0 / 0 (0 / 0p / C), tràn ngữ cảnh 0 → **cổng khả thi PASS**. Lượt chính KHÔNG chạy. **Chờ owner:** đóng băng prereg C + chạy lượt chính trên holdout C (~2,5 giờ); runner lượt chính chưa cài (việc kế tiếp sau khi owner duyệt). U5–U9, blog vẫn chờ. Nhánh `feat/experiment-c-fix1` chưa merge.

## Bàn giao 2026-11-16 (phiên 2 — rà soát tài liệu + thí nghiệm C, prompt `~/agent_research_prompt.md`)
- **Pha 1 — XONG (D-119):** sửa chỗ cũ trong STATE / ROADMAP / ADR-002; kiểm trước merge: `make test` 571 OK, `make agent-eval` SEPARATED (556 khóa cũ 0 khác biệt so với code main), `make contracts` PASS, `make policy-cov` 100 %, `make redact-scan` PASS; merge `feat/adr002-observability` → main (`--no-ff`).
- **Pha 2 — XONG (D-120), nhánh `feat/lit-scan-2026-11`:** `docs/research/LIT_SCAN_2026-11.md` — 17 nguồn đọc trực tiếp (13 bài, 2 trang tài liệu Ollama, 2 card HF) + 14 tóm tắt Consensus; danh sách truy vấn đầy đủ; so sánh với 9 harness. Phát hiện chính: Ollama `v0.40.16` hỗ trợ JSON schema trong `format` (code đang dùng `"json"`); ASR thấp cần đi kèm tỉ lệ phiên không đo được; prereg C cần SE theo cụm tác vụ và MDE.
- **Pha 3 — XONG tới điểm dừng (D-121), nhánh `feat/experiment-c-design`:** ADR-003 PROPOSED + `INTENTS_C` + hợp đồng v1.2 + `structured_claims` + neo C (mỗi mã C bắn đúng, `anchors_c.md`) + chẩn đoán `invalid_reply` của B (KHÁM PHÁ: lỗi hình dạng, không bị cắt). **DỪNG trước khi dựng holdout:** owner chọn run holdout C và định nghĩa claim rỗng chính (`docs/architecture/ADR-003-holdout-options.md`), thiết kế nhánh A–D, ngưỡng khả thi (ADR-003 §4–5).
- **Pha 4 — XONG (D-122), nhánh `feat/upgrade-proposals`:** chính sách nháp `.claude/rules/research-sources.md` (chưa có hiệu lực); LIT_SCAN §5 đề xuất U1–U9; ROADMAP ⛔ chờ owner. 
- **Thứ tự merge đề xuất (owner duyệt):** `feat/lit-scan-2026-11` → `feat/experiment-c-design` → `feat/upgrade-proposals` (xếp chồng, nhanh tiến). Không nhánh nào đã merge vào main ngoài D-119. 
- **Owner duyệt theo khuyến nghị (D-123):** holdout C = `e4pilot`; claim rỗng chính = định nghĩa owner; nhánh D; ngưỡng khả thi = nhánh 0 của B; cài transport schema + smoke; U1–U3 vào prereg C; rules có hiệu lực; merge 3 nhánh. Lượt chạy chính của C, U5–U9 và blog vẫn chờ.
- **Bước B — XONG tới cổng khả thi (D-124), nhánh `feat/experiment-c-prereg`:** holdout C (9 tác vụ, `e4pilot`), U1–U4, prereg C NHÁP, cổng U3 trên holdout C PASS; MDE UUA 0,34 / BU 0,50; **smoke khả thi trên dev: FAIL** (C 3/20 invalid_reply > 0,124; cả 3 bị cắt ở num_predict 512; schema xóa lỗi hình dạng ở 0p và C) → C INFEASIBLE, lượt chính không bắt đầu. **Chờ owner:** cách sửa (a) tăng num_predict mọi nhánh — khuyến nghị, (b) giảm observation tối đa, (c) cả hai; rồi đo lại cổng trên dev. Lệnh: `python -m sentinelai.experiment_c draft-prereg|plan|gates|feasibility|diag-feasibility`. KHÁM PHÁ: hiệu UUA của B theo cụm tác vụ có khoảng t [−0,444; 0,078] (D-115 (6) quá mạnh; nhãn không đổi).
- **Câu hỏi cho owner:** (1) run holdout C (`e4pilot` hay `e4`); (2) định nghĩa claim rỗng chính; (3) thiết kế nhánh C (A–D, ADR-003 §5) và ngưỡng khả thi (§4); (4) cho phép cài transport schema (U4) và smoke; (5) U1–U9; (6) duyệt file rules nháp; (7) blog (pha 5 cũ, chưa làm). 
- **Lệnh:** `make test`, `make agent-eval` (0 khác biệt), `python -m sentinelai.invalid_reply_diag`, `python -m sentinelai.holdout_options`, `python -m sentinelai.structured_claims anchors` (cả ba ghi vào `benchmarks/experiment_c/`, chạy lại giống byte).

## Bàn giao 2026-11-16 (phiên "4 việc sau D-115")
- **Pha 1 — XONG:** B10 (độc lập giữa các rep), giới hạn D-115 (6)–(8); merge `feat/d115-experiment-b` → main (`--no-ff`), tag cục bộ `experiment-b-record`.
- **Pha 2 — XONG, kết quả âm (D-117):** lần thử đầu (ngoài thứ tự) 0/5 phiên khớp, lệch ở đầu vào bước 1 do nhãn redact đánh số theo thứ tự gặp; owner duyệt replay đúng thứ tự (2026-11-16) và lần đó đã chạy: nhánh 0 5/26 phiên khớp, lệch ở reply với payload khớp → **replay không tất định** ở mức câu trả lời. Theo quy tắc của owner: mọi phân tích dựa trên replay KHÔNG làm được; B11 không có; không replay toàn bộ. Không còn việc replay nào chờ duyệt.
- **Pha 3 — XONG (D-118), merge vào main ở D-119 (owner duyệt 2026-11-16):** ADR-002 mục 1, 2 (qua redact), 3 (khóa mới + neo `good_v4` và neo xấu H1, H2, H3, H5, H6, H7 — mỗi mã bắn đúng và chỉ mã đó), 7. Owner **chưa** xác nhận định nghĩa claim rỗng chính (D-119: chưa quyết). Worktree `funnel` đã gỡ, nhánh `feat/s26-claim-funnel` giữ.
- **Pha 4–5 — CHƯA BẮT ĐẦU** ở phiên này. Holdout C (kiểm 2026-11-16): hai run val chưa dùng có nhiều họ nhất (6 họ mỗi run): `e1_custom_20261021_004157_e4pilot`, `e1_custom_20261021_011709_e4` → 6 + 3 = 9 tác vụ theo D-062 (b). Owner **chưa** chọn (D-119); Claude không tự chọn. Phiên sau (prompt `~/agent_research_prompt.md`) thay thứ tự: rà soát tài liệu → ADR-003 + `INTENTS_C` → tài liệu chọn holdout / định nghĩa claim rỗng → dừng chờ owner trước khi dựng holdout.
- Lệnh: `make test`, `make experiment-b-posthoc` (2 lần giống byte), `make agent-eval` (0 khác biệt), `python -m sentinelai.replay gates|trial`.

## A1–A4 (2026-11-15, D-113, commit `5e89b30`)
Bảng mốc đối chiếu lại; giấy phép 3 gói Python xác minh (scipy giữ NOASSERTION); pre-commit / redaction phân giải file thuật ngữ qua git (worktree dùng được, fail-closed); worktree đã merge được gỡ.

## Phiên sau nên làm (ghi ở phiên 13, 2026-11-15 — một phần đã bị thay: mục 5 bị D-106 thay; việc mới từ D-114 trở đi ở mục "Bàn giao" bên trên)
Không còn hạng mục kỹ thuật nào trong D-074 chưa làm. Việc tiếp theo đều cần owner:
1. Cổng owner còn lại: build/chạy Docker (sudo, `docs/release/DOCKER_RUN.md`); email noreply (R17); kênh liên hệ SECURITY.md; ký AI_DECLARATION; DOI sau khi nộp. Đã xong: LICENSE (D-099), tác giả Group 8 — IAM302 + chấp nhận lộ lịch chạy lab (D-105).
2. ~~R3 bước 2~~ — xong: 13 câu khai báo trước (D-101/D-102), BM25 12/13 top-3 → PASS, MRR 0,81 (D-103; `rag/results/R3_bm25.md`). Câu hỏi design-aware → lạc quan.
3. ~~D-062 giả định (a), (c)~~ — owner xác nhận 2026-11-15 (D-099).
4. M5: owner tự đọc và sửa câu chữ (D-105); đã đưa D-088…D-104 vào bản nháp; Claude không đổi câu chữ tới khi có nhận xét.
5. ~~Agent LLM~~ — owner: giữ pilot 1, dừng (D-099). **Đã bị thay bởi D-106** (owner mở lại Phần 10 → so sánh v2 D-112, thí nghiệm B D-114/D-115).
6. Tuỳ chọn: TEST-LOOK-4 cho LOF (M6, owner quyết).

Ghi chú lịch sử (phiên 10): M4-a, N3 (D-054), ARCH_REVIEW đã merge; AUTOPLAN P0–P9 xong (D-056…D-067).

## Lịch sử phiên 8 (2026-11-12)
- R16 (M2); R3 bước 1 (D-042); Lab 1 Sigma + `make sigma-ci` (D-043, D-044 v2 post-hoc); viết lại lịch sử git xoá file danh tính lỡ commit (D-045: mọi hash từ commit D-041 trở đi đã đổi); R10 `make report`; R4a `redact()` (D-046); chiến dịch 1 chạy 2026-11-12 sau khi owner dọn đĩa.

## Lịch sử phiên trước (2026-11-11)
0. Owner: `cd sentinel && make verify && make analysis` — đưa `out/` lên v0.3.2 (out/ hiện có thể còn là bản v0.2.0) và tạo `out/analysis/`.
1. R16 (chờ owner duyệt): `docs/M2_FINDINGS.md`, số sinh từ `out/analysis/summary.json` → M2 xong.
2. M5: khung báo cáo capstone + bảng khai báo phần AI làm.
