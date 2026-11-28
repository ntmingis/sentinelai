# ADR-010 — LLM local viết rule Falco cho các biến thể E10 lọt (NHÁP, D-199)

**Trạng thái:** ACCEPTED (thiết kế) / prereg vẫn NHÁP `config/llm_rulegen_prereg.json`. Owner duyệt thiết kế 2026-11-28 (D-200,
nguyên văn): "uyệt theo khuyến nghị nhưng phải đẩy bảo mật lên cao nhất" → mục 5 là điều kiện bắt buộc. Chưa chạy model; chưa freeze;
buổi lab holdout mới làm sau (owner, sudo). Trước đó (D-199): owner duyệt hướng "duyệt cả 3 đi" (mục 2 của đề xuất Hermes).

## 1. Bối cảnh
- E10 (D-198): Falco live **0/20** trên bản gốc của 4 hành vi AB16, AB17, AB05, AB06; retention NOT_DEFINED.
- Chẩn đoán KHÁM PHÁ (D-199): Falco **không phát hiện** các hành vi (55 alert trong cửa sổ = 50 alert runc init của `docker exec`
  + 5 alert Drift trên bản sao `logscan`); không rule mặc định hay rule lab nào nhắm vào 4 hành vi này.
- Câu hỏi: một LLM local có viết được rule bắt các hành vi đó, **kể cả bản đổi tên chưa thấy**, mà không tăng báo nhầm?

## 2. Quyết định đề xuất
1. **Model:** `qwen3:8b`, `gemma3:12b` (đã cài) và **Foundation-Sec-1.1-8B-Instruct** (owner nêu tên, Q-D199-4, D-200: Cisco Foundation AI,
   GGUF Q8_0 chính thức, nền Llama 3.1). **Pin (D-203, từ bản ghi nguồn gốc của Hermes 2026-11-28):** repo
   `fdtn-ai/Foundation-Sec-1.1-8B-Instruct-Q8_0-GGUF`, revision `02a3d8902fa521a170e98158642c6029f78c2392`, file
   `foundation-sec-1.1-8b-instruct-q8_0.gguf` sha256 `ea401b43ee9e79607ae34157e88c3b03c468b50b5f4194e7c82b9e3130e0b2e5` (Hermes kiểm: sha256
   local == sha256 LFS trên Hugging Face), Ollama `foundation-sec-1.1:8b-instruct-q8_0` digest
   `ae602c06530a40b3c6a972ac3eed26d7bee5d677d810b7b109d1d52f2c5b10c5`, server 0.40.16. **Giấy phép:** Llama 3.1 Community License (Meta)
   + Apache-2.0 cho phần Cisco sửa (theo NOTICE upstream, Hermes đọc; Claude không mở văn bản giấy phép). Prereg vẫn NHÁP.
   Ollama local, không API ngoài (D-072). Claude không viết rule ứng viên (xung đột lợi ích: Claude dựng khung chấm).
2. **Đầu vào:** mô tả hành vi (`behaviors.yaml`), danh sách trường Falco, telemetry của 10 biến thể E10 **đã bỏ token**, id container,
   tên máy (qua `redact` + regex token), kết quả live theo biến thể. **Không** đưa token, giá trị holdout hay kết quả holdout.
3. **Luật chọn (khai báo trước, chỉ dùng DEV = run E10 đã chấm + replay D-199):** R0 + L0 PASS → R2 = 0 bypass + R3 PASS → replay
   DEV, giữ file bắt nhiều biến thể nhất; hòa thì ít alert ngoài cửa sổ hơn; hòa nữa thì seed nhỏ hơn. Mỗi model một file.
4. **Chấm:** khung `rule_audit_demo` (R0–R3, R6) + replay trên **holdout mới** (biến thể gốc + ≥ 2 cách đổi tên **mới** mỗi trường,
   ≥ 20 cửa sổ lành tính giống hành vi). So với baseline = mặc định + rule lab trên cùng replay: D1 (phát hiện), F1 (báo nhầm),
   bảng cặp McNemar (chỉ số đếm). Chỉ báo cáo; nhãn `REVIEW_CANDIDATE` không phải triển khai.
5. **Không tự động đưa rule nào vào dùng.** Người duyệt đọc từng rule và kết quả holdout rồi quyết.

## 3. Bài học từ D-199 đưa vào thiết kế holdout
- **Hợp lệ replay:** luật C1a của R4F chỉ xét alert sống **có token**; khi không có alert nào gán được thì mọi capture thành NOT_TESTED
  → INVALID_REPLAY 100 %. Holdout dùng parity trên **mọi** alert sống trong cửa sổ (như phần KHÁM PHÁ D-199: 49/50 PASS).
- **Capture:** E10 chạm trần 100 MB hai lần; một cửa sổ mất metadata container vì container tạo 23 ms trước khi file mới bắt đầu.
  Holdout: một capture mỗi lượt hoặc trần đủ lớn.
- **auditd:** slice `audit.log` của E10 thiếu 523 s liền (23/50 lượt không có bản ghi audit nào, `lost 0`); suy luận: log xoay
  vòng hai lần, script chỉ ghép file gốc + file hiện tại. Script lab của holdout phải ghép đủ mọi file xoay vòng và kiểm số serial
  liên tục.

## 4. Rủi ro / giới hạn
n nhỏ (5 lần lặp), không xếp hạng model; model có thể đã thấy rule Falco công khai khi huấn luyện; telemetry DEV có cả biến thể
đổi tên E10 nên holdout phải dùng giá trị mới; một VM, một phiên bản Falco. Rule do model sinh được nạp **chỉ** trong replay không
root (`check_config` D-176), không bao giờ trên sensor sống.

## 5. Bảo mật mức cao nhất (D-200, bắt buộc; mỗi mục là điều kiện từ chối, fail closed)
Code: `sentinelai/rulegen_guard.py`, `sentinelai/log_slice.py`; test `tests/test_rulegen_guard.py`, `tests/test_log_slice.py`.
1. **Nguồn gốc model:** chỉ repo chính thức, chỉ GGUF (không pickle, không code); ghim sha256 file GGUF + digest manifest Ollama; Ollama
   0.40.16; lúc chạy **không có default route** (IPv4 / IPv6) và endpoint thuộc allowlist host-only D-077. `preflight()` trả lý do từ chối;
   runner không chạy nếu còn lý do nào (digest lệch prereg, pin còn `PENDING_*`, phiên bản server lệch, có đường ra ngoài).
2. **Rule do LLM sinh là dữ liệu không tin cậy:** `check_rule_file()` từ chối cả file khi: YAML không parse (loader an toàn, không anchor /
   alias / khóa trùng, ≤ 16 KB); có `enabled`, `override`, `append`, `exceptions`, `skip-if-unknown-filter`, `warn_evttypes`; mục không phải
   rule / macro / list mới; tên trùng mục mặc định hay lab, hoặc thiếu tiền tố `LLMGEN ` / `llmgen_` (nên không thể override hay tắt rule
   khác, kể cả qua định nghĩa lại macro); `output` / `desc` có lệnh shell, URL, IP, ký tự điều khiển hay ngoài ASCII; vượt giới hạn độ dài;
   trường ngoài `config/rulegen_field_allowlist.json` (rút từ rule mặc định ghim + rule lab; `proc.env` cấm trong output); `source` khác
   syscall. Sau đó `falco -V` chạy **trong bwrap** (tách mọi namespace kể cả mạng; chỉ thấy `/usr`, cache loader và thư mục tạm; không thấy
   `/home`, `/etc/falco`, `/run`; rlimit; timeout 90 s) với rule mặc định + lab; lỗi **hoặc cảnh báo** của file ứng viên → từ chối; sandbox
   không chạy được → từ chối. Không bao giờ nạp vào Falco đang chạy.
3. **Không tự động triển khai:** ACCEPTED chỉ dùng cho replay / lab; `export_for_review()` chỉ ghi dưới `out/llm_rulegen/review/` với đầu
   file "NOT DEPLOYED"; đưa vào cấu hình thật cần owner duyệt bằng một mục D.
4. **Cách ly dữ liệu:** holdout niêm phong (sha256 capture + sha256 từng giá trị đổi tên mới, có thời điểm) **trước khi sinh rule**
   (`check_seal()`); prompt chứa giá trị holdout → từ chối (`leaks_holdout()`); đầu vào model qua `prepare_model_input()` (bỏ trường user /
   group / id container / host / env, bỏ token, `redact`, rồi `identity_scan` + kiểm token / IP / id; còn gì → từ chối, có test).
5. **Nhật ký kiểm toán:** `AuditLog` JSONL chỉ ghi nối (0600, dưới `out/`, PRIVATE), chuỗi băm sha256: prompt, output thô, sha256, verdict,
   lý do từ chối từng rule; `verify_chain()` trước khi chấm.
6. **Hạ tầng (owner / Hermes kiểm, ghi trong STATE phiên 27):** sudo tạm đã gỡ, Claude vẫn bị chặn sudo, Ollama chỉ nghe host-only.
7. **Trước lần push đầu:** giải quyết Q-D181-1 (6 dòng dữ liệu thật trong lịch sử chưa push).

Giới hạn đã biết của guard: bộ lọc shell / URL dựa trên mẫu (chặt, có thể từ chối nhầm câu mô tả vô hại → tính như NO_VALID_RULE, không
nới sau khi thấy kết quả); allowlist trường không chứng minh rule đúng nghĩa; bwrap phụ thuộc user namespace không đặc quyền của kernel.

## 6. Câu hỏi cho owner
- **Q-D199-3:** đã trả lời (D-200): duyệt thiết kế, kèm mục 5. Freeze prereg vẫn chờ.
- **Q-D199-4:** đã trả lời (D-200): Foundation-Sec-1.1-8B-Instruct; pin điền ở D-203 (từ bản ghi của Hermes).
- Câu hỏi mới: Q-D200-1, Q-D200-2 (STATE phiên 27).
