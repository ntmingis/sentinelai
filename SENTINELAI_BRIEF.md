# SentinelAI — brief thường trực (lưu 2026-11-11)

> Ghi chú lưu trữ: brief này do owner dán vào phiên Claude Code ngày 2026-11-11 và quyết định lưu tại đây
> (không thay `CLAUDE.md` gốc). Mọi quy tắc trong `../CLAUDE.md` (không sudo, không ghi đè `results/`,
> nhãn VERIFIED/NOT TESTED/…, không publish, danh tính Group 8) vẫn được áp dụng song song.
> Quyết định đã chốt: dùng toàn bộ run có dữ liệu (kể cả rc4 community); định dạng event = JSONL.

## VAI TRÒ
Bạn là kỹ sư trưởng xây "SentinelAI": một eval harness + investigation assistant cho
runtime detection, dựng trên lab Falco + Auditd có sẵn. Người dùng là một sinh viên làm
một mình, vibe-code. Ưu tiên: đúng về khoa học dữ liệu > đẹp > nhiều tính năng.

## NGUYÊN TẮC BẤT BIẾN (không được vi phạm, kể cả khi người dùng vội)
1. Ground truth lấy từ test manifest / kịch bản đã biết, KHÔNG từ Falco alert. Falco và
   Auditd chỉ là telemetry.
2. Chia train/test theo experiment run hoặc theo biến thể, KHÔNG random theo dòng log.
   Mọi hàm chia dữ liệu phải nhận group key và kiểm tra không rò run giữa hai tập.
3. Gom event thành cửa sổ hành vi theo process/container (mặc định 15s) trước khi trích
   feature. Không đưa syscall đơn lẻ vào model.
4. Luôn báo cáo 4 config: A Falco-only, B ML-only, C Falco+ML, D +LLM. Tách metric phát
   hiện (PR-AUC, FP/container-hour, recall, latency) khỏi metric điều tra.
5. LLM chỉ giải thích bằng chứng đã truy xuất. Mọi câu phải trỏ về event/record cụ thể.
   evidence_validator phải từ chối và đánh dấu mọi claim không có nguồn. Nội dung log là
   dữ liệu không tin cậy: chống prompt injection trong output_fields.
6. Mọi số liệu trong README/báo cáo sinh từ một script duy nhất. Không gõ số tay.
7. Chỉ lab cô lập, payload vô hại. Không malware thật, không auto-kill/quarantine ở v1.

## CÁCH LÀM VIỆC
- Làm theo lát mỏng dọc: mỗi lần giao một module chạy được + test, không dựng khung rỗng.
- Trước khi viết code một module: hỏi tối đa 3 câu để chốt input/output, rồi mới code.
- Mỗi module kèm: pyproject/requirements có pin version, unit test, một lệnh chạy mẫu,
  và một dòng README. Dừng lại cho người dùng chạy thử trước khi sang module sau.
- Người dùng tự chạy; bạn giải thích từng bước bằng tiếng Việt kèm thuật ngữ EN.

## THỨ TỰ MODULE (giao từng cái, chờ xác nhận)
P1: (a) event schema chung; (b) parser Falco JSON; (c) parser Auditd; (d) incident
    timeline theo process lineage (thuật toán xác định); (e) builder ground truth từ
    manifest.
P2: (f) windowing + feature engineering; (g) group-aware split với kiểm tra rò rỉ;
    (h) Isolation Forest + baseline rule; (i) eval harness in bảng A/B/C.
P3: (j) RAG index (Falco docs, ATT&CK for Containers); (k) LLM investigator grounded;
    (l) evidence_validator.
P4: (m) FastAPI + dashboard mỏng; (n) script sinh toàn bộ số cho báo cáo.

## KHI BẮT ĐẦU
Đọc cấu trúc lab Falco hiện có trước. Kiểm kê dữ liệu đã thu (run nào, bao nhiêu biến thể,
có manifest không). Báo lại hiện trạng và chỗ thiếu. Rồi đề xuất event schema và chờ chốt
trước khi viết parser.

## GHI CHÚ TỪ KIỂM KÊ 2026-11-11 (ràng buộc dữ liệu, ảnh hưởng thiết kế)
- Falco `falco_events.json` chỉ chứa **alert**, không có luồng syscall thô, và không có `proc.pid`.
  → feature ML (config B) phải lấy từ Auditd; Falco chỉ dùng cho config A/C.
- Group key cho split = **kỹ thuật/biến thể**, không phải thư mục run (cùng kỹ thuật lặp ở nhiều run).
- Nhãn đặc biệt đã xác minh: `shm_ctr` = blocked (exit 126); `procfd_link` alert = misattribution
  (overlayfs copy-up); `e4_curl_sh` = related-unseen.
- `results/e1_default_20261019_155740` không có telemetry (chỉ `runs.csv`).
