# Data card — SentinelAI fileless-execution windows (bản phát hành dự kiến)

Theo cấu trúc câu hỏi của *Datasheets for Datasets* (Gebru et al.): động cơ · thành phần · thu thập · tiền xử lý
và gán nhãn · cách dùng · phân phối · bảo trì. Mọi con số trong file này sinh tự động bởi `sentinelai.datacard`
từ `out/split/` (`make datacard`); phần chữ ghi trạng thái **VERIFIED / NOT TESTED / CẦN NGƯỜI XÁC NHẬN**.

> **Trạng thái phát hành: CHƯA PHÁT HÀNH.** Gói dẫn xuất đã dựng (`make release-data`, mô tả ở
> `docs/release/RELEASE_DATA.md`), scan danh tính CLEAN và `make reproduce-sample` ra lại mọi số (2026-11-13); giấy
> phép dữ liệu chưa chọn và công bố là cổng owner. Xem `docs/COMPLIANCE_CHECKLIST.md`.

## 1. Động cơ
- **Mục đích:** đo độc lập chất lượng của detector (rule Falco, rule Sigma, anomaly model) với thực thi *fileless*
  trong container Docker, có ground truth từ manifest của harness — không từ chính detector (D-010).
- **Ai tạo:** owner của lab (dự án cá nhân của Minh Nguyen) cùng Claude Code (khai báo AI: `docs/report/AI_DECLARATION.md`,
  BẢN NHÁP). Danh tính tác giả cho trích dẫn: **CẦN NGƯỜI XÁC NHẬN** (xem `CITATION.cff`).
- **Tài trợ:** CẦN NGƯỜI XÁC NHẬN.

## 2. Thành phần
- **Một mẫu (instance)** = một *cửa sổ hành vi*: container × 15 giây tumbling, chỉ phạm vi container (D-014), dựng
  từ event Auditd sau khi dựng lại lineage tiến trình (`timeline.py`). Feature: ⟦dc:n_features⟧ (định nghĩa trong
  `sentinelai/features.py`; `pre_e4` là bộ chính, D-017).
- **Số run theo vai trò:** ⟦dc:runs_by_role⟧.
- **Số cửa sổ theo vai trò và nhãn:**

⟦dc:windows_by_role⟧

- **Cửa sổ attack theo họ kỹ thuật** (một cửa sổ có thể thuộc nhiều họ; tên họ giữ nguyên như trong manifest:
  `ld-preload`, `interpreter`, `pipe-to-shell` chỉ xuất hiện ở 3 run E8 (manifest E8), còn `LD_PRELOAD`,
  `interpreter (argv/stdin)` là nhãn của manifest lab — chưa hợp nhất):

⟦dc:families⟧

- **Nguồn negative** (D-011; một cửa sổ có thể có nhiều nguồn):

⟦dc:negatives⟧

- **Loại khỏi đánh giá (`excluded`):** `attempted_blocked` (exec trên `/dev/shm` noexec bị Docker chặn — không phải
  lỗi detector, D-012), `out_of_family` (E8, D-033), `unlabeled`.
- **Dữ liệu nhạy cảm:** event thô chứa tên người dùng, hostname, container id/tên, đường dẫn home và địa chỉ IP của
  máy lab. Event thô (`out/events_*.jsonl`, `raw_recovery/`) **không** thuộc bản phát hành. Bản phát hành chỉ gồm
  cửa sổ + nhãn + mốc alert/event tối thiểu, container id đổi thành `C0001…`, bỏ token/tên container/cmdline;
  scan danh tính = 0 dư (`docs/release/RELEASE_DATA.md`, D-053).
- **Toàn vẹn:** SHA-256 của `out/split/split.csv` lúc sinh data card: `⟦dc:split_sha256⟧`. `make verify` tái lập
  được mọi số đã báo cáo (TEST-LOOK-1r, TEST-LOOK-2) — VERIFIED 2026-11-13.

## 3. Thu thập
- **Môi trường:** một VM lab, Docker 28.4.0 / runc 1.3.3, kernel 6.8, Falco 0.45.0 (modern eBPF) + Auditd; mạng
  Docker `--internal` cho container phục vụ tải về (`../labctl.sh`). **Payload vô hại:** chỉ in marker hoặc chạy
  `/bin/echo` (`../docs/limitations.md` mục 4), qua các đường fileless (memfd, `/proc/self/fd`, `/dev/shm`,
  LD_PRELOAD, download-pipe, interpreter inline/stdin, ptrace). Malware thật có thể khác (argv, tên memfd, chuỗi
  tiến trình).
- **Đợt lab tháng 10/2026** (19 biến thể lab, E1/E2, ruleset default/custom) và **đợt rc4 ngày 2026-11-04** (test).
- **E8 độc lập:** biến thể từ Atomic Red Team `redcanaryco/atomic-red-team` @ `d0cc590b` (T1059.004, T1059.006,
  T1574.006) và `falcosecurity/event-generator` (nguồn ghi trong `../rc4/prereg/E8_independent_variants.md`),
  chạy theo luật tiền đăng ký (D-033). Audit của E8 lấy từ journal đã đóng băng (D-026).
- **Lỗ hổng thu thập:** một số đoạn `audit.log` bị xoay vòng giữa run được lấp từ bản đóng băng
  (`recover_audit.py`); Falco không chạy ở một số run (`config/run_sensors.csv`, D-019).

## 4. Tiền xử lý và gán nhãn
- Nhãn chỉ từ manifest của harness (cái harness **đã làm**), liên kết qua token / cửa sổ thời gian (D-010);
  Falco không bao giờ là nhãn. Lớp novelty từ `report/tables/e4_reclassified_variants.csv` (D-013).
- Sửa đã duyệt: ghost parent → shim của container (D-031) — recall không đổi, 15 FP cũ là artifact.
- **Chia tập:** theo thời gian, nguyên run (D-016); `dev` = positive tháng 10 + val benign (D-028); test chỉ mở ở
  mốc (`--test-look N`, ghi trong `benchmarks/history.csv`). Luật chia:

⟦dc:split_rules⟧

## 5. Cách dùng
- **Phù hợp:** so sánh detector trên cùng cửa sổ, cùng nhãn; tái lập bảng của báo cáo.
- **Không phù hợp:** huấn luyện detector production; ước lượng FP ngoài lab; kết luận khái quát từ 19 biến thể lab.
- **Cảnh báo design-aware (D-027):** baseline_rule và rule lab/Sigma được viết khi đã thấy cả 19 biến thể lab → mọi
  biến thể lab là *known* với chúng; chỉ E8 đo được khái quát. Tập test đã được mở 2 lần (TEST-LOOK-1/1r, -2).

## 6. Giới hạn đã biết
- Một VM, một kernel, một runtime; workload benign là kịch bản lab (E2), không phải lưu lượng thật.
- E8 chỉ có 8 biến thể positive đánh giá được; Wilson rộng; FP không đo được trên E8 (25 cửa sổ benign).
- Dữ liệu chiến dịch soak (D-047) nằm ngoài bộ này.
- Nhãn họ chưa hợp nhất giữa manifest lab và manifest E8 (xem bảng họ).

## 7. Phân phối
- Chưa phân phối. Giấy phép dữ liệu: **CC-BY-4.0** (owner, D-099; `LICENSE-DATA`), kèm điều khoản MITRE ATT&CK trong gói.
- Nguồn bên thứ ba và điều khoản: `THIRD_PARTY_NOTICES.md`.

## 8. Bảo trì
- Người bảo trì và kênh liên hệ: **CẦN NGƯỜI XÁC NHẬN** (`SECURITY.md`).
- Mọi thay đổi dữ liệu đánh giá phải có mục trong `docs/DECISIONS.md`; phiên bản theo `CHANGELOG.md`.
