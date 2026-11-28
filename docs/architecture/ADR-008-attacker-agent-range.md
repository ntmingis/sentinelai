# ADR-008 — "Bãi thử agent tấn công": thư viện hành vi, chỉ số độ bền trước đổi tên, kế hoạch E10

**Trạng thái: PROPOSED (D-172, 2026-11-26).** Chỉ là đặc tả. Chưa có script tấn công, chưa chạy lab, chưa chấm rule nào.
Nguồn ý tưởng: roadmap v2 (bản nháp của owner) §4 "Giai đoạn 1". Owner duyệt bắt đầu giai đoạn 1 (D-171, câu nguyên văn ở đó).
Cần owner duyệt trước khi: thêm access log cho `http_server`, thêm luật auditd, viết script biến thể, chạy E10, hay dùng chỉ số
ở §4 để chấm bất kỳ bộ rule nào (mỗi việc chấm cần prereg riêng).

## 1. Vấn đề
Rule hiện được chấm trên biến thể fileless E1–E9. Báo cáo công khai tháng 10–11/2026 cho thấy agent tấn công dùng LLM để lại
**hành vi** đặc trưng (nhịp, chuỗi bước, tự kiểm chứng), còn các trường mà kẻ tấn công tự đặt (tiền tố `zz…`, user-agent, đường dẫn,
tên tiến trình) đổi được trong một dòng cấu hình. Rule khóa vào các trường đó có thể mất recall ngay khi tên đổi. Ta chưa đo điều này.

## 2. Quyết định đề xuất
1. **Thư viện hành vi** `datasets/attacker_behaviors/behaviors.yaml` (§3): mỗi hành vi có nguồn công khai đã mở, URL, ngày truy cập,
   mã ATT&CK (ghi rõ nguồn gắn hay Claude gắn), các trường do kẻ tấn công đặt, và nguồn đo trong lab (Falco / auditd / log ứng dụng).
   Kiểm tĩnh: `python -m sentinelai.attacker_behaviors check`.
2. **Chỉ số "độ bền trước đổi tên"** (§4): tỉ lệ recall còn giữ khi chỉ đổi trường do kẻ tấn công đặt.
3. **E10** (§5): lượt lab chỉ gồm biến thể vô hại, trong container, không mạng ra ngoài, in nhãn như E1–E9. Chỉ viết kế hoạch và
   kiểm tĩnh.

## 3. Thư viện hành vi (D-172)
**Nguồn đã mở 2026-11-26** (bản tải về PRIVATE ở `out/attacker_sources_20261126/` kèm `SHA256SUMS`; không công bố):

| id | Nguồn | Ngày | Mức đọc |
|---|---|---|---|
| U42-ARTEX | Unit 42, `Unit42-timely-threat-intel`, file `2026-10-30-activity-using-ARTEX-agentic-AI.txt` (ghim commit `6796742`) | 2026-10-30 | TV |
| WIZ-ARTEX | Wiz Research, "ARTEX in the Wild: Storm-0940 …" | 2026-10-22 | TV |
| IC3-FLASH-261113 | FBI / IC3 FLASH-20261113-001 (TLP:CLEAR) | 2026-11-13 | MP (chưa đọc Mitigations) |
| ELASTIC-CSAI | Elastic Security Labs, "56 AWS API calls in 141 milliseconds" (CyberStrikeAI) | 2026-11-13 | MP |
| DD-ARTEX-AWS | Datadog Security Labs, "On the hunt for ARTEX …" | 2026-11-09 | TV |
| TD-AAD | ThreatDefence `agentic-attack-detections` (tên cũ `artex-detections`, API trả 301; ghim commit `c214708`) | 2026-11-25 | MP (README + 4 file rule) |
| STRAND-ARTEX | Strand Intelligence | — | **NOT_VERIFIED**: trang trả 403 cho truy cập tự động; không làm căn cứ |

Ba nguồn Wiz, Elastic, Datadog là tài liệu của nhà bán sản phẩm bảo mật (có giới thiệu sản phẩm trong bài).

**Kết quả kiểm tĩnh (script sinh):** 20 hành vi (AB01–AB20); mọi bằng chứng trỏ tới nguồn đã mở (TV / MP); mọi mã ATT&CK là kỹ
thuật còn hiệu lực trong bundle ATT&CK cục bộ (`rag/raw/attack_enterprise`); 14 mã gắn theo nguồn (`basis: source`) đều tìm thấy
trong bản tải về của nguồn đó; còn lại là Claude gắn (`inferred`). Chỉ **2/20** hành vi đo được ngay với lab hiện tại (AB16 agent
CLI làm cha của công cụ tấn công; AB17 lục tìm bí mật), vì lab chưa có log ứng dụng: `http_server` không ghi access log, mạng
`falco-lab` là `--internal`, auditd chỉ có 4 luật (`execve`, `execveat`, `memfd_create`, `ptrace`). Các hành vi HTTP chỉ thấy một
phần qua `proc.cmdline` / argv khi client là `curl`. Hành vi đám mây (AB04, AB19) không có bản gốc trong lab; chỉ có "tương tự".

**Giới hạn:** tóm tắt hành vi là diễn giải của Claude; phần lớn nguồn mô tả cùng một họ công cụ (ARTEX), nên thư viện lệch về họ đó;
chỉ đọc 4 file rule của ThreatDefence (chưa đọc `iocs/indicators.csv`); ghi chép của Hermes nhắc Strand nhưng Claude không mở được.

## 4. Chỉ số "độ bền trước đổi tên" (D-173; định nghĩa viết TRƯỚC khi có dữ liệu lab nào)
**Mục đích.** Đo phần recall một bộ rule còn giữ khi **chỉ** các trường do kẻ tấn công đặt bị đổi; hành vi giữ nguyên. Mở rộng R2
(trường do kẻ tấn công đặt) từ kiểm tĩnh sang đo được.
**Đơn vị.** Một *lượt thử* = một lần chạy một biến thể. Mỗi hành vi có một biến thể **gốc** (giá trị như trong báo cáo công khai) và
các biến thể **đổi tên**, mỗi biến thể đổi đúng **một** lớp trường trong `prefix`, `user_agent`, `path`, `proc_name` (nhịp `timing`
không phải "tên", không tính ở đây). Điều kiện "chỉ đổi một trường" được kiểm tĩnh trên đặc tả biến thể (§5), không phải ở bước chấm.
`detected` = bộ rule cho ≥ 1 alert gán được cho lượt thử (theo nhãn của biến thể trong cửa sổ sự kiện); bước gán do bộ chấm làm.
**Ghép cặp.** Mỗi lượt thử đổi tên ghép với lượt gốc **cùng hành vi, cùng lần lặp** (`rep`).
**Chỉ số chính:** `retention` = trung bình **theo hành vi** (mỗi hành vi trọng số 1) của P(đổi tên bị bắt | lượt gốc ghép cặp bị bắt),
chỉ trên hành vi *đủ điều kiện* (≥ 1 cặp có lượt gốc bị bắt). CI 95 %: bootstrap phân vị, lấy mẫu lại theo hành vi (cụm), hạt
20261126, 2000 lần. Chọn trung bình theo hành vi để hành vi có nhiều biến thể đổi tên không lấn át.
**Báo kèm bắt buộc:** `base_recall` (Wilson), `n_eligible_behaviors`, `retention_micro` (gộp mọi cặp, Wilson), `by_field`
(macro + micro theo từng lớp trường), `gain` = P(đổi tên bị bắt | gốc KHÔNG bị bắt), báo riêng, **không** trộn vào retention.
**Không xác định:** không hành vi nào đủ điều kiện ⇒ `status = NOT_DEFINED`, không bao giờ ghi thành 1,0 hay 0,0.
**Cách tính:** `python -m sentinelai.rename_robustness score --in <trials.json|csv>`; `make rename-robustness-demo` chạy trên dữ
liệu **giả** (đánh dấu `SYNTHETIC_DEMO`). Test: `tests/test_rename_robustness.py` (8: giữ trọn, rule khóa tiền tố, NOT_DEFINED,
trọng số theo hành vi, ghép theo rep, kiểm đầu vào, tất định, CSV).
**Giới hạn.** Số hành vi đo được ít (2/20 hiện nay) nên CI sẽ rộng; mọi lượt chấm thật cần prereg riêng (chốt danh sách biến thể,
số lần lặp, cách gán alert) trước khi nhìn kết quả. Retention cao trên tập đủ điều kiện nhỏ không nói lên nhiều: luôn đọc cùng
`base_recall`.

## 5. Kế hoạch E10 (D-174; chỉ kế hoạch và kiểm tĩnh)
Kế hoạch: `docs/campaigns/E10_PLAN.md`. Đặc tả khai báo (không phải script): `datasets/attacker_behaviors/e10_variants.yaml`,
**10 biến thể / 4 hành vi** (AB16, AB17 đo được ngay; AB05, AB06 đo một phần qua argv của curl), mỗi hành vi một biến thể gốc và các
biến thể đổi tên `proc_name` 2, `path` 2, `prefix` 1, `user_agent` 1 (số do `make e10-spec-check` in). Kiểm tĩnh
`python -m sentinelai.e10_spec check`: hành vi có trong thư viện; container / mạng / host trong danh sách cho phép (không mạng ra
ngoài, không IP literal); đúng một biến thể gốc mỗi hành vi; biến thể đổi tên chỉ khác gốc ở đúng trường khai báo; nhãn không nằm
trong trường đổi tên và rule lab không nhắc `e10_`; không có đoạn giống lệnh shell. Kết quả: PASS. 8 test.
Chưa viết script tấn công; mọi biến thể sau này phải in nhãn như E1–E9.
