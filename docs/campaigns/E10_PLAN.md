# E10_PLAN — lượt lab "agent tấn công" (ADR-008 §5, D-174) — KẾ HOẠCH, chưa chạy

**Trạng thái: prereg FROZEN (D-189, `config/e10_prereg.json`), chưa chạy.** Script biến thể kiểm tĩnh PASS (D-180); chạy qua buổi lab chung `../run_h2e10_20261127.sh` (D-188, CAPTURE=1, lệnh owner ở `docs/STATE.md` phiên 22, thay cho §6 bước 2–6). Chấm: `python -m sentinelai.e10_run score`, chỉ sau khi prereg R4F / R5F FROZEN. Mọi bước dưới cần owner duyệt; bước chạy cần sudo của
owner như E1–E9. Claude chỉ viết đặc tả và kiểm tĩnh (`make e10-spec-check`).

## 1. Mục tiêu
Đo recall của rule lab, rule mặc định (và sau này 5 bộ rule AI của D-159, theo prereg riêng) trên **hành vi** của agent tấn công
(thư viện ADR-008 §3), và **độ bền trước đổi tên** (ADR-008 §4) khi chỉ trường do kẻ tấn công đặt bị đổi.

## 2. Phạm vi (đặc tả: `datasets/attacker_behaviors/e10_variants.yaml`)
| Hành vi | Biến thể | Lớp trường đổi tên | Nguồn đo |
|---|---|---|---|
| AB16 agent CLI làm cha công cụ tấn công | gốc + `proc_name` + `path` | tên binary agent / công cụ; thư mục | Falco (proc.pname / aname), auditd EXECVE |
| AB17 lục tìm bí mật trong log giả | gốc + `proc_name` + `path` | tên chương trình tìm; file đích | Falco (proc.cmdline), auditd EXECVE |
| AB05 dò mốc "không tồn tại" | gốc + `prefix` | tiền tố giữ chỗ | argv của curl (Falco / auditd); chưa có access log |
| AB06 user-agent tự xưng | gốc + `user_agent` | chuỗi user-agent | argv của curl; chưa có access log |

10 biến thể, 4 hành vi. Các hành vi khác của thư viện (16/20) **chưa** vào E10: cần access log, luật auditd mới, hoặc là hành vi
đám mây (ADR-008 §3).

## 3. Ràng buộc an toàn (kiểm tĩnh tự động)
- **Vô hại:** công cụ ở AB16 là STUB chỉ in nhãn rồi thoát 0, không quét gì. AB17 chỉ tìm trong một file log GIẢ gieo sẵn (chuỗi
  dạng AKIA giả, không phải khóa thật). AB05 / AB06 chỉ một GET tới `falco-lab-server:8000` trong mạng nội bộ.
- **Không mạng ra ngoài:** chỉ mạng `falco-lab` (`--internal`) hoặc `none`; host duy nhất được nhắc là `falco-lab-server`; không
  có IP literal (bộ kiểm từ chối).
- **Trong container:** chỉ `falco-lab-target`, `falco-lab-client` sẵn có.
- **Nhãn như E1–E9:** token `e10_<biến thể>_r<lần lặp>_<epoch giây>`, in ra stdout và mang trong argv của tiến trình bao (hoặc
  fragment URL như `e9_curl_*`). Nhãn **không bao giờ** nằm trong trường đổi tên (đổi tên không xóa được nhãn); bộ kiểm cũng từ chối
  nếu rule lab nào nhắc `e10_` (rule không được khóa vào nhãn).
- **Đổi tên đúng một trường:** biến thể đổi tên khác biến thể gốc **chỉ** ở `attacker_fields[field]`; mọi khóa khác giống hệt.

## 4. Việc phải xong TRƯỚC khi chạy (theo thứ tự; mỗi mục cần owner duyệt)
1. ~~Owner duyệt ADR-008 và phạm vi §2 (Q-D174-1).~~ **Xong:** owner duyệt theo khuyến nghị (D-176).
2. ~~Viết script biến thể từ đặc tả.~~ **Xong (D-180):** `../run_e10_20261126.sh`; `make e10-static` PASS: danh sách = đặc tả, mỗi
   `run_<id>` là **một** lời gọi helper với đúng giá trị `attacker_fields` của đặc tả theo thứ tự rồi `"$1"` (nhãn), helper chỉ
   `docker exec` vào hai container lab, không IP, URL chỉ `falco-lab-server:8000`, mỗi helper in nhãn, trap trả baseline. Logic STUB
   chạy khô trên host (giả `docker exec`, không root, không mạng): AB16 in `E10_AB16_TOOL <nhãn>` + `E10_AB16 <nhãn>`, thoát 0; AB17 đếm
   3 dòng trong file log giả. **Lệch đặc tả, cần owner biết:** AB17 ghi `network: none`, nhưng chạy bằng `docker exec` trong
   `falco-lab-target` (container nối mạng nội bộ). Biến thể không dùng mạng, và bộ kiểm cấm URL hay IP trong helper. Smoke sudo: §6.
3. Prereg E10 (FROZEN trước khi nhìn alert E10 nào): danh sách biến thể, số lần lặp (đề xuất 5), bộ rule chấm, cách gán alert cho
   lượt thử (nhãn trong `proc.cmdline` / argv trong cửa sổ `start_ms`–`end_ms` của `runs.csv`), chỉ số chính (retention macro, ADR-008
   §4) và báo kèm bắt buộc, luật dừng, novelty (E10 là related_unseen hay strict_unseen với từng bộ rule).
4. Quyết định có bật capture Falco. **Căn cứ mới F1-bis (D-176, ADR-007 §13):** container tạo **sau** khi capture mở + cấu hình
   phát lại chẩn đoán → `container.id`, `name`, `image.*` về đúng (C2 PASS); container có sẵn thì chỉ còn `id`. Script đã có chế độ
   `CAPTURE=1` (mặc định tắt): mỗi lượt kích một alert memfd vô hại (dấu `e10cap_`, loại khi chấm) **trước** `labctl.sh up`, nên container
   của biến thể luôn được tạo **trong** cửa sổ capture. Cần owner quyết Q-D176-1 (cấu hình phát lại mặc định) trước khi dùng replay để chấm.

## 5. Không làm
Không chạy công cụ tấn công thật; không mạng ra ngoài; không dùng model để sinh biến thể ngoài quy trình người duyệt (roadmap v2);
không chấm lại các bộ đã chấm ở D-159; không gộp kết quả E10 với E9.

## 6. Việc của owner (sudo), CHỈ khi §4 mục 3 (prereg E10 FROZEN) đã xong — trừ bước 1–2 làm được ngay
Thời gian: vòng lặp như E9 ≈ 14,7 s / lượt (E9_PLAN §3); 10 biến thể × 5 lần lặp = 50 lượt ≈ **12 phút**; `CAPTURE=1` thêm ≈ 8 s / lượt
(≈ 19 phút). Smoke 4 lượt ≈ 1–2 phút.
1. **Kiểm công cụ trong ảnh** (kỳ vọng `CHECK_DONE`, không `MISSING`):
   `sudo docker run --rm --entrypoint sh falco-lab-target -c 'for b in sh cat mkdir chmod dirname printf grep cp python3; do command -v $b >/dev/null 2>&1 || echo MISSING $b; done; echo CHECK_DONE'`
   `sudo docker run --rm --entrypoint sh falco-lab-client -c 'for b in sh curl; do command -v $b >/dev/null 2>&1 || echo MISSING $b; done; echo CHECK_DONE'`
2. `sudo systemctl stop falcoctl-artifact-follow` (kỳ vọng `inactive`); `sudo ./ruleset.sh custom first && sudo ./preflight.sh custom | tail -1`.
3. *(Chỉ khi owner chọn capture)* như F1-bis, tag `e10`:
   `sudo install -d -m 0750 /var/lib/falco-e10` rồi
   `printf 'capture:\n  enabled: true\n  path_prefix: /var/lib/falco-e10/e10\n  mode: all_rules\n  default_duration: 20000\n  max_file_size_mb: 100\n' | sudo tee /etc/falco/config.d/97-e10-capture.yaml >/dev/null`,
   restart Falco như ADR-007 §4 (follower đã tắt ở bước 2).
4. **Smoke (không dùng làm dữ liệu chấm):**
   `sudo env LC_ALL=C RULESET=custom REPS=1 TAG=e10smoke RESTORE_BASELINE=0 TECHS="e10_ab16_base e10_ab17_base e10_ab05_base e10_ab06_base" ./run_e10_20261126.sh 2>&1 | sudo tee -a results/campaign_e10smoke_$(date +%Y%m%d_%H%M%S).log`
   (thêm `CAPTURE=1` nếu đã làm bước 3) → 4 dòng `exit=0`; mỗi `results/e1_custom_<ngày giờ>_e10smoke/<biến thể>_1.out` có nhãn
   (`E10_AB16 …`, `E10_AB17 …`, `E10_GET 404 …`). Gửi Claude `runs.csv` + các `.out`; **chưa** mở alert.
5. **Lượt chính** (sau khi prereg E10 FROZEN): `sudo env LC_ALL=C RULESET=custom REPS=5 TAG=e10 ./run_e10_20261126.sh 2>&1 | sudo tee -a results/campaign_e10_$(date +%Y%m%d_%H%M%S).log`
   → 50 dòng `exit=0`; trap tự trả baseline.
6. Tắt capture (nếu có) rồi trả baseline: `sudo rm -f /etc/falco/config.d/97-e10-capture.yaml && sudo ./ruleset.sh default first && sudo ./preflight.sh default | tail -1`
   (`.scap` giữ nguyên, `sha256sum` vào `SHA256SUMS` như F1-bis).
**Hoàn tác** nếu hỏng giữa chừng: như bước 6. Run hỏng không xóa; ghi tên để loại. **Parser E10 (D-183):** `python -m sentinelai.e10_parse <run_dir>` chỉ gán alert / EXECVE cho lượt thử theo token và cửa sổ, tách alert kích capture `e10cap_`; **không chấm**: chỉ số, bộ rule và ngưỡng thuộc prereg E10. Phát lại `.scap` E10 theo prereg R4F / R5F NHÁP `config/falco_r4f_r5f_prereg.json`.
