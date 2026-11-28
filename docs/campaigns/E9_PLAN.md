# E9 — lượt lab mới để có holdout độc lập (kế hoạch; D-140, cập nhật D-144, D-161)

**Trạng thái: script đã viết và kiểm tĩnh PASS, CHƯA CHẠY.** Claude không chạy gì có `sudo` hay `docker` (CLAUDE.md gốc). Mọi lệnh
`sudo` dưới đây do **owner** chạy.

## 0. Điều kiện để được chạy (owner D-141 câu 14)
E9 chỉ dùng để xác nhận được **một lần**, nên chỉ được chạy khi **cả hai** đã có mục DECISIONS đóng băng:
1. D-a đã đóng băng (`config/experiment_d_prereg.json` status FROZEN, commit không đổi);
2. luồng Bộ não (ADR-006) đã chọn và đóng băng **một** cấu hình (`config/brain_dev_prereg.json` + mục DECISIONS).
**Cập nhật 2026-11-25 (D-161):** (1) ĐẠT — D-a FROZEN D-148 (`a02ca59`); (2) ĐẠT — lượt DEV Bộ não (prereg D-158) không nhánh nào
thắng (D-160) → cấu hình cho E9 là **D-a** (D-161). Quy tắc chọn tác vụ E9 (≥ 20 cụm, D-136 câu 3) đã viết trong
`config/e9_prereg.json` (FROZEN 2026-11-25, D-163: sau khi lượt chính lab chạy xong, trước khi parse / ingest / nhìn incident E9 nào).
Còn chặn: bước 1 §2 (kiểm công cụ trong ảnh) chưa có kết quả ghi lại.
*Ghi chú hợp nhất 2026-11-26 (nội dung nhánh `feat/falco-replay`, giữ nguyên; hai dòng đầu là trạng thái 2026-11-21 đã lỗi thời):* Đến hôm nay (2026-11-21) **chưa điều kiện nào đạt**: D-a mới cài (D-142), ADR-006 còn PROPOSED (D-143).
Thêm: quy tắc chọn tác vụ E9 (≥ 20 cụm) phải được đăng ký trong prereg mới **trước** khi nhìn incident E9 (D-136 câu 3).
**Cập nhật 2026-11-25 (D-168): cả hai điều kiện đã đạt.** (1) D-a FROZEN D-148 (`a02ca59`, không đổi); (2) Bộ não: lượt DEV prereg D-158 không nhánh nào thắng (D-160) ⇒ cấu hình E9 = D-a, ghi ở D-168. Còn phải làm trước khi chạy: prereg chọn tác vụ E9 (câu trên) và quyết định F5 của owner (mục 6).

## 1. Script và trạng thái kiểm tĩnh
- `run_e9.sh` (thư mục gốc lab, ngoài repo git; sha256 `7bedf716061894f210ac4bf4ab6dc9d031684ed707812a26dc4a11cf9831071b`): bản sao MỚI của `run_e1.sh` v3; `run_e1.sh` và
  `parse_e1.py` **không đổi** (sha256 khớp giá trị ghi trong `sentinelai/e9_static.py`).
- `parse_e1_e9_20261121.py`: bản sao của `parse_e1.py` + một khối bảng E9 (bảng kỳ vọng rule / audit là SUY LUAN, kiểm lại sau smoke).
  Chạy khô trên một run giả: 21/21 biến thể được nhận, payload `ok` theo marker.
- Kiểm tĩnh: `python -m sentinelai.e9_static --publish` → `benchmarks/e9/static_check.{json,md}`: **PASS** —
  `bash -n` PASS; shellcheck NOT_TESTED (chưa cài trên máy); 21 biến thể, ≥ 3 mỗi họ; không trùng tên hay thân lệnh với 19
  biến thể E1 / DEV / E4 của `run_e1.sh`; mọi lệnh biến thể chạy trong container `falco-lab-target` / `falco-lab-client` hoặc
  container `falco-lab-shmexec` dựng từ ảnh `falco-lab-target` (phía host chỉ `docker` và `printf`); không token cấm (sudo, privileged,
  mount host, mạng ngoài, `/etc/ld.so.preload`, wget, …); trap `EXIT` chụp log, xóa `falco-lab-shmexec`, trả về baseline
  (`./ruleset.sh default first`, tắt được bằng `RESTORE_BASELINE=0`). 8 test (`tests/test_e9_static.py`), gồm test âm cho từng quy tắc.

| Họ | Biến thể E9 (mới; chỉ `/bin/echo` hoặc in chuỗi nhãn) |
|---|---|
| memfd | `e9_memfd_perl`, `e9_memfd_spawn`, `e9_memfd_procpath` |
| /proc/self/fd | `e9_procfd_perl`, `e9_procfd_env`, `e9_procfd_py_deleted` |
| /dev/shm | `e9_shm_symlink`, `e9_shm_python`, `e9_shm_hidden_dir` |
| LD_PRELOAD | `e9_preload_pyenv`, `e9_preload_export`, `e9_preload_ldso` |
| download-pipe | `e9_curl_procsub`, `e9_curl_eval`, `e9_curl_source` |
| interpreter | `e9_perl_e`, `e9_awk_system`, `e9_sh_stdin` |
| ptrace | `e9_ptrace_seize`, `e9_ptrace_peek`, `e9_ptrace_vmread` |

## 2. Việc của owner, theo thứ tự (khi §0 đã đạt)
**D-162 (2026-11-25):** smoke đầu (`results/e1_custom_20261125_195010_e9smoke`, `run_e9.sh`) 20/21 `payload_ok`; `e9_memfd_perl` exit=255
(`syscall()` của perl cần biến ghi được) → mọi lệnh dưới đây dùng bản có ngày `run_e9_20261125.sh` (chỉ sửa hàm đó; kiểm tĩnh PASS,
`benchmarks/e9/static_check_run_e9_20261125.md`). Parse smoke chạy không sudo được: `LC_ALL=C python3 parse_e1_e9_20261121.py <run> <thư mục ra>`.
1. **Kiểm công cụ trong ảnh** (Claude không được chạy docker). Kỳ vọng: in `CHECK_DONE`, không dòng `MISSING`:
   - `falco-lab-target` cần: /lib64/ld-linux-x86-64.so.2, /usr/local/lib/libpreload_test.so, awk, bash, cp, env, ln, mkdir, perl, python3, rm, sh, sleep
     `sudo docker run --rm --entrypoint sh falco-lab-target -c 'for b in /lib64/ld-linux-x86-64.so.2 /usr/local/lib/libpreload_test.so awk bash cp env ln mkdir perl python3 rm sh sleep; do command -v $b >/dev/null 2>&1 || [ -e $b ] || echo MISSING $b; done; echo CHECK_DONE'`
   - `falco-lab-client` cần: bash, curl
     `sudo docker run --rm --entrypoint sh falco-lab-client -c 'for b in bash curl; do command -v $b >/dev/null 2>&1 || [ -e $b ] || echo MISSING $b; done; echo CHECK_DONE'`
   Nếu thiếu (ví dụ `perl`), báo Claude: biến thể đó được thay trong một bản `run_e9.sh` mới có ghi ngày, kiểm tĩnh lại; build lại ảnh là
   việc sudo riêng cần duyệt.
2. **Ngân sách đĩa:** `sentinel/campaigns/root_budget.sh` (dừng nếu < 3 giờ).
3. `sudo systemctl stop falcoctl-artifact-follow` → kỳ vọng `systemctl is-active falcoctl-artifact-follow` in `inactive`.
3b. **Bật capture Falco (D-161; owner yêu cầu 2026-11-25).** Theo chú thích trong `/etc/falco/falco.yaml` của Falco 0.45.2 đang cài:
   `mode: rules` chỉ ghi cho rule có `capture: true` (rule lab không có) → dùng `mode: all_rules`. Dùng file thả vào `config.d`
   (`config_files` mặc định `append`: khóa scalar bị ghi đè, như `99-lab.yaml` đang làm với `file_output`), **không sửa `falco.yaml`**;
   `ruleset.sh` chỉ quản 3 file của nó, còn `run_e9.sh` / `preflight.sh` băm cả `config.d/*` nên file này được ghi vào run.
   ```
   sudo install -d -m 0750 /var/lib/falco-e9
   printf 'capture:\n  enabled: true\n  path_prefix: /var/lib/falco-e9/e9\n  mode: all_rules\n  default_duration: 5000\n  max_file_size_mb: 100\n' | sudo tee /etc/falco/config.d/97-e9-capture.yaml >/dev/null
   ```
   Đã kiểm không sudo (2026-11-25): `falco -c <bản sao falco.yaml trỏ tới bản sao config.d> --dry-run -r /etc/falco/falco_rules.yaml`
   → `97-e9-capture.yaml | schema validation: ok`, rc 0; đối chứng âm `mode: bogus_mode` → `schema validation: failed`.
   Falco nạp file này ở lần restart của bước 4. Kiểm sau smoke (bước 5): `sudo ls /var/lib/falco-e9 | head -3` (kỳ vọng tên dạng
   `e9_<timestamp>_<số sự kiện>.scap`) và `sudo du -sh /var/lib/falco-e9`. File `.scap` là bằng chứng thô: **không xóa**, không
   phải đầu vào của ingest / tác vụ / chấm điểm. Đọc lại bằng `falco -o engine.kind=replay -o replay.capture_file=<file>.scap`.
   Capture thêm tải lên sensor: ghi số drop của Falco cùng run; run có drop bị đánh dấu, không dùng lặng lẽ.
4. `sudo ./ruleset.sh custom first && sudo ./preflight.sh custom | tail -1` → preflight OK, `falco-lab Internal=true`.
5. **Smoke 1 lần lặp (không dùng làm holdout):**
   `sudo env LC_ALL=C RULESET=custom REPS=1 TAG=e9smoke2 RESTORE_BASELINE=0 ./run_e9_20261125.sh 2>&1 | sudo tee -a results/campaign_e9smoke_$(date +%Y%m%d_%H%M%S).log`
   → 21 dòng `[<biến thể> #1] exit=0`; rồi `sudo python3 parse_e1_e9_20261121.py results/e1_custom_<ngày giờ>_e9smoke`
   → kỳ vọng `payload_ok` = 1 cho cả 21. Gửi Claude `e1_summary.csv` (không cần log thô) để kiểm cột falco / auditd và sửa bảng kỳ vọng
   (bản parse mới có ngày, không ghi đè).
6. **Lượt chính:** `sudo env LC_ALL=C RULESET=custom REPS=2 TAG=e9 ./run_e9_20261125.sh 2>&1 | sudo tee -a results/campaign_e9_$(date +%Y%m%d_%H%M%S).log`
   → 42 dòng `exit=0`; trap tự trả về baseline (`ruleset default first`) khi thoát, kể cả khi Ctrl+C.
7. Tắt capture rồi trả baseline: `sudo rm /etc/falco/config.d/97-e9-capture.yaml && sudo ./ruleset.sh default first && sudo ./preflight.sh default | tail -1`
   (`.scap` trong `/var/lib/falco-e9` giữ nguyên). Chỉ `sudo systemctl start falcoctl-artifact-follow` khi xong mọi chiến dịch.
8. `sudo python3 parse_e1_e9_20261121.py results/e1_custom_<ngày giờ>_e9`.
**Hoàn tác** nếu hỏng giữa chừng: `sudo rm -f /etc/falco/config.d/97-e9-capture.yaml && sudo ./ruleset.sh default first && sudo ./preflight.sh default | tail -1`;
`sudo docker rm -f falco-lab-shmexec`. Run hỏng không xóa; ghi lại tên run để loại khỏi holdout.

## 3. Thời gian và dung lượng (ước tính)
Vòng lặp như `run_e1.sh` v3: `labctl up` + 6 s + lệnh + WAIT 5 s + GAP 3 s; e4 đo được 35 lượt trong 8,6 phút ≈ **14,7 s / lượt**.
Smoke 21 lượt ≈ **5 phút**; lượt chính 42 lượt ≈ **10 phút**; cộng chuẩn bị và kiểm ≈ 30 phút. Dung lượng < 100 MB (chiến dịch E2 1 giờ: 136 MB).

## 4. Việc của Claude sau khi có dữ liệu (không sudo)
1. Kiểm `e1_summary.csv` của smoke; sửa bảng kỳ vọng nếu cần (file parse mới có ngày).
2. **Trước khi nạp vào sentinel:** `sentinelai/ground_truth.load_catalog` dừng với lỗi khi gặp mã kỹ thuật không có trong catalog / họ /
   bảng novelty. Tạo file cấu hình E9 RIÊNG (catalog, họ, novelty so với rule lab) và truyền qua tham số; **không** sửa
   `report/tables/*` (bảng của báo cáo đã đóng băng). Phân loại novelty E9 (strict / related unseen) là một quyết định cần owner duyệt.
3. Nạp (`make pipeline` hoặc bước tương đương), gán vai trò `val` cho run `e9`, loại run `e9smoke` khỏi holdout.
4. Đăng ký prereg tác vụ E9 (≥ 20 cụm: một incident mỗi biến thể + ≥ 6 lành tính) **trước** khi xem incident; kiểm cổng
   `anchor_gate` / `payload_reachable` như D-132; chỉ chạy cấu hình D-a + Bộ não đã đóng băng.

## 5. Điều kiện để E9 có giá trị xác nhận
- Biến thể và tác vụ đóng băng trước khi model nhìn incident E9; prereg commit không đổi.
- Không dùng E9 để chỉnh prompt, schema, bộ chấm hay ngưỡng của D / Bộ não.
- E8 vẫn đóng, dành cho lần đánh giá cuối (D-136 câu 4).
- Giới hạn: cùng máy, cùng ruleset custom, cùng 7 họ cơ chế — E9 đo khái quát sang **biến thể mới của họ đã biết**, không sang họ mới;
  các biến thể do Claude viết sau khi đã thấy rule lab (ghi vào prereg).

## 6. F5 — tùy chọn capture Falco (ADR-007 §8, D-169; owner quyết TRƯỚC khi chạy E9)
Mặc định là **F5-0: không capture**, E9 chạy đúng như §2. Chỉ làm mục này nếu owner chọn **F5-a**, nên quyết sau spike F1 (C1, C2, O1).
`run_e9.sh` **không đổi** (đã kiểm tĩnh, đã ghi mã băm). Capture bật và tắt bằng một file drop-in riêng, ngoài script.
- **Bật** (sau bước 4 của §2, trước smoke). Kỳ vọng: dry-run toàn `schema validation: ok`, service `active`:
  `sudo install -d -m 0700 /var/lib/falco-capture`
  `printf 'capture:\n  enabled: true\n  path_prefix: /var/lib/falco-capture/e9\n  mode: all_rules\n  default_duration: 20000\n  max_file_size_mb: <theo C3>\n' | sudo tee /etc/falco/config.d/97-sentinel-capture-e9.yaml`
  `falco --dry-run 2>&1 | grep -E 'schema validation|97-sentinel'; sudo systemctl restart falco-modern-bpf; sleep 5; systemctl is-active falco-modern-bpf`
  (`ruleset.sh` restart Falco nhưng không đụng `config.d/97-*`, nên capture vẫn bật qua các lần đổi ruleset; chỉ `rules.d` bị kiểm file lạ.)
  `run_e9.sh` (dòng 36) và `preflight.sh` (dòng 35) ghi sha256 của `config.d/*`, nên mỗi run tự ghi vết capture có bật hay không.
  Đổi `path_prefix` thành `/var/lib/falco-capture/e9smoke` cho smoke, rồi `e9` cho lượt chính, để tách file `.scap` của smoke (không phải
  holdout) khỏi lượt chính.
- **Kiểm tải (smoke):** đếm `journalctl -u falco-modern-bpf -o cat --since <đầu smoke> | grep -ci 'event drop'`. Nếu > 0 thì dừng F5-a,
  tắt capture, chạy E9 không capture, ghi lại.
- **Tắt** (ngay sau lượt chính, trước bước 7 của §2):
  `sudo rm /etc/falco/config.d/97-sentinel-capture-e9.yaml && sudo systemctl restart falco-modern-bpf && sudo ./preflight.sh default | tail -1`
- **Nơi lưu:** Falco ghi ở `/var/lib/falco-capture/` (dưới `/var`, vì unit có `PrivateTmp=true`; `/tmp` sẽ không thấy được). Chép về
  `sentinel/out/falco_replay/e9/` (PRIVATE, `.gitignore` có `out/` và `*.scap`) bằng
  `sudo sh -c 'install -m 0600 -o "$1" -g "$2" /var/lib/falco-capture/e9_*.scap "$3"/' _ "$USER" "$(id -gn)" sentinel/out/falco_replay/e9`,
  rồi `sha256sum` vào `SHA256SUMS` trong cùng thư mục. Chỉ xóa `/var/lib/falco-capture` sau khi có SHA256SUMS. Không công bố `.scap`.
- **Đĩa:** chạy `bash sentinel/campaigns/root_budget.sh` trước. Ước tính = MB/s (đo ở F1, C3) × khoảng 900 s (smoke + lượt chính).
- Phát lại `.scap` E9 chỉ theo một prereg R4F / R5F riêng, và chỉ **sau** khi các phép đo E9 của D-a đã chốt. Không dùng `.scap` E9
  để chỉnh rule lab, D-a hay bộ chấm (§5).
- Nếu sau này cần bước "kích rồi chạy" trong E9 (F5-b), phải có script mới có ghi ngày và kiểm tĩnh lại. Đó là đề xuất, không sửa
  `run_e9.sh`.
