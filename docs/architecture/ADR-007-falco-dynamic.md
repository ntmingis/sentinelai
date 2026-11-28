# ADR-007 — Kiểm động Falco bằng capture / replay (nhánh F)

**Trạng thái: PROPOSED (D-169, 2026-11-25).** Chỉ là thiết kế. Chưa ghi file `.scap` nào, chưa phát lại gì, chưa chấm R4F / R5F.
**Cập nhật D-171 (2026-11-26):** spike F1 đo lại trên 40 `.scap` của smoke E9 (§11): C1 FAIL, C2 FAIL, C4 PASS → replay với
cấu hình §3.3 **chưa dùng được** cho R4F / R5F. Hướng sửa ở §12 (chưa thực hiện, cần owner). Trạng thái vẫn PROPOSED.
**Cập nhật D-176 (2026-11-26):** F1-bis (§13): container **tạo trong cửa sổ capture** + cấu hình chẩn đoán → C2 PASS
(`container.id`, `name`, `image.repository`, `image.tag` trùng sống); container có sẵn chỉ còn `id`. C1 theo §5 vẫn FAIL (chỉ lệch
`container.start_ts`). Guard cấu hình phát lại (`falco_replay.check_config`) đã cài. Đổi cấu hình mặc định: chờ owner (§13.4).
Nguồn ý tưởng: roadmap v2 §4b (bản nháp của owner, nhánh F1–F5). Mọi lệnh `sudo` ở §4 do **owner** chạy; Claude không chạy sudo hay
docker và không sửa `/etc/falco`.

## 1. Vấn đề
Trong demo kiểm toán rule AI (D-159), R4 (phát hiện) và R5 (báo động nhầm) của mọi file **Falco** đều là `NOT_TESTED`. Hiện ta chỉ
biết hai điều: rule **nạp được** (R0), và exception nào **có thể** bị lách (R2, suy luận tĩnh, `POTENTIAL_BYPASS`). Ta chưa biết rule
có **bắn thật** hay không. Hướng giải: ghi sự kiện syscall một lần ra file `.scap`, rồi phát lại nhiều lần với từng bộ rule mà không cần root.

## 2. Đã kiểm trên VM (2026-11-25, không sudo, không dùng dữ liệu thật)
| # | Sự kiện | Cách kiểm |
|---|---|---|
| V1 | Falco 0.45.2; schema cấu hình có `capture.{enabled, path_prefix, mode ∈ {rules, all_rules}, default_duration, max_file_size_mb}` và `engine.replay.capture_file` (bắt buộc khi dùng replay). Schema rule có `capture` (bool) và `capture_duration` (int) | `falco --version`, `falco --config-schema`, `falco --rule-schema` |
| V2 | Ghi chú trong `/etc/falco/falco.yaml` (quanh dòng 503) dùng khóa `replay.capture_file`, nhưng khóa này **không có trong schema**. Khóa đúng là `engine.replay.capture_file`: chạy replay với một đường dẫn không tồn tại thì Falco báo không mở được đúng file đó (rc = 1) | `falco -c … -o engine.replay.capture_file=/nonexistent/f1.scap` |
| V3 | Capture **do rule kích**, không ghi liên tục. Nó bắt đầu khi một rule bắn (`rules`: chỉ rule có `capture: true`; `all_rules`: mọi rule) và dừng theo thời gian (mềm: mỗi alert mới **kéo dài** hạn chót) hoặc theo `max_file_size_mb` (cứng, xấp xỉ). Hệ quả: sự kiện **trước** alert kích không có trong file. Tài liệu **không nói** sự kiện kích có được ghi hay không, nên spike phải đo (O1) | chú thích `capture` trong `/etc/falco/falco.yaml` (chỉ đọc) |
| V4 | Unit `falco-modern-bpf` có `PrivateTmp=true` và `ProtectSystem=full`, nên `path_prefix` mặc định `/tmp/falco` sẽ rơi vào `/tmp` riêng của service, owner không thấy. Phải dùng đường dẫn dưới `/var` | `systemctl cat falco-modern-bpf` |
| V5 | `config_files: [/etc/falco/config.d]`: có thể bật capture bằng **một file drop-in mới**, không sửa file nào đang có. `ruleset.sh` chỉ từ chối file lạ trong `rules.d`, không kiểm `config.d` | `falco.yaml` dòng 179; `ruleset.sh` dòng 21–22 |
| V6 | Plugin `container@0.7.6` (nạp qua `config.d/falco.container_plugin.yaml`) **bật engine docker / containerd / cri / podman, kể cả ở chế độ replay**. User trên VM thuộc nhóm `docker`, nên replay dùng cấu hình hệ thống sẽ hỏi daemon docker đang chạy. Hậu quả: (a) `container.*` khi phát lại có thể lấy từ daemon sống chứ không từ file, làm hỏng tiêu chí C2; (b) trái luật "không dùng nhóm docker" | `falco … --dry-run` (log `Enabled 'docker' container engine`) và `id -nG` |
| V7 | Đã sửa V6: `config/falco_replay.yaml` (dùng qua `-c`, `config_files: []`) tắt **mọi** engine của plugin container; output chỉ ra stdout (JSON), không file, không syslog. Dry-run: `schema validation: ok`, plugin nạp, **không** còn dòng `Enabled '<engine>'` | `falco -c config/falco_replay.yaml -r /etc/falco/falco_rules.yaml --dry-run` |
| V8 | Alert sống có `container.id`, `container.image.repository`, `container.image.tag`, `container.name` trong `output_fields` nhờ `append_output: [{suggested_output: true}]`. `config/falco_replay.yaml` đặt y hệt để so được | khóa của một alert gần nhất trong `journalctl -u falco-modern-bpf -o cat` (chỉ xem tên khóa) |
| V9 | Trạng thái hiện tại: baseline `default` (`rules.d` rỗng), 0 alert trong journal 24 giờ qua, nên `all_rules` khó bị kích ngẫu nhiên | `ls /etc/falco/rules.d`, `journalctl --since -1d` |

## 3. Quyết định đề xuất
1. **Ghi:** owner bật capture tạm bằng drop-in `/etc/falco/config.d/97-sentinel-capture-<tag>.yaml` (`mode: all_rules`, `path_prefix`
   dưới `/var/lib/falco-capture/`, có `max_file_size_mb`), chạy biến thể, rồi xóa drop-in và restart. Không thêm rule vào `rules.d`
   (vì `ruleset.sh` sẽ từ chối) và không sửa file sẵn có.
2. **Kích rồi chạy:** vì V3, mỗi biến thể chạy **hai lần** cách nhau 3 s. Lần 1 (`TRIGGER`) mở capture. Lần 2 (`IN_WINDOW`) nằm trọn
   trong cửa sổ, kể cả các sự kiện trước `execve` (`memfd_create`, `write`). Chỉ lần 2 dùng để chấm. Lần 1 chỉ để đo O1.
3. **Phát lại (Claude, không root):** `sentinelai/falco_replay.py` dựng lệnh (danh sách tham số, không qua shell):
   `falco -c config/falco_replay.yaml -o engine.kind=replay -o engine.replay.capture_file=<f.scap> -U -r <rules_1> [-r <rules_2> …]`.
   Thứ tự `-r` phải giống thứ tự nạp lúc sống (`rule_matching: first` phụ thuộc thứ tự).
4. **PRIVATE:** `.scap` chứa toàn bộ dữ liệu syscall (tham số lệnh, biến môi trường, đường dẫn, nội dung ghi vào memfd), nên xếp cùng
   loại với `out/`. Chỉ để ở `out/falco_replay/` (đã bị `.gitignore` qua `out/`), thêm `*.scap` vào `.gitignore` cho chắc. Không
   bao giờ vào gói phát hành. `redact-scan` không đọc được file nhị phân, nên **không công bố `.scap` dưới mọi hình thức**.

## 4. F1 — spike (owner, sudo): một biến thể vô hại và một khoảng nền lành tính
Chạy trong `~/lab/falco_lab_containers`. Biến thể = `run_memfd` của `run_e1.sh` (python ghi `/bin/echo` vào memfd rồi `execve`; chỉ in
nhãn). Kỳ vọng rule mặc định `Fileless execution via memfd_create` bắn (SUY LUẬN từ RC4 NT-B1: mặc định 5/5 với memfd không mang tên
runc; F1 sẽ kiểm). Ruleset giữ **baseline default**, nên không cần `ruleset.sh` và rule sống trùng với rule phát lại.

```bash
# F1-0 tiền kiểm (kỳ vọng: inactive; preflight PASS; sha ghi lại; số alert nền; /var còn chỗ)
sudo systemctl stop falcoctl-artifact-follow; systemctl is-active falcoctl-artifact-follow
sudo ./preflight.sh default | tail -1
sha256sum /etc/falco/falco_rules.yaml > /tmp/f1_rules_before.sha
journalctl -u falco-modern-bpf -o cat --since "-1h" | grep -c '^{'
df -h /var; bash sentinel/campaigns/root_budget.sh

# F1-1 bật capture (một file drop-in MỚI; kỳ vọng dry-run: mọi dòng "schema validation: ok", service active, sha OK)
sudo install -d -m 0700 /var/lib/falco-capture
printf 'capture:\n  enabled: true\n  path_prefix: /var/lib/falco-capture/f1\n  mode: all_rules\n  default_duration: 20000\n  max_file_size_mb: 50\n' \
  | sudo tee /etc/falco/config.d/97-sentinel-capture-f1.yaml
falco --dry-run 2>&1 | grep -E 'schema validation|97-sentinel'
sudo systemctl restart falco-modern-bpf; sleep 5; systemctl is-active falco-modern-bpf
journalctl -u falco-modern-bpf -o cat -n 40 | grep -iE 'capture|error|schema'
sha256sum -c /tmp/f1_rules_before.sha

# F1-2 biến thể: kích rồi chạy (kỳ vọng: 2 dòng in ra F1_TRIGGER / F1_IN_WINDOW; 2 alert memfd trong journal)
sudo ./labctl.sh up
date '+%Y-%m-%d %H:%M:%S' > /tmp/f1_t0
sudo docker exec falco-lab-target python3 -c "import os; fd=os.memfd_create('falco_benign_memfd'); os.write(fd, open('/bin/echo','rb').read()); os.execve(fd, ['falco_memfd_py','F1_TRIGGER'], {})"
sleep 3
sudo docker exec falco-lab-target python3 -c "import os; fd=os.memfd_create('falco_benign_memfd'); os.write(fd, open('/bin/echo','rb').read()); os.execve(fd, ['falco_memfd_py','F1_IN_WINDOW'], {})"
sleep 30   # cửa sổ 20 s sau alert cuối, cộng biên -> file 1 đóng

# F1-3 nền lành tính: một lần kích (nhãn F1_BENIGN_TRIGGER, manifest loại alert này), rồi 8 lệnh lành tính trong cửa sổ
sudo docker exec falco-lab-target python3 -c "import os; fd=os.memfd_create('falco_benign_memfd'); os.write(fd, open('/bin/echo','rb').read()); os.execve(fd, ['falco_memfd_py','F1_BENIGN_TRIGGER'], {})"
for i in 1 2 3 4 5 6 7 8; do sudo docker exec falco-lab-target ls /tmp >/dev/null; sudo docker exec falco-lab-target /bin/echo F1_BENIGN_$i; sleep 1; done
sleep 30
date '+%Y-%m-%d %H:%M:%S' > /tmp/f1_t1

# F1-4 TẮT capture (rollback; kỳ vọng: active, dry-run không còn 97-sentinel, preflight PASS, sha OK)
sudo rm /etc/falco/config.d/97-sentinel-capture-f1.yaml
sudo systemctl restart falco-modern-bpf; sleep 5; systemctl is-active falco-modern-bpf
falco --dry-run 2>&1 | grep -c 97-sentinel
sudo ./preflight.sh default | tail -1
sha256sum -c /tmp/f1_rules_before.sha

# F1-5 chuyển file cho SentinelAI (thư mục 0700 của root: phải glob TRONG sudo sh)
sudo ls -l /var/lib/falco-capture/
D=~/lab/falco_lab_containers/sentinel/out/falco_replay/f1; mkdir -p "$D"
sudo sh -c 'install -m 0600 -o "$1" -g "$2" /var/lib/falco-capture/f1*.scap "$3"/' _ "$USER" "$(id -gn)" "$D"
journalctl -u falco-modern-bpf -o cat --since "$(cat /tmp/f1_t0)" --until "$(cat /tmp/f1_t1)" | grep '^{' > "$D/live_alerts.jsonl"
(cd "$D" && sha256sum *.scap live_alerts.jsonl > SHA256SUMS && ls -l)
# chỉ sau khi SHA256SUMS đã có: sudo rm -r /var/lib/falco-capture
# chỉ khi không còn chiến dịch nào: sudo systemctl start falcoctl-artifact-follow
```
**Hoàn tác nếu hỏng giữa chừng:** `sudo rm -f /etc/falco/config.d/97-sentinel-capture-f1.yaml && sudo systemctl restart falco-modern-bpf`,
rồi `sudo ./preflight.sh default | tail -1`. Không xóa file `.scap` đã có: chỉ ghi lại tên để loại.

## 5. Tiêu chí của spike F1 (Claude chấm sau khi có file, không root)
| Mã | Tiêu chí | Đạt khi |
|---|---|---|
| C1 | Alert phát lại trùng alert sống | Với mỗi alert sống có `proc.cmdline` chứa `F1_IN_WINDOW`: có đúng một alert phát lại cùng `rule` và cùng `time` (ns), và `output_fields` trùng, trừ `hostname`. **Mọi sai lệch được liệt kê**, không làm tròn thành PASS |
| C2 | `container.id`, `container.image.repository` còn khi phát lại | Hai trường khác rỗng, khác `<NA>`, và bằng giá trị sống, trên mọi alert C1; phát lại với V7 (không daemon docker) |
| C3 | Kích thước | Ghi số byte từng `.scap`, thời lượng cửa sổ và MB/s, làm đầu vào ước tính F2 / F5 |
| C4 | Tất định | Phát lại cùng file hai lần cho ra alert giống hệt từng byte (sau khi sắp xếp theo `time`, `rule`) |
| O1 | (quan sát) Sự kiện kích có trong file không | Có hay không có alert phát lại cho `F1_TRIGGER` / `F1_BENIGN_TRIGGER`. Kết quả quyết định có cần bước "kích rồi chạy" không (§3.2, F5) |
| O2 | (quan sát) Nền lành tính | Số alert phát lại trên file 2, sau khi loại `F1_BENIGN_TRIGGER`. Kỳ vọng 0 với rule default |

Nếu C1 hoặc C2 trượt, **không** dùng replay cho R4F / R5F của rule có `container.*` cho đến khi hiểu nguyên nhân (ghi DECISIONS).

## 6. R4F / R5F — tiêu chí MỚI, chỉ cho lượt chấm sau, có prereg riêng
- **R4F (phát hiện, chỉ báo cáo như R4, D-057):** tỷ lệ capture dương tính (`label = positive`) có ≥ 1 alert phát lại **quy được về
  biến thể** (khớp `attribution` của manifest, ví dụ `proc.cmdline` chứa nhãn `IN_WINDOW`), kèm Wilson 95 %, báo theo họ.
- **R5F (báo động nhầm):** số alert phát lại trên capture nền lành tính (`label = benign`), sau khi loại alert kích theo `exclude` của
  manifest. Báo số capture có báo động nhầm và tổng số alert nhầm. Ngưỡng PASS / FAIL do prereg đặt **trước** khi phát lại.
- **Không chấm lại** 5 bộ đã chấm ở D-159: kết quả D-159 (R4 / R5 Falco = `NOT_TESTED`) giữ nguyên. Áp R4F / R5F cho bộ nào (rule lab,
  bộ AI nộp sau, hay một phụ lục riêng cho 5 bộ D-159) là câu hỏi cho owner (STATE, Q-D169-2) và cần prereg riêng.
- Khung code: `sentinelai/falco_replay.py` (`build_command`, `replay`, `compare`, `score`). Test chỉ dùng alert giả; chưa chạy Falco
  trên dữ liệu thật.

## 7. Xác minh lách bằng phát lại
Một exception R2 = `POTENTIAL_BYPASS` (trường do kẻ tấn công đặt được, SUY LUẬN) được nâng lên **VERIFIED** khi phát lại một biến thể
đã đổi đúng trường đó (tên memfd, argv0, đường dẫn hoặc tên tiến trình cha) **và** rule không bắn, trong khi biến thể đối chứng chưa đổi
trường thì làm rule bắn. Nó bị **bác bỏ** khi rule vẫn bắn. Cần **biến thể mới** (ghi ở F2), và cần **prereg** liệt kê từng exception,
biến thể, đối chứng và luật quyết định **trước** khi phát lại. Không tái dùng biến thể DEV đã dùng để thiết kế rule lab mà không ghi rõ.
Một biến thể không chạy được trên VM (như R4-C, runc 1.3.3) phải ghi là NOT REPRODUCIBLE, không phải bác bỏ.

## 8. F5 — có bật capture khi chạy E9 không (owner quyết TRƯỚC khi chạy E9)
- **Lợi ích:** holdout E9 có `.scap`, nên kiểm động Falco được trên biến thể **chưa thấy** (R4F trên E9). Đây là cách duy nhất để có
  R4F không nhiễm DEV mà không cần chạy lại lab.
- **Rủi ro:**
  1. **Đổi điều kiện cảm biến của E9:** Falco phải ghi file trong lúc chạy, có thể thêm tải và gây rớt sự kiện, làm đổi chính alert
     sống của holdout. Cần so số "syscall event drop" giữa smoke có và không có capture.
  2. **Quy trình:** `run_e9.sh` đã kiểm tĩnh và đã ghi mã băm, **không sửa**. Ở `run_e9.sh`, lặp lại ở ngoài, biến thể ở trong, mỗi
     lượt khoảng 14,7 s. Với `all_rules` và `default_duration` ≥ 15 s, cửa sổ capture **nối thành chuỗi** (mỗi alert kéo dài hạn chót),
     nên đa số biến thể nằm trọn trong file, trừ biến thể đầu chuỗi và biến thể đứng sau một khoảng im lặng (SUY LUẬN, cần O1). Nếu cần
     bước "kích rồi chạy" thật thì phải có script mới có ghi ngày (`run_e9_capture_<ngày>.sh`) và kiểm tĩnh lại. Đó chỉ là đề xuất.
  3. **Đĩa:** chuỗi dài làm một file lớn; `max_file_size_mb` cắt cứng và làm mất phần đuôi. `/` (journald) là giới hạn đĩa của host.
  4. **Riêng tư:** `.scap` của E9 là PRIVATE như `out/`.
- **Kích thước ước tính:** **chưa biết**, chờ C3. Công thức: MB/s (đo ở F1) × thời gian capture. Smoke E9 khoảng 5 phút, lượt chính
  khoảng 10 phút; nếu cửa sổ phủ gần hết thì ≈ 900 s × MB/s. Chặn trên: `max_file_size_mb` × số file.
- **Phương án:** F5-0 không capture (E9 đúng như kế hoạch); F5-a bật capture bằng drop-in, không sửa script (mục E9_PLAN §6); F5-b
  script mới có bước kích. **Khuyến nghị:** quyết sau F1. Chọn F5-a nếu C1, C2 đạt và O1 cho thấy chuỗi phủ đủ; nếu không thì F5-0.

## 9. File `.scap` mẫu công khai
Chưa kiểm được: công cụ tra web không được cấp quyền trong phiên không giám sát này. Không ghi tên nguồn từ trí nhớ (luật
`research-sources` §6). Việc này để mở: nếu cần, tra tài liệu chính thức Falco **tại tag 0.45.2** và chỉ ghi nguồn có giấy phép rõ;
**không tải về** khi chưa có duyệt.

## 10. Giới hạn
Capture là tính năng **Sandbox** ở 0.45.2, nên hành vi có thể đổi giữa các phiên bản: luôn ghim phiên bản trong manifest. Replay chỉ
kiểm được rule trên đúng các sự kiện đã ghi; nó không thay cho chạy sống khi rule đổi tập syscall cần bắt (`base_syscalls`). Toàn bộ
chỉ kiểm trên một VM, một kernel (6.8), một phiên bản Docker.

## 11. Kết quả F1 (D-171, 2026-11-26; KHÁM PHÁ)
**Dữ liệu.** Không chạy F1 riêng theo §4. Hermes dùng 40 file `.scap` ghi trong smoke E9 (`out/falco_capture/e9smoke/`, capture
`mode: all_rules` theo E9_PLAN §2 bước 3b; hai lượt smoke `e1_custom_20261125_195010_e9smoke` và `…_210042_e9smoke2`, đã loại khỏi
holdout). **Không** dùng `e9main`. So với alert sống của hai lượt smoke (`results/…/falco_events.json`, 79 alert). Không có nhãn
`F1_IN_WINDOW` nên C1 so **mọi** alert sống, và O1 / O2 **NOT TESTED**.
**Cách đo.** `python -m sentinelai.falco_f1_spike run` (không root, euid 1000; Falco 0.45.2, libs 0.26.1; rule
`/etc/falco/falco_rules.yaml` + `falco_rules.local.yaml` + `rules/custom_rules.yaml`, cả ba có sha256 trùng `versions.txt` của lượt
sống). Sáu lượt phát lại × 40 file = 240 lượt, 240 chạy được. Mọi con số dưới đây lấy từ `out/falco_replay/f1_rerun/summary.json`
(PRIVATE). Bản ghi tay của Hermes: `out/falco_replay/f1_spike/`.

| Mục | Kết quả (script sinh) |
|---|---|
| Phát lại không root | **VERIFIED**: 240/240 lượt rc 0, euid 1000 |
| C1 (cấu hình §3.3, mọi engine container tắt) | **FAIL**: 11/79 alert sống có alert phát lại cùng (rule, time); 68 thiếu; cả 11 cặp lệch trường `container.*` |
| C2 | **FAIL**: 22 lỗi trên 11 cặp; **mọi** alert phát lại (kể cả 62 246 alert của rule dò) có `container.id = host`, `image.repository` rỗng |
| Rule lab (`LAB …`) | **0/66** alert (sống: proc fd 40, inline 22, LD_PRELOAD 4) |
| Rule mặc định | **11/13**: memfd 5/5, PTRACE 4/4, `/dev/shm` 2/2, `Drop and execute new binary in container` **0/2** |
| C4 (phát lại 2 lần, so từng byte sau `canonical`) | **PASS**: 40/40 file giống hệt |
| C3 | 40 file, tổng 5 114 172 byte (thời lượng cửa sổ chưa đo, nên MB/s chưa có) |

**Chẩn đoán thêm (cùng script, cấu hình riêng `config/falco_replay_diag_nosock.yaml`, CHỈ để chẩn đoán).**
- Rule `config/falco_f1_diag.yaml`: 133 sự kiện exec có `thread.cgroups` chứa `docker` vẫn ra `container.id = host` → mất `container.id`
  không phải vì file thiếu cgroup. Trong file **có** sự kiện async của plugin: `container` 6, `container_removed` 4 (và `userdeleted` 76,
  `groupdeleted` 156).
- Bật engine docker với socket `/nonexistent/sentinel-f1-diag/docker.sock` (không tồn tại, user thường không tạo được, nên **không
  thể** chạm daemon): phát lại ra **79/79** alert, đúng từng rule như sống (lab 66, mặc định 13), mọi cặp cùng (rule, time),
  `container.id` **trùng** sống. Vẫn lệch: `container.name`, `container.image.repository`, `container.image.tag` (79/79, rỗng khi phát
  lại), `container.start_ts` 7, `proc.pname` 2, `proc.aname[2]` 1. C4 40/40. Vậy theo tiêu chí §5, C1 và C2 **vẫn FAIL**, nhưng
  nguyên nhân chính của 68 alert thiếu là **cấu hình phát lại** (V7 tắt mọi engine), không phải file `.scap`.
- `proc.name` là số: 7/79 alert **sống** cũng có, và đúng 7 khi phát lại với cấu hình chẩn đoán. Đây là tên thật của tiến trình chạy
  qua `/proc/self/fd/N`, không phải dấu hiệu thiếu bảng tiến trình như ghi chép tay ước đoán. Chỉ `proc.pname` / `proc.aname[2]` (3 alert)
  và `start_ts` (7) cho thấy trạng thái đầu file chưa đủ.
- Rule lab chỉ dùng `container.name` / `container.image.repository` trong **output**, không trong điều kiện (`rules/custom_rules.yaml`),
  nên chúng bắn lại được khi có `container.id`.

**Kết luận.** C1 và C2 **FAIL**; capture "theo rule bắn" + replay **chưa dùng được** cho R4F / R5F (đúng điều kiện dừng ở §5). Thêm
một lý do không phụ thuộc cấu hình: capture chỉ mở khi có rule bắn (V3), nên biến thể bị **bỏ lọt** hoàn toàn sẽ không có trong file →
không đo được recall. R4F / R5F vẫn NOT TESTED.

## 12. Hướng sửa (D-171; ĐỀ XUẤT, chưa làm, cần owner duyệt; mỗi ý ghi rõ căn cứ)
Căn cứ đã đọc: chú thích mục `capture` trong `/etc/falco/falco.yaml` (Falco 0.45.2, dòng 460–551), `falco --plugin-info container`
(plugin 0.7.6: năng lực Field Extraction, Event Parsing, **Async Events**; schema `engines.<engine>.{enabled, sockets}`, `sockets` bắt buộc
khi `enabled: true`), `rag/raw/falcodoc_supported_fields` (`container.id` lấy từ cgroup; `evt.is_async`, `evt.asynctype`). Tra web
(README plugin tại tag) **không được cấp quyền** trong phiên này, nên những gì tài liệu cục bộ không nói được ghi là **"tài liệu không nói"**.
1. **Capture "mọi sự kiện" / theo khung thời gian.** Tài liệu chỉ có hai chế độ `rules` và `all_rules`, đều **do rule kích**; **tài liệu
   không nói** có chế độ ghi liên tục. Cách làm trong phạm vi tài liệu: một rule kích lành tính có `capture: true` và `capture_duration`
   đủ dài (hạn chót là "ít nhất", mỗi alert mới kéo dài thêm), bắn **trước** mỗi biến thể (đúng "kích rồi chạy" §3.2). Khi đó cả biến thể
   bị bỏ lọt cũng nằm trong cửa sổ → đo được recall. Ảnh chụp trạng thái tiến trình / container ở đầu file: **tài liệu không nói** có
   ghi hay không; dữ liệu F1 cho thấy chưa đủ cho `proc.pname` / `aname` / `start_ts` ở 3–7 alert. Cần đo lại (F1-bis, lệnh trong STATE).
2. **Plugin container và metadata trong `.scap`.** Đã thấy (script): file có sự kiện async `container` / `container_removed`, và
   `container.id` phát lại đúng khi engine docker **bật** (socket không tồn tại). **Tài liệu không nói** plugin có dựng lại
   `container.name` / `image` từ sự kiện async trong file hay không; dữ liệu hiện có: 0/79 alert có `image.repository`. Phép thử cần
   owner (F1-bis): mở capture **trước** khi tạo container mới, chạy biến thể trong container đó, rồi phát lại bằng cấu hình chẩn đoán.
   Nếu đổi cấu hình replay mặc định sang "engine docker bật, socket không tồn tại", phải có quyết định mới (thay V7) và test chặn socket
   thật.
3. **Công cụ ghi thay thế.** Trên VM chỉ có `falco` và `falcoctl`; `sysdig` và `scap-open` **không cài** (`which`). Chưa cài, chưa
   ghim phiên bản → NOT TESTED. Cài thêm cần sudo và owner duyệt; tài liệu của chúng chưa đọc.
4. **Tiêu chí.** Đề xuất (chưa áp, cần prereg mới cho R4F / R5F): tách C1 thành C1a "cùng (rule, time) cho mọi alert sống" và C1b "trùng
   từng trường"; các trường enrichment (`container.name`, `image.*`) chấm riêng ở C2. §5 hiện hành **giữ nguyên**: kết quả D-171 chấm
   theo §5 là FAIL.


## 13. Kết quả F1-bis (D-176, 2026-11-26; KHÁM PHÁ)
**Dữ liệu (owner chạy 2026-11-26 19:27, lệnh STATE phiên 15).** `out/falco_replay/f1b/` (PRIVATE): 1 file `.scap` 270 432 byte
(sha256 `88d7f07d…`) và `live_alerts.jsonl` (2 alert sống, sha256 `ec3495d2…`); `sha256sum -c SHA256SUMS` OK. Hai mốc:
`F1B_TRIGGER` (memfd trong container `falco-lab-target` có từ trước khi mở capture) và `F1B_NEWCTR` (memfd trong container
`falco-lab-f1b` tạo khoảng 3 s **sau** khi capture mở). Cả hai alert sống là rule mặc định `Fileless execution via memfd_create`.
**Bộ rule lúc sống = mặc định:** `/etc/falco/rules.d` (nơi `ruleset.sh` cài rule lab) rỗng, mtime 2026-11-25 21:43 (trước capture),
0 alert `LAB …` trong log sống. Nên lượt chấm dùng đúng `falco_rules.yaml` + `falco_rules.local.yaml` (sha256 trùng `versions.txt` smoke E9).

**Cách đo.** `python -m sentinelai.falco_f1bis run` (euid 1000, Falco 0.45.2): mỗi cấu hình phát lại 2 lần; mọi lượt qua guard
D-176 trước khi Falco chạy. Số dưới đây lấy từ `out/falco_replay/f1b/rerun/summary.json`. Đối chiếu: 4 file phát lại của Hermes
(`replay_*.jsonl`) có **cùng alert** với lượt của script (so sau `canonical`; byte thô khác vì Hermes ghi dòng Falco nguyên bản).

| Mục | `falco_replay.yaml` (mọi engine tắt) | `falco_replay_diag_nosock.yaml` (docker bật, socket dưới `/nonexistent`) |
|---|---|---|
| Alert phát lại / sống | 2 / 2, cùng (rule, time) | 2 / 2, cùng (rule, time) |
| C2 (§5: `container.id` + `image.repository`) — `F1B_TRIGGER` | FAIL (`id = host`) | FAIL: `id` trùng, `image.repository` rỗng |
| C2 — `F1B_NEWCTR` (container mới) | FAIL (`id = host`) | **PASS**; thêm `container.name`, `image.tag` cũng trùng |
| C1 (§5, trùng từng trường) | FAIL cả hai mốc (`container.*`, `start_ts`) | FAIL cả hai mốc; `F1B_NEWCTR` **chỉ** lệch `container.start_ts` (và `output`, vì chuỗi này chứa `start_ts`) |
| C4 (2 lần, so từng byte) | PASS | PASS |

**Quan sát (không chấm).**
- `container.start_ts` của `F1B_NEWCTR` khi phát lại là 205 637 713 264, khi sống là 1 795 696 034 637 713 264; hiệu đúng bằng
  1 795 695 829 giây chẵn, tức hai giá trị có vẻ khác **gốc đồng hồ**. Tài liệu không nói; chưa giải thích. Với `F1B_TRIGGER` thì `<NA>`.
- Lượt khám phá (cấu hình chẩn đoán + thêm `rules/custom_rules.yaml`, **không** so với sống vì rule lab không nạp lúc sống): 3 alert,
  thêm `LAB Interpreter inline code in container` cho `python3 -c` ở container mới. Rule này có macro `container` trong **điều kiện**,
  nên với cấu hình mặc định (`id = host`) nó không thể bắn → cấu hình mặc định làm mất cả alert, không chỉ metadata.

**Kết luận.** Giả thuyết §12.2 đúng cho container **tạo trong cửa sổ capture**: plugin dựng lại `name` / `image` từ sự kiện async
trong file khi engine docker bật (socket không tồn tại, không có daemon nào được hỏi). Container có sẵn trước cửa sổ chỉ còn `id`.
Theo §5 nguyên văn: C1 FAIL, C2 PASS chỉ với container mới, C4 PASS. R4F / R5F vẫn NOT TESTED.

### 13.1 Guard cấu hình phát lại (đã cài, D-176)
`falco_replay.replay()` gọi `check_config()` trước khi chạy Falco và từ chối nếu: `config_files` ≠ `[]`; thiếu engine nào trong
7 engine hoặc `enabled` không phải boolean; engine bật mà không có `sockets` (mặc định của plugin là daemon thật); socket không nằm
dưới `/nonexistent/`, có `..`, hoặc đường dẫn đã tồn tại (`lexists`, nên symlink cũng bị chặn); `/nonexistent` tồn tại. Test
`tests/test_falco_replay_guard.py` (8): cả hai cấu hình repo qua guard; bản chẩn đoán chỉ khác bản mặc định đúng một dòng (engine docker);
`/var/run/docker.sock`, `/run/docker.sock`, `unix://…`, `/nonexistent/../…` bị từ chối; `replay()` không gọi Falco khi bị từ chối.

### 13.2 Đề xuất (CHƯA làm, cần owner duyệt)
1. **Q-D171-4:** đổi cấu hình phát lại mặc định (V7) sang bản chẩn đoán. Căn cứ: F1 (79/79 alert về đúng, D-171) và F1-bis (C2
   PASS với container mới); guard §13.1 đã chặn socket thật cho mọi cấu hình. Cần quyết định mới thay V7.
2. **E10 — "bật capture rồi mới tạo container":** mỗi biến thể chạy trong container **mới** tạo sau khi capture đã mở (như
   `F1B_NEWCTR`), không dùng container có sẵn. Ghi vào `docs/campaigns/E10_PLAN.md` ở Pha E.
3. **Tiêu chí:** tách C1a (cùng rule, time) / C1b (trùng từng trường) như §12.4, ghi `container.start_ts` là sai lệch đã biết; cần
   prereg R4F / R5F mới. §5 hiện hành giữ nguyên, nên kết quả trên vẫn chấm theo §5.
4. Ghép metadata từ log sống cho container có sẵn: **không** đề xuất, vì đề xuất 2 tránh được; nếu phải làm thì ghi rõ là dữ liệu suy ra.
