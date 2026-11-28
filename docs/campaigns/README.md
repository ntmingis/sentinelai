# Chiến dịch dài (campaigns) — hướng dẫn cho owner

Dữ liệu chiến dịch ghi vào `/data/campaigns/<id>/` (ổ /data riêng, 56 GB, tự gắn). Ngưỡng dừng: `/data` còn < 15 GB
hoặc `/` còn < 5 GB (`/var/log/falco/events.json` nằm trên `/`, không có logrotate). Trước khi chạy (D-049):
`campaigns/root_budget.sh` in ước tính số giờ còn lại của `/` (tốc độ 530 MB/giờ đo ở chiến dịch 1) và dừng nếu
< 3 giờ; `DURATION_S` tối đa 7200 s (2 giờ). Tóm tắt mỗi chiến dịch:
`docs/campaigns/<ngày>.md`, sinh bằng `campaigns/summarize.py` (không điền tay số).

Dữ liệu ở `/data` KHÔNG thuộc `results/` → không đi vào pipeline dev/test (`make view`). Muốn dùng cần một mục DECISIONS.

## Chiến dịch 1 — benign soak E2, ~1 giờ (kiểm giới hạn tài nguyên)
Workload: `run_e2.sh` của lab (lifecycle web(+db), HTTP, (SQL), build, python, churn 50 container; thiếu image `postgres:16-alpine` → bỏ SQL, thiếu `gcc:13` → build = chép `/bin/true` rồi chạy), ruleset **default**,
lặp 2 vòng/lần (~1 phút/vòng), lấy mẫu tài nguyên mỗi 30 s. Không có payload tấn công, không đổi ruleset, không sửa `/etc`.

Assistant không có sudo → owner chạy:

```bash
cd <thư mục lab>          # thư mục cha của sentinel/
# 1) Falco đang inactive. Dừng follower trước để hash rule không đổi, rồi bật Falco:
sudo systemctl stop falcoctl-artifact-follow
sudo systemctl start falco-modern-bpf
systemctl is-active falco-modern-bpf falcoctl-artifact-follow   # mong đợi: active / inactive
# 2) Chạy chiến dịch (~60–62 phút; script tự chạy preflight.sh default và dừng nếu preflight FAIL):
sudo bash sentinel/campaigns/soak_e2.sh
```

Kết quả mong đợi: dòng cuối `[campaign] xong ...: het thoi gian (3600s) -> /data/campaigns/soak_e2_<ts>`; mỗi lần lặp in
`[iter N] rc=0 ...`. Dừng sớm an toàn: Ctrl-C (snapshot log của lần lặp hiện tại vẫn được ghi).

Nếu preflight báo "dong ho duoc dong bo SAU khi Falco khoi dong": `sudo systemctl restart falco-modern-bpf` rồi chạy lại bước 2.

Sau khi xong, báo assistant id chiến dịch; assistant chạy (không cần sudo, script đã chown thư mục về owner):
`python3 campaigns/summarize.py /data/campaigns/soak_e2_<ts> > docs/campaigns/<ngày>.md`

**Hoàn tác:** `sudo rm -rf /data/campaigns/soak_e2_<ts>` và thư mục `results/preflight_<ts>/` do preflight tạo.
Falco: để chạy hay `sudo systemctl stop falco-modern-bpf` tuỳ owner (trạng thái trước chiến dịch: inactive).
Container lab (`falco-lab-server/target/client`) vẫn chạy sau chiến dịch như các lần E2 trước: `sudo ./labctl.sh down` nếu muốn tắt.

Ước lượng từ run E2 ngày 2026-11-04 (10 vòng ≈ 4 phút: audit 5.7 MB, falco_events 25.6 MB, falco_rx 25.9 MB):
~1 GB/giờ trên /data và ~0.4 GB/giờ events.json trên `/` → 1 giờ không chạm ngưỡng nào. Đây là ƯỚC LƯỢNG, số thật nằm
trong tóm tắt sau khi chạy.
