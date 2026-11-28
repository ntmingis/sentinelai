#!/usr/bin/env bash
# soak_e2.sh — chiến dịch BENIGN SOAK (E2) có giới hạn tài nguyên; dữ liệu ghi vào /data/campaigns/.
#
#   sudo bash sentinel/campaigns/soak_e2.sh
#   biến tuỳ chọn: DURATION_S=3600 MIN_DATA_GB=15 MIN_ROOT_GB=5 ROUNDS_PER_ITER=2 CHURN=50 SAMPLE_S=30
#   (15 GB là ngưỡng của /data; / dùng MIN_ROOT_GB=5. Trước khi chạy: root_budget.sh in số giờ còn lại của / và
#    dừng nếu < 3 giờ; DURATION_S tối đa 7200 s — owner 2026-11-13, D-049)
#
# Làm gì:
#   - Chép run_e2.sh / labctl.sh / parse_e2.py của lab sang /data/campaigns/<id>/harness/ (ghi SHA-256, so với bản gốc)
#     rồi chạy từ đó -> mọi output của run_e2 nằm trên /data, KHÔNG đụng ../results/ của lab.
#   - Lặp run_e2.sh (ROUNDS_PER_ITER vòng/lần, ~1 phút/vòng) cho tới hết DURATION_S. Lần lặp ngắn vì audit.log
#     xoay vòng ~8 MB và run_e2.sh chỉ chịu được 1 lần xoay trong một lần chạy.
#   - Lấy mẫu tài nguyên mỗi SAMPLE_S giây -> samples.csv (CPU, RAM, swap, đĩa /data và /, kích thước log,
#     CPU/RSS của falco + auditd, audit lost/backlog, số container).
#   - Ngưỡng dừng: /data còn < MIN_DATA_GB hoặc / còn < MIN_ROOT_GB (events.json của Falco nằm trên /)
#     -> không mở lần lặp mới (lần đang chạy được chạy hết, ~1-2 phút, để snapshot log không bị cắt dở).
#
# KHÔNG làm: không đổi ruleset, không khởi động/restart Falco, không sửa /etc. Thiếu điều kiện -> dừng và báo.
# Hoàn tác: chỉ tạo /data/campaigns/<id>/ và results/preflight_<ts>/ (do preflight.sh của lab); xoá thư mục đó là xong.
set -u
export LC_ALL=C
[ "$(id -u)" -eq 0 ] || { echo "can sudo"; exit 1; }

DURATION_S=${DURATION_S:-3600}; MIN_DATA_GB=${MIN_DATA_GB:-15}; MIN_ROOT_GB=${MIN_ROOT_GB:-5}
ROUNDS_PER_ITER=${ROUNDS_PER_ITER:-2}; CHURN=${CHURN:-50}; SAMPLE_S=${SAMPLE_S:-30}
LAB=$(cd "$(dirname "$0")/../.." && pwd)
DATA=/data; OWNER=${SUDO_USER:-root}
FJ=/var/log/falco/events.json; AD=/var/log/audit

avail_mb(){ df -Pm "$1" | awk 'NR==2{print $4}'; }

# ---- điều kiện trước (chỉ kiểm, không sửa)
mountpoint -q "$DATA" || { echo "$DATA chua duoc gan"; exit 1; }
[ -f "$LAB/run_e2.sh" ] && [ -x "$LAB/labctl.sh" ] || { echo "khong thay lab o $LAB"; exit 1; }
[ "$(avail_mb "$DATA")" -ge $((MIN_DATA_GB*1024)) ] || { echo "$DATA da duoi ${MIN_DATA_GB} GB"; exit 1; }
[ "$(avail_mb /)" -ge $((MIN_ROOT_GB*1024)) ] || { echo "/ da duoi ${MIN_ROOT_GB} GB"; exit 1; }
MIN_ROOT_GB=$MIN_ROOT_GB bash "$(dirname "$0")/root_budget.sh" "$(avail_mb /)" "$DURATION_S" || exit 1
systemctl is-active --quiet falco-modern-bpf || { echo "falco-modern-bpf chua chay (xem huong dan trong docs/campaigns/README.md)"; exit 1; }
systemctl is-active --quiet falcoctl-artifact-follow && { echo "falcoctl-artifact-follow dang chay -> dung no truoc"; exit 1; }

ID=soak_e2_$(date +%Y%m%d_%H%M%S); C=$DATA/campaigns/$ID
mkdir -p "$C/harness" "$C/runs"
exec > >(tee -a "$C/console.log") 2>&1
echo "[campaign] $ID bat dau $(date -Is) duration=${DURATION_S}s rounds/iter=$ROUNDS_PER_ITER churn=$CHURN min_data=${MIN_DATA_GB}GB min_root=${MIN_ROOT_GB}GB"

( cd "$LAB" && ./preflight.sh default ) > "$C/preflight.out" 2>&1; PF=$?
tail -1 "$C/preflight.out"
[ $PF -eq 0 ] || { echo "[campaign] preflight loi -> dung (xem $C/preflight.out)"; chown -R "$OWNER:" "$C"; exit 1; }

for f in run_e2.sh labctl.sh parse_e2.py; do cp -p "$LAB/$f" "$C/harness/"; done
( cd "$LAB" && sha256sum run_e2.sh labctl.sh parse_e2.py ) > "$C/harness_sha256_lab.txt"
( cd "$C/harness" && sha256sum run_e2.sh labctl.sh parse_e2.py ) > "$C/harness_sha256_copy.txt"
cmp -s "$C/harness_sha256_lab.txt" "$C/harness_sha256_copy.txt" || { echo "ban chep harness khac ban goc"; exit 1; }
{ echo "id=$ID"; echo "start=$(date -Is)"; echo "duration_s=$DURATION_S rounds_per_iter=$ROUNDS_PER_ITER churn=$CHURN sample_s=$SAMPLE_S"
  echo "min_data_gb=$MIN_DATA_GB min_root_gb=$MIN_ROOT_GB"; echo "ruleset=default workload=E2 benign (run_e2.sh, khong payload)"
  echo "nproc=$(nproc)"; free -m; df -Pm "$DATA" /; uname -r; falco --version 2>/dev/null | grep -i 'falco version'
  auditctl -s; } > "$C/manifest.txt" 2>&1

# ---- bộ lấy mẫu tài nguyên + ngưỡng đĩa
STOP=$C/STOP_REASON
pid_cpu(){ awk '{print $14+$15}' "/proc/$1/stat" 2>/dev/null || echo 0; }
sampler(){
  local hz; hz=$(getconf CLK_TCK)
  echo "ts,load1,cpu_busy_pct,mem_used_mb,mem_avail_mb,swap_used_mb,data_avail_mb,root_avail_mb,audit_dir_kb,falco_json_kb,falco_cpu_pct,falco_rss_mb,auditd_cpu_pct,auditd_rss_mb,audit_lost,audit_backlog,containers" > "$C/samples.csv"
  local pt pi fp ap fc ac
  read -r pt pi < <(awk '/^cpu /{t=0; for(i=2;i<=NF;i++)t+=$i; print t, $5+$6}' /proc/stat)
  fp=$(systemctl show -p MainPID --value falco-modern-bpf); ap=$(pidof auditd | awk '{print $1}')
  fc=$(pid_cpu "$fp"); ac=$(pid_cpu "$ap")
  while :; do
    sleep "$SAMPLE_S"
    local t i nfc nac dt da dr st
    read -r t i < <(awk '/^cpu /{t=0; for(i=2;i<=NF;i++)t+=$i; print t, $5+$6}' /proc/stat)
    fp=$(systemctl show -p MainPID --value falco-modern-bpf); nfc=$(pid_cpu "$fp"); nac=$(pid_cpu "$ap")
    da=$(avail_mb "$DATA"); dr=$(avail_mb /); st=$(auditctl -s)
    printf '%s,%s,%.1f,%s,%s,%s,%s,%s,%s,%s,%.1f,%s,%.1f,%s,%s,%s,%s\n' \
      "$(date +%s)" "$(cut -d' ' -f1 /proc/loadavg)" \
      "$(awk -v a=$((t-pt)) -v b=$((i-pi)) 'BEGIN{print (a>0)?100*(a-b)/a:0}')" \
      "$(free -m | awk '/^Mem:/{print $3}')" "$(free -m | awk '/^Mem:/{print $7}')" "$(free -m | awk '/^Swap:/{print $3}')" \
      "$da" "$dr" "$(du -sk "$AD" | cut -f1)" "$(stat -c %s "$FJ" 2>/dev/null | awk '{print int($1/1024)}')" \
      "$(awk -v d=$((nfc-fc)) -v h="$hz" -v s="$SAMPLE_S" 'BEGIN{print 100*d/h/s}')" \
      "$(ps -o rss= -p "$fp" 2>/dev/null | awk '{print int($1/1024)}')" \
      "$(awk -v d=$((nac-ac)) -v h="$hz" -v s="$SAMPLE_S" 'BEGIN{print 100*d/h/s}')" \
      "$(ps -o rss= -p "$ap" 2>/dev/null | awk '{print int($1/1024)}')" \
      "$(echo "$st" | awk '/^lost/{print $2}')" "$(echo "$st" | awk '/^backlog /{print $2}')" \
      "$(docker ps -q | wc -l)" >> "$C/samples.csv"
    pt=$t; pi=$i; fc=$nfc; ac=$nac
    [ "$da" -lt $((MIN_DATA_GB*1024)) ] && [ ! -f "$STOP" ] && echo "disk_guard: /data con ${da} MB < ${MIN_DATA_GB} GB" > "$STOP"
    [ "$dr" -lt $((MIN_ROOT_GB*1024)) ] && [ ! -f "$STOP" ] && echo "disk_guard: / con ${dr} MB < ${MIN_ROOT_GB} GB" > "$STOP"
  done; }
sampler & SP=$!

T0=$(date +%s); END=$((T0+DURATION_S))
finish(){ kill "$SP" 2>/dev/null; wait "$SP" 2>/dev/null
  [ -f "$STOP" ] || echo "${REASON:-ket thuc bat thuong (tin hieu/loi)}" > "$STOP"
  { echo "end=$(date -Is)"; echo "elapsed_s=$(( $(date +%s)-T0 ))"; echo "stop_reason=$(cat "$STOP")"; auditctl -s; } >> "$C/manifest.txt" 2>&1
  journalctl -u falco-modern-bpf -o short-iso --no-pager --since "@$T0" > "$C/falco_journal.txt" 2>&1
  chown -R "$OWNER:" "$C"
  echo "[campaign] xong $(date -Is): $(cat "$STOP") -> $C"; }
trap finish EXIT; trap 'REASON="dung tay (tin hieu)"; exit 130' INT TERM HUP

echo "iter,start,end,rc,run_dir,audit_bytes,falco_bytes,warn_rotation" > "$C/iterations.csv"
n=0
while :; do
  [ -f "$STOP" ] && break
  [ "$(date +%s)" -ge "$END" ] && { REASON="het thoi gian (${DURATION_S}s)"; break; }
  n=$((n+1)); s=$(date -Is)
  env ROUNDS="$ROUNDS_PER_ITER" CHURN="$CHURN" TAG="soak_i$(printf %03d $n)" bash "$C/harness/run_e2.sh" > "$C/iter_$n.log" 2>&1; rc=$?
  d=$(ls -d "$C"/harness/results/e2_default_*_soak_i"$(printf %03d $n)" 2>/dev/null | head -1)
  if [ -n "$d" ]; then mv "$d" "$C/runs/"; d=$C/runs/$(basename "$d"); fi
  w=$(grep -c 'xoay vong >1 lan' "$C/iter_$n.log")
  echo "$n,$s,$(date -Is),$rc,$(basename "${d:-none}"),$(stat -c %s "$d/audit.log" 2>/dev/null || echo 0),$(stat -c %s "$d/falco_events.json" 2>/dev/null || echo 0),$w" >> "$C/iterations.csv"
  echo "[iter $n] rc=$rc $(basename "${d:-none}") data_avail=$(avail_mb "$DATA")MB root_avail=$(avail_mb /)MB"
  [ $rc -ne 0 ] && { REASON="run_e2 loi rc=$rc o lan lap $n (xem iter_$n.log)"; break; }
done
