#!/usr/bin/env bash
# root_budget.sh — kiểm tra trước chiến dịch (owner 2026-11-13, D-049): in ước tính số giờ còn lại của / và dừng nếu < 3 giờ;
# chiến dịch tối đa 2 giờ. Không cần root, không sửa gì; soak_e2.sh gọi trước khi tạo thư mục chiến dịch.
#
#   bash root_budget.sh <root_avail_mb> <duration_s>
#   biến: MIN_ROOT_GB=5 (ngưỡng dừng của /; 15 GB là ngưỡng của /data, không phải /)
#         ROOT_RATE_MB_H=530 (tốc độ / giảm đo ở chiến dịch 1, D-047; chủ yếu journald)
#         MIN_ROOT_HOURS=3  MAX_DURATION_S=7200
# Giờ còn lại = (root_avail_mb - MIN_ROOT_GB*1024) / ROOT_RATE_MB_H  (ngoại suy tuyến tính, cùng workload E2).
# Exit 0 = được chạy; 1 = dừng; 2 = sai tham số.
set -u
export LC_ALL=C
[ $# -eq 2 ] && [[ $1 =~ ^[0-9]+$ ]] && [[ $2 =~ ^[0-9]+$ ]] || { echo "dung: root_budget.sh <root_avail_mb> <duration_s>" >&2; exit 2; }
AV=$1; DUR=$2
MIN_ROOT_GB=${MIN_ROOT_GB:-5}; RATE=${ROOT_RATE_MB_H:-530}; MIN_HRS=${MIN_ROOT_HOURS:-3}; MAXD=${MAX_DURATION_S:-7200}
[[ $RATE =~ ^[0-9]+$ ]] && [ "$RATE" -gt 0 ] || { echo "ROOT_RATE_MB_H phai > 0" >&2; exit 2; }
H=$(awk -v a="$AV" -v m="$((MIN_ROOT_GB*1024))" -v r="$RATE" 'BEGIN{printf "%.1f", (a-m)/r}')
echo "[root_budget] / con ${AV} MB, nguong ${MIN_ROOT_GB} GB, toc do ${RATE} MB/gio -> uoc tinh con ${H} gio truoc nguong /"
if [ "$DUR" -gt "$MAXD" ]; then echo "[root_budget] DUNG: DURATION_S=${DUR}s > toi da ${MAXD}s (2 gio)"; exit 1; fi
if awk -v h="$H" -v m="$MIN_HRS" 'BEGIN{exit !(h < m)}'; then echo "[root_budget] DUNG: con ${H} gio < ${MIN_HRS} gio"; exit 1; fi
echo "[root_budget] OK: chien dich ${DUR}s duoc phep"
