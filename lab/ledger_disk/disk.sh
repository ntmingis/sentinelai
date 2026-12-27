#!/usr/bin/env bash
# LAB ONLY, as root: a file system of its own for the ledger. Its size is taken at once, so nothing that fills the disk below can take it away, and no
# container has a way to it. While it is not mounted the directory is empty and nobody but root can write there: no new ledger can begin beside it.
#   disk.sh up IMAGE DIRECTORY USER [MEGABYTES] | down DIRECTORY         "down" keeps the image with the ledger in it
set -euo pipefail
case "${1:-}" in
  up)
    image=$2; dir=$3; user=$4
    if [ ! -e "$image" ]; then
      (umask 077; dd if=/dev/zero of="$image.part" bs=1M count="${5:-256}" conv=fsync status=none; mkfs.ext4 -q -m 0 "$image.part")
      mv -n "$image.part" "$image"
    fi
    mountpoint -q "$dir" && { echo "disk: something is mounted at $dir" >&2; exit 1; }
    mkdir -p "$dir"
    [ -z "$(ls -A "$dir")" ] || { echo "disk: $dir is not empty" >&2; exit 1; }
    chown root:root "$dir"; chmod 0755 "$dir"
    mount -o loop,nodev,nosuid,noexec,errors=remount-ro "$image" "$dir"
    chown "$user" "$dir"; chmod 0700 "$dir"
    ;;
  down) umount "$2" ;;
  *) sed -n '2,4p' "$0" >&2; exit 2 ;;
esac
