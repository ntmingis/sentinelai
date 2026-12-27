#!/usr/bin/env bash
# LAB ONLY. sudo bash start_sensor.sh [HOURS]   Stop earlier: sudo systemctl stop sentinel-lab-sensor
# One separate Falco as a transient systemd unit. It stops by itself after HOURS (default 12). /etc/falco is neither read nor changed.
# Output goes to a 4 GB memory disk, never to the VM's disk. If that fills up, the sensor goes silent and the watcher raises an alert.
# The caller owns the output file (so the trial can empty it between runs); config and rules are root's copies.
set -euo pipefail
hours="${1:-12}"; [[ "$hours" =~ ^([1-9]|1[0-9]|2[0-4])$ ]] || { echo "HOURS must be 1 to 24" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"; dir=/run/sentinel-lab-sensor; unit=sentinel-lab-sensor
if systemctl is-active --quiet "$unit"; then echo "already running"; exit 0; fi
install -d -m 0755 -o root -g root "$dir"
mountpoint -q "$dir" || mount -t tmpfs -o size=4g,mode=0755,nosuid,nodev,noexec tmpfs "$dir"
install -m 0644 "$here/rules.yaml" "$dir/rules.yaml"
sed -e "s#@RULES@#$dir/rules.yaml#" -e "s#@OUT@#$dir/events.json#" "$here/falco.yaml.in" > "$dir/falco.yaml"
rm -f "$dir/events.json"; install -m 0644 -o "${SUDO_UID:-0}" -g "${SUDO_GID:-0}" /dev/null "$dir/events.json"
systemctl reset-failed "$unit" 2>/dev/null || true
systemd-run --quiet --unit="$unit" --property=RuntimeMaxSec="${hours}h" --property=MemoryMax=6G --property=Nice=5 \
  /usr/bin/falco -c "$dir/falco.yaml"
sleep 8
if systemctl is-active --quiet "$unit" && [ -s "$dir/events.json" ]; then echo "SENSOR OK, stops by itself in ${hours}h"
else echo "SENSOR FAILED"; systemctl stop "$unit" 2>/dev/null || true; journalctl -u "$unit" -n 25 --no-pager; exit 1; fi
