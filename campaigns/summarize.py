"""Tóm tắt một chiến dịch soak từ /data/campaigns/<id>/ -> Markdown (stdout).

    python3 campaigns/summarize.py /data/campaigns/soak_e2_<ts> > docs/campaigns/<ngày>.md

Chỉ đọc. Mọi số sinh từ manifest.txt, samples.csv, iterations.csv, runs/*/e2_runs.csv, falco_journal.txt.
Thiếu file -> ghi "KHÔNG CÓ DỮ LIỆU", không đoán.
"""
import csv
import re
import statistics
import sys
from datetime import datetime
from pathlib import Path


def read_csv(p):
    if not p.exists():
        return []
    with p.open(newline="") as f:
        return list(csv.DictReader(f))


def num(rows, key):
    out = []
    for r in rows:
        try:
            out.append(float(r[key]))
        except (KeyError, TypeError, ValueError):
            pass
    return out


def stat_row(name, vals, unit):
    if not vals:
        return f"| {name} | — | — | — | — |"
    return (f"| {name} | {min(vals):.1f} | {statistics.median(vals):.1f} | "
            f"{max(vals):.1f} | {unit} |")


def kv(text, key):
    m = re.search(rf"^{key}=(.*)$", text, re.M)
    return m.group(1).strip() if m else None


def main(cdir):
    c = Path(cdir)
    man = (c / "manifest.txt").read_text() if (c / "manifest.txt").exists() else ""
    samples = read_csv(c / "samples.csv")
    iters = read_csv(c / "iterations.csv")
    runs = sorted((c / "runs").glob("*/e2_runs.csv")) if (c / "runs").exists() else []

    elapsed = float(kv(man, "elapsed_s") or 0)
    hours = elapsed / 3600 if elapsed else 0
    L = []
    L.append(f"# Chiến dịch {c.name}\n")
    L.append("Sinh tự động bởi `campaigns/summarize.py` từ dữ liệu trong "
             f"`{c}` (không sửa tay số liệu).\n")
    L.append("## Tổng quan")
    L.append(f"- Bắt đầu: {kv(man, 'start') or 'KHÔNG CÓ DỮ LIỆU'} · kết thúc: {kv(man, 'end') or 'KHÔNG CÓ DỮ LIỆU'}"
             f" · thời gian: {elapsed:.0f} s")
    L.append(f"- Lý do dừng: {kv(man, 'stop_reason') or 'KHÔNG CÓ DỮ LIỆU'}")
    m = re.search(r"^duration_s=.*$", man, re.M)
    L.append(f"- Cấu hình: `{m.group(0) if m else 'KHÔNG CÓ DỮ LIỆU'}` · ruleset default, workload E2 benign")

    # ---- lần lặp + workload
    rc_bad = [r for r in iters if r.get("rc") != "0"]
    rot = sum(int(r.get("warn_rotation") or 0) for r in iters)
    L.append("\n## Lần lặp")
    L.append(f"- Số lần lặp: {len(iters)} · rc≠0: {len(rc_bad)} · cảnh báo audit.log xoay vòng >1 lần: {rot}")
    wl = {}
    for p in runs:
        for r in read_csv(p):
            w = wl.setdefault(r["workload"], [0, 0, 0])
            w[0] += 1
            w[1] += r["exit_code"] != "0"
            w[2] += int(r.get("units") or 0)
    if wl:
        L.append("\n| workload | lần chạy | exit≠0 | đơn vị (mẫu số FP) |\n|---|---|---|---|")
        for k, (n, bad, u) in wl.items():
            L.append(f"| {k} | {n} | {bad} | {u} |")
    else:
        L.append("- Không có e2_runs.csv nào.")

    # ---- dung lượng
    ab = sum(num(iters, "audit_bytes"))
    fb = sum(num(iters, "falco_bytes"))
    tot = sum(f.stat().st_size for f in c.rglob("*") if f.is_file())
    L.append("\n## Dung lượng")
    L.append(f"- audit.log (snapshot): {ab/1e6:.1f} MB · falco_events.json: {fb/1e6:.1f} MB · "
             f"cả thư mục chiến dịch: {tot/1e6:.1f} MB")
    if hours:
        rate = tot / 1e9 / hours
        L.append(f"- Tốc độ: {tot/1e6/hours:.0f} MB/giờ (toàn thư mục)")
        da = num(samples, "data_avail_mb")
        if da and rate > 0:
            m = re.search(r"min_data_gb=(\d+)", man)
            min_gb = float(m.group(1)) if m else 15.0
            room = da[-1] / 1024 - min_gb
            L.append(f"- Ước tính (ngoại suy tuyến tính, cùng workload): còn ~{room:.1f} GB trên ngưỡng "
                     f"→ ~{room/rate:.0f} giờ chạy trước khi chạm ngưỡng /data")
        dr = num(samples, "root_avail_mb")
        m = re.search(r"min_root_gb=(\d+)", man)
        if len(dr) >= 2 and dr[0] > dr[-1]:
            per_h = (dr[0] - dr[-1]) / 1024 / hours
            room = dr[-1] / 1024 - (float(m.group(1)) if m else 5.0)
            L.append(f"- / giảm {per_h*1024:.0f} MB/giờ → ngoại suy tuyến tính ~{room/per_h:.0f} giờ trước ngưỡng / "
                     "(nguồn tiêu tốn / không đo trong samples.csv)")

    # ---- tài nguyên
    ts = num(samples, "ts")
    step = int(re.search(r"sample_s=(\d+)", man).group(1)) if re.search(r"sample_s=(\d+)", man) else 30
    gaps = [(a, b) for a, b in zip(ts, ts[1:]) if b - a > 3 * step]
    its = [(r, datetime.fromisoformat(r["end"]) - datetime.fromisoformat(r["start"])) for r in iters
           if r.get("start") and r.get("end")]
    if its:
        secs = sorted(d.total_seconds() for _, d in its)
        L.append(f"\n- Thời lượng mỗi lần lặp: trung vị {statistics.median(secs):.0f} s, max {secs[-1]:.0f} s")
        for r, d in its:
            if d.total_seconds() > 3 * statistics.median(secs):
                L.append(f"  - lần lặp {r['iter']} dài bất thường: {d.total_seconds():.0f} s ({r['start']} → {r['end']})")
    for a, b in gaps:
        L.append(f"- Khoảng trống lấy mẫu {b-a:.0f} s ({datetime.fromtimestamp(a):%H:%M:%S} → "
                 f"{datetime.fromtimestamp(b):%H:%M:%S}): bộ lấy mẫu (sleep {step}s) không chạy → máy/VM bị tạm dừng "
                 "hoặc đứng hoàn toàn trong khoảng này")
    mt = [u + a for u, a in zip(num(samples, "mem_used_mb"), num(samples, "mem_avail_mb"))]
    if mt and max(mt) - min(mt) > 2048:
        L.append(f"- RAM tổng (used+avail) đổi trong chiến dịch: {min(mt)/1024:.1f} → {max(mt)/1024:.1f} GB")

    L.append("\n## Tài nguyên (mẫu mỗi lần lấy, n = %d)" % len(samples))
    L.append("| chỉ số | min | trung vị | max | đơn vị |\n|---|---|---|---|---|")
    for key, name, unit in [
        ("cpu_busy_pct", "CPU máy bận", "%"), ("load1", "load 1 phút", ""),
        ("mem_used_mb", "RAM dùng", "MB"), ("mem_avail_mb", "RAM còn", "MB"),
        ("swap_used_mb", "swap dùng", "MB"),
        ("falco_cpu_pct", "Falco CPU", "% một lõi"), ("falco_rss_mb", "Falco RSS", "MB"),
        ("auditd_cpu_pct", "auditd CPU", "% một lõi"), ("auditd_rss_mb", "auditd RSS", "MB"),
        ("audit_backlog", "audit backlog", "bản ghi"), ("containers", "container chạy", ""),
        ("data_avail_mb", "/data còn", "MB"), ("root_avail_mb", "/ còn", "MB"),
    ]:
        L.append(stat_row(name, num(samples, key), unit))
    lost = num(samples, "audit_lost")
    if lost:
        L.append(f"\n- audit `lost` (bộ đếm tích luỹ): đầu {lost[0]:.0f} → cuối {lost[-1]:.0f} "
                 f"(Δ = {lost[-1]-lost[0]:.0f} bản ghi mất trong chiến dịch)")
    fj = num(samples, "falco_json_kb")
    if fj:
        L.append(f"- /var/log/falco/events.json (trên /, không có logrotate): {fj[0]/1024:.1f} → {fj[-1]/1024:.1f} MB")

    # ---- Falco drop
    jt = (c / "falco_journal.txt").read_text(errors="replace") if (c / "falco_journal.txt").exists() else None
    L.append("\n## Falco")
    if jt is None:
        L.append("- KHÔNG CÓ DỮ LIỆU (falco_journal.txt)")
    else:
        # chỉ thông báo nội bộ của Falco về mất event; KHÔNG khớp tên rule (vd "Drop and execute new binary...")
        drops = [ln for ln in jt.splitlines()
                 if '"output"' not in ln and re.search(r"syscall event drop|n_drops|dropped", ln, re.I)]
        L.append(f"- Thông báo mất event của Falco (journal, ngoài alert): {len(drops)}")
        for ln in drops[:5]:
            L.append(f"  - `{ln[:200]}`")
        rules = {}
        for m in re.finditer(r'"priority":"([^"]*)","rule":"([^"]*)"', jt):
            rules[(m.group(2), m.group(1))] = rules.get((m.group(2), m.group(1)), 0) + 1
        L.append(f"- Alert Falco trên workload benign (journal): {sum(rules.values())}")
        if rules:
            L.append("\n| rule | priority | số alert |\n|---|---|---|")
            for (r, pr), n in sorted(rules.items(), key=lambda x: -x[1]):
                L.append(f"| {r} | {pr} | {n} |")

    L.append("\n## Trạng thái")
    L.append("- Dữ liệu ở /data, NGOÀI `results/` → không vào pipeline dev/test của SentinelAI (`make view`). "
             "Dùng làm dữ liệu benign/FP về sau cần quyết định riêng (DECISIONS).")
    print("\n".join(L))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
