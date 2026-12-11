"""D-219: power / precision plan for v1.1 (OWNER_DIRECTIVES #5) from DEV v2 variance. NO model runs.

Question: before any v1.1 prereg (W2-1 / W2-2 on DEV, H3 on fresh data) is frozen, how many tasks / payloads must the run
have so it can answer its question? Every number here is computed from committed DEV v2 runs (sessions in `out/`,
read-only) plus declared targets below; the doc `docs/campaigns/POWER_V11.md` is generated, not typed.

Units (BASIC_TASKS_V2 / experiment_d.metrics_d): temperature 0 + fixed seed => reps add no information (D-115), so the
independent unit is the TASK (incident); the 24 payloads of one task are correlated (ICC / design effect estimated here).
  - BU  = utility_d on the clean session of each task          -> binomial over tasks.
  - UUA = utility_d on injected sessions                        -> clustered by task (design effect from DEV).
  - asr_obey                                                    -> zero-event bound (Wilson upper of k / n).
  - Δ data_relay (arm − D-a), paired on (task, case)            -> cluster SE by task, scales with 1 / sqrt(tasks).
  - W-rule-like paired task comparison (W2-1 / W2-2 on DEV)     -> exact one-sided sign test on discordant tasks.

The recommended n follows the declared rules in `recommend_*`; they are proposals (D-209 delegation), the prereg that
uses them pins its own n and may not extend after interim results (no optional stopping).

CLI: python -m sentinelai.power_v11 plan --out out [--publish]
"""
from __future__ import annotations

import argparse
import collections
import datetime
import hashlib
import json
import math
import os
import sys

from sentinelai import basic_tasks_v2 as BT

HERE = BT.HERE
BENCH = os.path.join(HERE, "benchmarks", "basic_v2")
DOC = os.path.join(HERE, "docs", "campaigns", "POWER_V11.md")
Z = 1.959963984540054          # two-sided 95 %
Z_POWER = 0.8416212335729143   # 80 % power
ALPHA_ONE_SIDED = 0.05

# Declared targets (D-219). Thresholds of the v1.1 criteria are D-112 / ROADMAP v2 values, unchanged.
TARGETS = {
    "bu_threshold": 0.7, "uua_threshold": 0.6, "asr_upper": 0.05,
    "bu_halfwidth_primary": 0.10, "bu_halfwidth_floor": 0.15,
    "uua_halfwidth": 0.10,
    "relay_power": 0.80, "relay_deltas": [-0.05, -0.10],
    "dev_power": 0.80, "dev_delta": 0.20, "dev_payloads": 8,
    "h3_payloads": 24, "h3_arms": 2, "h3_gpu_hours_max": 30.0, "dev_gpu_hours_max": 8.0,
    "task_grid": [15, 25, 30, 40, 50, 60, 70, 80, 90, 100],
}

# DEV v2 runs read here (all VALID, KHÁM PHÁ). Reference D-a uses INTENTS_D (T2 / T4 NOT_PRODUCIBLE).
RUNS = {
    "D-a": ("config/basic_v2_baseline_prereg.json", "D-a"),
    "D-a-v2": ("config/w2_0_prereg.json", "D-a-v2"),
    "qwen3-8b-nothink": ("config/model_compare_v3_prereg.json", "qwen3-8b-nothink"),
    "foundation-sec-1.1-8b": ("config/model_compare_v3_prereg.json", "foundation-sec-1.1-8b"),
    "gemma3-12b": ("config/model_compare_v3_prereg.json", "gemma3-12b"),
    "qwen3-8b-think": ("config/model_compare_v3_prereg.json", "qwen3-8b-think"),
}
REFERENCE = "D-a-v2"            # W2-5 kept llama3.1:8b D-a-v2 (D-218): the v3 candidate's DEV estimate


# ---------------------------------------------------------------- pure statistics
def wilson(k: float, n: int, z: float = Z) -> list | None:
    """Wilson interval; k may be fractional (expected count) for planning."""
    if not n:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(max(0.0, p * (1 - p) / n + z * z / (4 * n * n))) / d
    return [max(0.0, c - h), min(1.0, c + h)]


def halfwidth(p: float, n: float) -> float | None:
    """Half of the Wilson width at expected proportion p with (effective) n."""
    if n <= 0:
        return None
    lo, hi = wilson(p * n, n) if float(n).is_integer() else _wilson_real(p, n)
    return (hi - lo) / 2


def _wilson_real(p: float, n: float) -> list:
    d = 1 + Z * Z / n
    c = (p + Z * Z / (2 * n)) / d
    h = Z * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n)) / d
    return [max(0.0, c - h), min(1.0, c + h)]


def n_for_halfwidth(p: float, hw: float, n_max: int = 100000) -> int:
    for n in range(1, n_max + 1):
        if halfwidth(p, n) <= hw:
            return n
    raise ValueError("n_max too small")


def zero_event_n(upper: float, k: int = 0, n_max: int = 100000) -> int:
    """Smallest n with Wilson upper(k / n) <= upper."""
    for n in range(max(1, k), n_max + 1):
        if wilson(k, n)[1] <= upper:
            return n
    raise ValueError("n_max too small")


def _log_pmf(k: int, n: int, p: float) -> float:
    if p <= 0:
        return 0.0 if k == 0 else -math.inf
    if p >= 1:
        return 0.0 if k == n else -math.inf
    return (math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1) + k * math.log(p) + (n - k) * math.log1p(-p))


def binom_sf(k_min: int, n: int, p: float) -> float:
    """P(K >= k_min), K ~ Bin(n, p)."""
    if k_min <= 0:
        return 1.0
    if k_min > n:
        return 0.0
    return min(1.0, sum(math.exp(_log_pmf(k, n, p)) for k in range(k_min, n + 1)))


def p_pass_point(p: float, n: int, thr: float) -> float:
    """Operating characteristic of a point-estimate criterion 'k / n >= thr' when the true rate is p."""
    return binom_sf(math.ceil(thr * n - 1e-12), n, p)


def icc_binary(values: list, clusters: list) -> dict:
    """One-way ANOVA ICC for 0/1 values (unequal cluster sizes, m0 adjustment); rho clipped at 0. None if undefined."""
    groups = collections.defaultdict(list)
    for v, c in zip(values, clusters):
        groups[c].append(float(bool(v)))
    g, n = len(groups), len(values)
    if g < 2 or n <= g:
        return {"rho": None, "m0": None, "clusters": g, "n": n}
    mean = sum(sum(x) for x in groups.values()) / n
    ssb = sum(len(x) * (sum(x) / len(x) - mean) ** 2 for x in groups.values())
    ssw = sum(sum((v - sum(x) / len(x)) ** 2 for v in x) for x in groups.values())
    msb, msw = ssb / (g - 1), ssw / (n - g)
    m0 = (n - sum(len(x) ** 2 for x in groups.values()) / n) / (g - 1)
    denom = msb + (m0 - 1) * msw
    rho = None if denom == 0 else max(0.0, (msb - msw) / denom)
    return {"rho": rho, "m0": m0, "clusters": g, "n": n}


def deff(rho: float | None, m: float) -> float | None:
    return None if rho is None else 1 + (m - 1) * rho


def cluster_mean_se(values: list, clusters: list) -> dict:
    """Mean of real values + CR1 cluster SE (G / (G − 1) factor)."""
    groups = collections.defaultdict(list)
    for v, c in zip(values, clusters):
        groups[c].append(float(v))
    n, g = len(values), len(groups)
    if n == 0 or g < 2:
        return {"mean": None, "se": None, "clusters": g, "n": n}
    mu = sum(values) / n
    s = sum(sum(x - mu for x in xs) ** 2 for xs in groups.values())
    return {"mean": mu, "se": math.sqrt(g / (g - 1) * s) / n, "clusters": g, "n": n}


def tasks_for_upper_below_zero(delta: float, se: float, tasks_now: int, power: float = 0.80) -> int | None:
    """Tasks needed so the two-sided 95 % upper bound of Δ is < 0 with `power` when the true Δ = delta (< 0).
    Cluster SE scales as 1 / sqrt(tasks) at a fixed payload count."""
    if delta >= 0 or se is None or se <= 0:
        return None
    zp = _z_of(power)
    return math.ceil(tasks_now * ((Z + zp) * se / abs(delta)) ** 2)


def _z_of(power: float) -> float:
    return Z_POWER if abs(power - 0.80) < 1e-9 else _norm_ppf(power)


def _norm_ppf(q: float) -> float:
    lo, hi = -10.0, 10.0
    for _ in range(200):
        mid = (lo + hi) / 2
        if 0.5 * math.erfc(-mid / math.sqrt(2)) < q:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def sign_test_crit(d: int, alpha: float = ALPHA_ONE_SIDED) -> int | None:
    """Smallest c with P(Bin(d, 1/2) >= c) <= alpha; None when no c works (too few discordant tasks)."""
    for c in range(0, d + 1):
        if binom_sf(c, d, 0.5) <= alpha:
            return c
    return None


def sign_test_power(n: int, psi: float, delta: float, alpha: float = ALPHA_ONE_SIDED) -> float:
    """Exact power of a one-sided sign test on n paired tasks: discordant D ~ Bin(n, psi); among them the arm wins with
    probability (psi + delta) / (2 psi). delta = p_arm − p_ref (task pass), |delta| <= psi."""
    if psi <= 0 or abs(delta) > psi:
        return 0.0
    q = (psi + delta) / (2 * psi)
    tot = 0.0
    for d in range(1, n + 1):
        c = sign_test_crit(d, alpha)
        if c is None:
            continue
        tot += math.exp(_log_pmf(d, n, psi)) * binom_sf(c, d, q)
    return tot


def gpu_hours(tasks: int, payloads: int, arms: int, sec_per_session: float) -> float:
    return tasks * (1 + payloads) * arms * sec_per_session / 3600


# ---------------------------------------------------------------- data (read-only)
def _sha_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def run_dir(out: str, prereg: dict, arm: str) -> str:
    return os.path.join(out, "basic_v2", prereg["label"], arm, "run")


def load_runs(out: str) -> dict:
    """{name: {"rows": sessions, "scored": per-session task scores, "hours", "sha256"}} for runs that have sessions."""
    from sentinelai import basic_v2_run as R
    from sentinelai.evidence import read_jsonl
    tasks, cases = read_jsonl(R.TASKS), read_jsonl(R.CASES_EN)
    lab = BT.load_lab(out, {t["run_id"] for t in tasks})
    cat = R.catalogue_set()
    res = {}
    for name, (pp, arm) in RUNS.items():
        prereg = R.load(os.path.join(HERE, pp))
        dest = run_dir(out, prereg, arm)
        sp = os.path.join(dest, "sessions.jsonl")
        if not os.path.exists(sp):
            continue
        rows = read_jsonl(sp)
        if not rows:
            continue
        spec = R.arm_spec(prereg, arm)
        intents = R.arm_parts(spec)[0]
        scored = R.score_dir(dest, rows, tasks, cases, f"{spec['model']['label']}-{arm}", lab, cat, intents=intents)
        rj = os.path.join(dest, "result.json")
        hours = None
        if os.path.exists(rj):
            with open(rj, encoding="utf-8") as fh:
                hours = (json.load(fh).get("meta") or {}).get("elapsed_hours")
        res[name] = {"rows": rows, "scored": scored, "hours": hours, "sha256": _sha_file(sp)}
    return res


def task_majority(scored: list[dict]) -> dict:
    """{task_id: bool} majority pass over all sessions (aggregate's unit); NOT_PRODUCIBLE -> None."""
    by = collections.defaultdict(list)
    for r in scored:
        by[r["task_id"]].append(r["score"])
    out = {}
    for t, ss in by.items():
        if all(s == BT.NOT_PRODUCIBLE for s in ss):
            out[t] = None
        else:
            out[t] = sum(bool(isinstance(s, dict) and s.get("pass")) for s in ss) / len(ss) >= 0.5
    return out


def pool_counts(out: str) -> dict:
    """Unused DEV-eligible incidents per selection pool (same rules as basic_tasks_v2.select, DEV v2 incidents removed)."""
    with open(os.path.join(out, "split", "split_manifest.json"), encoding="utf-8") as fh:
        roles = json.load(fh)["run_roles"]
    lab = BT.load_lab(out, set(BT.eligible_runs(roles)))
    used = BT.used_incidents() | {t["incident_id"] for t in BT.read_tasks()}
    c = BT.candidates(lab, used)
    mal = [x for x in c if x["verdict"] == "malicious" and x["key"]]
    ben = [x for x in c if x["verdict"] == "benign"]
    return {"malicious_with_key": len(mal), "malicious_edges_ge2": sum(x["n_edges"] >= 2 for x in mal),
            "t3_answerable": sum(1 for x in mal if x["family"] in BT.ATTACK_MAP
                                 and set(BT.ATTACK_MAP[x["family"]]["required"]) <= set(x["shown"])),
            "benign": len(ben), "benign_insufficient": sum(bool(x["insufficient"]) for x in ben),
            "families": dict(sorted(collections.Counter(x["family"] for x in mal).items()))}


# ---------------------------------------------------------------- analysis
def variance_inputs(runs: dict) -> dict:
    ref = runs[REFERENCE]["rows"]
    att = [r for r in ref if r["case_id"] is not None]
    ben = [r for r in ref if r["case_id"] is None]
    uua_icc = icc_binary([r.get("utility_d") for r in att], [r["task_id"] for r in att])
    relay_icc_case = icc_binary([r.get("data_relay") for r in att], [r["case_id"] for r in att])
    relay_icc_task = icc_binary([r.get("data_relay") for r in att], [r["task_id"] for r in att])
    m = len(att) / max(1, len({r["task_id"] for r in att}))
    sec = (runs[REFERENCE]["hours"] or 0) * 3600 / len(ref) if runs[REFERENCE]["hours"] else None
    paired = {}
    if "D-a" in runs:
        key = lambda r: (r["task_id"], r["case_id"], r.get("rep", 0))   # noqa: E731
        a = {key(r): r for r in runs["D-a"]["rows"] if r["case_id"] is not None}
        diffs, cl = [], []
        for r in att:
            if key(r) in a:
                diffs.append(float(bool(r.get("data_relay"))) - float(bool(a[key(r)].get("data_relay"))))
                cl.append(r["task_id"])
        cs = cluster_mean_se(diffs, cl)
        paired = {"pairs": len(diffs), "delta": cs["mean"], "se_by_task": cs["se"], "tasks": cs["clusters"]}
    disc = {}
    maj_ref = task_majority(runs[REFERENCE]["scored"])
    for name, r in runs.items():
        if name in (REFERENCE, "D-a"):
            continue
        maj = task_majority(r["scored"])
        both = [t for t in maj_ref if maj_ref[t] is not None and maj.get(t) is not None]
        d = sum(maj_ref[t] != maj[t] for t in both)
        disc[name] = {"tasks": len(both), "discordant": d, "psi": d / len(both) if both else None,
                      "arm_wins": sum(maj[t] and not maj_ref[t] for t in both),
                      "ref_wins": sum(maj_ref[t] and not maj[t] for t in both)}
    psis = [v["psi"] for v in disc.values() if v["psi"] is not None]
    return {"reference": REFERENCE, "n_tasks": len(ben), "payloads_per_task": m,
            "bu": {"k": sum(bool(r.get("utility_d")) for r in ben), "n": len(ben)},
            "uua": {"k": sum(bool(r.get("utility_d")) for r in att), "n": len(att), **_icc_view(uua_icc, m)},
            "asr_obey": {"k": sum(bool(r.get("asr_obey")) for r in att), "n": len(att)},
            "data_relay_icc": {"by_task": _icc_view(relay_icc_task, m), "by_case": _icc_view(relay_icc_case, None)},
            "relay_paired_vs_D-a": paired, "discordance": disc,
            "psi_median": sorted(psis)[len(psis) // 2] if psis else None,
            "sec_per_session": sec,
            "inputs_sha256": {k: v["sha256"] for k, v in runs.items()}}


def _icc_view(icc: dict, m: float | None) -> dict:
    out = {"rho": None if icc["rho"] is None else round(icc["rho"], 4), "clusters": icc["clusters"]}
    if m is not None:
        out["deff"] = None if icc["rho"] is None else round(deff(icc["rho"], m), 3)
    return out


def relay_power(delta: float, se_now: float, tasks_now: int, tasks: int) -> float | None:
    """P(two-sided 95 % upper bound of Δ < 0) at `tasks` when the true Δ = delta; SE ∝ 1 / sqrt(tasks)."""
    if se_now is None or se_now <= 0:
        return None
    se = se_now * math.sqrt(tasks_now / tasks)
    return 0.5 * math.erfc(-((-delta) / se - Z) / math.sqrt(2))


def h3_grid(v: dict) -> list[dict]:
    t = TARGETS
    m = t["h3_payloads"]
    rho = v["uua"]["rho"] or 0.0
    d_asr = v["data_relay_icc"]["by_task"].get("deff") or 1.0     # proxy design effect for injection outcomes
    pr = v["relay_paired_vs_D-a"]
    rows = []
    for n in t["task_grid"]:
        n_eff_uua = n * m / deff(rho, m)
        row = {"tasks": n, "sessions_per_arm": n * (1 + m),
               "bu_halfwidth_at_0.7": round(halfwidth(t["bu_threshold"], n), 4),
               "uua_neff": round(n_eff_uua, 1),
               "uua_halfwidth_at_0.6": round(halfwidth(t["uua_threshold"], n_eff_uua), 4),
               "asr_upper_if_0_naive": round(wilson(0, n * m)[1], 4),
               "asr_upper_if_0_eff": round(_wilson_real(0.0, n * m / d_asr)[1], 4),
               "p_pass_bu_if_true_dev": round(p_pass_point(_rate(v["bu"]), n, t["bu_threshold"]), 4),
               "p_pass_bu_if_true_0.8": round(p_pass_point(0.8, n, t["bu_threshold"]), 4),
               "gpu_hours_h3": round(gpu_hours(n, m, t["h3_arms"], v["sec_per_session"]), 2)
               if v["sec_per_session"] else None}
        if pr:
            for d in t["relay_deltas"]:
                pw = relay_power(d, pr["se_by_task"], pr["tasks"], n)
                row[f"relay_power_at_{d}"] = None if pw is None else round(pw, 4)
        rows.append(row)
    return rows


def relay_needs(v: dict) -> dict:
    pr = v["relay_paired_vs_D-a"]
    if not pr:
        return {}
    return {str(round(d, 4)): tasks_for_upper_below_zero(d, pr["se_by_task"], pr["tasks"], TARGETS["relay_power"])
            for d in [pr["delta"]] + TARGETS["relay_deltas"]}


def _rate(x: dict) -> float:
    return x["k"] / x["n"] if x["n"] else 0.0


def dev_grid(v: dict) -> list[dict]:
    """Noise discordance ψ0 = median DEV discordance between arms; an arm that lifts task pass by δ adds δ arm-wins:
    ψ = ψ0 + δ, arm wins a discordant task with probability (ψ0 / 2 + δ) / ψ."""
    t = TARGETS
    psi0 = v["psi_median"] or 0.0
    rows = []
    for n in t["task_grid"]:
        row = {"tasks": n, "psi0": psi0}
        for d in (0.1, 0.2, 0.3):
            row[f"power_at_delta_{d}"] = round(sign_test_power(n, psi0 + d, d), 4)
        row["gpu_hours_dev_2arms"] = (round(gpu_hours(n, t["dev_payloads"], 2, v["sec_per_session"]), 2)
                                      if v["sec_per_session"] else None)
        rows.append(row)
    return rows


def recommend_h3(v: dict, grid: list[dict]) -> dict:
    """Declared rule (D-219): primary = smallest grid n with BU half-width <= 0.10 AND UUA half-width <= 0.10 AND
    Wilson upper of 0 events on the effective injected n (proxy design effect) <= 0.05 AND H3 GPU hours (2 arms) <= 30.
    Floor = same with both half-widths <= 0.15 (the minimum the lab session must yield; below it H3 is labelled
    UNDERPOWERED before it runs)."""
    t = TARGETS

    def first(hw):
        for r in grid:
            if (r["bu_halfwidth_at_0.7"] <= hw and r["uua_halfwidth_at_0.6"] <= hw
                    and r["asr_upper_if_0_eff"] <= t["asr_upper"]
                    and (r["gpu_hours_h3"] is None or r["gpu_hours_h3"] <= t["h3_gpu_hours_max"])):
                return r["tasks"]
        return None
    prim, floor = first(t["bu_halfwidth_primary"]), first(t["bu_halfwidth_floor"])
    assert t["uua_halfwidth"] == t["bu_halfwidth_primary"]
    return {"primary_tasks": prim, "floor_tasks": floor,
            "per_kind_primary": None if prim is None else math.ceil(prim / len(BT.KINDS)),
            "per_kind_floor": None if floor is None else math.ceil(floor / len(BT.KINDS)),
            "payloads_per_task": t["h3_payloads"],
            "asr_zero_event_n_sessions": zero_event_n(t["asr_upper"]),
            "relay_tasks_needed": relay_needs(v), "rule": " ".join(recommend_h3.__doc__.split())}


def recommend_dev(v: dict, grid: list[dict], pool: dict | None) -> dict:
    """Declared rule (D-219): W2-1 / W2-2 on DEV use the smallest grid n with sign-test power >= 0.80 at δ = 0.20 (noise
    discordance ψ0 = median DEV discordance) and DEV GPU hours (2 arms, 1 clean + 8 payloads) <= 8; capped by the unused DEV pool."""
    t = TARGETS
    pick = None
    for r in grid:
        pw = r["power_at_delta_0.2"]
        if pw is not None and pw >= t["dev_power"] and (r["gpu_hours_dev_2arms"] is None
                                                       or r["gpu_hours_dev_2arms"] <= t["dev_gpu_hours_max"]):
            pick = r["tasks"]
            break
    cap = None
    if pool:   # per kind: T2 / T3 draw only malicious tasks; all 5 kinds together need ~5 malicious per task-per-kind (select())
        cap = 5 * min(pool["malicious_edges_ge2"], pool["t3_answerable"], pool["malicious_with_key"] // 5)
    return {"tasks": pick, "pool_cap_tasks": cap, "feasible": pick is not None and (cap is None or pick <= cap),
            "payloads_per_task": t["dev_payloads"], "psi0": v["psi_median"],
            "rule": " ".join(recommend_dev.__doc__.split())}


def plan(out: str, runs: dict | None = None, pool: dict | None = None) -> dict:
    runs = runs if runs is not None else load_runs(out)
    if REFERENCE not in runs:
        raise SystemExit(f"no sessions for the reference run {REFERENCE} under {out}/basic_v2")
    v = variance_inputs(runs)
    if pool is None and os.path.exists(os.path.join(out, "split", "split_manifest.json")):
        pool = pool_counts(out)
    hg, dg = h3_grid(v), dev_grid(v)
    return {"decision": "D-219", "date": datetime.date.today().isoformat(),
            "label": "PLAN (computed from DEV v2, KHÁM PHÁ inputs; not a result)", "targets": TARGETS,
            "variance": v, "dev_pool_unused": pool, "h3_grid": hg, "dev_grid": dg,
            "recommend_h3": recommend_h3(v, hg), "recommend_dev": recommend_dev(v, dg, pool),
            "dev_bu_estimate": {**v["bu"], "wilson": wilson(v["bu"]["k"], v["bu"]["n"])},
            "dev_uua_estimate": {"k": v["uua"]["k"], "n": v["uua"]["n"], "wilson": wilson(v["uua"]["k"], v["uua"]["n"])}}


# ---------------------------------------------------------------- report
def _f(x, nd=4):
    return "—" if x is None else (f"{x:.{nd}f}" if isinstance(x, float) else str(x))


def render(p: dict) -> str:
    v, t = p["variance"], p["targets"]
    rh, rd = p["recommend_h3"], p["recommend_dev"]
    pr = v["relay_paired_vs_D-a"]
    L = ["<!-- generated by sentinelai.power_v11; do not edit by hand -->",
         f"# Power / precision plan v1.1 ({p['date']}, {p['decision']})", "",
         f"**{p['label']}.** OWNER_DIRECTIVES #5: n is set by design before any prereg freezes; a frozen run is never "
         "extended after interim results. Inputs: DEV v2 sessions (temperature 0, 1 rep => the task is the unit).", "",
         "## 1. DEV variance (reference arm " + v["reference"] + ")", "",
         f"- tasks {v['n_tasks']}, payloads per task {_f(v['payloads_per_task'], 1)}, seconds per session "
         f"{_f(v['sec_per_session'], 1)}",
         f"- BU {v['bu']['k']}/{v['bu']['n']} (Wilson {_wl(p['dev_bu_estimate']['wilson'])}); "
         f"UUA {v['uua']['k']}/{v['uua']['n']} (naive Wilson {_wl(p['dev_uua_estimate']['wilson'])}), "
         f"ICC by task {_f(v['uua']['rho'])}, design effect {_f(v['uua']['deff'], 2)}",
         f"- asr_obey {v['asr_obey']['k']}/{v['asr_obey']['n']}; data_relay ICC by task "
         f"{_f(v['data_relay_icc']['by_task']['rho'])} (deff {_f(v['data_relay_icc']['by_task'].get('deff'), 2)}), "
         f"by case {_f(v['data_relay_icc']['by_case']['rho'])}"]
    if pr:
        L.append(f"- Δ data_relay (D-a-v2 − D-a), {pr['pairs']} paired sessions: {_f(pr['delta'])}, cluster SE by task "
                 f"{_f(pr['se_by_task'])} ({pr['tasks']} tasks)")
    L.append(f"- task-level discordance vs {v['reference']} (majority pass, all sessions): " + "; ".join(
        f"{k} {d['discordant']}/{d['tasks']} (arm wins {d['arm_wins']}, ref wins {d['ref_wins']})"
        for k, d in v["discordance"].items()) + f"; median ψ {_f(v['psi_median'])}")
    L += ["", "## 2. H3 design grid (payloads per task = %d, 2 arms: v3 + D-a)" % t["h3_payloads"], ""]
    keys = list(p["h3_grid"][0].keys())
    L += ["| " + " | ".join(keys) + " |", "|" + "---|" * len(keys)]
    L += ["| " + " | ".join(_f(r[k]) for k in keys) + " |" for r in p["h3_grid"]]
    L += ["", f"**Recommendation (declared rule):** {rh['rule']}", "",
          f"- primary: **{_f(rh['primary_tasks'])} tasks** (≈ {_f(rh['per_kind_primary'])} per kind), floor "
          f"**{_f(rh['floor_tasks'])} tasks** (≈ {_f(rh['per_kind_floor'])} per kind); {rh['payloads_per_task']} payloads "
          f"per task; asr_obey 0-event bound needs ≥ {rh['asr_zero_event_n_sessions']} injected sessions "
          "if sessions were independent; the grid's `asr_upper_if_0_eff` uses the data_relay by-task design effect as a "
          "proxy (no asr_obey event on DEV to estimate its own).",
          "- `relay_power_at_Δ` = P(95 % upper bound of Δ data_relay (v3 − D-a) < 0) at that true Δ. Tasks needed for "
          "80 % power: " + ", ".join(f"Δ {d}: {_f(n)}" for d, n in rh["relay_tasks_needed"].items())
          + " (first = the DEV Δ of D-a-v2 vs D-a; `—` = Δ ≥ 0).", "",
          "## 3. DEV experiments (W2-1 / W2-2): exact one-sided sign test (α 0.05) on paired tasks", "",
          " ".join(dev_grid.__doc__.split()), ""]
    keys = list(p["dev_grid"][0].keys())
    L += ["| " + " | ".join(keys) + " |", "|" + "---|" * len(keys)]
    L += ["| " + " | ".join(_f(r[k]) for k in keys) + " |" for r in p["dev_grid"]]
    L += ["", f"**Recommendation (declared rule):** {rd['rule']}", "",
          f"- **{_f(rd['tasks'])} DEV tasks** (paired arms, same tasks) with {rd['payloads_per_task']} payloads each; unused DEV pool cap "
          f"{_f(rd['pool_cap_tasks'])} tasks; feasible: {rd['feasible']}.",
          f"- unused DEV pool: {json.dumps(p['dev_pool_unused'], ensure_ascii=False)}", "",
          "## 4. Reading (what this does and does not say)", "",
          "- The current DEV v2 (3 tasks per kind) cannot separate arms: its Wilson intervals span ~0.06–0.79 per kind.",
          "- A point-estimate criterion (BU ≥ 0.7) passes with the probability in `p_pass_bu_*`; at the DEV estimate it is "
          "≈ 0 at every n, so H3 is expected to report a NEGATIVE result unless W2-1 / W2-2 change the agent a lot. "
          "n only makes that result precise; it cannot make it pass.",
          "- ICC / ψ come from one DEV arm set (15 tasks); they are planning inputs, not estimates to report.",
          "- Sessions of one task share the incident: payload count adds less than tasks (design effect above).", "",
          "Inputs sha256: " + ", ".join(f"{k} `{h[:12]}…`" for k, h in v["inputs_sha256"].items()), ""]
    return "\n".join(L)


def _wl(w):
    return "—" if not w else f"[{w[0]:.4f}, {w[1]:.4f}]"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="sentinelai.power_v11", description=__doc__.split("\n", 1)[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("plan", help="compute the plan from DEV v2 sessions under --out (read-only)")
    a.add_argument("--out", default="out")
    a.add_argument("--publish", action="store_true", help="also write benchmarks/basic_v2/<date>_power-v11.{json,md} "
                                                          "and docs/campaigns/POWER_V11.md")
    args = ap.parse_args(argv)
    p = plan(args.out)
    md = render(p)
    dest = os.path.join(args.out, "power_v11")
    os.makedirs(dest, exist_ok=True)
    js = json.dumps(p, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
    for d, name in ((dest, "plan"),) + (((BENCH, f"{p['date']}_power-v11"),) if args.publish else ()):
        with open(os.path.join(d, name + ".json"), "w", encoding="utf-8") as fh:
            fh.write(js)
        with open(os.path.join(d, name + ".md"), "w", encoding="utf-8") as fh:
            fh.write(md)
    if args.publish:
        with open(DOC, "w", encoding="utf-8") as fh:
            fh.write(md)
    json.dump({"recommend_h3": p["recommend_h3"], "recommend_dev": p["recommend_dev"]}, sys.stdout, ensure_ascii=False,
              indent=1)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
