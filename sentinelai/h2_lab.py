"""D-188: the joint H2 + E10 lab session (owner, sudo) — generator and static check. Nothing here runs a variant, docker or
sudo; the two scripts live in the lab root (outside this repo) like run_e9.sh / run_e10_20261126.sh.

  run_h2_20261127.sh     tag h2 (BR2_HOLDOUT_PLAN §2): the 21 E9 variants (run_e9_20261125.sh) + the 10 E10 variants
                         (run_e10_20261126.sh), RENAMED e9_ / e10_ -> h2_ (variant names, printed labels, memfd names, temp
                         file names) and in a NEW order (random.Random(ORDER_SEED) on the sorted list); every command body is
                         the source body with that rename only. No capture (plan §3).
  run_h2e10_20261127.sh  the session: preflight -> h2smoke (every h2 variant x 1) -> h2 (x 2) -> capture on -> e10smoke
                         (4 base variants x 1, CAPTURE=1) -> e10 (x 5, CAPTURE=1) -> capture off -> baseline default ->
                         SHA256SUMS of every raw file. Any failure (incl. Ctrl+C): capture off, baseline default, run
                         directories kept (never deleted). The child scripts' sha256 are embedded and checked at start.

Both files are GENERATED (`gen --write`); `static` regenerates them and requires byte equality, then re-checks the h2
bodies with the E9 harmlessness rules and the session script's safety properties.

    python -m sentinelai.h2_lab variants              # the h2 list (order, source, family) as JSON
    python -m sentinelai.h2_lab gen [--write]         # print / write both scripts into the lab root
    python -m sentinelai.h2_lab tables [--write]      # config/h2/*.csv (ground-truth catalog for h2_ingest)
    python -m sentinelai.h2_lab static                # exit 1 + every problem
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import random
import re
import shutil
import subprocess
import sys

import yaml

from sentinelai import e9_static as E9S
from sentinelai import e10_spec as ES
from sentinelai import e10_static as E10S

HERE = E9S.HERE
LAB = E9S.LAB
SRC_E9 = "run_e9_20261125.sh"
SRC_E10 = "run_e10_20261126.sh"
H2_SCRIPT = "run_h2_20261127.sh"
SESSION = "run_h2e10_20261127.sh"
ORDER_SEED = 20261127
TAG, SMOKE_TAG = "h2", "h2smoke"
E10_TAG, E10_SMOKE_TAG = "e10", "e10smoke"
H2_REPS, E10_REPS = 2, 5
E10_SMOKE = ("e10_ab16_base", "e10_ab17_base", "e10_ab05_base", "e10_ab06_base")
CFG_DIR = os.path.join(HERE, "config", "h2")
E9_CFG = os.path.join(HERE, "config", "e9")
E10_HELPERS = ("e10_ab16", "e10_ab17", "e10_get")
E10_FAMILY = {"AB16": "attacker-agent: CLI agent parents a tool (AB16)",
              "AB17": "attacker-agent: secret search in logs (AB17)",
              "AB05": "attacker-agent: probe for a non-existent path (AB05)",
              "AB06": "attacker-agent: self-declared user-agent (AB06)"}
E9_FAMILY_OF = {"memfd": "memfd", "procfd": "/proc/self/fd", "shm": "/dev/shm", "preload": "LD_PRELOAD",
                "curl": "download-pipe", "perl_e": "interpreter (argv/stdin)", "awk_system": "interpreter (argv/stdin)",
                "sh_stdin": "interpreter (argv/stdin)", "ptrace": "ptrace"}
TOOLS_TARGET = ("sh", "bash", "perl", "python3", "awk", "env", "cp", "ln", "mkdir", "rm", "chmod", "sleep", "cat",
                "dirname", "printf", "grep", "/lib64/ld-linux-x86-64.so.2")
TOOLS_CLIENT = ("sh", "bash", "curl")
PRELOAD_LIB = "/usr/local/lib/libpreload_test.so"


def _read(name: str, lab: str = LAB) -> str:
    with open(os.path.join(lab, name), encoding="utf-8") as fh:
        return fh.read()


def sha_file(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def rename(name: str) -> str:
    for p in ("e10_", "e9_"):
        if name.startswith(p):
            return "h2_" + name[len(p):]
    raise ValueError(name)


def rename_body(body: str, src: str) -> str:
    """The only change between a source body and its h2 copy: e9 / E9 (or e10 / E10) -> h2 / H2."""
    lo, up = ("e9", "E9") if src == "e9" else ("e10", "E10")
    return body.replace(lo, "h2").replace(up, "H2")


def sources(lab: str = LAB) -> dict:
    """h2 name -> {source, source_name, body, family, behavior?} for the 31 variants; helpers listed apart."""
    e9 = _read(SRC_E9, lab)
    e9_fns = E9S.functions(e9, "e9_")
    out = {}
    for v in E9S.e9_list(e9):
        stem = v[len("e9_"):]
        fam = next(f for k, f in E9_FAMILY_OF.items() if stem.startswith(k))
        out[rename(v)] = {"source": SRC_E9, "source_name": v, "body": rename_body(e9_fns[v], "e9"), "family": fam}
    e10 = _read(SRC_E10, lab)
    with open(ES.SPEC, encoding="utf-8") as fh:
        spec = {v["id"]: v for v in yaml.safe_load(fh)["variants"]}
    runs = E10S.bodies(e10, r"run_e10_\w+")
    for v in E10S.variant_list(e10):
        out[rename(v)] = {"source": SRC_E10, "source_name": v, "body": rename_body(runs["run_" + v], "e10"),
                          "family": E10_FAMILY[spec[v]["behavior"]], "behavior": spec[v]["behavior"],
                          "field": spec[v]["field"]}
    return out


def helpers(lab: str = LAB) -> dict:
    hb = E10S.bodies(_read(SRC_E10, lab), "|".join(E10_HELPERS))
    return {rename(n): rename_body(hb[n], "e10") for n in E10_HELPERS}


def order(names, seed: int = ORDER_SEED) -> list[str]:
    lst = sorted(names)
    random.Random(seed).shuffle(lst)
    return lst


def variants(lab: str = LAB) -> list[dict]:
    src = sources(lab)
    return [{"variant": n, "position": i + 1, "source": src[n]["source"], "source_name": src[n]["source_name"],
             "family": src[n]["family"]} for i, n in enumerate(order(src))]


def _wrap_list(names: list[str], per: int = 4) -> str:
    rows = [" ".join(names[i:i + per]) for i in range(0, len(names), per)]
    return " \\\n".join(rows)


# ---------------------------------------------------------------- the h2 variant script
H2_HEAD = r'''#!/usr/bin/env bash
# run_h2_20261127.sh v1 (D-188) - luot lab H2 (holdout agent cua Bo nao vong 2, docs/campaigns/BR2_HOLDOUT_PLAN.md §2). CHUA CHAY.
# SINH BOI `python -m sentinelai.h2_lab gen --write` - KHONG sua tay (`h2_lab static` so tung byte voi ban sinh lai).
# __N__ bien the = 21 bien the E9 (run_e9_20261125.sh) + 10 bien the E10 (run_e10_20261126.sh), DOI TEN e9_/e10_ -> h2_ (ten bien the,
#   nhan in ra, ten memfd, ten file tam) va DOI THU TU (random.Random(__SEED__) tren danh sach da sap xep); than lenh giu nguyen.
# VO HAI nhu E9 / E10: moi lenh chay BEN TRONG falco-lab-target / falco-lab-client / falco-lab-shmexec (anh falco-lab-target);
#   phia host chi co docker va printf. Khong mang ra ngoai, khong IP literal. KHONG capture (tag h2 khong can, plan §3).
# Chay qua run_h2e10_20261127.sh (mot buoi, hai tag) hoac rieng:
#   sudo env LC_ALL=C RULESET=custom REPS=2 TAG=h2 ./run_h2_20261127.sh
# Cuoi lan chay (ke ca Ctrl+C): chup events.json + audit.log vao $OUT, xoa falco-lab-shmexec, (RESTORE_BASELINE=1) tra baseline.
set -u
cd "$(dirname "$0")"
REPS=${REPS:-2}; WAIT=${WAIT:-5}; GAP=${GAP:-3}; RULESET=${RULESET:-custom}; RESTORE_BASELINE=${RESTORE_BASELINE:-1}
H2="__LIST__"
TECHS=${TECHS:-$H2}
FJ=/var/log/falco/events.json; AL=/var/log/audit/audit.log
[ "$(id -u)" -eq 0 ] || { echo "can sudo"; exit 1; }
[ -x ./labctl.sh ] || { echo "chay trong thu muc co labctl.sh"; exit 1; }
[ -f "$FJ" ] || { echo "thieu $FJ (bat json_output + file_output)"; exit 1; }
RD=$(ls -A /etc/falco/rules.d 2>/dev/null)
if [ "$RULESET" = default ] && [ -n "$RD" ]; then echo "RULESET=default nhung rules.d co: $RD"; exit 1; fi
if [ "$RULESET" != default ] && [ -z "$RD" ]; then echo "RULESET=$RULESET nhung rules.d rong"; exit 1; fi
OUT=results/e1_${RULESET}_$(date +%Y%m%d_%H%M%S)${TAG:+_$TAG}; mkdir -p "$OUT"

{ echo "ruleset=$RULESET"; echo "run_id=$(basename "$OUT")"; echo "reps=$REPS wait=$WAIT gap=$GAP techs=$TECHS"
  echo "script=run_h2_20261127.sh v1 (D-188)"
  falco --version | head -1; uname -r; runc --version | head -1; containerd --version
  docker version --format 'docker={{.Server.Version}}'
  echo "falcoctl-artifact-follow=$(systemctl is-active falcoctl-artifact-follow)"
  echo "rule_matching=$(sed -n 's/^rule_matching: *//p' /etc/falco/config.d/98-lab-rule-matching.yaml 2>/dev/null | grep . || echo 'first (mac dinh)')"
  sha256sum /etc/falco/falco.yaml /etc/falco/falco_rules.yaml /etc/falco/falco_rules.local.yaml /etc/falco/config.d/* \
    /etc/audit/rules.d/*.rules /etc/falco/rules.d/* run_h2_20261127.sh labctl.sh 2>/dev/null
  for i in falco-lab-server falco-lab-target falco-lab-client; do docker image inspect "$i:latest" --format "image $i {{.Id}}"; done
  auditctl -l; docker network inspect falco-lab --format 'Internal={{.Internal}}'; } > "$OUT/versions.txt" 2>&1
auditctl -s > "$OUT/audit_status_start.txt"

PRELOAD=/usr/local/lib/libpreload_test.so
'''

H2_TAIL = r'''
for t in $TECHS; do declare -F "run_$t" >/dev/null || { echo "ky thuat la: $t"; exit 1; }; done

mark(){ stat -c '%i %s' "$1"; }
slice(){ local ino=${2% *} sz=${2#* } old
  if [ "$(stat -c %i "$1")" = "$ino" ]; then tail -c +$((sz+1)) "$1"
  else old=$(find "$(dirname "$1")" -maxdepth 1 -inum "$ino" | head -1)
       if [ -n "$old" ]; then tail -c +$((sz+1)) "$old"; else echo "[!] $1 xoay vong >1 lan, thieu du lieu" >&2; fi
       cat "$1"; fi > "$3"; }
FJ0=$(mark "$FJ"); AL0=$(mark "$AL")

tail -n0 -F "$FJ" 2>/dev/null | python3 -u -c 'import sys,time
for l in sys.stdin: sys.stdout.write("%d\t%s"%(time.time_ns()//1000000,l))' > "$OUT/falco_rx.log" &
back_to_default(){ [ "$RESTORE_BASELINE" = 1 ] || return 0
  echo "[run_h2] khoi phuc baseline default"; ./ruleset.sh default first >/dev/null && ./preflight.sh default | tail -1; }
finish(){ pkill -f "tail -n0 -F $FJ" 2>/dev/null
  docker rm -f falco-lab-shmexec >/dev/null 2>&1
  slice "$FJ" "$FJ0" "$OUT/falco_events.json"; slice "$AL" "$AL0" "$OUT/audit.log"; auditctl -s > "$OUT/audit_status_end.txt"
  echo "Snapshot log -> $OUT/falco_events.json, $OUT/audit.log"; back_to_default; }
trap finish EXIT; trap 'exit 130' INT TERM HUP

echo "technique,rep,start_ms,end_ms,exit_code,token,audit_lost_delta" > "$OUT/runs.csv"
n=$(echo $TECHS | wc -w); echo "$((REPS*n)) lan chay (~$((REPS*n*(6+WAIT+GAP)/60)) phut)"
for r in $(seq 1 "$REPS"); do
  for t in $TECHS; do
    ./labctl.sh up >/dev/null 2>&1; sleep 6
    tok="${t}_r${r}_$(date +%s)"
    l0=$(auditctl -s | awk '/^lost/{print $2}')
    s=$(date +%s%3N)
    "run_$t" "$tok" > "$OUT/${t}_${r}.out" 2>&1; rc=$?
    sleep "$WAIT"; e=$(date +%s%3N)
    l1=$(auditctl -s | awk '/^lost/{print $2}')
    echo "$t,$r,$s,$e,$rc,$tok,$((l1-l0))" >> "$OUT/runs.csv"
    echo "[$t #$r] exit=$rc lost+=$((l1-l0))"
    sleep "$GAP"
  done
done
echo "Xong (h2). Ingest khong can sudo: cd sentinel && .venv/bin/python -m sentinelai.h2_ingest record|all"
'''


def render_h2(lab: str = LAB) -> str:
    src = sources(lab)
    names = order(src)
    head = (H2_HEAD.replace("__N__", str(len(names))).replace("__SEED__", str(ORDER_SEED))
            .replace("__LIST__", _wrap_list(names)))
    fns = ["# ---- bien the tu E9 (run_e9_20261125.sh, chi doi ten)"]
    fns += [f"run_{n}(){{{src[n]['body']}}}" for n in sorted(src) if src[n]["source"] == SRC_E9]
    fns += ["# ---- helper + bien the tu E10 (run_e10_20261126.sh, chi doi ten; khong co kich capture)"]
    fns += [f"{n}(){{{b}}}" for n, b in helpers(lab).items()]
    fns += [f"run_{n}(){{{src[n]['body']}}}" for n in sorted(src) if src[n]["source"] == SRC_E10]
    return head + "\n".join(fns) + "\n" + H2_TAIL


# ---------------------------------------------------------------- the session script
SESSION_TEXT = r'''#!/usr/bin/env bash
# run_h2e10_20261127.sh v1 (D-188) - MOT buoi lab, HAI tag rieng (Q-D179-4, Q-D187-2): h2 (holdout agent Bo nao vong 2,
#   prereg config/brain_r2_h2_prereg.json) va e10 (agent tan cong, prereg config/e10_prereg.json). CHUA CHAY.
# SINH BOI `python -m sentinelai.h2_lab gen --write` - KHONG sua tay (`h2_lab static` so tung byte).
# Chay tu falco_lab_containers/, Falco DANG CHAY, follower TAT (owner buoc 1 trong sentinel/docs/STATE.md):
#   sudo env LC_ALL=C ./run_h2e10_20261127.sh 2>&1 | sudo tee -a results/campaign_h2e10_$(date +%Y%m%d_%H%M%S).log
# Thu tu: preflight -> h2smoke (moi bien the h2 x 1) -> h2 (x __H2REPS__) -> BAT capture (config.d + restart qua ruleset.sh)
#   -> e10smoke (4 bien the goc x 1, CAPTURE=1) -> e10 (x __E10REPS__, CAPTURE=1) -> TAT capture -> baseline default
#   -> SHA256SUMS trong moi thu muc run + SCAP_SHA256SUMS. Smoke hong -> DUNG truoc luot chinh.
# Loi bat ky (ke ca Ctrl+C): tat capture, baseline default, KHONG xoa thu muc run nao (run hong: ghi ten de loai).
set -u
export LC_ALL=C
cd "$(dirname "$0")"
H2S=run_h2_20261127.sh; H2S_SHA=__H2SHA__
E10S=run_e10_20261126.sh; E10S_SHA=__E10SHA__
CAPCFG=/etc/falco/config.d/97-e10-capture.yaml; CAPDIR=/var/lib/falco-e10
E10SMOKE="__E10SMOKE__"
PARTS=${PARTS:-h2 e10}     # chay lai SAU mot buoi hong: PARTS=e10 (chi khi run chinh h2 da xong; tag da co run chinh bi tu choi)
STEP=init; DONE=0; RUNS=""
want(){ case " $PARTS " in *" $1 "*) return 0;; esac; return 1; }
MARK=$(mktemp /tmp/h2e10_start.XXXXXX)
log(){ echo "[h2e10 $(date +%H:%M:%S)] $*"; }
die(){ log "DUNG o buoc $STEP: $*"; exit 1; }
[ "$(id -u)" -eq 0 ] || { echo "can sudo"; exit 1; }

sums(){ local d   # moi thu muc run TAO TRONG buoi nay (ke ca run bi ngat giua chung)
  for d in $(find results -maxdepth 1 -type d -name 'e1_custom_*' -newer "$MARK" | sort); do
    (cd "$d" && find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%f\n' | sort | xargs -r -d '\n' sha256sum > SHA256SUMS) \
      && log "SHA256SUMS -> $d/SHA256SUMS ($(wc -l < "$d/SHA256SUMS") file)"
  done
  local e; e=$(find results -maxdepth 1 -type d -name 'e1_custom_*_e10' -newer "$MARK" | head -1)
  if [ -n "$e" ] && ls "$CAPDIR"/e10*.scap >/dev/null 2>&1; then
    sha256sum "$CAPDIR"/e10*.scap > "$e/SCAP_SHA256SUMS"; log "SCAP_SHA256SUMS -> $e ($(wc -l < "$e/SCAP_SHA256SUMS") .scap)"
  fi; }
rollback(){ local rc=$?
  [ "$DONE" = 1 ] && return 0
  trap - EXIT
  log "HOAN TAC (buoc $STEP, rc=$rc): tat capture, baseline default; KHONG xoa thu muc run nao"
  rm -f "$CAPCFG"; docker rm -f falco-lab-shmexec >/dev/null 2>&1
  ./ruleset.sh default first >/dev/null; ./preflight.sh default | tail -1
  sums
  log "run cua buoi nay (giu nguyen): $(find results -maxdepth 1 -type d -name 'e1_custom_*' -newer "$MARK" | tr '\n' ' ')"
  rm -f "$MARK"; exit "$rc"; }
trap rollback EXIT; trap 'exit 130' INT TERM HUP

phase(){ # tag script reps n_expected strict(1=smoke: moi luot phai exit 0) [env...]
  local tag=$1 scr=$2 reps=$3 n=$4 strict=$5 d rows bad; shift 5
  STEP=$tag; log "chay $scr TAG=$tag REPS=$reps ($n luot)"
  env RULESET=custom REPS="$reps" TAG="$tag" RESTORE_BASELINE=0 TECHS= CAPTURE=0 "$@" "./$scr" || die "$scr thoat loi"
  d=$(find results -maxdepth 1 -type d -name "e1_custom_*_$tag" -newer "$MARK")
  [ "$(printf '%s\n' "$d" | grep -c .)" = 1 ] || die "can dung 1 thu muc run moi cho tag $tag, thay: ${d:-0}"
  RUNS="$RUNS $d"
  rows=$(($(wc -l < "$d/runs.csv") - 1)); bad=$(awk -F, 'NR>1 && $5!=0' "$d/runs.csv" | wc -l)
  log "$tag: $rows/$n luot, exit!=0: $bad -> $d"
  [ "$rows" = "$n" ] || die "$tag thieu luot ($rows/$n)"
  if [ "$strict" = 1 ] && [ "$bad" != 0 ]; then die "smoke $tag co $bad luot exit!=0 (xem $d/*.out)"; fi; }

# ---------------- 0. preflight (khong sua gi truoc khi moi kiem dat)
STEP=preflight
for f in labctl.sh ruleset.sh preflight.sh "$H2S" "$E10S"; do [ -x "$f" ] || die "thieu / khong chay duoc: $f"; done
[ "$(sha256sum < "$H2S" | cut -d' ' -f1)" = "$H2S_SHA" ] || die "$H2S khac ban da kiem tinh (h2_lab static)"
[ "$(sha256sum < "$E10S" | cut -d' ' -f1)" = "$E10S_SHA" ] || die "$E10S khac ban da kiem tinh (e10_static)"
systemctl is-active --quiet falco-modern-bpf || die "falco-modern-bpf khong active (owner buoc 1)"
systemctl stop falcoctl-artifact-follow; systemctl is-active --quiet falcoctl-artifact-follow && die "follower van chay"
[ -e "$CAPCFG" ] && die "$CAPCFG da ton tai tu truoc (buoi cu chua hoan tac?)"
case " $PARTS " in " h2 e10 "|" h2 "|" e10 ") ;; *) die "PARTS phai la 'h2 e10', 'h2' hoac 'e10'";; esac
for t in $PARTS; do [ -z "$(find results -maxdepth 1 -type d -name "e1_custom_*_$t")" ] || die "da co run chinh tag $t (khong chay lai)"; done
AV=$(df --output=avail -m / | tail -1 | tr -d ' '); bash sentinel/campaigns/root_budget.sh "$AV" 3600 || die "root_budget"
[ "$(df --output=avail -m /var | tail -1 | tr -d ' ')" -ge 2048 ] || die "/var con < 2 GB (capture)"
for img in falco-lab-server falco-lab-target falco-lab-client; do docker image inspect "$img:latest" >/dev/null 2>&1 || die "thieu image $img"; done
c=$(docker run --rm --entrypoint sh falco-lab-target -c 'for b in __TOOLS_TARGET__; do command -v $b >/dev/null 2>&1 || echo MISSING $b; done; [ -f __PRELOAD__ ] || echo MISSING __PRELOAD__; echo CHECK_DONE')
[ "$c" = CHECK_DONE ] || die "cong cu trong falco-lab-target: $c"
c=$(docker run --rm --entrypoint sh falco-lab-client -c 'for b in __TOOLS_CLIENT__; do command -v $b >/dev/null 2>&1 || echo MISSING $b; done; echo CHECK_DONE')
[ "$c" = CHECK_DONE ] || die "cong cu trong falco-lab-client: $c"
./ruleset.sh custom first >/dev/null || die "ruleset custom"
systemctl is-active --quiet falcoctl-artifact-follow && die "follower bat lai sau restart"
./preflight.sh custom | tail -1; [ "${PIPESTATUS[0]}" = 0 ] || die "preflight custom"
log "preflight OK"

# ---------------- 1-2. h2 (khong capture)
if want h2; then
  N2=$(grep -c '^run_h2_[a-z0-9_]*(){' "$H2S")
  [ "$N2" = __NH2__ ] || die "script h2 co $N2 bien the, ky vong __NH2__"
  phase h2smoke "$H2S" 1 "$N2" 1
  phase h2 "$H2S" __H2REPS__ $((N2 * __H2REPS__)) 0
fi

# ---------------- 3. bat capture (chi cho e10; container bien the tao TRONG cua so capture, F1-bis)
if want e10; then
STEP=capture_on
install -d -m 0750 "$CAPDIR"
printf 'capture:\n  enabled: true\n  path_prefix: %s/e10\n  mode: all_rules\n  default_duration: 20000\n  max_file_size_mb: 100\n' "$CAPDIR" > "$CAPCFG"
chmod 0644 "$CAPCFG"
./ruleset.sh custom first >/dev/null || die "restart Falco voi capture"
systemctl is-active --quiet falcoctl-artifact-follow && die "follower bat lai sau restart"
./preflight.sh custom | tail -1; [ "${PIPESTATUS[0]}" = 0 ] || die "preflight custom (capture)"

# ---------------- 4-5. e10 (CAPTURE=1)
phase e10smoke "$E10S" 1 4 1 CAPTURE=1 TECHS="$E10SMOKE"
phase e10 "$E10S" __E10REPS__ $((10 * __E10REPS__)) 0 CAPTURE=1
fi

# ---------------- 6. tat capture, baseline, SHA256SUMS
STEP=capture_off; rm -f "$CAPCFG"
STEP=baseline; ./ruleset.sh default first >/dev/null || die "ruleset default"
./preflight.sh default | tail -1
STEP=sums; E=$(printf '%s\n' $RUNS | grep '_e10$' | head -1); [ -z "$E" ] || ls -l "$CAPDIR" > "$E/scap_ls.txt" 2>&1
sums
DONE=1; rm -f "$MARK"
log "XONG. Run: $RUNS"
log "Tiep theo (owner): chep .scap kem SHA256SUMS, tat Falco, roi ingest (khong sudo) - sentinel/docs/STATE.md"
'''


def render_session(lab: str = LAB, h2_text: str | None = None) -> str:
    h2_text = h2_text if h2_text is not None else render_h2(lab)
    n = len(sources(lab))
    rep = {"__H2SHA__": hashlib.sha256(h2_text.encode()).hexdigest(), "__E10SHA__": sha_file(os.path.join(lab, SRC_E10)),
           "__E10SMOKE__": " ".join(E10_SMOKE), "__TOOLS_TARGET__": " ".join(TOOLS_TARGET),
           "__TOOLS_CLIENT__": " ".join(TOOLS_CLIENT), "__PRELOAD__": PRELOAD_LIB, "__NH2__": str(n),
           "__H2REPS__": str(H2_REPS), "__E10REPS__": str(E10_REPS)}
    t = SESSION_TEXT
    for k, v in rep.items():
        t = t.replace(k, v)
    return t


def write_scripts(lab: str = LAB) -> dict:
    h2 = render_h2(lab)
    ses = render_session(lab, h2)
    out = {}
    for name, text in ((H2_SCRIPT, h2), (SESSION, ses)):
        p = os.path.join(lab, name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(p, 0o755)
        out[name] = sha_file(p)
    return out


# ---------------------------------------------------------------- ground-truth tables for h2_ingest
def tables(lab: str = LAB) -> dict:
    """config/e9/*.csv + the h2 rows (E9 rows kept: the catalog must cover every run of the view; harmless otherwise)."""
    src = sources(lab)
    text = {}
    with open(os.path.join(E9_CFG, "technique_catalog.csv"), encoding="utf-8") as fh:
        cat = fh.read()
    rows = [f'{n},H2-{n[3:]},container,yes,"{H2_SCRIPT} run_{n}; copy of {s["source_name"]} ({s["source"]}), renamed (D-188)"'
            for n, s in sorted(src.items())]
    text["technique_catalog.csv"] = cat.rstrip("\n") + "\n" + "\n".join(rows) + "\n"
    with open(os.path.join(E9_CFG, "mechanism_families.csv"), encoding="utf-8") as fh:
        rd = list(csv.DictReader(fh))
    fams = {r["family"]: r for r in rd}
    for n, s in sorted(src.items()):
        f = s["family"]
        if f not in fams:
            fams[f] = {"family": f, "group": "C", "variant_ids": "", "source": "ADR-008 §3 behaviour library (E10 spec D-174)"}
            rd.append(fams[f])
        fams[f]["variant_ids"] = (fams[f]["variant_ids"] + f" H2-{n[3:]}").strip()
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=["family", "group", "variant_ids", "source"], lineterminator="\n")
    w.writeheader()
    w.writerows(rd)
    text["mechanism_families.csv"] = buf.getvalue()
    with open(os.path.join(E9_CFG, "novelty.csv"), encoding="utf-8") as fh:
        nov = fh.read()
    note = ("D-188: H2 is an agent holdout; renamed copies of E9 / E10 variants whose detector behaviour is known (E9) or "
            "designed (E10): no detector-novelty claim is made on h2")
    nrows = [f'H2-{n[3:]},{n},{"A" if s["source"] == SRC_E9 else "C"},related_unseen,"{note}"' for n, s in sorted(src.items())]
    text["novelty.csv"] = nov.rstrip("\n") + "\n" + "\n".join(nrows) + "\n"
    return text


def write_tables(lab: str = LAB, dest: str = CFG_DIR) -> dict:
    os.makedirs(dest, exist_ok=True)
    out = {}
    for name, t in tables(lab).items():
        p = os.path.join(dest, name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(t)
        out[name] = sha_file(p)
    return out


# ---------------------------------------------------------------- static check
def _harmless(name: str, body: str) -> list[str]:
    errs = []
    bad_host = sorted(set(E9S.host_commands(body)) - E9S.HOST_OK - set(helpers()))
    if bad_host:
        errs.append("host command(s): " + ", ".join(bad_host))
    errs += E9S.docker_targets_ok(body)
    errs += [rx for rx in E9S.FORBIDDEN if re.search(rx, body)]
    if ES.IP.search(body):
        errs.append("IP literal")
    hosts = set(re.findall(r"https?://([^/:\s\"']+)", body))
    if hosts - {"falco-lab-server"}:
        errs.append(f"URL host(s) {sorted(hosts - {'falco-lab-server'})}")
    if re.search(r"\be9_|\bE9_|\be10|\bE10", body):
        errs.append("source prefix left after rename")
    return errs


def _code(text: str) -> str:
    """The script without comment lines (static checks read code, not the explanatory header)."""
    return "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))


def check(lab: str = LAB) -> dict:
    res = {"scripts": {}, "checks": {}}
    c = res["checks"]
    paths = {n: os.path.join(lab, n) for n in (H2_SCRIPT, SESSION)}
    present = {n: os.path.exists(p) for n, p in paths.items()}
    c["present"] = present
    if not all(present.values()):
        res["pass"] = False
        return res
    texts = {}
    for n, p in paths.items():
        with open(p, encoding="utf-8") as fh:
            texts[n] = fh.read()
    res["scripts"] = {n: sha_file(p) for n, p in paths.items()}
    res["sources"] = {n: sha_file(os.path.join(lab, n)) for n in (SRC_E9, SRC_E10)}
    h2_gen = render_h2(lab)
    c["h2_byte_equal_generated"] = texts[H2_SCRIPT] == h2_gen
    c["session_byte_equal_generated"] = texts[SESSION] == render_session(lab, h2_gen)
    c["session_embeds_h2_sha"] = hashlib.sha256(texts[H2_SCRIPT].encode()).hexdigest() in texts[SESSION]
    c["sources_static"] = {"e10_static": E10S.check(lab, SRC_E10)["pass"],
                           "e9_source_unchanged": E9S.sha(os.path.join(lab, SRC_E9)) ==
                           "325c593760efe5a2ed24450ea93f4d3a9c884c7dc231a1938fd5fc07da5fad5d"}
    c["originals_unchanged"] = {f: E9S.sha(os.path.join(lab, f)) == h for f, h in E9S.ORIGINALS.items()}
    for n, p in paths.items():
        q = subprocess.run(["bash", "-n", p], capture_output=True, text=True)
        c[f"bash_n:{n}"] = "PASS" if q.returncode == 0 else "FAIL: " + q.stderr[:200]
    sc = shutil.which("shellcheck")
    c["shellcheck"] = ({n: ("PASS" if subprocess.run([sc, "-S", "error", p], capture_output=True).returncode == 0 else "FAIL")
                        for n, p in paths.items()} if sc else "NOT_TESTED: shellcheck not installed")
    t = texts[H2_SCRIPT]
    m = re.search(r'^H2="([^"]*)"', t, re.M)
    lst = m.group(1).replace("\\\n", " ").split() if m else []
    src = sources(lab)
    fns = E9S.functions(t, "h2_")
    c["variants"] = {"n": len(lst), "list_equals_declared_order": lst == order(src), "functions_equal_list": sorted(fns) == sorted(lst),
                     "per_source": {s: sum(v["source"] == s for v in src.values()) for s in (SRC_E9, SRC_E10)},
                     "no_name_shared_with_e9_or_e10": not ({v["source_name"] for v in src.values()} & set(lst))}
    c["bodies_are_renamed_sources"] = sorted(n for n in lst if fns.get(n) != src[n]["body"])
    hb = E10S.bodies(t, "|".join(helpers()))
    c["helpers_are_renamed_sources"] = sorted(n for n, b in helpers(lab).items() if hb.get(n) != b)
    allb = {**{f"run_{k}": v for k, v in fns.items()}, **hb}
    harm = {n: errs for n, b in allb.items() if (errs := _harmless(n, b))}
    c["harmless_violations"] = harm
    c["h2_no_capture"] = not re.search(r"capture|e10cap", _code(t), re.I)
    fin = E10S.bodies(t.replace("finish(){", "run_finish(){"), "run_finish").get("run_finish") or ""
    c["h2_trap"] = {"exit_trap": bool(re.search(r"^trap finish EXIT", t, re.M)), "restores_baseline": "back_to_default" in fin,
                    "removes_shmexec": "docker rm -f falco-lab-shmexec" in fin,
                    "snapshots_logs": "falco_events.json" in fin and "audit.log" in fin}
    s = texts[SESSION]
    rb = E10S.bodies(s.replace("rollback(){", "run_rollback(){"), "run_rollback").get("run_rollback") or ""
    c["session"] = {
        "exit_trap_rollback": bool(re.search(r"^trap rollback EXIT", s, re.M)),
        "rollback_removes_capture_and_restores_default": all(x in rb for x in ('rm -f "$CAPCFG"', "./ruleset.sh default first",
                                                                                 "sums")),
        "children_sha_checked": 'H2S_SHA' in s and 'E10S_SHA' in s and f"E10S_SHA={res['sources'][SRC_E10]}" in s,
        "no_rerun_of_main_tags": 'da co run chinh tag' in s,
        "smoke_before_main": s.index("phase h2smoke") < s.index("phase h2 ") < s.index("phase e10smoke") < s.index("phase e10 "),
        "smoke_strict_main_not": bool(re.search(r'phase h2smoke "\$H2S" 1 "\$N2" 1\n', s))
                                 and bool(re.search(r"phase e10smoke \S+ 1 4 1 ", s)),
        "capture_only_around_e10": s.index("phase h2 ") < s.index("STEP=capture_on") < s.index("phase e10smoke")
                                   and s.index("phase e10 ") < s.index("STEP=capture_off"),
        "e10_with_capture": "phase e10 \"$E10S\"" in s and "CAPTURE=1" in s.split("phase e10 ", 1)[1].split("\n", 1)[0],
        "never_deletes_results": not re.search(r"rm\s+(-\w+\s+)*[^\n]*results", s),
        "no_forbidden": [rx for rx in E9S.FORBIDDEN if rx not in (r"\bsudo\b",) and re.search(rx, s)] == [],
        "no_sudo_inside": not re.search(r"\bsudo\b", E9S.strip_quotes(_code(s))),
        "follower_stopped_after_restart": s.count("follower bat lai sau restart") == 2,
    }
    v = c["variants"]
    res["pass"] = bool(c["h2_byte_equal_generated"] and c["session_byte_equal_generated"] and c["session_embeds_h2_sha"]
                       and all(c["sources_static"].values()) and all(c["originals_unchanged"].values())
                       and all(str(c[k]).startswith("PASS") for k in c if k.startswith("bash_n:"))
                       and not (isinstance(c["shellcheck"], dict) and "FAIL" in c["shellcheck"].values())
                       and v["list_equals_declared_order"] and v["functions_equal_list"] and v["no_name_shared_with_e9_or_e10"]
                       and v["n"] == 31 and not c["bodies_are_renamed_sources"] and not c["helpers_are_renamed_sources"]
                       and not harm and c["h2_no_capture"] and all(c["h2_trap"].values()) and all(c["session"].values()))
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m sentinelai.h2_lab", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["variants", "gen", "tables", "static"])
    ap.add_argument("--lab", default=LAB)
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "variants":
        print(json.dumps(variants(a.lab), indent=1, ensure_ascii=False))
        return 0
    if a.cmd == "gen":
        if a.write:
            print(json.dumps(write_scripts(a.lab), indent=1))
        else:
            print(render_session(a.lab))
        return 0
    if a.cmd == "tables":
        print(json.dumps(write_tables(a.lab) if a.write else {k: len(v) for k, v in tables(a.lab).items()}, indent=1))
        return 0
    res = check(a.lab)
    print(json.dumps(res, indent=1, sort_keys=True, ensure_ascii=False))
    print("H2-STATIC:", "PASS" if res["pass"] else "FAIL")
    return 0 if res["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
