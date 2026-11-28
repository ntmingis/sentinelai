# M4 v1.0.x — bảng kiểm Hermes chạy (D-203 soạn, D-204 ghi bằng chứng)

Người chạy: **Hermes**, dưới user lab (có nhóm `docker`, không cần `sudo`). **Claude không chạy** docker, không push.
Mỗi lệnh chạy riêng, giữ mã thoát (`set -o pipefail` khi có `tee`), lưu toàn bộ đầu ra vào `~/m4_evidence/<bước>.log`
(ngoài repo). Trạng thái hiện tại của mọi mục dưới đây: **NOT TESTED** cho tới khi D-204 ghi bằng chứng.

Biến dùng chung (gõ một lần trong shell của Hermes):

```
set -o pipefail
PUB=~/lab/sentinel_public                       # bản public dựng ở D-203 (commit: dòng "hiện hành" trong docs/PUBLIC_EXPORT.md)
PRIV=<lab root>/sentinel                        # repo làm việc (riêng), chỉ để mount gói dữ liệu chỉ-đọc
EV=~/m4_evidence && mkdir -p "$EV"
```

Gói dữ liệu `release/data/` **không** có trong bản public (D-202); mọi bước cần gói đều mount / trỏ tới `$PRIV/release/data`
chỉ-đọc. Gói không bị dựng lại ở D-203 (MANIFEST ghi phiên bản đã dựng nó).

## 0. Bản public đúng commit, đúng metadata

```
git -C "$PUB" log --all --format='%H|%an|%ae|%cn|%ce|%ad' | tee "$EV/0_meta.log"; echo "rc=$?"
git -C "$PUB" remote | wc -l
git -C "$PUB" for-each-ref --format='%(refname)'
```
Kỳ vọng: **đúng 1 dòng** log; `%H` = commit public "hiện hành" trong `docs/PUBLIC_EXPORT.md` (repo riêng); tên tác giả và người
commit = `Group 8 — IAM302`; email tác giả = email người commit = địa chỉ noreply đã chọn ở Q-D202-1 (đuôi
`users.noreply.github.com`); ngày `+0000`. Số remote `0`; ref duy nhất `refs/heads/main`.

## 1. `history_scan` + quét danh tính trên bản public

```
cd "$PUB"
SENTINEL_TERMS_FILE=<lab root>/config/anonymization_terms.PRIVATE.txt \
  .venv/bin/python -m sentinelai.history_scan --reviewed config/history_scan_reviewed.tsv | tee "$EV/1a_history.log"; echo "rc=$?"
```
Kỳ vọng: `rc=0`, dòng cuối `HISTORY-SCAN: 1 commits, 0 blocking, 0 accepted (reviewed), 0 warn -> OK`. Thiếu
`SENTINEL_TERMS_FILE` thì lệnh dừng `FAIL-CLOSED: term list missing` (rc=1): đúng thiết kế, không phải lỗi bản public.

```
cd "$PUB"
SENTINEL_TERMS_FILE=<lab root>/config/anonymization_terms.PRIVATE.txt .venv/bin/python - <<'PY' | tee "$EV/1b_identity.log"; echo "rc=$?"
import subprocess, sys
from sentinelai import precommit as P
from sentinelai.identity_scan import default_scanner
files = subprocess.run(["git", "ls-files"], capture_output=True, text=True, check=True).stdout.split("\n")
files = [f for f in files if f]
texts, bad_paths = {}, P.blocked_paths(files)
for f in files:
    b = subprocess.run(["git", "show", f"HEAD:{f}"], capture_output=True).stdout
    try:
        texts[f] = b.decode("utf-8")
    except UnicodeDecodeError:
        pass
block, warn = P.identity_hits(texts, default_scanner())
print(f"files {len(files)}, text {len(texts)}, blocked paths {len(bad_paths)}, files with hits {len(block)}, warn {len(warn)}")
for p, k in block.items():
    print("HIT", p, sorted(k))            # kinds only, never values
sys.exit(1 if block or bad_paths else 0)
PY
```
Kỳ vọng: `rc=0`, `blocked paths 0, files with hits 0`. **D-207:** `default_scanner()` đọc thêm
`identity_allowlist.PRIVATE.txt` cạnh danh sách thuật ngữ (chỉ URL repo `github.com/<login>/sentinelai` và địa chỉ noreply);
vì vậy một `grep -ri <login>` thô trên bản public **có** hit, và chỉ được phép ở đúng URL đó trong `CITATION.cff`
(`repository-code`), `README.md`, `SECURITY.md` (cộng các tài liệu ghi lại D-207, nếu có). Hit ở chỗ khác = FAIL. Metadata commit (email noreply) **không** nằm trong phép quét này (cả
`history_scan` lẫn quét cây chỉ đọc nội dung file); bước 0 kiểm metadata.

## 2. Clone sạch bản public: `make reproduce-sample` và `make test`

```
rm -rf /tmp/m4_clone && git clone -q "$PUB" /tmp/m4_clone && cd /tmp/m4_clone
python3.10 -m venv .venv && .venv/bin/pip install -q -r requirements.txt -r requirements-dev.txt; echo "rc=$?"   # cần mạng
.venv/bin/python -m sentinelai.rag_fetch fetch; echo "rc=$?"                                                     # cần mạng
.venv/bin/python -m sentinelai.rag_fetch verify; echo "rc=$?"
```
Kỳ vọng: cả ba `rc=0`; `verify` in `OK all sources match sources_ledger.tsv`. (Không có mạng: chép `rag/raw/` từ `$PRIV` rồi chạy
`verify`; ghi rõ cách đã dùng.)

```
cd /tmp/m4_clone
make reproduce-sample SAMPLE="$PRIV/release/data" | tee "$EV/2a_reproduce.log"; echo "rc=$?"
grep -c '^RELEASE-DATA MANIFEST: OK' "$EV/2a_reproduce.log"
grep -c '^VERIFY: REPRODUCED' "$EV/2a_reproduce.log"
grep -c '^CI-RUN: REPRODUCED' "$EV/2a_reproduce.log"
```
Kỳ vọng: `rc=0`; đếm lần lượt `1`, `2`, `1`. `SAMPLE` chỉ được đọc (target chép gói sang `out/sample/` của clone).

```
cd /tmp/m4_clone
make test > "$EV/2b_test.log" 2>&1; echo "rc=$?"; tail -3 "$EV/2b_test.log"
```
Kỳ vọng: `rc=0`, dòng cuối `OK (skipped=N)`. Các test cần dữ liệu riêng / lịch sử riêng skip ngoài bố cục lab
(`tests/_private.py`); ghi lại N. Số test và N của lần dựng D-203 (chạy qua hook trong `$PUB`): `docs/PUBLIC_EXPORT.md`.

## 3. `docker build`

```
cd /tmp/m4_clone
docker build -t sentinelai:1.0.1 . > "$EV/3_build.log" 2>&1; echo "rc=$?"; tail -5 "$EV/3_build.log"
docker image inspect sentinelai:1.0.1 --format '{{.Id}} {{.Created}}' | tee -a "$EV/3_build.log"
```
Kỳ vọng: `rc=0`; image `sentinelai:1.0.1` tồn tại. Build cần mạng (`pip install`); ảnh gốc ghim
`python:3.10.12-slim-bookworm@sha256:4d440b21…`. `make` của apt không ghim phiên bản (ghi trong Dockerfile). `.dockerignore`
loại `.git`, `.venv`, `out`, `raw_recovery`, `rag/raw`, `release/data`, `.claude`, `**/*.PRIVATE.*`.

## 4. `docker run --network none`, gói dữ liệu mount `:ro`

```
docker run --rm --network none -v "$PRIV/release/data":/app/release/data:ro sentinelai:1.0.1 | tee "$EV/4_run.log"; echo "rc=$?"
grep -c '^RELEASE-DATA MANIFEST: OK' "$EV/4_run.log"
grep -c '^VERIFY: REPRODUCED all reference subsets' "$EV/4_run.log"
grep -c '^CI-RUN: REPRODUCED' "$EV/4_run.log"
```
Kỳ vọng: `rc=0`; đếm lần lượt `1`, **`2`**, **`1`** (2× `VERIFY: REPRODUCED` + 1× `CI-RUN: REPRODUCED`). Ghi thời gian chạy.
Thiếu một dòng VERIFY: **không** sửa tham chiếu; giữ log.

## 5. Dọn (chỉ thứ bước 3 tạo ra)

```
docker rmi sentinelai:1.0.1
rm -rf /tmp/m4_clone
```

## 6. Ghi bằng chứng (D-204)

Hermes gửi lại: sha256 của từng file `~/m4_evidence/*.log`, mã thoát từng bước, các số đếm, N skip, thời gian bước 3–4.
Claude ghi D-204, đổi Docker từ NOT TESTED sang VERIFIED (hoặc ghi lỗi), cập nhật bảng AE trong `docs/STATE.md` và
`docs/release/ARTIFACT_EVALUATION.md`. Push bản public lên repo GitHub **PRIVATE** (Q-D202-3) là việc của Hermes sau khi các
bước 0–4 đạt; chuyển public và xin DOI là việc của owner.
