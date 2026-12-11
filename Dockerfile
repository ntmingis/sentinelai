# SentinelAI — reproducible environment (M4). STATUS: TESTED 2026-11-28 by Hermes (D-204 + re-check on public `ed354f8` = v1.0.0, image `48d5036a97b9`, `--network none`, 3/3 REPRODUCED);
# first run on `6f1aa17` (image `01c9d8a501aa`) also PASS. The 1.0.1 image is not rebuilt yet (D-205).
# Who runs it: the lab user is in the `docker` group, so Hermes builds and runs it as that user (no root needed);
# Claude never uses docker. Checklist with exact commands and expected output: tools/m4_verify_spec.md.
#
# Base image pinned by tag AND digest (digest looked up 2026-11-13 from the public Docker Hub registry for
# python:3.10.12-slim-bookworm; the lab venv runs Python 3.10.12). Python deps pinned in requirements.txt.
# The image holds code + pinned deps only — NO data. Two ways to run (data mounted read-only, no network):
#
#   docker build -t sentinelai:1.0.1 .
#   # (1) stranger, release package only (M4-a, default command):
#   docker run --rm --network none -v <package>:/app/release/data:ro sentinelai:1.0.1
#   # (2) lab owner, full pipeline from raw telemetry:
#   docker run --rm --network none \
#     -v <lab>/results:/lab/results:ro -v <lab>/rc4/runs_out:/lab/rc4/runs_out:ro \
#     -v <lab>/analysis:/lab/analysis:ro -v <lab>/sentinel/raw_recovery:/app/raw_recovery:ro \
#     sentinelai:1.0.1 make verify PY=python OUT=/tmp/out RESULTS=/lab/results E8RUNS=/lab/rc4/runs_out \
#     LEGACY=e1_custom_20261021_010337=/lab/analysis/e1_custom_20261021_010337_auditrecovered/audit.log
#
FROM python:3.10.12-slim-bookworm@sha256:4d440b214e447deddc0a94de23a3d97d28dfafdf125a8b4bb8073381510c9ee2

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONHASHSEED=0 LC_ALL=C.UTF-8 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
# make is the only OS package added (Debian bookworm package, version not pinned here: NOT TESTED)
RUN apt-get update && apt-get install -y --no-install-recommends make && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . .
RUN useradd -m -u 10001 sentinel && chown -R sentinel /app
USER sentinel

# reproduce-sample copies the package to /tmp/out/sample, refits the models, verifies both references
CMD ["make", "reproduce-sample", "PY=python", "OUT=/tmp/out"]
