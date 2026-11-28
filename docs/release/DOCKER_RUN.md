# Docker build + run — run by Hermes as the lab user (member of the `docker` group); Claude does not run these

Status: **TESTED 2026-11-28 by Hermes (D-204 + re-check on public `ed354f8` = v1.0.0, image `48d5036a97b9`, `--network none`, 3/3 REPRODUCED)**; the first run on `6f1aa17` (image `01c9d8a501aa`) also PASS (D-204). Same VM only; the
1.0.1 image is not rebuilt yet (D-205: code and docs changed, Dockerfile only in comments and the tag). The lab user is in the `docker` group, so no `sudo` is needed. Note: membership of the `docker` group is
root-equivalent on the host; Claude never uses it (project rule). These are the exact commands, the expected output and
how to undo. Run from `sentinel/` (or a clean clone of the public copy, see `tools/m4_verify_spec.md`). Nothing here
touches Falco, Auditd or the lab results.

```
docker build -t sentinelai:1.0.1 .
docker run --rm --network none -v "$PWD/release/data":/app/release/data:ro sentinelai:1.0.1
```

Expected (last lines of the run):
```
RELEASE-DATA MANIFEST: OK
VERIFY: REPRODUCED all reference subsets
VERIFY: REPRODUCED all reference subsets
CI-RUN: REPRODUCED
```
Exit code 0. Note the wall-clock time of both commands and keep the full output (it goes into the artifact checklist as
the next Docker run).

Possible failures: `pip install` needs network during the BUILD (only the run is `--network none`); the `make` apt
package is unpinned (Dockerfile comment). If a VERIFY line is missing, do not edit references — keep the output.

Rollback (removes only what the build created):
```
docker rmi sentinelai:1.0.1
docker image prune -f        # optional: dangling layers from this build
```
The base image `python:3.10.12-slim-bookworm@sha256:4d44…` stays cached; remove with `docker rmi` of that reference if
wanted.
