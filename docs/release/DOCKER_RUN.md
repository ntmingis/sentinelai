# Docker build + run — run by Hermes as the lab user (member of the `docker` group); Claude does not run these

Status: `Dockerfile` written and pinned by digest; **NOT TESTED** (never built) until Hermes records the output as evidence
(D-204). The lab user is in the `docker` group, so no `sudo` is needed. Note: membership of the `docker` group is
root-equivalent on the host; Claude never uses it (project rule). These are the exact commands, the expected output and
how to undo. Run from `sentinel/` (or a clean clone of the public copy, see `tools/m4_verify_spec.md`). Nothing here
touches Falco, Auditd or the lab results.

```
docker build -t sentinelai:1.0.0 .
docker run --rm --network none -v "$PWD/release/data":/app/release/data:ro sentinelai:1.0.0
```

Expected (last lines of the run):
```
RELEASE-DATA MANIFEST: OK
VERIFY: REPRODUCED all reference subsets
VERIFY: REPRODUCED all reference subsets
CI-RUN: REPRODUCED
```
Exit code 0. Note the wall-clock time of both commands and keep the full output (it goes into the artifact checklist as
the first Docker run, D-204).

Possible failures: `pip install` needs network during the BUILD (only the run is `--network none`); the `make` apt
package is unpinned (Dockerfile comment). If a VERIFY line is missing, do not edit references — keep the output.

Rollback (removes only what the build created):
```
docker rmi sentinelai:1.0.0
docker image prune -f        # optional: dangling layers from this build
```
The base image `python:3.10.12-slim-bookworm@sha256:4d44…` stays cached; remove with `docker rmi` of that reference if
wanted.
