#!/bin/bash
# D-202 (Q-D181-1 = Q-D200-2, owner: highest-security option): build the SEPARATE public copy as ONE squashed commit on an
# orphan `main`, without touching this working repo or its history. No remote, never pushes (the first push is typed by
# the owner after Hermes checks it).
#   tools/build_public_copy.sh <private-commit> [dest]      # dest defaults to ~/lab/sentinel_public; must not exist
# Excluded from the public tree: out*/, raw_recovery/, rag/raw/, release/data/* (except NOTICE*),
# docs/report/author.PRIVATE.json, datasets/labels/*_key.json, and every ignored file (a fresh clone has none).
# The commit goes through the real tracked hook (identity scan + make test). Author / committer = "Minh Nguyen", UTC
# dates, and the email from SENTINEL_PUBLIC_EMAIL (D-203, Q-D202-1: a GitHub noreply address `<id>+<login>` at
# users.noreply.github.com, refused otherwise); unset = EMPTY email as in D-202. The address is never written into a
# tracked file (the login is on the private term list): it only reaches the public commit metadata.
# Local, git-ignored helpers for the gates (never committed): .venv symlink, rag/raw copied from this repo and checked with
# `rag_fetch verify`; SENTINEL_TERMS_FILE must point at the canonical term list.
set -euo pipefail
export LC_ALL=C
export TZ=UTC   # commit dates carry +0000, not the host time zone
SRC=$(cd "$(dirname "$0")/.." && pwd)
REV=${1:?usage: build_public_copy.sh <private-commit> [dest]}
DEST=${2:-$HOME/lab/sentinel_public}
: "${SENTINEL_TERMS_FILE:?set SENTINEL_TERMS_FILE to the canonical anonymization_terms.PRIVATE.txt}"
[ -e "$DEST" ] && { echo "refuse: $DEST exists" >&2; exit 2; }
EMAIL=${SENTINEL_PUBLIC_EMAIL:-}
NOREPLY_DOMAIN=users.noreply.github.com
if [ -n "$EMAIL" ] && ! [[ "$EMAIL" =~ ^[0-9]+\+[A-Za-z0-9-]+@${NOREPLY_DOMAIN//./\\.}$ ]]; then
  echo "refuse: SENTINEL_PUBLIC_EMAIL is not a GitHub noreply address" >&2; exit 2
fi
git -C "$SRC" rev-parse --verify -q "$REV^{commit}" >/dev/null || { echo "refuse: no commit $REV" >&2; exit 2; }

git clone -q --no-local --no-hardlinks "$SRC" "$DEST"
cd "$DEST"
git checkout -q --orphan main "$REV"
EXCL=$(git ls-files | grep -E '^(out[^/]*/|raw_recovery/|rag/raw/|docs/report/author\.PRIVATE\.json$|datasets/labels/[^/]*_key\.json$)|^release/data/' \
       | grep -vE '^release/data/NOTICE' || true)
if [ -n "$EXCL" ]; then
  echo "$EXCL" | xargs -d '\n' git rm -q --cached --
  echo "$EXCL" | xargs -d '\n' rm -f --
fi
echo "excluded tracked paths: $(echo -n "$EXCL" | grep -c . || true)"

# D-205 (v1.0.1): the agent files live at the private root because Claude Code reads CLAUDE.md there; in the public
# copy they are project history, so they move under docs/dev/ (links fixed; a README there says why).
mkdir -p docs/dev
git mv CLAUDE.md docs/dev/CLAUDE.md
git mv SENTINELAI_BRIEF.md docs/dev/SENTINELAI_BRIEF.md
git mv .claude docs/dev/claude
sed -i -e 's#](SENTINELAI_BRIEF\.md)#](docs/dev/SENTINELAI_BRIEF.md)#g' -e 's#](CLAUDE\.md)#](docs/dev/CLAUDE.md)#g' README.md
cat > docs/dev/README.md <<'EOF'
# docs/dev — development notes of the AI-assisted workflow (not needed to use or reproduce SentinelAI)

`CLAUDE.md`, `SENTINELAI_BRIEF.md` and `claude/` (the former `.claude/`) are the instructions the project's coding assistant read at the repository root during development; the public copy keeps them here as a record (D-205), unchanged.
EOF
git add docs/dev/README.md README.md
for f in CLAUDE.md SENTINELAI_BRIEF.md .claude; do [ ! -e "$f" ] || { echo "refuse: $f still at the root" >&2; exit 3; }; done

# D-205: refuse two tracked paths that differ only in letter case (rag/sources.tsv vs rag/SOURCES.tsv collided on
# case-insensitive file systems: macOS, Windows). Same check for the whole repo: tests/test_case_collision.py.
CASEDUP=$(git ls-files | tr '[:upper:]' '[:lower:]' | sort | uniq -d)
[ -z "$CASEDUP" ] || { echo "refuse: tracked paths collide when case is ignored:" >&2; echo "$CASEDUP" >&2; exit 3; }
echo "case-insensitive path collisions: 0"

ln -s "$SRC/.venv" .venv
printf '.venv\n' >> .git/info/exclude
mkdir -p rag/raw && cp -a "$SRC/rag/raw/." rag/raw/
git check-ignore -q rag/raw/attack_enterprise
.venv/bin/python -m sentinelai.rag_fetch verify
make -s install-hooks
.venv/bin/python -m sentinelai.hooks_check

# D-208 (Q-D204-1): one extra `make test` in the state a stranger's clone is in: NO rag/raw/ and a FAKE term list (the
# hook's own run above sees the real ones, which hid D-204's three failures). rag/raw is put back afterwards.
FAKE=$(mktemp -d)
printf 'org\texamplecorp\n' > "$FAKE/anonymization_terms.PRIVATE.txt"
mv rag/raw "$FAKE/raw_aside"
set +e
SENTINEL_TERMS_FILE="$FAKE/anonymization_terms.PRIVATE.txt" make -s test > "$FAKE/stranger_test.log" 2>&1
RC=$?
set -e
mv "$FAKE/raw_aside" rag/raw
tail -n 5 "$FAKE/stranger_test.log"
[ "$RC" -eq 0 ] || { echo "refuse: make test fails without rag/raw + with a fake term list (rc=$RC); log $FAKE/stranger_test.log" >&2; exit 4; }
echo "stranger-clone make test (no rag/raw, fake terms): PASS"
rm -rf "$FAKE"

git -c user.name="Minh Nguyen" -c user.email="$EMAIL" -c user.useConfigOnly=true commit -q -F - <<EOF
SentinelAI: public snapshot (single squashed commit)

Squashed, filtered copy of the private working tree. Excluded: out*/, raw_recovery/,
rag/raw/, release/data/* (except NOTICE), docs/report/author.PRIVATE.json,
datasets/labels/*_key.json and every ignored file. Sole author: Minh Nguyen.
AI assistance is disclosed in docs/report/AI_DECLARATION.md (D-270: no AI co-author trailer).
EOF

# keep only the squashed commit: no remote, no other refs, no reflog, no unreachable objects
git remote remove origin
git for-each-ref --format='%(refname)' | grep -vx 'refs/heads/main' | xargs -r -n1 git update-ref -d
git reflog expire --expire=now --all
git gc -q --prune=now
echo "PUBLIC: $(git rev-parse HEAD) tree $(git rev-parse 'HEAD^{tree}') from $(git -C "$SRC" rev-parse "$REV")"
echo "PUBLIC: commits $(git rev-list --all | wc -l), refs $(git for-each-ref | wc -l), remotes $(git remote | wc -l)"
echo "PUBLIC: author email $([ -n "$EMAIL" ] && echo "set (noreply, not printed)" || echo empty)"
