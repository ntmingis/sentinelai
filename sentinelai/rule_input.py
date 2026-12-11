"""D-073: read an UNTRUSTED rule directory safely (enterprise rule audit, Layer 0).

Guarantees (all tested in tests/test_audit_rules.py):
  - read-only: files are opened O_RDONLY | O_NOFOLLOW; nothing in the input directory is written, moved or executed;
    a sha256/size/mtime snapshot taken before and after the run must be identical (`check_unchanged`);
  - no symlinks anywhere under the root (file or directory) and no non-regular files: the run is refused;
  - every file stays inside the root after realpath; only `*.yaml` / `*.yml` are read, other files are listed as ignored;
  - limits: bytes per file, number of files, total bytes (`Limits`);
  - YAML: SafeLoader (no object construction) that additionally REJECTS anchors and aliases (no "billion laughs") and
    caps nesting depth. Falco rule files in practice use neither (the four pinned files: 0 anchors, depth <= 4).
"""
from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass

import yaml


class _FalcoLoader(yaml.SafeLoader):
    """SafeLoader that reads a bare `=` (YAML 1.1 'value' tag, e.g. `comps: [=, in]`) as the string "=",
    as Falco's yaml-cpp does."""


_FalcoLoader.add_constructor("tag:yaml.org,2002:value", lambda loader, node: loader.construct_scalar(node))
EXTENSIONS = (".yaml", ".yml")


@dataclass(frozen=True)
class Limits:
    max_file_bytes: int = 2_000_000
    max_files: int = 500
    max_total_bytes: int = 50_000_000
    max_depth: int = 32


class InputError(ValueError):
    """The input is refused as a whole (fail closed)."""


class YamlRejected(ValueError):
    """One file is not acceptable YAML for this tool (alias, anchor, depth, syntax)."""


def _inside(path: str, root: str) -> bool:
    return path == root or path.startswith(root + os.sep)


def discover(root: str, limits: Limits = Limits()) -> tuple[list[str], list[str]]:
    """(rule files as paths relative to root, sorted; ignored relative paths). Raises InputError on any symlink,
    non-regular file, escape from root or limit breach."""
    if os.path.islink(root):
        raise InputError("input root is a symlink")
    if not os.path.isdir(root):
        raise InputError("input is not a directory")
    real_root = os.path.realpath(root)
    files, ignored, problems, total = [], [], [], 0
    for d, dirs, names in os.walk(real_root, followlinks=False):
        for name in sorted(dirs):
            if os.path.islink(os.path.join(d, name)):
                problems.append(f"symlinked directory: {os.path.relpath(os.path.join(d, name), real_root)}")
        for name in sorted(names):
            p = os.path.join(d, name)
            rel = os.path.relpath(p, real_root)
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                problems.append(f"symlink: {rel}")
                continue
            if not stat.S_ISREG(st.st_mode):
                problems.append(f"not a regular file: {rel}")
                continue
            if not _inside(os.path.realpath(p), real_root):
                problems.append(f"escapes the input root: {rel}")
                continue
            if not name.lower().endswith(EXTENSIONS):
                ignored.append(rel)
                continue
            if st.st_size > limits.max_file_bytes:
                problems.append(f"file larger than {limits.max_file_bytes} bytes: {rel}")
                continue
            total += st.st_size
            files.append(rel)
    if len(files) > limits.max_files:
        problems.append(f"more than {limits.max_files} rule files")
    if total > limits.max_total_bytes:
        problems.append(f"more than {limits.max_total_bytes} bytes of rule files")
    if problems:
        raise InputError("; ".join(problems[:10]) + (f" (+{len(problems) - 10} more)" if len(problems) > 10 else ""))
    return sorted(files), sorted(ignored)


def read_bytes(root: str, rel: str, limits: Limits = Limits()) -> bytes:
    """Read one file without following a symlink planted after discovery (TOCTOU) and without exceeding the limit."""
    path = os.path.join(os.path.realpath(root), rel)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise InputError(f"not a regular file: {rel}")
        chunks, n = [], 0
        while True:
            b = os.read(fd, 1 << 16)
            if not b:
                break
            n += len(b)
            if n > limits.max_file_bytes:
                raise InputError(f"file grew beyond {limits.max_file_bytes} bytes while reading: {rel}")
            chunks.append(b)
        return b"".join(chunks)
    finally:
        os.close(fd)


class _SafeRuleLoader(_FalcoLoader):
    """SafeLoader + Falco's bare `=` + no anchors/aliases + bounded nesting."""
    max_depth = Limits().max_depth

    def __init__(self, stream):
        super().__init__(stream)
        self._depth = 0

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise YamlRejected("YAML aliases are not accepted")
        ev = self.peek_event()
        if getattr(ev, "anchor", None):
            raise YamlRejected("YAML anchors are not accepted")
        self._depth += 1
        try:
            if self._depth > self.max_depth:
                raise YamlRejected(f"YAML nesting deeper than {self.max_depth}")
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1


def load_yaml(data: bytes, limits: Limits = Limits()):
    """Parse one rule file. Raises YamlRejected for anything not acceptable (never executes anything)."""
    return _load(data, limits, False)[0]


def load_yaml_with_lines(data: bytes, limits: Limits = Limits()):
    """D-106: like `load_yaml` (same loader, same limits) plus, when the document is a top-level list, the 1-based
    (first, last) line span of each item; trailing blank / comment-only lines are not part of an item."""
    return _load(data, limits, True)


def _spans(node, lines: list[str]) -> list | None:
    if not isinstance(node, yaml.SequenceNode):
        return None
    out = []
    for child in node.value:
        first = child.start_mark.line + 1
        end = child.end_mark.line if child.end_mark.column == 0 else child.end_mark.line + 1
        last = max(first, end)
        while last > first and (not lines[last - 1].strip() or lines[last - 1].lstrip().startswith("#")):
            last -= 1
        out.append((first, last))
    return out


def _load(data: bytes, limits: Limits, with_lines: bool):
    loader_cls = type("_Bounded", (_SafeRuleLoader,), {"max_depth": limits.max_depth})
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise YamlRejected(f"not UTF-8: {e.reason}") from None
    loader = loader_cls(text)
    try:
        node = loader.get_single_node()
        docs = loader.construct_document(node) if node is not None else None
        return docs, (_spans(node, text.splitlines()) if with_lines and node is not None else None)
    except YamlRejected:
        raise
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark else ""
        raise YamlRejected(f"YAML syntax error{where}: {getattr(e, 'problem', None) or type(e).__name__}") from None
    except RecursionError:
        raise YamlRejected("YAML too deeply nested") from None
    finally:
        loader.dispose()


def snapshot(root: str, rels: list[str]) -> dict:
    """{rel: [sha256, size, mtime_ns]} for every file under root (rule files and ignored ones)."""
    out = {}
    real = os.path.realpath(root)
    for rel in rels:
        p = os.path.join(real, rel)
        st = os.lstat(p)
        h = hashlib.sha256()
        with open(p, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 16), b""):
                h.update(chunk)
        out[rel] = [h.hexdigest(), st.st_size, st.st_mtime_ns]
    return out


def check_unchanged(before: dict, after: dict) -> None:
    if before != after:
        changed = sorted(set(before) ^ set(after) | {k for k in set(before) & set(after) if before[k] != after[k]})
        raise InputError(f"input directory changed during the audit: {changed[:5]}")
