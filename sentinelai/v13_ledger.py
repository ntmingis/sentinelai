"""v1.3 Sprint 1: evidence ledger.

Two layers, standard library only:

* a content-addressed, write-once object store: ``<root>/objects/<sha256[:2]>/<sha256>``;
* an append-only SQLite ledger (``<root>/ledger.sqlite3``; STRICT tables, WAL, foreign keys ON) whose schema lives in
  ``migrations/v13/0001_ledger.sql``.

Security properties (each has tests in ``tests/test_v13_ledger.py``):

* artifacts are verified against their sha256 on every read; a modified, missing or unknown object fails closed;
* bytes already stored under a hash are never overwritten;
* ``audit_event`` rows form a hash chain (``prev_hash`` / ``entry_hash``); triggers reject UPDATE/DELETE and
  ``verify_chain`` reports the first broken index when the file is edited around the triggers;
* a decision must cite ``evidence`` rows that exist;
* ``event.trust_class`` defaults to ``U``; ``T``/``D`` need an explicit trusted-path handle whose opening is audited;
* ``decision`` and ``audit_event`` accept only closed vocabularies, ids and sha256 digests, never raw payload text.

Limits: the chain alone cannot prove the tail was not cut. ``verify_chain`` compares against ``sqlite_sequence`` and an
optional external ``Anchor`` (count + entry hash, kept somewhere the ledger writer cannot edit). Anyone who can rewrite
the whole file and the anchor can forge history; this is tamper-*evidence*, not tamper-proofing.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional, Sequence

SCHEMA_VERSION = 1
GENESIS_HASH = "0" * 64
DB_NAME = "ledger.sqlite3"
DEFAULT_MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations" / "v13"

# ---- syntax (kept in step with the CHECK constraints in the migration) ------------------------------------------
_ID = re.compile(r"[a-z][a-z0-9]{0,15}-[A-Za-z0-9._:-]{1,111}")
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}")
_LOCATOR = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:#/-]{0,199}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_TS = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z")
_MEMBER = re.compile(r"[A-Za-z0-9._:-]{1,64}")
_MIGRATION_NAME = re.compile(r"[a-z0-9_]{1,64}")
_DETAIL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}")
_OBS_ID = re.compile(r"obs-[0-9a-f]{64}")
_TRACE_ID = re.compile(r"(?!0{32}$)[0-9a-f]{32}")
_SPAN_ID = re.compile(r"(?!0{16}$)[0-9a-f]{16}")
_TECHNIQUE = re.compile(r"T[0-9]{4}(?:\.[0-9]{1,3})?")
_SERVER_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")

SENSITIVITY = frozenset({"public", "internal", "secret", "pii"})
TRUST_CLASSES = frozenset({"T", "D", "U"})
EVIDENCE_STATUS = frozenset({"supported", "contradicted", "insufficient", "stale"})
TASK_KINDS = frozenset({"T1", "T2", "T3", "T4", "T5"})
VERDICTS = frozenset({"benign", "malicious", "needs_human_review", "inconclusive", "answered", "none_supported",
                      "no_action", "handoff", "isolate", "close_as_benign"})
HIGH_IMPACT_VERDICTS = frozenset({"isolate", "close_as_benign"})
CONFIDENCE = frozenset({"none", "low", "medium", "high"})
POLICY_RESULTS = frozenset({"allow", "deny", "needs_human_review"})
CANDIDATE_KINDS = frozenset({"none", "event", "technique", "action"})
CANDIDATE_ACTIONS = frozenset({"no_action", "close_as_benign", "isolate", "handoff"})
SET_REQUIRED_ACTIONS = frozenset({"no_action", "close_as_benign", "isolate"})   # R9: 'handoff' (K7 fallback) is exempt
ACTOR_TYPES = frozenset({"operator", "ledger", "agent", "policy", "tool", "ingest"})
AUDIT_ACTIONS = frozenset({
    "note.add", "artifact.put", "event.add", "evidence.add", "agent_run.add", "agent_run.end", "tool_call.add",
    "candidate_set.add", "decision.add", "policy_bundle.add", "policy_bundle.revoke", "trusted_path.open",
    # Sprint 2 (migration 0002)
    "quarantine.add", "ingest.report", "observed_run.add", "observed_call.add", "observed_content.add",
    # Sprint 3 (migration 0003)
    "policy_bundle.register", "run_manifest.add",
    # Sprint 4 (migration 0004)
    "egress.decide", "mcp_finding.add",
    # Sprint 5c (migration 0006): the two-layer memory; 'approval.grant' is an operator approval of a text
    "approval.grant", "memory.add", "memory.reject", "memory.tombstone", "memory.hash_mismatch",
    # Sprint 5d (D-285): the policy path binds a decision to its policy digest; a refused privileged append is itself logged
    "policy.allow", "audit.reject",
    # Response Safety Gate (dry-run): written only by ``add_response_record``
    "response.proposed", "response.decided", "response.would_execute",
    # Change assurance (read-only comparison): written only by ``add_access_record``
    "access.grant", "access.revoke", "access.evaluate",
    # Lab executor: written only by ``add_executor_record``
    "executor.intent", "executor.result", "executor.closed",
})
# D-285 (review P2): these cannot be appended through the public ``append_audit``. ``operator`` rows and ``approval.grant`` come only
# from the operator CLI (``v13_approve``), ``memory.*`` only from ``v13_memory``, ``policy.allow`` only from ``record_policy_allow``.
PRIVILEGED_ACTORS = frozenset({"operator"})
PRIVILEGED_ACTIONS = frozenset({"approval.grant", "policy.allow", "audit.reject"})
PRIVILEGED_ACTION_PREFIXES = ("memory.",)
# D-291 (WP1): the public ``append_audit`` is deny-by-default. Only these free-form actions may be appended by a caller;
# every action the ledger emits itself (``decision.add``, ``artifact.put``, ...) comes only from its own write method,
# so a writer cannot chain a forged or duplicate event for an existing object.
APPEND_AUDIT_ACTIONS = frozenset({"note.add"})

BUNDLE_CONTENT_TYPE = "application/x-sentinel-policy-bundle-v1+json"   # migration 0003 triggers hard-code these two
MANIFEST_CONTENT_TYPE = "application/x-sentinel-run-manifest-v1+json"
MCP_INVENTORY_CONTENT_TYPE = "application/x-sentinel-mcp-inventory-v1+json"   # migration 0004 trigger hard-codes this
RESPONSE_CONTENT_TYPE = "application/x-sentinel-response-record-v1+json"
ACCESS_CONTENT_TYPE = "application/x-sentinel-access-record-v1+json"
EXECUTOR_CONTENT_TYPE = "application/x-sentinel-executor-record-v1+json"
EXECUTOR_STAGES = ("intent", "result", "closed")
RESPONSE_STAGES = ("proposed", "decided", "would_execute")   # v1 is dry-run: no stage says that something was executed
EGRESS_PROVIDER_KINDS = frozenset({"local_allowlisted", "cloud", "unknown"})
EGRESS_REASONS = frozenset({"ok", "external_api_locked", "unknown_provider", "endpoint_not_allowlisted", "secret_class",
                            "residual_secret", "residual_identifier", "unsupported_payload_type", "empty_payload"})
MCP_FINDING_CODES = frozenset({"fs_root_home", "fs_root_system", "token_passthrough_suspect", "secret_literal_in_config",
                               "remote_http_plaintext", "unpinned_package", "shell_wrapper",
                               "dangerous_command_pattern",
                               "wrapper_chain_unresolved", "unknown_config_key"})   # D-277: R12, R13
MCP_SEVERITIES = frozenset({"low", "medium", "high", "critical"})
MCP_CITE_IDS = frozenset({"MCPBP-TOKEN-PASSTHROUGH", "MCPBP-LOCAL-STARTUP-COMMAND", "MCPBP-DANGEROUS-PATTERNS",
                          "MCPBP-SENSITIVE-LOCATIONS", "MCPBP-ENFORCE-HTTPS", "MCPAZ-TOKEN-THEFT"})
ADAPTERS = frozenset({"falco", "auditd", "otel_genai"})
QUARANTINE_REASONS = frozenset({"parse_error", "unknown_field", "schema_invalid", "unsupported_operation", "not_genai",
                                "missing_required", "orphan_tool_call", "duplicate_span", "no_syscall_record"})
CONTENT_ATTRS = frozenset({"gen_ai.input.messages", "gen_ai.output.messages", "gen_ai.system_instructions",
                           "gen_ai.tool.definitions", "gen_ai.tool.call.arguments", "gen_ai.tool.call.result"})
REPORT_COUNTERS = frozenset({"unmapped_type", "unknown_wrapper_field", "nonconforming_name:gen_ai.agent.name",
                             "nonconforming_name:gen_ai.tool.name", "nonconforming_name:gen_ai.provider.name",
                             "nonconforming_name:gen_ai.request.model"})


class LedgerError(Exception):
    """Any refused or failed ledger operation (fail closed)."""


class IntegrityError(LedgerError):
    """Stored data does not match its recorded hash, or is missing."""


class HashMismatch(IntegrityError):
    """Caller-asserted sha256 differs from the sha256 of the bytes."""


class MigrationError(LedgerError):
    """Migration failed or was edited after being applied."""


class SnapshotError(LedgerError):
    """``Ledger.open_snapshot`` refused. ``reason`` is a closed code; ``str()`` is the code, never a path or text
    from the ledger. ``status`` holds the ``migration_status`` result when the schema state was the reason."""

    def __init__(self, reason: str, status: Optional[dict] = None):
        super().__init__(reason)
        self.reason = reason
        self.status = status


class LedgerNotFound(SnapshotError):
    """The ledger directory or its database file does not exist or is the wrong kind of file (a usage error)."""

    def __init__(self, reason: str = "ledger_not_found", status: Optional[dict] = None):
        super().__init__(reason, status)


@dataclass(frozen=True)
class Anchor:
    """External witness of the chain: the entry hash of audit row number ``count`` (1-based)."""
    count: int
    entry_hash: str


@dataclass(frozen=True)
class ChainResult:
    ok: bool
    break_index: Optional[int]  # 0-based position (audit_id order) of the first row that fails; None when ok
    checked: int
    reason: Optional[str] = None


class TrustedPath:
    """Handle that authorises writing ``trust_class`` T/D. Obtain it only from ``Ledger.trusted_path``."""
    __slots__ = ("_owner", "_active", "reason")

    def __init__(self, owner: object, reason: str):
        self._owner = owner
        self._active = True
        self.reason = reason


# ---- helpers --------------------------------------------------------------------------------------------------
def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canon(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _need(rx: re.Pattern, value: Any, name: str) -> str:
    if not isinstance(value, str) or rx.fullmatch(value) is None:
        raise LedgerError(f"invalid {name}")
    return value


def _opt(rx: re.Pattern, value: Any, name: str) -> Optional[str]:
    return None if value is None else _need(rx, value, name)


def _enum(allowed: frozenset, value: Any, name: str) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise LedgerError(f"invalid {name}")
    return value


def _ids(values: Any, rx: re.Pattern, name: str, *, non_empty: bool = False) -> str:
    if not isinstance(values, (list, tuple)) or len(values) > 10000:
        raise LedgerError(f"invalid {name}")
    if non_empty and not values:
        raise LedgerError(f"{name} must not be empty")
    for v in values:
        _need(rx, v, name)
    if len(set(values)) != len(values):
        raise LedgerError(f"duplicate entries in {name}")
    return json.dumps(list(values), separators=(",", ":"))


def _egress_row_digest(egress_id: int, vals: tuple) -> str:
    """sha256 of the canonical row ``(egress_id, run_id, payload_digest, source_class, payload_class, provider_kind,
    decision, reason, policy_digest, decided_at)``."""
    return _sha256(_canon((egress_id,) + tuple(vals)).encode("ascii"))


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _entry_hash(prev_hash: str, f: dict) -> str:
    return _sha256(_canon({"prev_hash": prev_hash, **f}).encode("ascii"))


_AUDIT_FIELDS = ("run_id", "actor_type", "action", "object_id", "before_digest", "after_digest", "policy_digest",
                 "timestamp", "schema_version")


# ---- migrations -----------------------------------------------------------------------------------------------
def apply_migrations(conn: sqlite3.Connection, migrations_dir: Optional[Path] = None, *,
                     now: Optional[str] = None) -> list[int]:
    """Apply pending ``NNNN_name.sql`` files in order, each atomically. Returns the versions applied.

    Forward-only: a recorded migration whose file now hashes differently is refused, never re-applied.
    ``conn`` must be in autocommit mode (``isolation_level=None``).
    """
    d = Path(migrations_dir) if migrations_dir is not None else DEFAULT_MIGRATIONS_DIR
    files = sorted(p for p in d.glob("[0-9][0-9][0-9][0-9]_*.sql") if p.is_file())
    if not files:
        raise MigrationError(f"no migrations found in {d.name}")
    have_table = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migration'").fetchone()
    recorded = ({v: s for v, s in conn.execute("SELECT version, sha256 FROM schema_migration")}
                if have_table else {})
    applied: list[int] = []
    for p in files:
        version = int(p.name[:4])
        name = p.stem[5:]
        if _MIGRATION_NAME.fullmatch(name) is None:  # R4: the name is interpolated into SQL below
            raise MigrationError(f"migration {version:04d}: file name must match [a-z0-9_]{{1,64}}")
        sql_bytes = p.read_bytes()
        digest = _sha256(sql_bytes)
        if version in recorded:
            if recorded[version] != digest:
                raise MigrationError(f"migration {version:04d} was edited after being applied")
            continue
        try:
            sql = sql_bytes.decode("utf-8")
            record = ("INSERT INTO schema_migration(version, name, sha256, applied_at) VALUES("
                      f"{version}, '{name}', '{digest}', '{now or _utc_now()}');")
            conn.executescript(f"BEGIN IMMEDIATE;\n{sql}\n{record}\nCOMMIT;")
        except (sqlite3.Error, UnicodeDecodeError) as e:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise MigrationError(f"migration {version:04d} failed: {e}") from e
        recorded[version] = digest
        applied.append(version)
    return applied


def migration_status(conn: sqlite3.Connection, migrations_dir: Optional[Path] = None) -> dict:
    """Read-only twin of ``apply_migrations``: which migrations are applied, pending, unknown to this code, or edited.

    Sees exactly the files ``apply_migrations`` sees (same glob, same name rule, same hash). ``status`` is ``edited`` when a
    recorded migration's file hashes differently, else ``newer`` when the database records a version this code has no file
    for, else ``pending`` when a file has not been applied, else ``current``. Nothing is written."""
    d = Path(migrations_dir) if migrations_dir is not None else DEFAULT_MIGRATIONS_DIR
    files = sorted(p for p in d.glob("[0-9][0-9][0-9][0-9]_*.sql") if p.is_file())
    if not files:
        raise MigrationError(f"no migrations found in {d.name}")
    have_table = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migration'").fetchone()
    recorded = ({v: s for v, s in conn.execute("SELECT version, sha256 FROM schema_migration")}
                if have_table else {})
    known: list[int] = []
    edited = False
    for p in files:
        version = int(p.name[:4])
        if _MIGRATION_NAME.fullmatch(p.stem[5:]) is None:
            raise MigrationError(f"migration {version:04d}: file name must match [a-z0-9_]{{1,64}}")
        known.append(version)
        if version in recorded and recorded[version] != _sha256(p.read_bytes()):
            edited = True
    pending = [v for v in known if v not in recorded]
    newer = [v for v in recorded if v not in known]
    status = "edited" if edited else "newer" if newer else "pending" if pending else "current"
    return {"status": status, "versions": sorted(recorded), "pending": pending}


SNAPSHOT_MAX_BYTES = 1 << 30   # database + WAL copied by ``Ledger.open_snapshot`` (proposed cap, spec 5.7)
_COPY_CHUNK = 1 << 20


def _snapshot_file_kind(path: Path) -> Optional[os.stat_result]:
    """``None`` when ``path`` does not exist; the ``lstat`` result otherwise."""
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None


def _snapshot_fingerprint(path: Path, dst: Optional[Path], budget: list) -> tuple:
    """``(size, mtime_ns, sha256)`` of the bytes read from ``path`` (no symlink followed); copies them to ``dst`` when
    given. ``budget`` is a one-element list holding the bytes still allowed."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    h = hashlib.sha256()
    out = open(dst, "wb") if dst is not None else None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SnapshotError("ledger_symlink")
        while True:
            chunk = os.read(fd, _COPY_CHUNK)
            if not chunk:
                break
            budget[0] -= len(chunk)
            if budget[0] < 0:
                raise SnapshotError("size_cap")
            h.update(chunk)
            if out is not None:
                out.write(chunk)
        return (st.st_size, st.st_mtime_ns, h.hexdigest())
    finally:
        os.close(fd)
        if out is not None:
            out.close()


def has_room(root: "os.PathLike[str] | str", size: int = 1 << 20) -> None:
    """``OSError`` when ``size`` bytes could not be stored beside the ledger now: full, read-only, broken or not ours. The file has no name and is
    gone when it is closed, also when the program is killed. The blocks are really taken: free space as the system counts it is only a promise."""
    fd = os.open(root, os.O_TMPFILE | os.O_WRONLY | os.O_CLOEXEC, 0o600)
    try:
        os.posix_fallocate(fd, 0, size)
    finally:
        os.close(fd)


# ---- ledger ---------------------------------------------------------------------------------------------------
class Ledger:
    _read_only = False          # ``open_snapshot`` sets True on the instance: ``_tx`` and ``_write_object`` then refuse
    _snapshot_dir: Optional[str] = None

    @classmethod
    def open_snapshot(cls, root: "os.PathLike[str] | str", *, migrations_dir: Optional[Path] = None, clock=None,
                      temp: Optional[str] = None, _after_copy_hook=None) -> "Ledger":
        """Open a ledger READ-ONLY without touching it (Sprint 6). Nothing is created, migrated or checkpointed in ``root``.

        The database (and its ``-wal``, if any) is copied into a private temporary directory after a fingerprint, the
        fingerprint is taken again after the copy (a change means ``ledger_changed_during_snapshot``), and the COPY is opened
        with ``query_only``. The schema must be current: pending, newer and edited migrations are refused. Objects are read
        from ``root`` itself and hash-verified on every read. ``close()`` removes the copy. Refusals are ``SnapshotError``
        (closed ``reason``); a missing or wrong-kind path is ``LedgerNotFound``. ``temp`` is where the copy goes: in memory
        (``/dev/shm``) no full disk can keep anybody from reading (D-324)."""
        root_p = Path(root)
        try:
            st = os.lstat(root_p)
        except OSError:
            raise LedgerNotFound() from None
        if stat.S_ISLNK(st.st_mode):
            raise SnapshotError("ledger_symlink")
        if not stat.S_ISDIR(st.st_mode):
            raise LedgerNotFound()
        db, wal = root_p / DB_NAME, root_p / (DB_NAME + "-wal")
        if _snapshot_file_kind(root_p / (DB_NAME + "-journal")) is not None:
            raise SnapshotError("unexpected_journal")
        db_st = _snapshot_file_kind(db)
        if db_st is None:
            raise LedgerNotFound()
        if stat.S_ISLNK(db_st.st_mode):
            raise SnapshotError("ledger_symlink")
        if not stat.S_ISREG(db_st.st_mode):
            raise LedgerNotFound()
        wal_st = _snapshot_file_kind(wal)
        if wal_st is not None and not stat.S_ISREG(wal_st.st_mode):
            raise SnapshotError("ledger_symlink")          # a symlink or any non-plain file
        snap = tempfile.mkdtemp(prefix="sentinel-ro-", dir=temp)
        conn = None
        try:
            budget = [SNAPSHOT_MAX_BYTES]
            try:
                before = {DB_NAME: _snapshot_fingerprint(db, Path(snap) / DB_NAME, budget)}
                if wal_st is not None:
                    before[DB_NAME + "-wal"] = _snapshot_fingerprint(wal, Path(snap) / (DB_NAME + "-wal"), budget)
            except OSError:      # replaced or removed between the lstat above and the open (O_NOFOLLOW: ELOOP)
                raise SnapshotError("ledger_changed_during_snapshot") from None
            if _after_copy_hook is not None:
                _after_copy_hook()
            after = {}
            for name in before:
                try:
                    after[name] = _snapshot_fingerprint(root_p / name, None, [SNAPSHOT_MAX_BYTES])
                except OSError:
                    after[name] = None
            if _snapshot_file_kind(wal) is not None and (DB_NAME + "-wal") not in before:
                after[DB_NAME + "-wal"] = None          # a WAL appeared while we copied
            if after != before:
                raise SnapshotError("ledger_changed_during_snapshot")
            conn = sqlite3.connect(str(Path(snap) / DB_NAME), isolation_level=None)
            conn.execute("PRAGMA query_only=ON")
            conn.execute("PRAGMA trusted_schema=OFF")
            conn.execute("PRAGMA temp_store=MEMORY")
            try:
                status = migration_status(conn, migrations_dir)
            except sqlite3.Error:
                raise SnapshotError("db_corrupt") from None
            if status["status"] != "current":
                reason = {"edited": "migration_edited", "newer": "schema_newer", "pending": "schema_pending"}[status["status"]]
                raise SnapshotError(reason, status)
        except BaseException:
            if conn is not None:
                conn.close()
            shutil.rmtree(snap, ignore_errors=True)
            raise
        self = cls.__new__(cls)
        self.root = root_p
        self._clock = clock or _utc_now
        self._owner = object()
        self._tx_depth = 0
        self.conn = conn
        self._read_only = True
        self._snapshot_dir = snap
        return self

    def __init__(self, root: "os.PathLike[str] | str", *, migrations_dir: Optional[Path] = None, clock=None, create: bool = True):
        """``create=False`` for whoever needs what is in it: a disk that is not mounted must not look like an empty ledger (D-324)."""
        self.root = Path(root)
        if not create:
            if not os.path.lexists(self.root / DB_NAME):
                raise LedgerNotFound()
            with contextlib.closing(sqlite3.connect(str(self.root / DB_NAME), timeout=30)) as conn:      # nor may a file with nothing in it (review of 5f9ad9b)
                if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migration'").fetchone() is None:
                    raise LedgerNotFound()
        self._clock = clock or _utc_now
        self._owner = object()
        self._tx_depth = 0
        (self.root / "objects").mkdir(parents=True, exist_ok=True)
        if not os.path.lexists(self.root / DB_NAME):
            self._create_database(migrations_dir)
        self.conn = sqlite3.connect(str(self.root / DB_NAME), isolation_level=None, timeout=30)
        try:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA foreign_keys=ON")
            self.conn.execute("PRAGMA synchronous=FULL")
            self.conn.execute("PRAGMA recursive_triggers=ON")   # D-285: REPLACE then fires the *_no_delete triggers (0007 guards the other connections)
            apply_migrations(self.conn, migrations_dir, now=self._clock())
        except BaseException:
            self.conn.close()
            raise

    def _create_database(self, migrations_dir: Optional[Path]) -> None:
        """D-300 (F1): build a new ledger completely in a private ``.init-*`` directory, then link it to its name. A process
        killed on the way leaves no ledger (at worst a stale ``.init-*`` directory), never a half-migrated one that every
        later run refuses. If another process linked its ledger first, that one is used."""
        tmp = tempfile.mkdtemp(dir=self.root, prefix=".init-")
        try:
            new = os.path.join(tmp, DB_NAME)
            conn = sqlite3.connect(new, isolation_level=None)
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=FULL")
                apply_migrations(conn, migrations_dir, now=self._clock())
            finally:
                conn.close()                    # the last connection checkpoints and removes the WAL
            with contextlib.suppress(FileExistsError):
                os.link(new, self.root / DB_NAME)
            fd = os.open(self.root, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def close(self) -> None:
        self.conn.close()
        snap, self._snapshot_dir = self._snapshot_dir, None
        if snap is not None:
            shutil.rmtree(snap, ignore_errors=True)

    # -- transactions
    @contextlib.contextmanager
    def _tx(self) -> Iterator[None]:
        if self._read_only:
            raise LedgerError("read-only ledger")
        if self._tx_depth:  # nested inside batch(): the outermost transaction commits or rolls back everything
            self._tx_depth += 1
            try:
                yield
            except sqlite3.Error as e:
                raise LedgerError(f"rejected by database: {e}") from e
            finally:
                self._tx_depth -= 1
            return
        try:
            self.conn.execute("BEGIN IMMEDIATE")
        except sqlite3.Error as e:
            raise LedgerError(f"cannot start transaction: {e}") from e
        self._tx_depth = 1
        try:
            yield
        except LedgerError:
            self.conn.execute("ROLLBACK")
            raise
        except sqlite3.Error as e:
            self.conn.execute("ROLLBACK")
            raise LedgerError(f"rejected by database: {e}") from e
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise
        else:
            self.conn.execute("COMMIT")
        finally:
            self._tx_depth = 0

    def batch(self):
        """Group several ``add_*`` / ``put_artifact`` calls into ONE atomic transaction (all or nothing)."""
        return self._tx()

    # -- object store
    def _object_path(self, digest: str) -> Path:
        _need(_DIGEST, digest, "sha256")
        return self.root / "objects" / digest[:2] / digest

    def _check_object_dirs(self, final: Path) -> None:
        """R3: neither ``objects/`` nor ``objects/<xx>/`` may be a symlink, and the resolved path must stay inside."""
        objects = self.root / "objects"
        for d in (objects, final.parent):
            try:
                st = os.lstat(d)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(st.st_mode):
                raise IntegrityError("object store directory is a symlink")
        try:
            final.resolve().relative_to(objects.resolve())
        except ValueError:
            raise IntegrityError("object path escapes the object store") from None

    @staticmethod
    def _read_object(path: Path) -> bytes:
        try:
            # O_NONBLOCK: a FIFO cannot block the open (D-300); the type is checked on the descriptor, not on the path
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        except OSError as e:
            raise IntegrityError("object missing or unreadable") from e
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise IntegrityError("object is not a regular file")
        with os.fdopen(fd, "rb") as fh:
            return fh.read()

    def _write_object(self, digest: str, data: bytes) -> None:
        if self._read_only:
            raise LedgerError("read-only ledger")
        final = self._object_path(digest)
        self._check_object_dirs(final)
        if final.is_symlink():
            raise IntegrityError("object path is a symlink")
        if final.exists():
            if self._read_object(final) != data:
                raise IntegrityError("object exists with different bytes; refusing to overwrite")
            return
        final.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=final.parent, prefix=".tmp-")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o444)
            try:
                os.link(tmp, final)  # fails if it appeared meanwhile: write-once
            except FileExistsError:
                if self._read_object(final) != data:
                    raise IntegrityError("object exists with different bytes; refusing to overwrite") from None
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)

    def put_artifact(self, data: bytes, *, source_id: str, content_type: str, sensitivity: str, parser_version: str,
                     collected_at: Optional[str] = None, expected_sha256: Optional[str] = None) -> str:
        """Store ``data`` under its sha256 and register it. Idempotent for identical bytes. Returns the sha256."""
        if not isinstance(data, (bytes, bytearray)):
            raise LedgerError("artifact data must be bytes")
        data = bytes(data)
        digest = _sha256(data)
        if expected_sha256 is not None and _need(_DIGEST, expected_sha256, "expected_sha256") != digest:
            raise HashMismatch("bytes do not match the asserted sha256")
        source_id = _need(_ID, source_id, "source_id")
        content_type = _need(_TOKEN, content_type, "content_type")
        sensitivity = _enum(SENSITIVITY, sensitivity, "sensitivity")
        parser_version = _need(_TOKEN, parser_version, "parser_version")
        collected_at = _need(_TS, collected_at or self._clock(), "collected_at")
        self._write_object(digest, data)
        with self._tx():
            if self.conn.execute("SELECT 1 FROM artifact WHERE artifact_id=?", (digest,)).fetchone():
                return digest
            self.conn.execute(
                "INSERT INTO artifact(artifact_id, sha256, source_id, collected_at, content_type, sensitivity, "
                "storage_uri, parser_version, schema_version) VALUES(?,?,?,?,?,?,?,?,?)",
                (digest, digest, source_id, collected_at, content_type, sensitivity,
                 f"objects/{digest[:2]}/{digest}", parser_version, SCHEMA_VERSION))
            self._audit_locked("ledger", "artifact.put", digest, after=digest)
        return digest

    def verify_artifact(self, sha256: str) -> bool:
        """True if the registered object still hashes to ``sha256``; otherwise raises (fail closed)."""
        self._read_verified(sha256)
        return True

    def get_artifact(self, sha256: str) -> bytes:
        """Return the bytes, verified against the hash on every read."""
        return self._read_verified(sha256)

    def _read_verified(self, sha256: str) -> bytes:
        path = self._object_path(sha256)  # validates syntax before touching the filesystem
        self._check_object_dirs(path)
        if not self.conn.execute("SELECT 1 FROM artifact WHERE artifact_id=?", (sha256,)).fetchone():
            raise IntegrityError("artifact is not registered")
        data = self._read_object(path)
        if _sha256(data) != sha256:
            raise IntegrityError("stored bytes do not match the recorded sha256")
        return data

    # -- audit chain
    def _audit_locked(self, actor_type: str, action: str, object_id: str, *, run_id: Optional[str] = None,
                      before: Optional[str] = None, after: Optional[str] = None, policy: Optional[str] = None,
                      timestamp: Optional[str] = None) -> None:
        f = {
            "run_id": _opt(_ID, run_id, "run_id"),
            "actor_type": _enum(ACTOR_TYPES, actor_type, "actor_type"),
            "action": _enum(AUDIT_ACTIONS, action, "action"),
            "object_id": object_id if (isinstance(object_id, str) and _DIGEST.fullmatch(object_id))
            else _need(_ID, object_id, "object_id"),
            "before_digest": _opt(_DIGEST, before, "before_digest"),
            "after_digest": _opt(_DIGEST, after, "after_digest"),
            "policy_digest": _opt(_DIGEST, policy, "policy_digest"),
            "timestamp": _need(_TS, timestamp or self._clock(), "timestamp"),
            "schema_version": SCHEMA_VERSION,
        }
        row = self.conn.execute("SELECT entry_hash FROM audit_event ORDER BY audit_id DESC LIMIT 1").fetchone()
        prev = row[0] if row else GENESIS_HASH
        entry = _entry_hash(prev, f)
        self.conn.execute(
            "INSERT INTO audit_event(run_id, actor_type, action, object_id, before_digest, after_digest, "
            "policy_digest, timestamp, prev_hash, entry_hash, schema_version) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (f["run_id"], f["actor_type"], f["action"], f["object_id"], f["before_digest"], f["after_digest"],
             f["policy_digest"], f["timestamp"], prev, entry, SCHEMA_VERSION))

    def append_audit(self, *, run_id: Optional[str], actor_type: str, action: str, object_id: str,
                     before_digest: Optional[str], after_digest: Optional[str], policy_digest: Optional[str],
                     timestamp: Optional[str] = None) -> None:
        """Append one audit event. D-285: ``operator`` rows and the privileged actions (``approval.grant``, ``policy.allow``,
        ``memory.*``) are refused here: the refusal is itself recorded (``audit.reject``, digest only) and raises.
        D-291: deny by default, any action outside ``APPEND_AUDIT_ACTIONS`` is refused the same way."""
        if (actor_type in PRIVILEGED_ACTORS or action in PRIVILEGED_ACTIONS
                or (isinstance(action, str) and action.startswith(PRIVILEGED_ACTION_PREFIXES))
                or not isinstance(action, str) or action not in APPEND_AUDIT_ACTIONS):
            attempt = _sha256(json.dumps([run_id, actor_type, action, object_id], default=repr, ensure_ascii=True).encode("ascii"))
            with self._tx():
                self._audit_locked("ledger", "audit.reject", attempt, after=attempt)
            raise LedgerError("privileged audit actor or action: refused (logged as audit.reject)")
        with self._tx():
            self._audit_locked(actor_type, action, object_id, run_id=run_id, before=before_digest,
                               after=after_digest, policy=policy_digest, timestamp=timestamp)

    def _privileged_audit(self, *, run_id: Optional[str], actor_type: str, action: str, object_id: str,
                          before_digest: Optional[str], after_digest: Optional[str], policy_digest: Optional[str],
                          timestamp: Optional[str] = None) -> None:
        """Package-internal: ``v13_memory`` / ``v13_approve`` / ``record_policy_allow`` only (a test scans the callers)."""
        with self._tx():
            self._audit_locked(actor_type, action, object_id, run_id=run_id, before=before_digest,
                               after=after_digest, policy=policy_digest, timestamp=timestamp)

    def decision_digest(self, decision_id: str) -> str:
        """sha256 of the canonical decision row, identical to the ``after_digest`` of its ``decision.add`` event."""
        row = self.conn.execute(
            "SELECT decision_id, run_id, task_kind, verdict, confidence_label, evidence_ids, candidate_set_id, policy_result, "
            "approval_required, approval_status, created_at, policy_digest FROM decision WHERE decision_id=?",
            (decision_id,)).fetchone()
        if row is None:
            raise LedgerError("unknown decision")
        return _sha256(_canon(tuple(row)).encode("ascii"))

    def record_policy_allow(self, decision_id: str, *, timestamp: Optional[str] = None) -> None:
        """The policy path (D-285, Q-V13-26): bind a decision that PASSED the policy to its digest and its policy digest with an
        ``actor_type='policy'`` audit row. Memory of a policy-allowed outcome needs this row. It says "the deterministic policy
        allowed this", never "the verdict is true" (ground-truth / replay verification is v1.4). Once per decision."""
        decision_id = _need(_ID, decision_id, "decision_id")
        with self._tx():
            row = self.conn.execute("SELECT run_id, policy_result, approval_status, policy_digest FROM decision WHERE decision_id=?",
                                    (decision_id,)).fetchone()
            if row is None:
                raise LedgerError("unknown decision")
            if (row[1], row[2]) != ("allow", "not_required") or row[3] is None:
                raise LedgerError("decision did not pass policy")
            if self.conn.execute("SELECT 1 FROM audit_event WHERE actor_type='policy' AND action='policy.allow' AND object_id=?",
                                 (decision_id,)).fetchone():
                raise LedgerError("policy.allow already recorded for this decision")
            self._audit_locked("policy", "policy.allow", decision_id, run_id=row[0], after=self.decision_digest(decision_id),
                               policy=row[3], timestamp=timestamp)

    def _record_approval(self, *, digest: str, run_id: Optional[str] = None, timestamp: Optional[str] = None) -> int:
        """Operator-CLI only (``v13_approve``): the ``approval.grant`` audit row plus its ``approval`` row (origin 'operator_cli')."""
        digest = _need(_DIGEST, digest, "digest")
        ts = _need(_TS, timestamp or self._clock(), "timestamp")
        with self._tx():
            self._audit_locked("operator", "approval.grant", digest, run_id=run_id, after=digest, timestamp=ts)
            aid = self.conn.execute("SELECT max(audit_id) FROM audit_event").fetchone()[0]
            self.conn.execute("INSERT INTO approval(audit_id, content_sha256, origin, created_at, schema_version) "
                              "VALUES(?,?,'operator_cli',?,?)", (aid, digest, ts, SCHEMA_VERSION))
        return aid

    def _rows(self) -> list[tuple]:
        cols = ", ".join(_AUDIT_FIELDS)
        return self.conn.execute(f"SELECT {cols}, prev_hash, entry_hash FROM audit_event ORDER BY audit_id").fetchall()

    def chain_head(self) -> Anchor:
        rows = self._rows()
        return Anchor(len(rows), rows[-1][-1] if rows else GENESIS_HASH)

    def verify_chain(self, expected_head: Optional[Anchor] = None, *, allow_growth: bool = False) -> ChainResult:
        """Check the hash chain and ``sqlite_sequence``; optionally compare with an external anchor.

        By default the anchor is the exact head: rows appended after it fail (R5, D-274). ``allow_growth=True``
        pins only the prefix up to ``anchor.count`` and accepts later rows.
        """
        rows = self._rows()
        prev = GENESIS_HASH
        for i, row in enumerate(rows):
            fields = dict(zip(_AUDIT_FIELDS, row[:len(_AUDIT_FIELDS)]))
            row_prev, row_entry = row[-2], row[-1]
            if row_prev != prev:
                return ChainResult(False, i, i, "prev_hash does not match the previous entry (row removed or reordered)")
            if _entry_hash(row_prev, fields) != row_entry:
                return ChainResult(False, i, i, "entry_hash does not match the row content (row edited)")
            prev = row_entry
        seq = self.conn.execute("SELECT seq FROM sqlite_sequence WHERE name='audit_event'").fetchone()
        top = self.conn.execute("SELECT COALESCE(MAX(audit_id), 0) FROM audit_event").fetchone()[0]
        if seq is not None and seq[0] != top:
            return ChainResult(False, len(rows), len(rows), "rows missing at the tail (sqlite_sequence mismatch)")
        if expected_head is not None:
            if expected_head.count > len(rows):
                return ChainResult(False, len(rows), len(rows), "chain is shorter than the anchor")
            at = rows[expected_head.count - 1][-1] if expected_head.count else GENESIS_HASH
            if at != expected_head.entry_hash:
                return ChainResult(False, max(expected_head.count - 1, 0), len(rows), "anchor hash differs")
            if not allow_growth and expected_head.count != len(rows):
                return ChainResult(False, expected_head.count, len(rows),
                                   "rows were appended after the anchor (use allow_growth=True to pin a prefix)")
        return ChainResult(True, None, len(rows))

    # -- trusted path
    @contextlib.contextmanager
    def trusted_path(self, reason: str) -> Iterator[TrustedPath]:
        """Authorise writing trust_class T/D inside the block. Opening it is itself an audit event."""
        reason = _need(_ID, reason, "reason")
        with self._tx():
            self._audit_locked("ledger", "trusted_path.open", reason)
        tp = TrustedPath(self._owner, reason)
        try:
            yield tp
        finally:
            tp._active = False

    # -- records
    def add_event(self, *, event_id: str, artifact_id: str, observed_at: str, source_type: str, host_id: str,
                  event_type: str, payload_ref: str, trust_class: str = "U",
                  trusted_path: Optional[TrustedPath] = None, event_schema_version: int = 1) -> str:
        trust_class = _enum(TRUST_CLASSES, trust_class, "trust_class")
        if trust_class != "U" and not (isinstance(trusted_path, TrustedPath) and trusted_path._owner is self._owner
                                       and trusted_path._active):
            raise LedgerError("trust_class other than 'U' needs an open trusted path of this ledger")
        if not isinstance(event_schema_version, int) or isinstance(event_schema_version, bool) \
                or event_schema_version < 1:
            raise LedgerError("invalid event_schema_version")
        vals = (_need(_ID, event_id, "event_id"), _need(_DIGEST, artifact_id, "artifact_id"),
                _need(_TS, observed_at, "observed_at"), _need(_TOKEN, source_type, "source_type"),
                _need(_TOKEN, host_id, "host_id"), _need(_TOKEN, event_type, "event_type"),
                _need(_LOCATOR, payload_ref, "payload_ref"), trust_class, event_schema_version)
        with self._tx():
            self.conn.execute(
                "INSERT INTO event(event_id, artifact_id, observed_at, source_type, host_id, event_type, payload_ref, "
                "trust_class, event_schema_version, schema_version) VALUES(?,?,?,?,?,?,?,?,?,?)",
                vals + (SCHEMA_VERSION,))
            self._audit_locked("ledger", "event.add", vals[0], after=_sha256(_canon(vals).encode("ascii")))
        return vals[0]

    def add_evidence(self, *, evidence_id: str, claim_id: str, event_ids: Sequence[str], artifact_refs: Sequence[str],
                     derivation: str, extractor_version: str, status: str, created_at: str) -> str:
        ev = _ids(event_ids, _ID, "event_ids")
        ar = _ids(artifact_refs, _DIGEST, "artifact_refs")
        if not (json.loads(ev) or json.loads(ar)):
            raise LedgerError("evidence needs at least one event or artifact reference")
        vals = (_need(_ID, evidence_id, "evidence_id"), _need(_ID, claim_id, "claim_id"), ev, ar,
                _need(_TOKEN, derivation, "derivation"), _need(_TOKEN, extractor_version, "extractor_version"),
                _enum(EVIDENCE_STATUS, status, "status"), _need(_TS, created_at, "created_at"))
        with self._tx():
            self.conn.execute(
                "INSERT INTO evidence(evidence_id, claim_id, event_ids, artifact_refs, derivation, extractor_version, "
                "status, created_at, schema_version) VALUES(?,?,?,?,?,?,?,?,?)", vals + (SCHEMA_VERSION,))
            self._audit_locked("ledger", "evidence.add", vals[0], after=_sha256(_canon(vals).encode("ascii")))
        return vals[0]

    def add_agent_run(self, *, run_id: str, tenant_id: str, agent_version: str, model_provider: Optional[str],
                      model_id: Optional[str], model_digest: Optional[str], policy_bundle_digest: Optional[str],
                      prompt_template_digest: Optional[str], started_at: str,
                      input_artifact_refs: Sequence[str]) -> str:
        vals = (_need(_ID, run_id, "run_id"), _need(_TOKEN, tenant_id, "tenant_id"),
                _need(_TOKEN, agent_version, "agent_version"), _opt(_TOKEN, model_provider, "model_provider"),
                _opt(_TOKEN, model_id, "model_id"), _opt(_DIGEST, model_digest, "model_digest"),
                _opt(_DIGEST, policy_bundle_digest, "policy_bundle_digest"),
                _opt(_DIGEST, prompt_template_digest, "prompt_template_digest"),
                _need(_TS, started_at, "started_at"), _ids(input_artifact_refs, _DIGEST, "input_artifact_refs"))
        with self._tx():
            if vals[6] is not None:  # D-275: the trigger refuses it too; this gives the caller a precise error
                self._require_live_bundle(vals[6], "agent_run")
            self.conn.execute(
                "INSERT INTO agent_run(run_id, tenant_id, agent_version, model_provider, model_id, model_digest, "
                "policy_bundle_digest, prompt_template_digest, started_at, input_artifact_refs, schema_version) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)", vals + (SCHEMA_VERSION,))
            self._audit_locked("ledger", "agent_run.add", vals[0], run_id=vals[0], policy=vals[6],
                               after=_sha256(_canon(vals).encode("ascii")))
        return vals[0]

    def end_run(self, run_id: str, *, ended_at: str) -> None:
        _need(_ID, run_id, "run_id")
        _need(_TS, ended_at, "ended_at")
        with self._tx():
            row = self.conn.execute("SELECT ended_at FROM agent_run WHERE run_id=?", (run_id,)).fetchone()
            if row is None:
                raise LedgerError("unknown run")
            if row[0] is not None:
                raise LedgerError("run already ended")
            self.conn.execute("UPDATE agent_run SET ended_at=? WHERE run_id=?", (ended_at, run_id))
            self._audit_locked("ledger", "agent_run.end", run_id, run_id=run_id,
                               after=_sha256(_canon([run_id, ended_at]).encode("ascii")))

    def add_tool_call(self, *, call_id: str, run_id: str, tool_id: str, tool_version: str,
                      input_digest: Optional[str], output_digest: Optional[str], allowed_by_policy: bool,
                      result_status: str) -> str:
        if not isinstance(allowed_by_policy, bool):
            raise LedgerError("allowed_by_policy must be a bool")
        vals = (_need(_ID, call_id, "call_id"), _need(_ID, run_id, "run_id"), _need(_TOKEN, tool_id, "tool_id"),
                _need(_TOKEN, tool_version, "tool_version"), _opt(_DIGEST, input_digest, "input_digest"),
                _opt(_DIGEST, output_digest, "output_digest"), int(allowed_by_policy),
                _need(_TOKEN, result_status, "result_status"))
        with self._tx():
            self.conn.execute(
                "INSERT INTO tool_call(call_id, run_id, tool_id, tool_version, input_digest, output_digest, "
                "allowed_by_policy, result_status, schema_version) VALUES(?,?,?,?,?,?,?,?,?)",
                vals + (SCHEMA_VERSION,))
            self._audit_locked("ledger", "tool_call.add", vals[0], run_id=run_id,
                               after=_sha256(_canon(vals).encode("ascii")))
        return vals[0]

    def add_candidate_set(self, *, candidate_set_id: str, run_id: str, registry_digest: str, kind: str,
                          members: Sequence[str], source_tool_call_id: Optional[str] = None) -> str:
        kind = _enum(CANDIDATE_KINDS, kind, "kind")
        if not isinstance(members, (list, tuple)):
            raise LedgerError("invalid members")
        shape = {"event": _ID, "technique": _TECHNIQUE, "action": re.compile("|".join(sorted(CANDIDATE_ACTIONS))),
                 "none": None}[kind]
        if shape is None:
            if members:
                raise LedgerError("kind 'none' takes no members")
        for m in members:
            _need(_MEMBER, m, "member")
            if shape is not None:
                _need(shape, m, f"{kind} member")
        vals = (_need(_ID, candidate_set_id, "candidate_set_id"), _need(_ID, run_id, "run_id"),
                _need(_DIGEST, registry_digest, "registry_digest"), kind, _ids(members, _MEMBER, "members"),
                _opt(_ID, source_tool_call_id, "source_tool_call_id"))
        with self._tx():
            self.conn.execute(
                "INSERT INTO candidate_set(candidate_set_id, run_id, registry_digest, kind, members, "
                "source_tool_call_id, schema_version) VALUES(?,?,?,?,?,?,?)", vals + (SCHEMA_VERSION,))
            self._audit_locked("ledger", "candidate_set.add", vals[0], run_id=run_id,
                               after=_sha256(_canon(vals).encode("ascii")))
        return vals[0]

    def add_decision(self, *, decision_id: str, run_id: str, task_kind: str, verdict: str, confidence_label: str,
                     evidence_ids: Optional[Sequence[str]], candidate_set_id: Optional[str], policy_result: str,
                     approval_required: bool, approval_status: str, created_at: str, policy_digest: str) -> str:
        """Record a decision. It must cite existing evidence rows; approval transitions are later audit events.

        D-275: ``policy_digest`` is required and must equal the run's registered, non-revoked policy bundle digest;
        a candidate set must belong to the same run, and an action verdict must be a member of an action set (R2)."""
        if not isinstance(approval_required, bool):
            raise LedgerError("approval_required must be a bool")
        if verdict in HIGH_IMPACT_VERDICTS and not approval_required:
            raise LedgerError(f"verdict '{verdict}' requires approval_required=True")  # R1 / invariant G8
        want = "pending" if approval_required else "not_required"
        if approval_status != want:
            raise LedgerError(f"approval_status must be '{want}' when approval_required={approval_required}")
        vals = (_need(_ID, decision_id, "decision_id"), _need(_ID, run_id, "run_id"),
                _enum(TASK_KINDS, task_kind, "task_kind"), _enum(VERDICTS, verdict, "verdict"),
                _enum(CONFIDENCE, confidence_label, "confidence_label"),
                _ids(evidence_ids, _ID, "evidence_ids", non_empty=True),
                _opt(_ID, candidate_set_id, "candidate_set_id"), _enum(POLICY_RESULTS, policy_result, "policy_result"),
                int(approval_required), approval_status, _need(_TS, created_at, "created_at"),
                _need(_DIGEST, policy_digest, "policy_digest"))
        with self._tx():
            run = self.conn.execute("SELECT policy_bundle_digest FROM agent_run WHERE run_id=?", (vals[1],)).fetchone()
            if run is None:
                raise LedgerError("unknown run")
            if run[0] != vals[11]:
                raise LedgerError("decision policy_digest must equal the run's policy_bundle_digest")
            self._require_live_bundle(vals[11], "decision")
            if vals[6] is None and vals[3] in SET_REQUIRED_ACTIONS:
                raise LedgerError("an action verdict needs an action candidate set of its own run")  # R9
            if vals[6] is not None:
                row = self.conn.execute("SELECT run_id, kind, members FROM candidate_set WHERE candidate_set_id=?",
                                        (vals[6],)).fetchone()
                if row is None or row[0] != vals[1]:
                    raise LedgerError("decision cites an unknown candidate set or a candidate set of another run")
                if row[1] == "action":
                    if vals[3] not in json.loads(row[2]):
                        raise LedgerError("decision verdict is not a member of its action candidate set")
                elif vals[3] in CANDIDATE_ACTIONS:
                    raise LedgerError("an action verdict needs an action candidate set")
            self.conn.execute(
                "INSERT INTO decision(decision_id, run_id, task_kind, verdict, confidence_label, evidence_ids, "
                "candidate_set_id, policy_result, approval_required, approval_status, created_at, policy_digest, "
                "schema_version) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", vals + (SCHEMA_VERSION,))
            self._audit_locked("ledger", "decision.add", vals[0], run_id=run_id, policy=vals[11],
                               after=_sha256(_canon(vals).encode("ascii")))
        return vals[0]

    # -- Sprint 2: ingestion (migration 0002)
    def add_quarantine(self, *, artifact_id: str, adapter: str, locator: str, reason: str,
                       detail: Optional[str] = None) -> None:
        """Record one rejected input record. Closed reason + short token detail; never raw text."""
        vals = (_need(_DIGEST, artifact_id, "artifact_id"), _enum(ADAPTERS, adapter, "adapter"),
                _need(_LOCATOR, locator, "locator"), _enum(QUARANTINE_REASONS, reason, "reason"),
                _opt(_DETAIL, detail, "detail"))
        with self._tx():
            self.conn.execute("INSERT INTO ingest_quarantine(artifact_id, adapter, locator, reason, detail, "
                              "schema_version) VALUES(?,?,?,?,?,?)", vals + (SCHEMA_VERSION,))
            self._audit_locked("ingest", "quarantine.add", vals[0], after=_sha256(_canon(vals).encode("ascii")))

    def add_ingest_report(self, *, artifact_id: str, adapter: str, parser_version: str, canonical_artifact_id: str,
                          input_records: int, accepted: int, quarantined: int, counters: dict) -> None:
        """Seal an ingest. The database re-counts events and quarantine rows and refuses a report that disagrees."""
        for name, n in (("input_records", input_records), ("accepted", accepted), ("quarantined", quarantined)):
            if not isinstance(n, int) or isinstance(n, bool) or n < 0:
                raise LedgerError(f"invalid {name}")
        if not isinstance(counters, dict):
            raise LedgerError("invalid counters")
        for k, v in counters.items():
            if k not in REPORT_COUNTERS or not isinstance(v, int) or isinstance(v, bool) or v < 0:
                raise LedgerError("invalid counters")
        vals = (_need(_DIGEST, artifact_id, "artifact_id"), _enum(ADAPTERS, adapter, "adapter"),
                _need(_TOKEN, parser_version, "parser_version"),
                _need(_DIGEST, canonical_artifact_id, "canonical_artifact_id"), input_records, accepted, quarantined,
                json.dumps(counters, sort_keys=True, separators=(",", ":")))
        with self._tx():
            self.conn.execute(
                "INSERT INTO ingest_report(artifact_id, adapter, parser_version, canonical_artifact_id, "
                "input_records, accepted, quarantined, counters, schema_version) VALUES(?,?,?,?,?,?,?,?,?)",
                vals + (SCHEMA_VERSION,))
            self._audit_locked("ingest", "ingest.report", vals[0], after=_sha256(_canon(vals).encode("ascii")))

    def get_ingest_report(self, artifact_id: str, adapter: str) -> Optional[dict]:
        row = self.conn.execute(
            "SELECT parser_version, canonical_artifact_id, input_records, accepted, quarantined, counters "
            "FROM ingest_report WHERE artifact_id=? AND adapter=?",
            (_need(_DIGEST, artifact_id, "artifact_id"), _enum(ADAPTERS, adapter, "adapter"))).fetchone()
        if row is None:
            return None
        return {"parser_version": row[0], "canonical_artifact_id": row[1], "input_records": row[2],
                "accepted": row[3], "quarantined": row[4], "counters": json.loads(row[5])}

    def _observed_common(self, kw: dict, operation: str) -> list:
        parent = kw["parent_span_id"]
        start, end = kw["start_ns"], kw["end_ns"]
        for name, n in (("start_ns", start), ("end_ns", end)):
            if n is None and name == "end_ns":
                continue
            if not isinstance(n, int) or isinstance(n, bool) or n < 1:
                raise LedgerError(f"invalid {name}")
        return [_need(_DIGEST, kw["artifact_id"], "artifact_id"), _need(_LOCATOR, kw["span_locator"], "span_locator"),
                _need(_TRACE_ID, kw["trace_id"], "trace_id"), _need(_SPAN_ID, kw["span_id"], "span_id"),
                _opt(_SPAN_ID, parent, "parent_span_id"), operation, _need(_DIGEST, kw["name_digest"], "name_digest")]

    def add_observed_agent_run(self, *, observed_run_id: str, artifact_id: str, span_locator: str, trace_id: str,
                               span_id: str, parent_span_id: Optional[str], name_digest: str,
                               agent_name: Optional[str], agent_name_digest: Optional[str], start_ns: int,
                               end_ns: Optional[int]) -> str:
        """An ``invoke_agent`` span of a traced foreign agent. Untrusted claim (trust_class U), not an audited run."""
        common = self._observed_common(dict(artifact_id=artifact_id, span_locator=span_locator, trace_id=trace_id,
                                            span_id=span_id, parent_span_id=parent_span_id, name_digest=name_digest,
                                            start_ns=start_ns, end_ns=end_ns), "invoke_agent")
        vals = (_need(_OBS_ID, observed_run_id, "observed_run_id"), *common,
                _opt(_TOKEN, agent_name, "agent_name"), _opt(_DIGEST, agent_name_digest, "agent_name_digest"),
                start_ns, end_ns)
        with self._tx():
            self.conn.execute(
                "INSERT INTO observed_agent_run(observed_run_id, artifact_id, span_locator, trace_id, span_id, "
                "parent_span_id, operation, name_digest, agent_name, agent_name_digest, start_ns, end_ns, "
                "trust_class, schema_version) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'U',?)", vals + (SCHEMA_VERSION,))
            self._audit_locked("ingest", "observed_run.add", vals[0], after=_sha256(_canon(vals).encode("ascii")))
        return vals[0]

    def add_observed_tool_call(self, *, observed_call_id: str, observed_run_id: str, artifact_id: str,
                               span_locator: str, trace_id: str, span_id: str, parent_span_id: Optional[str],
                               name_digest: str, tool_name: Optional[str], tool_name_digest: str, start_ns: int,
                               end_ns: Optional[int]) -> str:
        common = self._observed_common(dict(artifact_id=artifact_id, span_locator=span_locator, trace_id=trace_id,
                                            span_id=span_id, parent_span_id=parent_span_id, name_digest=name_digest,
                                            start_ns=start_ns, end_ns=end_ns), "execute_tool")
        vals = (_need(_OBS_ID, observed_call_id, "observed_call_id"), _need(_OBS_ID, observed_run_id, "observed_run_id"),
                *common, _opt(_TOKEN, tool_name, "tool_name"), _need(_DIGEST, tool_name_digest, "tool_name_digest"),
                start_ns, end_ns)
        with self._tx():
            self.conn.execute(
                "INSERT INTO observed_tool_call(observed_call_id, observed_run_id, artifact_id, span_locator, "
                "trace_id, span_id, parent_span_id, operation, name_digest, tool_name, tool_name_digest, start_ns, "
                "end_ns, trust_class, schema_version) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,'U',?)",
                vals + (SCHEMA_VERSION,))
            self._audit_locked("ingest", "observed_call.add", vals[0], after=_sha256(_canon(vals).encode("ascii")))
        return vals[0]

    def add_observed_model_call(self, *, observed_call_id: str, observed_run_id: Optional[str], artifact_id: str,
                                span_locator: str, trace_id: str, span_id: str, parent_span_id: Optional[str],
                                name_digest: str, provider_name: Optional[str], provider_name_digest: str,
                                model: Optional[str], model_digest: Optional[str], start_ns: int,
                                end_ns: Optional[int]) -> str:
        common = self._observed_common(dict(artifact_id=artifact_id, span_locator=span_locator, trace_id=trace_id,
                                            span_id=span_id, parent_span_id=parent_span_id, name_digest=name_digest,
                                            start_ns=start_ns, end_ns=end_ns), "chat")
        vals = (_need(_OBS_ID, observed_call_id, "observed_call_id"), _opt(_OBS_ID, observed_run_id, "observed_run_id"),
                *common, _opt(_TOKEN, provider_name, "provider_name"),
                _need(_DIGEST, provider_name_digest, "provider_name_digest"), _opt(_TOKEN, model, "model"),
                _opt(_DIGEST, model_digest, "model_digest"), start_ns, end_ns)
        with self._tx():
            self.conn.execute(
                "INSERT INTO observed_model_call(observed_call_id, observed_run_id, artifact_id, span_locator, "
                "trace_id, span_id, parent_span_id, operation, name_digest, provider_name, provider_name_digest, "
                "model, model_digest, start_ns, end_ns, trust_class, schema_version) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'U',?)", vals + (SCHEMA_VERSION,))
            self._audit_locked("ingest", "observed_call.add", vals[0], after=_sha256(_canon(vals).encode("ascii")))
        return vals[0]

    def add_observed_content(self, *, artifact_id: str, observed_id: str, attr: str, content_digest: str,
                             content_len: int, stored_artifact_id: Optional[str] = None) -> None:
        """Digest + byte length of an Opt-In content attribute. The value itself is never a column."""
        if not isinstance(content_len, int) or isinstance(content_len, bool) or content_len < 0:
            raise LedgerError("invalid content_len")
        vals = (_need(_DIGEST, artifact_id, "artifact_id"), _need(_OBS_ID, observed_id, "observed_id"),
                _enum(CONTENT_ATTRS, attr, "attr"), _need(_DIGEST, content_digest, "content_digest"), content_len,
                _opt(_DIGEST, stored_artifact_id, "stored_artifact_id"))
        with self._tx():
            self.conn.execute(
                "INSERT INTO observed_content(artifact_id, observed_id, attr, content_digest, content_len, "
                "stored_artifact_id, schema_version) VALUES(?,?,?,?,?,?,?)", vals + (SCHEMA_VERSION,))
            self._audit_locked("ingest", "observed_content.add", vals[1], after=_sha256(_canon(vals).encode("ascii")))

    def add_policy_bundle(self, *, policy_id: str, version: str, rego_digest: Optional[str], schema_digest: str,
                          signer: Optional[str], signature_ref: Optional[str], effective_from: str) -> None:
        vals = (_need(_ID, policy_id, "policy_id"), _need(_TOKEN, version, "version"),
                _opt(_DIGEST, rego_digest, "rego_digest"), _need(_DIGEST, schema_digest, "schema_digest"),
                _opt(_TOKEN, signer, "signer"), _opt(_TOKEN, signature_ref, "signature_ref"),
                _need(_TS, effective_from, "effective_from"))
        with self._tx():
            self.conn.execute(
                "INSERT INTO policy_bundle(policy_id, version, rego_digest, schema_digest, signer, signature_ref, "
                "effective_from, schema_version) VALUES(?,?,?,?,?,?,?,?)", vals + (SCHEMA_VERSION,))
            self._audit_locked("ledger", "policy_bundle.add", vals[0], policy=vals[3],
                               after=_sha256(_canon(vals).encode("ascii")))

    # -- Sprint 3: policy bundles and run manifests (migration 0003)
    def bundle_state(self, digest: str) -> Optional[str]:
        """``'registered'`` | ``'revoked'`` for a stored policy bundle digest, ``None`` if it is not registered."""
        _need(_DIGEST, digest, "bundle digest")
        row = self.conn.execute(
            "SELECT EXISTS (SELECT 1 FROM policy_bundle_revocation r WHERE r.policy_id = c.policy_id "
            "AND r.version = c.version) FROM policy_bundle_content c WHERE c.bundle_digest = ?", (digest,)).fetchone()
        return None if row is None else ("revoked" if row[0] else "registered")

    def _require_live_bundle(self, digest: str, what: str) -> None:
        state = self.bundle_state(digest)
        if state is None:
            raise LedgerError(f"{what} cites an unregistered policy bundle")
        if state == "revoked":
            raise LedgerError(f"{what} cites a revoked policy bundle")

    def register_policy_bundle(self, *, policy_id: str, version: str, bundle_bytes: bytes, schema_digest: str,
                               effective_from: str, rego_digest: Optional[str] = None, signer: Optional[str] = None,
                               signature_ref: Optional[str] = None) -> str:
        """Store the bundle bytes as an artifact, add the ``policy_bundle`` row and map bundle digest -> (id, version),
        atomically. Returns the bundle digest (= artifact id). Content validation lives in ``v13_policy_bundle``."""
        if not isinstance(bundle_bytes, (bytes, bytearray)) or not bundle_bytes:
            raise LedgerError("bundle bytes must be non-empty bytes")
        digest = _sha256(bytes(bundle_bytes))
        _need(_ID, policy_id, "policy_id")
        _need(_TOKEN, version, "version")
        with self._tx():
            self.put_artifact(bytes(bundle_bytes), source_id=f"src-policy-{digest[:16]}",
                              content_type=BUNDLE_CONTENT_TYPE, sensitivity="internal",
                              parser_version="policy-bundle/1")
            self.add_policy_bundle(policy_id=policy_id, version=version, rego_digest=rego_digest,
                                   schema_digest=schema_digest, signer=signer, signature_ref=signature_ref,
                                   effective_from=effective_from)
            self.conn.execute("INSERT INTO policy_bundle_content(policy_id, version, bundle_digest, schema_version) "
                              "VALUES(?,?,?,?)", (policy_id, version, digest, SCHEMA_VERSION))
            self._audit_locked("ledger", "policy_bundle.register", policy_id, policy=digest,
                               after=_sha256(_canon([policy_id, version, digest]).encode("ascii")))
        return digest

    def revoke_policy_bundle(self, policy_id: str, version: str, *, revoked_at: str,
                             reason: Optional[str] = None) -> None:
        """Append-only revocation: INSERT into ``policy_bundle_revocation`` (never an UPDATE). Once revoked, a bundle
        can never be cited by a new run or decision; history stays readable."""
        _need(_ID, policy_id, "policy_id")
        _need(_TOKEN, version, "version")
        _need(_TS, revoked_at, "revoked_at")
        _opt(_TOKEN, reason, "reason")
        with self._tx():
            row = self.conn.execute(
                "SELECT b.schema_digest, c.bundle_digest, "
                "EXISTS (SELECT 1 FROM policy_bundle_revocation r WHERE r.policy_id = b.policy_id AND r.version = b.version) "
                "FROM policy_bundle b LEFT JOIN policy_bundle_content c ON c.policy_id = b.policy_id AND "
                "c.version = b.version WHERE b.policy_id=? AND b.version=?", (policy_id, version)).fetchone()
            if row is None:
                raise LedgerError("unknown policy bundle")
            if row[2]:
                raise LedgerError("policy bundle already revoked")
            self.conn.execute("INSERT INTO policy_bundle_revocation(policy_id, version, revoked_at, reason, "
                              "schema_version) VALUES(?,?,?,?,?)", (policy_id, version, revoked_at, reason, SCHEMA_VERSION))
            self._audit_locked("policy", "policy_bundle.revoke", policy_id, policy=row[1] or row[0],
                               after=_sha256(_canon([policy_id, version, revoked_at]).encode("ascii")))

    def get_run(self, run_id: str) -> Optional[dict]:
        row = self.conn.execute(
            "SELECT model_provider, model_id, model_digest, policy_bundle_digest, prompt_template_digest, "
            "input_artifact_refs FROM agent_run WHERE run_id=?", (_need(_ID, run_id, "run_id"),)).fetchone()
        if row is None:
            return None
        return {"model_provider": row[0], "model_id": row[1], "model_digest": row[2], "policy_bundle_digest": row[3],
                "prompt_template_digest": row[4], "input_artifact_refs": json.loads(row[5])}

    def add_run_manifest(self, *, run_id: str, manifest_digest: str, policy_bundle_digest: str) -> None:
        """Link a stored run-manifest artifact to its run (once). The bundle digest must equal the run's."""
        vals = (_need(_ID, run_id, "run_id"), _need(_DIGEST, manifest_digest, "manifest_digest"),
                _need(_DIGEST, policy_bundle_digest, "policy_bundle_digest"))
        with self._tx():
            run = self.get_run(vals[0])
            if run is None:
                raise LedgerError("unknown run")
            if run["policy_bundle_digest"] != vals[2]:
                raise LedgerError("manifest policy bundle must equal the run's policy_bundle_digest")
            self.conn.execute("INSERT INTO run_manifest(run_id, manifest_digest, policy_bundle_digest, schema_version) "
                              "VALUES(?,?,?,?)", vals + (SCHEMA_VERSION,))
            self._audit_locked("ledger", "run_manifest.add", vals[0], run_id=vals[0], policy=vals[2],
                               after=vals[1])

    def get_run_manifest(self, run_id: str) -> Optional[dict]:
        row = self.conn.execute("SELECT manifest_digest, policy_bundle_digest FROM run_manifest WHERE run_id=?",
                                (_need(_ID, run_id, "run_id"),)).fetchone()
        return None if row is None else {"manifest_digest": row[0], "policy_bundle_digest": row[1]}

    # -- Sprint 4: egress decisions and MCP findings (migration 0004). Digests and closed codes only, never text.
    def add_egress_decision(self, *, run_id: Optional[str], payload_digest: str, source_class: str, payload_class: str,
                            provider_kind: str, decision: str, reason: str, policy_digest: Optional[str] = None,
                            decided_at: Optional[str] = None) -> int:
        """Record one egress decision; returns its id. The table also refuses 'allow' for cloud or secret payloads."""
        vals = (_opt(_ID, run_id, "run_id"), _need(_DIGEST, payload_digest, "payload_digest"),
                _enum(SENSITIVITY, source_class, "source_class"), _enum(SENSITIVITY, payload_class, "payload_class"),
                _enum(EGRESS_PROVIDER_KINDS, provider_kind, "provider_kind"),
                _enum(frozenset({"allow", "block"}), decision, "decision"), _enum(EGRESS_REASONS, reason, "reason"),
                _opt(_DIGEST, policy_digest, "policy_digest"), _need(_TS, decided_at or self._clock(), "decided_at"))
        if (vals[5] == "allow") != (vals[6] == "ok"):
            raise LedgerError("an allow decision must have reason 'ok' and nothing else may")
        if vals[5] == "allow" and (vals[4] != "local_allowlisted" or vals[3] == "secret"):
            raise LedgerError("egress may be allowed only to a local allowlisted provider and never for class secret")
        with self._tx():
            cur = self.conn.execute(
                "INSERT INTO egress_decision(run_id, payload_digest, source_class, payload_class, provider_kind, "
                "decision, reason, policy_digest, decided_at, schema_version) VALUES(?,?,?,?,?,?,?,?,?,?)",
                vals + (SCHEMA_VERSION,))
            egress_id = int(cur.lastrowid)
            # object = the payload digest; after_digest binds the WHOLE row (class, provider kind, decision, reason)
            # into the hash chain, so the structured row cannot be reinterpreted without breaking an audit entry
            self._audit_locked("policy", "egress.decide", vals[1], run_id=vals[0],
                               after=_egress_row_digest(egress_id, vals), policy=vals[7], timestamp=vals[8])
        return egress_id

    def verify_egress_audit(self) -> bool:
        """True when every ``egress_decision`` row has exactly one matching ``egress.decide`` audit entry, in order."""
        rows = self.conn.execute(
            "SELECT egress_id, run_id, payload_digest, source_class, payload_class, provider_kind, decision, reason, "
            "policy_digest, decided_at FROM egress_decision ORDER BY egress_id").fetchall()
        audits = self.conn.execute(
            "SELECT object_id, after_digest, run_id, policy_digest FROM audit_event WHERE action='egress.decide' "
            "ORDER BY audit_id").fetchall()
        if len(rows) != len(audits):
            return False
        for r, a in zip(rows, audits):
            if a != (r[2], _egress_row_digest(r[0], tuple(r[1:])), r[1], r[8]):
                return False
        return True

    def add_mcp_finding(self, *, inventory_artifact_id: str, server_token: str, code: str, severity: str,
                        cite_id: str) -> None:
        vals = (_need(_DIGEST, inventory_artifact_id, "inventory_artifact_id"),
                _need(_SERVER_TOKEN, server_token, "server_token"), _enum(MCP_FINDING_CODES, code, "code"),
                _enum(MCP_SEVERITIES, severity, "severity"), _enum(MCP_CITE_IDS, cite_id, "cite_id"))
        with self._tx():
            self.conn.execute("INSERT INTO mcp_finding(inventory_artifact_id, server_token, code, severity, cite_id, "
                              "schema_version) VALUES(?,?,?,?,?,?)", vals + (SCHEMA_VERSION,))
            self._audit_locked("ledger", "mcp_finding.add", vals[0],
                               after=_sha256(_canon(vals).encode("ascii")))

    # -- Response Safety Gate, dry-run (no migration: a record is an artifact bound by its audit row)
    def add_response_record(self, *, record_id: str, stage: str, record_digest: str, policy_digest: str,
                            timestamp: str) -> None:
        """Append one stage of a response. Stages come in order, each once; ``would_execute`` needs a recorded ALLOW."""
        _need(_ID, record_id, "record_id")
        stage = _enum(frozenset(RESPONSE_STAGES), stage, "stage")
        with self._tx():
            done = self.conn.execute("SELECT action, after_digest FROM audit_event WHERE object_id=? AND "
                                     "action GLOB 'response.*' ORDER BY audit_id", (record_id,)).fetchall()
            if [a for a, _ in done] != ["response." + s for s in RESPONSE_STAGES[:RESPONSE_STAGES.index(stage)]]:
                raise LedgerError("response stages must be recorded in order, each once")
            row = self.conn.execute("SELECT content_type FROM artifact WHERE artifact_id=?",
                                    (_need(_DIGEST, record_digest, "record_digest"),)).fetchone()
            if row is None or row[0] != RESPONSE_CONTENT_TYPE:
                raise LedgerError("a response stage must cite a stored response record")
            rec = json.loads(self.get_artifact(record_digest))
            if (rec["record_id"], rec["stage"], rec["policy_sha256"]) != (record_id, stage, policy_digest):
                raise LedgerError("response record does not match its audit row")
            if stage == "would_execute" and json.loads(self.get_artifact(done[1][1]))["verdict"] != "ALLOW":
                raise LedgerError("would_execute needs an ALLOW decision")
            self._audit_locked("ledger" if stage == "proposed" else "policy", "response." + stage, record_id,
                               after=record_digest, policy=policy_digest, timestamp=timestamp)

    def add_executor_record(self, record_id: str, stage: str, record_digest: str) -> None:
        """Append one stage of a real action. ``intent`` needs a recorded ``would_execute``; stages come in order, each once, so
        one decision can never be carried out twice."""
        stage = _enum(frozenset(EXECUTOR_STAGES), stage, "stage")
        with self._tx():
            done = [a for a, in self.conn.execute("SELECT action FROM audit_event WHERE object_id=? AND (action GLOB 'executor.*' OR "
                                                  "action='response.would_execute') ORDER BY audit_id", (record_id,)).fetchall()]
            if done != ["response.would_execute"] + ["executor." + s for s in EXECUTOR_STAGES[:EXECUTOR_STAGES.index(stage)]]:
                raise LedgerError("executor stages must follow an ALLOW, in order, each once")
            row = self.conn.execute("SELECT content_type FROM artifact WHERE artifact_id=?",
                                    (_need(_DIGEST, record_digest, "record_digest"),)).fetchone()
            if row is None or row[0] != EXECUTOR_CONTENT_TYPE:
                raise LedgerError("an executor stage must cite a stored executor record")
            rec = json.loads(self.get_artifact(record_digest))
            if (rec["record_id"], rec["stage"]) != (record_id, stage):
                raise LedgerError("executor record does not match its audit row")
            self._audit_locked("ledger", "executor." + stage, record_id, after=record_digest)

    def now(self) -> str:
        """The ledger's own clock, in the format of the ``timestamp`` column."""
        return _need(_TS, self._clock(), "timestamp")

    def add_access_record(self, action: str, record_digest: str, *, timestamp: Optional[str] = None) -> None:
        """Append one change-assurance record; the stored document must be of the kind that the action names."""
        with self._tx():
            row = self.conn.execute("SELECT content_type FROM artifact WHERE artifact_id=?",
                                    (_need(_DIGEST, record_digest, "record_digest"),)).fetchone()
            if row is None or row[0] != ACCESS_CONTENT_TYPE:
                raise LedgerError("an access record must cite a stored access document")
            if "access." + json.loads(self.get_artifact(record_digest))["kind"] != action:
                raise LedgerError("access document does not match its audit row")
            self._audit_locked("ledger", action, record_digest, after=record_digest, timestamp=timestamp)

    def artifact_sensitivity(self, sha256: str) -> str:
        """The class registered for a stored artifact (the database is the authority, not the caller)."""
        row = self.conn.execute("SELECT sensitivity FROM artifact WHERE artifact_id=?",
                                (_need(_DIGEST, sha256, "sha256"),)).fetchone()
        if row is None:
            raise LedgerError("unknown artifact")
        return row[0]
