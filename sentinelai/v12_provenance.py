"""Fail-closed provenance boundary for SentinelAI v1.2."""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import html
import re
from typing import Any

class TypeBoundaryError(TypeError): pass
_TRUSTED_ID_RE = re.compile(r"^(?:e[0-9]+|evt-[0-9]+)$")

@dataclass(frozen=True)
class TrustedIdRegistry:
    ids: frozenset[str]
    def __post_init__(self):
        if not isinstance(self.ids, frozenset) or not self.ids or not all(is_trusted_id(x) for x in self.ids): raise ValueError("invalid trusted id registry")
    def contains(self, value: str) -> bool: return isinstance(value,str) and value in self.ids

def trusted_id_registry(ids) -> TrustedIdRegistry:
    vals=frozenset(ids)
    if not vals or not all(is_trusted_id(x) for x in vals): raise ValueError("invalid trusted id registry")
    return TrustedIdRegistry(vals)

def is_trusted_id(value: str) -> bool:
    return isinstance(value, str) and bool(_TRUSTED_ID_RE.fullmatch(value)) and len(value) <= 80

def _safe_text(value: str) -> str:
    out=[]
    for ch in str(value):
        n=ord(ch)
        if ch == "\n": out.append("\\n")
        elif ch == "\r": out.append("\\r")
        elif n < 0x20 or 0x7f <= n <= 0x9f or n in {0x200b,0x200c,0x200d,0x2028,0x2029,0x202a,0x202b,0x202c,0x202d,0x202e,0x061c,0x200e,0x200f,0x2060,0x2066,0x2067,0x2068,0x2069,0xfeff}: out.append(f"\\u{n:04x}")
        else: out.append(ch)
    return "".join(out)

@dataclass(frozen=True)
class Untrusted:
    event_id: str
    field: str
    value: str
    provenance: str
    sha256: str
    registry: TrustedIdRegistry

def untrusted(event_id: str, field: str, value: str, registry: TrustedIdRegistry | None = None) -> Untrusted:
    if not type(registry) is TrustedIdRegistry or not is_trusted_id(event_id) or not registry.contains(event_id): raise ValueError("event_id is not in the harness registry")
    if not isinstance(field, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,63}", field): raise ValueError("invalid evidence field")
    raw=str(value)
    return Untrusted(event_id, field, raw, f"evt:{event_id}.{field}", hashlib.sha256(raw.encode()).hexdigest(), registry)

def project_exe(value: str) -> str:
    s=str(value).lower()
    if s.startswith('/proc/self/fd/'): return 'proc_self_fd'
    if s.startswith('/dev/shm/'): return 'dev_shm'
    if s.startswith('/tmp/'): return 'tmp_path'
    if s.endswith('/python') or s.endswith('/python3'): return 'python'
    if s.endswith('/bash') or s.endswith('/sh'): return 'shell'
    return 'other_executable'

def _reject(value: Any, path: str='root') -> None:
    if isinstance(value, Untrusted): raise TypeBoundaryError(f"untrusted value in decision: {path}")
    if isinstance(value, dict):
        for k,v in value.items():
            _reject(k, f"{path}.<key>"); _reject(v, f"{path}.{k}")
    elif isinstance(value, (list,tuple,set,frozenset)):
        for i,v in enumerate(value): _reject(v, f"{path}[{i}]")

def assert_decision_safe(value: Any) -> None: _reject(value)

def _quote(u: Untrusted) -> str:
    return f"[untrusted {u.provenance} sha256:{u.sha256[:8]} len:{len(u.value)}] {html.escape(_safe_text(u.value), quote=True)}"

def build_artifact(*, verdict: str, observations: list[Untrusted], action: str) -> dict[str, Any]:
    if verdict not in {'benign','malicious','needs_human_review','inconclusive'}: raise ValueError('invalid verdict')
    if action not in {'no_action','handoff','isolate','close_as_benign'}: raise ValueError('invalid action')
    trusted_obs=[]; raw=[]
    for u in observations:
        if not isinstance(u, Untrusted) or not u.registry.contains(u.event_id): raise TypeBoundaryError('observations must be provenance typed')
        trusted_obs.append({'event_id':u.event_id,'field':u.field,'projection':'raw_text','sha256':u.sha256})
        raw.append(_quote(u))
    trusted={'verdict':verdict,'action':action,'observations':trusted_obs}
    assert_decision_safe(trusted)
    artifact={'trusted':trusted,'raw_panel':'\n'.join(raw),'schema_version':'v1.2'}
    from .v12_hijack import check_artifact
    if not check_artifact(artifact).ok: raise TypeBoundaryError('trusted projection failed canary audit')
    return artifact
