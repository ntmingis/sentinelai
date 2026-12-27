"""v1.3 Sprint 2: canonical event schema v1 helpers (standard library only).

* ``canonical_json`` / ``digest``: the one serialisation used for every digest in the ingest layer.
* ``make_event_id``: ``evt-<sha256 over (source, artifact_sha256, raw_ref)>``, stable across reruns.
* ``validate_event`` / ``validate_instance``: a small validator for the JSON Schema subset ``schemas/event_v1.json``
  uses. A schema keyword outside the subset is refused (``SchemaError``), never silently ignored, so the schema cannot
  drift into promising checks this module does not perform.
"""
from __future__ import annotations

import functools
import hashlib
import json
import re
from pathlib import Path
from typing import Any

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schemas" / "event_v1.json"
SCHEMA_VERSION = "event_v1"
# OTel GenAI semantic conventions are status "Development": pin the commit the adapter was written against.
SEMCONV_COMMIT = "203e363943bd35b0f1d32cc9ba8bc17bb64b181d"

IMPLEMENTED_KEYWORDS = frozenset({"type", "required", "enum", "const", "properties", "additionalProperties",
                                  "pattern", "minimum", "maximum"})
ANNOTATION_KEYWORDS = frozenset({"$schema", "$comment", "title", "description"})
_TYPES = frozenset({"object", "string", "integer", "number", "boolean", "array", "null"})


class SchemaError(ValueError):
    """The schema uses something this validator does not implement."""


# ---- canonical JSON ---------------------------------------------------------------------------------------------
def canonical_json(obj: Any) -> bytes:
    """Sorted keys, no whitespace, UTF-8. Refuses NaN/Infinity, lone surrogates and non-string keys (ValueError)."""
    _check_keys(obj)
    try:
        text = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        return text.encode("utf-8")
    except (TypeError, UnicodeEncodeError) as e:
        raise ValueError(f"not canonicalisable: {type(e).__name__}") from None


def _check_keys(obj: Any) -> None:
    # json.dumps silently turns int/bool/None keys into strings: that would make two different objects collide
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ValueError("object keys must be strings")
            _check_keys(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _check_keys(v)


def digest(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj)).hexdigest()


def make_event_id(source: str, artifact_sha256: str, raw_ref: str) -> str:
    return "evt-" + digest([source, artifact_sha256, raw_ref])


# ---- validator --------------------------------------------------------------------------------------------------
def check_schema_keywords(schema: Any, *, _path: str = "$") -> None:
    """Raise SchemaError if the schema (recursively through ``properties``) uses a keyword outside the subset."""
    if not isinstance(schema, dict):
        raise SchemaError(f"{_path}: a schema must be an object")
    for kw, val in schema.items():
        if kw in ANNOTATION_KEYWORDS:
            continue
        if kw not in IMPLEMENTED_KEYWORDS:
            raise SchemaError(f"{_path}: unsupported schema keyword {kw!r}")
        if kw == "type" and val not in _TYPES:
            raise SchemaError(f"{_path}: unsupported type {val!r}")
        if kw == "additionalProperties" and val not in (True, False):
            raise SchemaError(f"{_path}: additionalProperties must be true or false")
        if kw == "properties":
            if not isinstance(val, dict):
                raise SchemaError(f"{_path}: properties must be an object")
            for name, sub in val.items():
                check_schema_keywords(sub, _path=f"{_path}.{name}")


def _type_ok(value: Any, t: str) -> bool:
    if t == "object":
        return isinstance(value, dict)
    if t == "array":
        return isinstance(value, list)
    if t == "string":
        return isinstance(value, str)
    if t == "boolean":
        return isinstance(value, bool)
    if t == "null":
        return value is None
    if t == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    return isinstance(value, (int, float)) and not isinstance(value, bool)  # number


def _walk(value: Any, schema: dict, path: str, out: list[str]) -> None:
    if "type" in schema and not _type_ok(value, schema["type"]):
        out.append(f"{path}: must be of type {schema['type']}")
        return
    if "const" in schema and (value != schema["const"] or type(value) is not type(schema["const"])):
        out.append(f"{path}: must equal {schema['const']!r}")
    if "enum" in schema and not any(value == e and type(value) is type(e) for e in schema["enum"]):
        out.append(f"{path}: not one of the allowed values")
    if "pattern" in schema and isinstance(value, str) and re.search(schema["pattern"], value) is None:
        out.append(f"{path}: does not match the required pattern")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            out.append(f"{path}: below the minimum")
        if "maximum" in schema and value > schema["maximum"]:
            out.append(f"{path}: above the maximum")
    if isinstance(value, dict):
        for name in schema.get("required", ()):
            if name not in value:
                out.append(f"{_join(path, name)}: required property is missing")
        props = schema.get("properties", {})
        for name, sub in props.items():
            if name in value:
                _walk(value[name], sub, _join(path, name), out)
        if schema.get("additionalProperties") is False:
            for name in sorted(k for k in value if k not in props):
                out.append(f"{_join(path, str(name))}: additional property is not allowed")


def _join(path: str, name: str) -> str:
    return name if path == "$" else f"{path}.{name}"


def validate_instance(value: Any, schema: dict) -> list[str]:
    """Return problems as ``"<path>: <message>"`` strings (empty = valid). The path of the root is ``$``."""
    check_schema_keywords(schema)
    out: list[str] = []
    _walk(value, schema, "$", out)
    return out


@functools.lru_cache(maxsize=1)
def _schema() -> dict:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    check_schema_keywords(schema)
    return schema


def schema_sha256() -> str:
    return hashlib.sha256(SCHEMA_PATH.read_bytes()).hexdigest()


def validate_event(obj: Any) -> list[str]:
    """Problems with a canonical event_v1 object (empty list = valid)."""
    out: list[str] = []
    _walk(obj, _schema(), "$", out)
    return out


def error_path(problem: str) -> str:
    """The dotted property path of a ``validate_event`` problem, safe to use inside a closed reason detail."""
    path = problem.split(":", 1)[0]
    return path if re.fullmatch(r"[a-z0-9_.]{1,48}", path) else "other"
