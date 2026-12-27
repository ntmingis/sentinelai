"""Signatures for change assurance: ``ssh-keygen -Y`` only, no cryptography of our own.

A signed document is the exact bytes of a JSON file plus the armored signature. ``signer`` returns the roster name whose key
made the signature, never the name the document claims. The roster itself is signed by a root key whose public half the operator
passes in; the private half does not belong on the machine that runs Sentinel.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import subprocess
import tempfile
from typing import Any, Optional

from .v13_response_gate import no_duplicate_keys

NS_GRANT, NS_REVOKE, NS_ROSTER = "sentinel-grant", "sentinel-revoke", "sentinel-roster"
MAX_BYTES = 65536
# two fields and nothing else: a line break or an option would add rules to the allowed-signers file
_KEY = re.compile(r"(?:ssh-ed25519|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/]{40,400}={0,2}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


# a signature that is good for ever, made once with a key that was thrown away: see ``_works``
_KNOWN = ("sentinel self check", "sentinel-selfcheck",
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKvsN0oEBOE15OvU89fL/J0LaI/y0Tf7UcneEYpzvOrC",
    "-----BEGIN SSH SIGNATURE-----\n"
    "U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgq+w3SgQE4TXk69Tz18v8nQtoj/\n"
    "LRN/tRyd4RinO86sIAAAASc2VudGluZWwtc2VsZmNoZWNrAAAAAAAAAAZzaGE1MTIAAABT\n"
    "AAAAC3NzaC1lZDI1NTE5AAAAQCQJSZ2+8PZHXDLXoC/EaCNwjHZQQU4KnY5ZZW2SB90egG\n"
    "jAiCoHHllIS1wj5hS8ZQD1USn4sknVonMUJgHOKg0=\n"
    "-----END SSH SIGNATURE-----\n")


class CheckNotRun(RuntimeError):
    """``ssh-keygen`` gave no answer. That is not the answer "bad signature": a revocation would silently stop counting (D-310)."""


def _run(args: list, data: bytes, fds: tuple = ()) -> tuple:
    try:
        p = subprocess.run(["ssh-keygen", *args], input=data, capture_output=True, timeout=20,
                           env={**os.environ, "LC_ALL": "C"}, **({"pass_fds": fds} if fds else {}))
    except (OSError, subprocess.SubprocessError) as e:
        raise CheckNotRun(type(e).__name__) from None
    if p.returncode < 0:
        raise CheckNotRun("killed")
    return p.returncode, p.stdout.decode("utf-8", "replace")


@contextlib.contextmanager
def _memory(*texts: bytes) -> Any:
    """``(paths, descriptors)`` of files that lie in memory only: a full disk must not decide whether a revocation counts (D-321)."""
    fds: list = []
    try:
        for text in texts:
            fds.append(os.memfd_create("sentinel-signature"))
            with open(fds[-1], "wb", closefd=False) as f:
                f.write(text)
        yield [f"/proc/self/fd/{n}" for n in fds], tuple(fds)
    finally:
        for n in fds:
            os.close(n)


@contextlib.contextmanager
def _disk(*texts: bytes) -> Any:
    """The same where the system has no files in memory."""
    with tempfile.TemporaryDirectory() as d:
        paths = [os.path.join(d, str(i)) for i in range(len(texts))]
        for path, text in zip(paths, texts):
            with open(path, "wb") as f:
                f.write(text)
        yield paths, ()


if not hasattr(os, "memfd_create"):
    _memory = None


def parse(payload: Any) -> Any:
    """The JSON object of a signed payload, or ``None``."""
    try:
        doc = json.loads(payload, object_pairs_hook=no_duplicate_keys)
    except (ValueError, TypeError, RecursionError):
        return None
    return doc if isinstance(doc, dict) else None


def signer(payload: Any, signature: Any, keys: dict, namespace: str) -> Optional[str]:
    """The name in ``keys`` (``{name: public key}``) that signed ``payload`` for ``namespace``; ``None`` for anything else.

    ``ssh-keygen`` ends with the same codes for a bad signature and for troubles of its own. So "nobody signed this" is only believed from
    a program that gets a known good signature right at that moment; otherwise ``CheckNotRun`` (D-315)."""
    name = _signer(payload, signature, keys, namespace)
    text, space, key, good = _KNOWN
    if name is None and _signer(text, good, {"known": key}, space) != "known":
        raise CheckNotRun("a known good signature was not recognised")
    return name


def _signer(payload: Any, signature: Any, keys: dict, namespace: str) -> Optional[str]:
    if (not isinstance(payload, str) or not isinstance(signature, str) or max(len(payload), len(signature)) > MAX_BYTES or not keys
            or not all(isinstance(k, str) and _KEY.fullmatch(k) and _NAME.fullmatch(n) for n, k in keys.items())
            or len(set(keys.values())) != len(keys)):          # ssh-keygen would silently pick the first of two names
        return None
    try:
        data, sig = payload.encode("utf-8"), signature.encode("ascii")
    except UnicodeEncodeError:
        return None
    people = "".join(f'{n} namespaces="{namespace}" {k}\n' for n, k in sorted(keys.items())).encode("ascii")
    try:
        with (_memory or _disk)(people, sig) as ((allowed, sigfile), fds):
            code, text = _run(["-Y", "find-principals", "-s", sigfile, "-f", allowed], b"", fds)
            name = text.strip()
            if code != 0 or name not in keys:
                return None
            code, _ = _run(["-Y", "verify", "-f", allowed, "-I", name, "-n", namespace, "-s", sigfile], data, fds)
            return name if code == 0 else None
    except OSError as e:                            # no room for the files: that says nothing about the signature
        raise CheckNotRun(type(e).__name__) from None


def load_roster(signed: Any, root_key: Any) -> Any:
    """The roster document when the root key signed it, else ``None`` (the evaluator then answers UNKNOWN)."""
    if not isinstance(signed, dict) or set(signed) != {"payload", "signature"}:
        return None
    if signer(signed["payload"], signed["signature"], {"root": root_key}, NS_ROSTER) != "root":
        return None
    return parse(signed["payload"])


def verify_all(signed: list, roster: Any, namespace: str) -> list:
    """``[{"payload", "signature", "recorded_at_ns"}]`` -> the ``{"doc", "signer", "recorded_at_ns"}`` that ``evaluate`` reads.
    An item with its own ``roster`` is checked with the keys of that one, which is handed on; ``None`` there means nobody signed it."""
    if any("roster" in s for s in signed):
        return [{**verify_all([{k: v for k, v in s.items() if k != "roster"}], s.get("roster", roster), namespace)[0],
                 **({"roster": s["roster"]} if "roster" in s else {})} for s in signed]
    try:
        keys = {a["name"]: a["public_key"] for a in roster["approvers"]}
    except (TypeError, KeyError):
        keys = {}
    return [{"doc": parse(s["payload"]), "signer": signer(s["payload"], s["signature"], keys, namespace),
             "recorded_at_ns": s["recorded_at_ns"]} for s in signed]
