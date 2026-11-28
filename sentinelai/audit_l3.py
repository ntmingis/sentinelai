"""D-073 Layer 3 (labelled evaluation) for UNTRUSTED rule files, run by `python -m sentinelai audit-rules`.

Sigma rules (a YAML document with `logsource` + `detection`), already loaded by the safe Layer-0 loader
(`rule_input`: no aliases, bounded depth, never re-parsed here):
  metadata    required keys, >= 1 ATT&CK technique tag, every tag in the PINNED ATT&CK bundle (if given)
  mapping     detection fields vs the SentinelAI event schema (`sigma_eval.FIELDS`); keyword (field-less) searches
              and the `|re` modifier are flagged
  conversion  pySigma -> SQLite (`sigma_eval.to_sql`), from the loaded dict
  fixtures    `<input>/fixtures/<rule file stem>.json` = {"match": [event...], "no_match": [event...]} (optional)
  dev         recall / FP on the LAB dev split (`--dev-out`, optional): lab data (fileless execution in Docker), not
              the customer's environment; the test split is never read
A check that cannot run is NOT_TESTED with its reason, never PASS. Rules are only executed when every field maps to
the schema and no regex is used: Python `re` on an untrusted pattern can backtrack without bound (ReDoS) and sqlite
cannot interrupt it, so `|re` rules are NOT_TESTED instead of run. Queries run in an in-memory database with an
authorizer (SELECT / READ of table `logs` / a short list of string functions only) and a VM-step budget.

Falco: Layer 3 = the static Layers 1-2 above; dynamic tests need a real sensor run -> always NOT TESTED here.

Measured bounds (D-096): sqlite 3.37 LIKE showed no super-linear case (its NOWILDCARDMATCH cut-off) and refuses
patterns > 50 000 chars itself ("pattern too complex"); pySigma conversion is linear in input size, its deep
recursion ends in RecursionError (no crash); conditions > MAX_CONDITION_CHARS are not converted. A query the engine
refuses (pattern too long, sqlite parser stack, step budget) leaves the check NOT_TESTED with the reason.
"""
from __future__ import annotations

import json
import sqlite3

from sentinelai import rule_input as RI
from sentinelai.falco_lint import safe_reason

SIGMA_REQUIRED = ("title", "id", "status", "description", "author", "date", "tags", "logsource", "detection", "level")
ALLOWED_FUNCTIONS = frozenset({"like", "glob", "lower", "upper", "instr", "substr", "length", "coalesce"})
MAX_VM_STEPS = 20_000_000          # sqlite progress-handler budget per query (in units of 1000 VM instructions)
MAX_FIXTURES = 100                 # per kind (match / no_match)
MAX_CONDITION_CHARS = 16_000       # D-096: same cap as the Falco condition parser (D-073); pySigma's condition parser
                                   # costs ~13 s per MB of condition text, real Sigma conditions are < 1 KB
FIXTURE_DIR = "fixtures"
DYNAMIC_FALCO = "NOT TESTED (dynamic Falco tests need a real sensor run with owner permission)"
DEV_LABEL = ("lab dev split (fileless execution in Docker, D-027 design-aware rules); recall/FP describe THIS lab, "
             "not the customer's environment; test split never read")


def is_sigma(doc) -> bool:
    return isinstance(doc, dict) and "detection" in doc and "logsource" in doc


def detection_fields(detection) -> tuple[set, bool, set]:
    """(field names, has keyword search, modifiers) of a Sigma `detection` block, from the loaded dict."""
    fields, keywords, mods = set(), False, set()
    if not isinstance(detection, dict):
        return fields, keywords, mods
    for name, sel in detection.items():
        if name == "condition":
            continue
        for item in sel if isinstance(sel, list) else [sel]:
            if isinstance(item, dict):
                for key in item:
                    parts = str(key).split("|")
                    fields.add(parts[0])
                    mods |= set(parts[1:])
            else:
                keywords = True
    return fields, keywords, mods


# ---------------------------------------------------------------- guarded execution
class QueryRefused(RuntimeError):
    pass


class GuardedDB:
    def __init__(self, db: sqlite3.Connection, steps: list):
        self.db, self.steps = db, steps


def guarded_db(rows: list[dict]) -> GuardedDB:
    """In-memory table `logs` (no REGEXP function registered), then lock it down: authorizer + VM-step budget."""
    from sentinelai.sigma_eval import FIELDS
    db = sqlite3.connect(":memory:")
    db.execute(f"CREATE TABLE logs ({', '.join(FIELDS)})")
    db.executemany(f"INSERT INTO logs VALUES ({', '.join('?' * len(FIELDS))})",
                   [[r.get(f) for f in FIELDS] for r in rows])
    db.commit()

    def authorizer(action, arg1, arg2, dbname, source):
        if action == sqlite3.SQLITE_SELECT:
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_READ and arg1 == "logs":
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_FUNCTION and str(arg2).lower() in ALLOWED_FUNCTIONS:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    steps = [0]

    def progress():
        steps[0] += 1
        return 1 if steps[0] > MAX_VM_STEPS // 1000 else 0

    db.set_authorizer(authorizer)
    db.set_progress_handler(progress, 1000)
    return GuardedDB(db, steps)


def run_query(g: GuardedDB, sql: str) -> set:
    g.steps[0] = 0
    try:
        return {w for (w,) in g.db.execute(sql)}
    except ValueError:                        # e.g. a NUL character in an untrusted value (found by the fuzz test)
        raise QueryRefused("query contains a character sqlite cannot take (NUL)") from None
    except sqlite3.Error as e:
        msg = str(e).lower()
        if "interrupted" in msg:
            raise QueryRefused("query exceeded the VM-step budget") from None
        if "not authorized" in msg or "prohibited" in msg:
            raise QueryRefused("query refused by the authorizer") from None
        raise QueryRefused(f"query failed ({safe_reason(e)})") from None


# ---------------------------------------------------------------- per-rule evaluation
def _metadata(doc: dict, known: dict | None) -> dict:
    from sentinelai.rule_quality import techniques
    missing = [k for k in SIGMA_REQUIRED if not doc.get(k)]
    tech = techniques(doc)
    unknown = [t for t in tech if known is not None and t not in known]
    errs = [f"missing key {k!r}" for k in missing]
    if not tech:
        errs.append("no ATT&CK technique tag (attack.tNNNN)")
    errs += [f"technique {t} not in the pinned ATT&CK bundle" for t in unknown]
    note = "" if known is not None else "ATT&CK ids not checked (no --attack bundle)"
    return {"status": "PASS" if not errs else "FAIL", "errors": errs, "techniques": tech, "note": note}


def _fixture_rows(raw: bytes, schema: list) -> tuple[dict, list]:
    """Parse a fixture file (untrusted): only known string fields, bounded counts."""
    try:
        fx = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return {}, ["fixture file is not UTF-8 JSON"]
    if not isinstance(fx, dict):
        return {}, ["fixture file is not a JSON object"]
    out, errs = {}, []
    for kind in ("match", "no_match"):
        evs = fx.get(kind) or []
        if not isinstance(evs, list) or len(evs) > MAX_FIXTURES:
            errs.append(f"{kind}: must be a list of at most {MAX_FIXTURES} events")
            continue
        rows = []
        for i, ev in enumerate(evs):
            if not isinstance(ev, dict) or set(ev) - set(schema) or \
                    not all(v is None or isinstance(v, str) for v in ev.values()):
                errs.append(f"{kind}[{i}]: unknown field or non-string value")
                continue
            rows.append(dict(ev, event_id=f"{kind}{i}", window_id=f"{kind}{i}"))
        out[kind] = rows
    return out, errs


def sigma_rule(stem: str, doc: dict, known: dict | None, fixture_raw: bytes | None, dev: tuple | None) -> dict:
    from sentinelai.sigma_eval import FIELDS, score, to_sql
    schema = [f for f in FIELDS if f not in ("event_id", "window_id")]
    fields, keywords, mods = detection_fields(doc.get("detection"))
    unmapped = sorted(f for f in fields if f not in schema)
    regex = "re" in mods
    mapping = {"fields": sorted(fields), "unmapped": unmapped, "keyword_search": keywords, "regex": regex}
    mapping["status"] = "PASS" if not (unmapped or keywords) else "FAIL"
    conv = {"status": "PASS", "error": None}
    sql = None
    det = doc.get("detection")
    cond = det.get("condition") if isinstance(det, dict) else None
    cond_chars = sum(len(str(c)) for c in cond) if isinstance(cond, list) else len(str(cond or ""))
    if cond_chars > MAX_CONDITION_CHARS:
        conv = {"status": "NOT_TESTED", "error": f"condition longer than {MAX_CONDITION_CHARS} characters "
                                                 "(resource limit; not converted)"}
    else:
        try:
            from sigma.collection import SigmaCollection
            coll = SigmaCollection.from_dicts([doc])
            if coll.errors:
                raise ValueError(type(coll.errors[0]).__name__)
            sql = to_sql(coll)
        except Exception as e:                # pySigma raises many types; untrusted input must not crash the audit
            conv = {"status": "FAIL", "error": safe_reason(e) or type(e).__name__}
    why = None
    if conv["status"] == "NOT_TESTED":
        why = conv["error"]
    elif conv["status"] != "PASS":
        why = "conversion to SQL failed"
    elif unmapped:
        why = f"fields not in the SentinelAI schema: {', '.join(unmapped)}"
    elif keywords:
        why = "keyword (field-less) search cannot be mapped to the schema"
    elif regex:
        why = "|re modifier: regex from untrusted input is not executed (ReDoS)"
    res = {"rule": stem, "id": str(doc.get("id") or ""), "title": str(doc.get("title") or "")[:200],
           "level": str(doc.get("level") or ""), "metadata": _metadata(doc, known), "mapping": mapping,
           "conversion": conv, "executable": why is None, "not_executable_reason": why}
    # fixtures
    if why:
        res["fixtures"] = {"status": "NOT_TESTED", "reason": why}
    elif fixture_raw is None:
        res["fixtures"] = {"status": "NOT_TESTED", "reason": f"no {FIXTURE_DIR}/{stem}.json in the input"}
    else:
        fx, errs = _fixture_rows(fixture_raw, schema)
        got, refused = {}, []
        for kind, rows in fx.items():
            hits = []
            for row in rows:
                try:
                    hits.append(bool(run_query(guarded_db([row]), sql)))
                except QueryRefused as e:
                    refused.append(f"{kind}: {e}")
                    hits.append(None)
            got[kind] = hits
        for kind in ("match", "no_match"):
            if not got.get(kind):
                errs.append(f"needs >= 1 '{kind}' event")
        ok_m = sum(h is True for h in got.get("match", []))
        ok_n = sum(h is False for h in got.get("no_match", []))
        if refused and not errs:
            # D-096: the ENGINE refused the query (e.g. sqlite "parser stack overflow", pattern too long, step budget):
            # the rule's behaviour on its fixtures is unknown -> NOT_TESTED with the reason, not FAIL (D-091)
            res["fixtures"] = {"status": "NOT_TESTED", "reason": "query not run on fixtures: " + refused[0]}
        else:
            errs += refused
            res["fixtures"] = {"status": "PASS" if not errs and ok_m == len(got["match"]) and ok_n == len(got["no_match"])
                               else "FAIL",
                               "match": f"{ok_m}/{len(got.get('match', []))}",
                               "no_match": f"{ok_n}/{len(got.get('no_match', []))}", "errors": errs}
    # dev
    if why:
        res["dev"] = {"status": "NOT_TESTED", "reason": why}
    elif dev is None:
        res["dev"] = {"status": "NOT_TESTED", "reason": "no --dev-out given"}
    else:
        dsplit, fam, db = dev
        try:
            res["dev"] = {"status": "MEASURED", "label": DEV_LABEL, **score(dsplit, fam, run_query(db, sql))}
        except QueryRefused as e:
            res["dev"] = {"status": "NOT_TESTED", "reason": str(e)}
    return res


def load_dev(out_root: str) -> tuple:
    from sentinelai.sigma_eval import load_dev as _ld
    dsplit, fam, rows = _ld(out_root)
    return dsplit, fam, guarded_db(rows)


def layer3(input_dir: str, sigma_named: list, fixture_files: list, known: dict | None, dev_out: str | None,
           limits: RI.Limits = RI.Limits()) -> dict:
    """`sigma_named` = [(relative path, loaded doc)] of Sigma documents; fixture files are read with the same
    no-follow, size-limited reader as rule files."""
    import os
    fixtures = {os.path.basename(p)[:-5]: p for p in fixture_files
                if p.startswith(FIXTURE_DIR + os.sep) and p.endswith(".json")}
    dev = load_dev(dev_out) if dev_out and sigma_named else None
    rules = []
    for rel, doc in sigma_named:
        stem = os.path.splitext(os.path.basename(rel))[0]
        raw = RI.read_bytes(input_dir, fixtures[stem], limits) if stem in fixtures else None
        rules.append(dict(sigma_rule(stem, doc, known, raw, dev), source=rel))
    count = lambda key, st: sum(r[key]["status"] == st for r in rules)
    return {"sigma": {"n_rules": len(rules), "rules": rules,
                      "summary": {k: {s: count(k, s) for s in ("PASS", "FAIL", "NOT_TESTED", "MEASURED")
                                      if count(k, s)}
                                  for k in ("metadata", "mapping", "conversion", "fixtures", "dev")},
                      "dev_label": DEV_LABEL if dev else None},
            "falco": {"static": "Layers 1-2 (this report)", "dynamic": DYNAMIC_FALCO}}


def crosscheck(audit_json: str, sigma_results_json: str) -> list[str]:
    """`make audit-l3`: Layer 3 on the lab's own Sigma rules (fed as untrusted input) must give the SAME dev
    recall/FP counts as `make sigma-ci` (`out/sigma/results.json`) for every rule both could run. Empty = agree."""
    with open(audit_json, encoding="utf-8") as fh:
        l3 = json.load(fh)["layer3"]["sigma"]["rules"]
    with open(sigma_results_json, encoding="utf-8") as fh:
        ref = json.load(fh)["rules"]
    errs, n = [], 0
    for r in l3:
        stem = r["rule"]
        if stem not in ref:
            errs.append(f"{stem}: not in the sigma-ci results")
        elif r["dev"]["status"] == "MEASURED":
            n += 1
            for k in ("recall_k", "n_pos", "fp_k", "n_neg"):
                if r["dev"][k] != ref[stem][k]:
                    errs.append(f"{stem}: {k} {r['dev'][k]} != sigma-ci {ref[stem][k]}")
    if n == 0:
        errs.append("no rule was measured on dev: nothing was cross-checked")
    return errs


if __name__ == "__main__":
    import sys
    e = crosscheck(sys.argv[1], sys.argv[2])
    print("AUDIT-L3 CROSSCHECK: " + ("PASS (dev counts identical to sigma-ci)" if not e else "FAIL — " + "; ".join(e)))
    sys.exit(1 if e else 0)
