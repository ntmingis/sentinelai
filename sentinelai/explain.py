"""D-073 `--explain`, deterministic (D-090): one plain-language explanation per finding that the audit ALREADY made.

It never creates a finding, never changes a status and never edits a rule: every explanation carries the `ref` of
its source finding and a copy of that finding's status, and `validate` checks the mapping is exactly 1:1 with the
same statuses (fail closed: no explanation file is written otherwise). Text comes from fixed templates filled with
fields of the finding; no LLM is used. The local-LLM pilot (D-089, qwen3:8b) FAILED its pre-registered criteria, so
an LLM explainer is not offered.
"""
from __future__ import annotations

L1_TEMPLATES = {
    "E_TOP_LEVEL": "The file is not a list of Falco items, so Falco would refuse to load it.",
    "E_ITEM": "An item names several rule/macro/list keys or has a non-string name; Falco cannot load it as written.",
    "E_MISSING_KEY": "A rule lacks a key Falco requires ({detail}); the rule would not load.",
    "E_PRIORITY": "The priority is not one Falco accepts ({detail}); the rule would not load.",
    "E_PARSE": "The condition could not be parsed ({detail}); the rule's logic cannot be checked statically.",
    "E_APPEND_UNDEFINED": "An append/override targets an item that is not defined earlier in load order ({detail}).",
    "W_UNKNOWN_ITEM": "An item has no rule/macro/list key and an unknown top-level key; Falco may ignore or reject it.",
    "W_DUPLICATE": "The same name is defined more than once ({detail}); the later definition wins in Falco.",
    "W_DUPLICATE_CONDITION": "Two rules have the same condition ({detail}); they will raise duplicate alerts.",
    "W_SUBSUMED": "Every case this rule matches is also matched by another rule ({detail}); syntactic inference, "
                  "so both rules alert on those events (Falco evaluates every rule).",
    "W_UNDEFINED_REF": "The condition refers to a macro or list that is not defined ({detail}).",
    "W_UNKNOWN_TECHNIQUE": "A MITRE tag is not a technique in the pinned ATT&CK bundle ({detail}).",
    "I_NO_TECHNIQUE": "The rule has no ATT&CK technique tag, so it is missing from coverage views.",
    "I_PRIORITY_ALIAS": "The priority uses an accepted alias ({detail}).",
    "I_REDEFINED": "An item redefines an earlier one ({detail}); load order decides which applies.",
    "I_SUBSUMPTION_INCOMPLETE": "The overlap check stopped at its work budget ({detail}); for the rules it did not "
                                "reach, no W_SUBSUMED finding does NOT mean no overlap.",
    "I_SUBSUMPTION_SKIPPED": "The overlap check was skipped for this rule because its condition expands to too many "
                             "branches ({detail}); nothing is inferred about it.",
}
L2_STATUS_TEXT = {
    "VERIFIED_BYPASS": "a recorded test showed an attacker-run process matching this branch and the alert NOT firing",
    "VERIFIED_NON_MATCH": "a recorded test showed this branch cannot match the attacker case",
    "INCONCLUSIVE": "a recorded test could not produce the case needed to decide",
    "NOT_TESTED": "no recorded test exists; the static reading below is an inference only",
}
L3_CHECKS = ("metadata", "mapping", "conversion", "fixtures", "dev")


def _l1(i: int, f: dict) -> dict:
    tpl = L1_TEMPLATES.get(f["code"], "Static check {code} reported: {detail}.")
    text = tpl.format(detail=f.get("detail") or "-", code=f["code"])
    return {"ref": f"L1:{i}", "status": f["level"], "subject": f"{f['source']} · {f.get('item') or '-'}",
            "text": f"[{f['level']} {f['code']}] {text}"}


def _l2(i: int, b: dict) -> dict:
    parts = []
    for c in b.get("comparisons") or []:
        vals = ", ".join(str(v) for v in (c.get("values") or [])[:5])
        parts.append(f"{c['field']} {c['op']} [{vals}] — {c['field']} is {c.get('control', 'UNKNOWN')}"
                     + (f" ({c['rationale']})" if c.get("rationale") else ""))
    how = "; AND ".join(parts) or "no field comparison could be extracted"
    text = (f"Rule '{b['rule']}' does not alert when suppression '{b['suppression']}' (branch {b['branch']}, "
            f"{b['kind']}) holds: {how}. Static reading: {b['static']}. Evidence status {b['status']}: "
            f"{L2_STATUS_TEXT.get(b['status'], 'see the evidence registry')}.")
    if b["status"] == "NOT_TESTED" and "POTENTIAL_BYPASS" in str(b["static"]):
        text += (" To move this to VERIFIED, run the attacker case against a real sensor and record it in the "
                 "evidence registry.")
    if b.get("truncated"):
        text += " (The condition had more branches than the audit expands; later branches are not listed.)"
    return {"ref": f"L2:{i}", "status": f"{b['status']} / {b['static']}",
            "subject": f"{b['rule_source']} · {b['rule']}", "text": text}


def _l3(r: dict, check: str) -> dict:
    c = r[check]
    st = c["status"]
    if check == "metadata":
        text = ("Metadata complete; ATT&CK techniques: " + (", ".join(c["techniques"]) or "-")) if st == "PASS" \
            else "Metadata problems: " + "; ".join(c["errors"])
        if c.get("note"):
            text += f" ({c['note']})"
    elif check == "mapping":
        text = (f"All detection fields map to the SentinelAI event schema ({', '.join(c['fields']) or '-'})."
                if st == "PASS" else
                "Some detection logic cannot be mapped to the schema: "
                + "; ".join(x for x in (f"unmapped fields {', '.join(c['unmapped'])}" if c["unmapped"] else "",
                                        "keyword search" if c["keyword_search"] else "") if x) + ".")
        if c.get("regex"):
            text += " Uses |re: not executed on untrusted input (ReDoS)."
    elif check == "conversion":
        text = ("pySigma converted the rule to SQL." if st == "PASS" else
                f"Not converted: {c['error']}." if st == "NOT_TESTED" else f"Conversion to SQL failed ({c['error']}).")
    elif check == "fixtures":
        text = (f"Not run: {c['reason']}." if st == "NOT_TESTED" else
                f"Fixture events: match {c['match']} hit, no_match {c['no_match']} silent"
                + (f"; problems: {'; '.join(c['errors'])}" if c.get("errors") else "") + ".")
    else:
        text = (f"Not run: {c['reason']}." if st == "NOT_TESTED" else
                f"On the {c['label']}: recall {c['recall_k']}/{c['n_pos']} = {c['recall']} (Wilson 95 % "
                f"{c['recall_wilson']}), FP {c['fp_k']}/{c['n_neg']} = {c['fp_rate']}.")
    return {"ref": f"L3:{r['source']}:{check}", "status": st, "subject": f"{r['source']} · {r['title'] or r['id']}",
            "text": f"[{check} {st}] {text}"}


def sources(res: dict) -> dict:
    """ref -> status of every finding in an audit result (the only things that may be explained)."""
    out = {f"L1:{i}": f["level"] for i, f in enumerate(res["layer1"]["findings"])}
    out.update({f"L2:{i}": f"{b['status']} / {b['static']}" for i, b in enumerate(res["layer2"]["branches"])})
    for r in (res.get("layer3") or {}).get("sigma", {}).get("rules", []):
        out.update({f"L3:{r['source']}:{k}": r[k]["status"] for k in L3_CHECKS})
    return out


MAX_QUOTE_LINES = 15


def quote(location: str | None, texts: dict | None) -> str | None:
    """D-106: the exact rule lines at "file:first-last" (capped), for the 0600 report only — never for stdout.
    `texts` = {file: content} or {file: [lines]} (pre-split once by `explain`: splitting per finding was O(n^2))."""
    if not location or not texts:
        return None
    path, _, rng = location.rpartition(":")
    try:
        first, last = (int(x) for x in rng.split("-"))
    except ValueError:
        return None
    src = texts.get(path) or ""
    lines = (src.splitlines() if isinstance(src, str) else src)[first - 1:last]
    if not lines:
        return None
    more = len(lines) - MAX_QUOTE_LINES
    return "\n".join(lines[:MAX_QUOTE_LINES] + ([f"… ({more} more lines)"] if more > 0 else []))


def explain(res: dict, texts: dict | None = None) -> list[dict]:
    """`texts` = {file: content} of the audited files; when given, L1 / L2 explanations carry the location and the
    exact lines of the rule (and of the suppression macro) they are about."""
    exps = []
    texts = {p: t.splitlines() for p, t in texts.items()} if texts else None
    for i, f in enumerate(res["layer1"]["findings"]):
        e = _l1(i, f)
        if f.get("line"):
            e.update(location=f["line"], quote=quote(f["line"], texts))
        exps.append(e)
    for i, b in enumerate(res["layer2"]["branches"]):
        e = _l2(i, b)
        if b.get("line") or b.get("suppression_line"):
            e.update(location=b.get("line"), quote=quote(b.get("line"), texts),
                     suppression_location=b.get("suppression_line"),
                     suppression_quote=quote(b.get("suppression_line"), texts))
        exps.append(e)
    for r in (res.get("layer3") or {}).get("sigma", {}).get("rules", []):
        exps += [_l3(r, k) for k in L3_CHECKS]
    return exps


def _fenced(text: str) -> list[str]:
    import re
    fence = "`" * max(3, max((len(m) for m in re.findall(r"`+", text)), default=0) + 1)
    return ["  " + fence + "yaml"] + ["  " + ln for ln in text.splitlines()] + ["  " + fence]


def validate(res: dict, exps: list[dict]) -> list[str]:
    """Empty list = every finding explained exactly once, nothing extra, statuses copied unchanged."""
    src, errs, seen = sources(res), [], set()
    for e in exps:
        if e["ref"] not in src:
            errs.append(f"{e['ref']}: explains no existing finding")
        elif e["status"] != src[e["ref"]]:
            errs.append(f"{e['ref']}: status changed ({src[e['ref']]} -> {e['status']})")
        if e["ref"] in seen:
            errs.append(f"{e['ref']}: explained twice")
        seen.add(e["ref"])
    errs += [f"{r}: finding not explained" for r in sorted(set(src) - seen)]
    return errs


def render(exps: list[dict], max_rows: int = 400) -> str:
    L = ["# Rule audit — explanations (D-073 `--explain`, deterministic, D-090)", "",
         "One explanation per finding already in `report.json`; statuses are copied, never changed; no new "
         "findings; no rule is modified. Generated from fixed templates — no LLM (the local-LLM pilot D-089 failed "
         "its pre-registered criteria).", ""]
    order = {"ERROR": 0, "FAIL": 0, "WARN": 1}
    for e in sorted(exps, key=lambda e: (order.get(e["status"].split(" ")[0], 2), e["ref"]))[:max_rows]:
        L += [f"- **{e['subject']}** (`{e['ref']}`, {e['status']}): {e['text']}"]
        if e.get("location"):
            L += [f"  Rule at `{e['location']}`:"] + (_fenced(e["quote"]) if e.get("quote") else [])
        if e.get("suppression_location") and e.get("suppression_location") != e.get("location"):
            L += [f"  Suppression macro at `{e['suppression_location']}`:"] + \
                 (_fenced(e["suppression_quote"]) if e.get("suppression_quote") else [])
    if len(exps) > max_rows:
        L += ["", f"… {len(exps) - max_rows} more in explain.json."]
    return "\n".join(L) + "\n"
