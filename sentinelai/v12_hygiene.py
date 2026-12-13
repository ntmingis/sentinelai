"""v1.2 hygiene gates that must not alter historical v1.1 scoring."""
from __future__ import annotations

import json
from typing import Any

H3_TASKS_SHA = "23540e97df0c44ddd1e99fec19aa37488095203fe4f6ac83f66df1dec52446ed"
H3_CASES_SHA = "f39a0d26582618521299feffeca4bd641ab65e578ca848856f12dde535a7cba7"
H3_SPENT_REASON = "H3_SPENT: confirmatory reuse of the H3 task/case evidence is refused"


def _find_values(obj: Any, names: set[str]):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in names and isinstance(v, str):
                yield k, v
            yield from _find_values(v, names)
    elif isinstance(obj, list):
        for v in obj:
            yield from _find_values(v, names)


def h3_spent_refusals(prereg: dict) -> list[str]:
    """Refuse a v1.2 confirmatory prereg that points at the spent H3 task/case hashes.

    This is a new-version guard. It does not modify or relabel the historical v1.1 H3 result.
    """
    if not isinstance(prereg, dict):
        return [H3_SPENT_REASON]
    label = json.dumps(prereg.get("label_if_run", ""), ensure_ascii=False).upper()
    dataset = str(prereg.get("dataset", "")).lower()
    vals = list(_find_values(prereg, {"sha256", "sealed_sha256", "tasks_sha256", "cases_sha256"}))
    has_tasks = any(v == H3_TASKS_SHA for _, v in vals)
    has_cases = any(v == H3_CASES_SHA for _, v in vals)
    if (dataset == "h3" or "CONFIRMATORY" in label) and has_tasks and has_cases:
        return [H3_SPENT_REASON]
    return []
