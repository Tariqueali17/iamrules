"""Suppressions: accepted findings with a reason and an optional expiry date.

File format (YAML):
  - rule: R03              # rule id, or "*" for any
    source: "policies/ci-*.json"   # optional glob on the file path
    statement: "0"         # optional statement id
    reason: "CI role needs wildcard until migration"   # required
    expires: 2027-01-31    # optional (YYYY-MM-DD); expired entries are ignored
"""
from __future__ import annotations

import datetime as dt
import fnmatch
from pathlib import Path

import yaml


def load_suppressions(path: str | Path) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        items = yaml.safe_load(fh) or []
    if not isinstance(items, list):
        raise ValueError("suppressions file must be a YAML list")
    for i, it in enumerate(items):
        if not it.get("reason"):
            raise ValueError(f"suppression {i} needs a 'reason'")
    return items


def _active(entry: dict, today: dt.date) -> bool:
    exp = entry.get("expires")
    if not exp:
        return True
    if isinstance(exp, str):
        exp = dt.date.fromisoformat(exp)
    elif isinstance(exp, dt.datetime):
        exp = exp.date()
    return today <= exp


def _matches(entry: dict, f) -> bool:
    if entry.get("rule", "*") not in ("*", f.rule_id):
        return False
    if entry.get("source") and not fnmatch.fnmatch(f.source, entry["source"]):
        return False
    if entry.get("statement") is not None and str(entry["statement"]) != f.statement_id:
        return False
    return True


def apply_suppressions(findings, entries, today: dt.date | None = None):
    """Return (kept, suppressed)."""
    today = today or dt.date.today()
    active = [e for e in entries if _active(e, today)]
    kept, suppressed = [], []
    for f in findings:
        (suppressed if any(_matches(e, f) for e in active) else kept).append(f)
    return kept, suppressed
