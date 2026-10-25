"""Reporters: human-readable text, JSON and SARIF 2.1.0."""
from __future__ import annotations

import json
from collections import Counter

from . import __version__
from .rules import RULES

ORDER = ["Critical", "High", "Medium", "Low"]
SARIF_LEVEL = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}


def summary(findings) -> dict:
    c = Counter(f.severity for f in findings)
    return {"total": len(findings), **{k.lower(): c.get(k, 0) for k in ORDER}}


def to_text(findings, errors=None, suppressed=0, statements=0) -> str:
    lines = []
    for f in findings:
        lines.append(f"[{f.severity.upper()} {f.score:.1f}] {f.rule_id} {f.rule_name}  {f.source} :: statement {f.statement_id}")
        lines.append(f"    {f.message}")
        lines.append(f"    Fix: {f.remediation}")
    for e in errors or []:
        tag = "WARN" if e.get("level") == "warning" else "ERROR"
        lines.append(f"[{tag}] {e['file']}: {e['error']}")
    s = summary(findings)
    lines.append("")
    lines.append(f"{s['total']} finding(s) in {statements} statement(s): "
                 f"{s['critical']} critical, {s['high']} high, {s['medium']} medium, {s['low']} low"
                 + (f"; {suppressed} suppressed" if suppressed else "")
                 + (f"; {sum(1 for e in errors if e.get('level') != 'warning')} file error(s)" if any(e.get('level') != 'warning' for e in errors or []) else "")
                 + (f"; {sum(1 for e in errors if e.get('level') == 'warning')} warning(s)" if any(e.get('level') == 'warning' for e in errors or []) else ""))
    return "\n".join(lines)


def to_json(findings, errors=None, suppressed=0, statements=0) -> str:
    return json.dumps({
        "tool": {"name": "iamrules", "version": __version__},
        "statements": statements,
        "summary": summary(findings),
        "suppressed": suppressed,
        "findings": [f.to_dict() for f in findings],
        "errors": errors or [],
    }, indent=2)


def to_sarif(findings, errors=None, suppressed=0, statements=0) -> str:
    rules = [{"id": r.id, "name": r.name, "shortDescription": {"text": r.name},
              "help": {"text": r.remediation}} for r in RULES.values()]
    results = [{
        "ruleId": f.rule_id,
        "level": SARIF_LEVEL[f.severity],
        "message": {"text": f"{f.message} Fix: {f.remediation}"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.source}}}],
        "properties": {"severity": f.severity, "score": f.score, "statement": f.statement_id},
    } for f in findings]
    return json.dumps({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{"tool": {"driver": {"name": "iamrules", "version": __version__, "rules": rules}}, "results": results}],
    }, indent=2)


FORMATS = {"text": to_text, "json": to_json, "sarif": to_sarif}
