"""Explainable report: for every finding show Required / Granted / Finding / Reason / Evidence / Recommendation.

Required comes from an optional requirement file (as used by `compare`). Without it, Required is 'not declared'.
Evidence is the part of the statement that made the rule fire (for example the wildcard action or the listed
sensitive actions), so a reviewer can see why without reading the policy.
"""
from __future__ import annotations

from typing import Any

from .comparator import compare_statements
from .data import Context
from .engine import analyze, default_context
from .model import Statement
from .rules import is_wild, matching, wide_resource


def _evidence(rule_id: str, st: Statement, ctx: Context) -> list[str]:
    acts = [str(a) for a in st.actions]
    if rule_id == "R01":
        return [a for a in acts if a.strip() == "*"] or acts
    if rule_id == "R02":
        return [a for a in acts if is_wild(a)]
    if rule_id in ("R03", "R04"):
        wide = [str(r) for r in st.resources if wide_resource([r])]
        return (["actions: " + ", ".join(acts[:6])] if rule_id == "R04" else []) + ["resources: " + ", ".join(wide or [str(r) for r in st.resources])]
    if rule_id in ("R05", "R09"):
        return [str(p) for p in st.principals]
    if rule_id == "R06":
        return ["NotAction" if st.not_actions else "NotResource"]
    if rule_id == "R07":
        return matching(acts, ctx.data.escalation) or acts[:6]
    if rule_id == "R08":
        return matching(acts, ctx.data.sensitive) or acts[:6]
    if rule_id == "R10":
        return matching(acts, ctx.data.dataread) or acts[:6]
    if rule_id in ("R11", "R12"):
        return [f"role={st.role}", f"scope={st.scope}"]
    return acts[:6]


def explain(statements: list[Statement], requirements: dict[str, Any] | None = None, ctx: Context | None = None) -> list[dict]:
    ctx = ctx or default_context()
    by_key = {(s.source, s.id): s for s in statements}
    req_a = list(requirements.get("required_actions", [])) if requirements else None
    req_r = list(requirements.get("required_resources", [])) if requirements else None
    excess: dict[tuple, list[str]] = {}
    if requirements is not None:
        for f in compare_statements(statements, requirements)["findings"]:
            excess.setdefault((f["source"], f["statement_id"]), []).append(f["item"])
    out = []
    for f in analyze(statements, ctx):
        st = by_key.get((f.source, f.statement_id))
        granted = {"actions": [str(a) for a in st.actions], "resources": [str(r) for r in st.resources],
                   "principals": [str(p) for p in st.principals], "has_condition": bool(st.conditions)} if st else {}
        rec = f.remediation
        extra = excess.get((f.source, f.statement_id), [])
        if requirements is not None:
            rec += f" Restrict to the declared need: actions {req_a or 'n/a'} on {req_r or 'n/a'}."
        out.append({"severity": f.severity, "score": f.score, "rule": f"{f.rule_id} {f.rule_name}",
                    "source": f.source, "statement": f.statement_id,
                    "required": {"actions": req_a, "resources": req_r} if requirements is not None else "not declared",
                    "granted": granted, "finding": f"{f.rule_id} {f.rule_name} ({f.severity}, score {f.score})",
                    "reason": f.message, "evidence": _evidence(f.rule_id, st, ctx) if st else [],
                    "beyond_requirement": extra if requirements is not None else None,
                    "recommendation": rec})
    if requirements is not None:
        seen = {(x["source"], x["statement"]) for x in out}
        for key, items in excess.items():
            if key in seen or key not in by_key:
                continue
            st = by_key[key]
            out.append({"severity": "review", "score": None, "rule": "REQ Beyond declared requirement",
                        "source": key[0], "statement": key[1],
                        "required": {"actions": req_a, "resources": req_r},
                        "granted": {"actions": [str(a) for a in st.actions], "resources": [str(r) for r in st.resources],
                                    "principals": [str(p) for p in st.principals], "has_condition": bool(st.conditions)},
                        "finding": "REQ Beyond declared requirement (no rule fired; review)",
                        "reason": "The policy grants items that the declared requirement does not need.",
                        "evidence": items, "beyond_requirement": items,
                        "recommendation": f"Restrict to the declared need: actions {req_a or 'n/a'} on {req_r or 'n/a'}."})
    return out


def render_text(items: list[dict]) -> str:
    lines = []
    for i, x in enumerate(items, 1):
        req = x["required"]
        rq = "not declared" if req == "not declared" else f"actions {req['actions']}; resources {req['resources']}"
        g = x["granted"]
        lines += [f"[{i}] {x['severity'].upper()}  {x['finding']}", f"    Where:          {x['source']} :: {x['statement']}",
                  f"    Required:       {rq}",
                  f"    Granted:        actions {g.get('actions')}; resources {g.get('resources')}; principals {g.get('principals')}; condition {'yes' if g.get('has_condition') else 'no'}",
                  f"    Reason:         {x['reason']}", f"    Evidence:       {'; '.join(x['evidence'])}"]
        if x["beyond_requirement"]:
            lines.append(f"    Beyond need:    {'; '.join(x['beyond_requirement'])}")
        lines += [f"    Recommendation: {x['recommendation']}", ""]
    return "\n".join(lines) if lines else "No findings."
