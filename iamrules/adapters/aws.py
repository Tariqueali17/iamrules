"""Adapter for AWS-style JSON policies (identity, resource and trust policies).

Included mainly so the tool can be compared with existing AWS-focused scanners on the same files;
the rules themselves stay vendor-neutral.
"""
from __future__ import annotations

from ..model import Statement, as_list


def _principals(p) -> list[str]:
    if p is None:
        return []
    if isinstance(p, str):
        return [p]
    out = []
    for key, vals in p.items():
        for v in as_list(vals):
            v = str(v)
            if key == "AWS":
                out.append(v)
            else:
                out.append(f"{key.lower()}:{v}")
    return out


def parse(doc, source: str) -> list[Statement]:
    if isinstance(doc, dict) and "PolicyDocument" in doc:
        doc = doc["PolicyDocument"]
    stmts = doc.get("Statement")
    if stmts is None:
        raise ValueError("no 'Statement' element")
    if isinstance(stmts, dict):
        stmts = [stmts]
    out = []
    for i, s in enumerate(stmts):
        if not isinstance(s, dict):
            raise ValueError(f"statement {i} is not an object")
        not_actions = "NotAction" in s
        not_resources = "NotResource" in s
        actions = [str(a) for a in as_list(s.get("NotAction" if not_actions else "Action"))]
        resources = [str(r) for r in as_list(s.get("NotResource" if not_resources else "Resource"))]
        principals = _principals(s.get("Principal", s.get("NotPrincipal")))
        is_trust = bool(principals) and bool(actions) and all(a.lower().startswith("sts:assume") for a in actions)
        out.append(Statement(
            id=str(s.get("Sid", i)),
            source=source,
            effect=str(s.get("Effect", "Allow")),
            principals=principals,
            actions=actions,
            resources=resources,
            conditions=s.get("Condition") or {},
            not_actions=not_actions,
            not_resources=not_resources,
            kind="trust" if is_trust else "policy",
            raw=s,
        ))
    return out
