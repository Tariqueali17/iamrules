"""Severity score (paper Section 4.3).

S = 100 * (0.4*a + 0.3*r + 0.1*p + 0.2*c) / 3, each feature rated 0..3.
Final severity of a finding = max(S, base severity of the rule).
"""
from __future__ import annotations

from .data import Context
from .model import Statement
from .rules import (has_bare_star, is_read_only, is_restricting, matching, public_principals,
                    external_accounts, scope_is_broad)

WEIGHTS = {"a": 0.4, "r": 0.3, "p": 0.1, "c": 0.2}


def label(score: float) -> str:
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"


def features(stmt: Statement, ctx: Context) -> dict[str, int]:
    # a: action breadth
    if stmt.kind == "binding":
        role = (stmt.role or "").strip().lower()
        a = 3 if role in ctx.data.privileged_roles else (1 if role else 0)
    elif stmt.not_actions or "*" in [x.strip() for x in stmt.actions] or matching(stmt.actions, ctx.data.escalation):
        a = 3
    elif any(x.strip().endswith(("*",)) for x in stmt.actions) or matching(stmt.actions, ctx.data.sensitive):
        a = 2
    elif any(not is_read_only(x) for x in stmt.actions):
        a = 1
    else:
        a = 0

    # r: resource breadth
    if stmt.kind == "binding":
        r = 3 if scope_is_broad(stmt.scope, ctx) else 0
    elif stmt.not_resources or has_bare_star(stmt.resources):
        r = 3
    elif any("*" in str(x) for x in stmt.resources):
        r = 1 if any(str(x).strip().endswith("/*") for x in stmt.resources) else 2
    else:
        r = 0

    # p: principal exposure
    if public_principals(stmt, ctx):
        p = 3
    elif external_accounts(stmt, ctx):
        p = 2
    else:
        p = 0

    # c: condition absence
    if is_restricting(stmt.conditions, ctx):
        c = 0
    elif stmt.conditions:
        c = 1
    else:
        c = 3
    return {"a": a, "r": r, "p": p, "c": c}


def statement_score(stmt: Statement, ctx: Context) -> tuple[float, dict[str, int]]:
    f = features(stmt, ctx)
    s = 100.0 * sum(WEIGHTS[k] * f[k] for k in WEIGHTS) / 3.0
    return round(s, 1), f
