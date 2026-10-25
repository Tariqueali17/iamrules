"""Native (project-neutral) format.

A file is either a list of statements or {"statements": [...]}. Each statement may contain:
  id, kind (policy|trust|binding), effect, principals, actions, resources, conditions,
  not_actions (bool), not_resources (bool), scope, role
"""
from __future__ import annotations

from ..model import Statement, as_list

KINDS = {"policy", "trust", "binding"}


def parse(doc, source: str) -> list[Statement]:
    items = doc["statements"] if isinstance(doc, dict) else doc
    if not isinstance(items, list):
        raise ValueError("'statements' must be a list")
    out = []
    for i, s in enumerate(items):
        if not isinstance(s, dict):
            raise ValueError(f"statement {i} is not an object")
        kind = s.get("kind") or ("binding" if s.get("role") else "policy")
        if kind not in KINDS:
            raise ValueError(f"statement {i}: unknown kind '{kind}'")
        out.append(Statement(
            id=str(s.get("id", i)),
            source=source,
            effect=str(s.get("effect", "Allow")),
            principals=[str(p) for p in as_list(s.get("principals"))],
            actions=[str(a) for a in as_list(s.get("actions"))],
            resources=[str(r) for r in as_list(s.get("resources"))],
            conditions=s.get("conditions") or {},
            not_actions=bool(s.get("not_actions", False)),
            not_resources=bool(s.get("not_resources", False)),
            scope=s.get("scope"),
            role=s.get("role"),
            kind=kind,
            raw=s,
        ))
    return out
