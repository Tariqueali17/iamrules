"""Combination escalation detection (research prototype, not one of the twelve rules).

A policy can be safe action by action and still allow privilege escalation when several permissions are
granted together (for example iam:PassRole with ec2:RunInstances). This module checks, for each policy
(all Allow statements that belong to one policy document or Terraform resource), whether the union of
granted actions covers every action of a known escalation pattern (lists/combos.yml).
It does not evaluate conditions, permission boundaries or whether the passed role is itself privileged.
"""
from __future__ import annotations

import fnmatch
from collections import defaultdict
from pathlib import Path

import yaml

from .model import Statement
from .rules import wide_resource

COMBOS = Path(__file__).parent / "lists" / "combos.yml"


def load_patterns(path: Path | str | None = None) -> list[dict]:
    with open(path or COMBOS, encoding="utf-8") as fh:
        return (yaml.safe_load(fh) or {}).get("paths", [])


def _covers(granted: str, needed: str) -> bool:
    g, n = granted.strip().lower(), needed.strip().lower()
    return g == n or ("*" in g or "?" in g) and fnmatch.fnmatchcase(n, g)


def _policy_key(st: Statement) -> tuple[str, str]:
    sid = str(st.id)
    if st.kind == "role_definition":
        return (st.source, sid)
    return (st.source, sid.split("#")[0] if "#" in sid else "*")


def find_combos(statements: list[Statement], patterns: list[dict] | None = None) -> list[dict]:
    patterns = patterns or load_patterns()
    groups: dict[tuple, list[Statement]] = defaultdict(list)
    for st in statements:
        if st.is_allow and st.kind in ("policy", "role_definition") and not st.not_actions:
            groups[_policy_key(st)].append(st)
    out = []
    for key, sts in groups.items():
        acts = [str(a) for s in sts for a in s.actions]
        if any(a.strip() == "*" for a in acts):
            continue   # full administrator is already reported by R01/R04; listing every path adds nothing
        for pat in patterns:
            matched, ok = [], True
            for need in pat["requires"]:
                hit = None
                for s in sts:
                    if need.lower() == "iam:passrole" and pat.get("passrole_wide") and not wide_resource(s.resources):
                        continue
                    for a in s.actions:
                        if _covers(str(a), need):
                            hit = str(a)
                            break
                    if hit:
                        break
                if hit is None:
                    ok = False
                    break
                matched.append(hit)
            if ok:
                out.append({"pattern": pat["id"], "cloud": pat.get("cloud", "aws"), "name": pat["name"], "source": key[0], "policy": key[1],
                            "requires": pat["requires"], "matched_actions": matched})
    return out
