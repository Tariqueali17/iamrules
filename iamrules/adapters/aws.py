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


_AUTH_KEYS = ("UserDetailList", "GroupDetailList", "RoleDetailList", "Policies")


def _parse_authorization_details(doc: dict, source: str) -> list[Statement]:
    """`aws iam get-account-authorization-details`: users, groups, roles (trust and inline policies) and
    managed policies. Each statement id names where it came from, e.g. role/NAME/trust#0."""
    out: list[Statement] = []

    def add(policy_doc, label: str) -> None:
        if isinstance(policy_doc, dict) and policy_doc.get("Statement") is not None:
            for st in parse(policy_doc, source):
                st.id = f"{label}#{st.id}"
                out.append(st)

    for kind, key, inline_key in (("user", "UserDetailList", "UserPolicyList"),
                                  ("group", "GroupDetailList", "GroupPolicyList"),
                                  ("role", "RoleDetailList", "RolePolicyList")):
        for item in doc.get(key) or []:
            name = item.get(kind.capitalize() + "Name", "?")
            if kind == "role":
                add(item.get("AssumeRolePolicyDocument"), f"role/{name}/trust")
            for pol in item.get(inline_key) or []:
                add(pol.get("PolicyDocument"), f"{kind}/{name}/inline:{pol.get('PolicyName', '?')}")
    for pol in doc.get("Policies") or []:
        for ver in pol.get("PolicyVersionList") or []:
            if ver.get("IsDefaultVersion"):
                add(ver.get("Document"), f"policy/{pol.get('PolicyName', '?')}")
    return out


def parse(doc, source: str) -> list[Statement]:
    if isinstance(doc, dict) and "Statement" not in doc and any(k in doc for k in _AUTH_KEYS):
        return _parse_authorization_details(doc, source)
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
