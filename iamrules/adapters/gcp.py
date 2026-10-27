"""Adapter for Google Cloud IAM: allow policies (role bindings) and custom roles (JSON).

Accepted shapes
  Allow policy, as printed by `gcloud projects get-iam-policy ... --format=json` (also folders, organizations):
      {"bindings": [{"role": "roles/owner", "members": ["user:a@example.com"],
                     "condition": {"title": "...", "expression": "..."}}], "etag": "...", "version": 3}
    The policy does not say where it is attached. Add a "scope" key to the file ("projects/my-project",
    "folders/123", "organizations/456") so rule R12 can judge the scope. Cloud Asset Inventory records
    {"name"/"resource": "//cloudresourcemanager.googleapis.com/projects/p", "iam_policy": {...}} are read as they are.
  Custom role, as printed by `gcloud iam roles describe/list --format=json`:
      {"name": "projects/p/roles/x", "includedPermissions": ["storage.objects.get", ...]}

Mapping: a binding becomes a 'binding' statement (members, role, scope, condition). A custom role becomes one
'policy' statement with its permissions as actions and resources '*' (a role applies wherever it is granted).
"""
from __future__ import annotations

import re

from ..model import Statement, as_list
from .common import ci


def _policy_part(doc):
    if not isinstance(doc, dict):
        return None
    if isinstance(doc.get("bindings"), list):
        return doc
    for key in ("iam_policy", "iamPolicy", "policy"):
        inner = doc.get(key)
        if isinstance(inner, dict) and isinstance(inner.get("bindings"), list):
            return inner
    return None


def is_role(d) -> bool:
    return isinstance(d, dict) and ci(d, "includedPermissions") is not None


def matches(doc) -> bool:
    items = doc if isinstance(doc, list) else [doc]
    return bool(items) and all(_policy_part(i) is not None or is_role(i) for i in items)


def _scope(doc):
    s = ci(doc, "scope", "resource", "name")
    if not s or is_role(doc):
        return None
    return re.sub(r"^//[^/]+/", "", str(s))               # //cloudresourcemanager.googleapis.com/projects/p -> projects/p


def parse(doc, source: str) -> list[Statement]:
    items = doc if isinstance(doc, list) else [doc]
    out: list[Statement] = []
    for k, item in enumerate(items):
        if is_role(item):
            perms = [str(p) for p in as_list(ci(item, "includedPermissions"))]
            if perms:
                out.append(Statement(id=str(ci(item, "name", "title") or f"role{k}"), source=source, effect="Allow",
                                     actions=perms, resources=["*"], kind="role_definition", raw=item))
            continue
        pol = _policy_part(item)
        if pol is None:
            raise ValueError(f"item {k} is not a GCP allow policy or custom role")
        scope = _scope(item)
        for i, b in enumerate(pol["bindings"]):
            role = ci(b, "role")
            if not role:
                raise ValueError(f"binding {i} has no role")
            cond = ci(b, "condition")
            out.append(Statement(
                id=f"{role}#{i}", source=source, effect="Allow", principals=[str(m) for m in as_list(ci(b, "members"))],
                conditions=dict(cond) if isinstance(cond, dict) and cond else {}, scope=scope, role=str(role), kind="binding", raw=b))
    return out
