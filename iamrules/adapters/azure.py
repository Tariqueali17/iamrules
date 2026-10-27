"""Adapter for Azure RBAC: role definitions and role assignments (JSON).

Accepted shapes (one object or a list of them; the list printed by `az role definition list` and
`az role assignment list` works as it is):

  Role definition (CLI/REST: properties.permissions[]; PowerShell: Actions/NotActions at the top level)
      {"roleName": "...", "permissions": [{"actions": [...], "notActions": [...], "dataActions": [...]}],
       "assignableScopes": ["/subscriptions/..."]}
  Role assignment
      {"principalId": "...", "principalType": "User", "roleDefinitionName": "Owner", "scope": "/subscriptions/..."}

How it maps onto the neutral model
  * A role definition becomes one 'policy' statement per permission block: actions = actions + dataActions,
    resources = '*' when the role can be assigned at subscription level or above (see common.definition_resources).
    NotActions subtract from Actions in Azure, so they are kept in `raw` but do not turn the statement into a
    'NotAction' grant; the message of a wildcard rule can therefore overstate a role that has NotActions.
  * A role assignment becomes a 'binding' statement (principal, role, scope); rules R11 and R12 read it.
"""
from __future__ import annotations

from ..model import Statement, as_list
from .common import GUID_RE, ci, definition_resources


def _props(d):
    p = ci(d, "properties")
    return p if isinstance(p, dict) else d


def is_definition(d) -> bool:
    if not isinstance(d, dict):
        return False
    p = _props(d)
    if ci(p, "permissions") is not None:
        return True
    return ci(p, "actions") is not None and ci(p, "assignableScopes") is not None


def is_assignment(d) -> bool:
    if not isinstance(d, dict):
        return False
    p = _props(d)
    return ci(p, "roleDefinitionName", "roleDefinitionId") is not None


def matches(doc) -> bool:
    items = doc if isinstance(doc, list) else [doc]
    return bool(items) and all(is_definition(i) or is_assignment(i) for i in items)


def _definition(d, i: int, source: str) -> list[Statement]:
    p = _props(d)
    name = str(ci(p, "roleName", "name") or ci(d, "name") or f"role{i}")
    perms = ci(p, "permissions")
    perms = as_list(perms) if perms is not None else [p]          # PowerShell style: Actions at the top level
    scopes = [str(s) for s in as_list(ci(p, "assignableScopes"))]
    out = []
    for j, perm in enumerate(perms):
        actions = [str(a) for a in as_list(ci(perm, "actions")) + as_list(ci(perm, "dataActions"))]
        if not actions:
            continue                                               # NotActions alone grant nothing
        out.append(Statement(
            id=name if len(perms) == 1 else f"{name}#{j}", source=source, effect="Allow", actions=actions,
            resources=definition_resources(scopes), scope=", ".join(scopes) or None, kind="role_definition", raw=d))
    return out


def _assignment(d, i: int, source: str) -> Statement:
    p = _props(d)
    role = ci(p, "roleDefinitionName")
    if not role:
        rid = str(ci(p, "roleDefinitionId") or "")
        m = GUID_RE.search(rid)
        role = m.group(1).lower() if m else rid
    who = ci(p, "principalName", "signInName", "principalId")
    ptype = ci(p, "principalType")
    principals = [f"{str(ptype).lower()}:{who}" if ptype else str(who)] if who else []
    cond = ci(p, "condition")
    return Statement(
        id=str(ci(d, "name") or ci(p, "name") or f"assignment{i}"), source=source, effect="Allow", principals=principals,
        conditions={"condition": cond} if cond else {}, scope=ci(p, "scope"), role=str(role), kind="binding", raw=d)


def parse(doc, source: str) -> list[Statement]:
    items = doc if isinstance(doc, list) else [doc]
    out: list[Statement] = []
    for i, d in enumerate(items):
        if is_definition(d):
            out.extend(_definition(d, i, source))
        elif is_assignment(d):
            out.append(_assignment(d, i, source))
        else:
            raise ValueError(f"item {i} is not an Azure role definition or role assignment")
    return out
