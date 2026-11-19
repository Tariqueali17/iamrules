"""Rule catalogue R01-R12 (paper Section 4.2).

Each rule is a pure predicate over one Statement: it returns an explanation string when it fires,
or None. Lists (escalation, sensitive, data-read, roles) come from the data files, not from code.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
from dataclasses import dataclass
from typing import Callable

from .data import Context
from .model import Statement

BASE = {"Critical": 90, "High": 70, "Medium": 40, "Low": 10}
ACCOUNT_RE = re.compile(r"(?:^|:)(\d{12})(?::root)?$")
READ_PREFIXES = ("get", "list", "describe", "head", "view", "read", "batchget", "lookup")


@dataclass(frozen=True)
class RuleDef:
    id: str
    name: str
    base: str
    remediation: str
    fn: Callable[[Statement, Context], "str | None"]


RULES: dict[str, RuleDef] = {}


def rule(rid: str, name: str, base: str, remediation: str):
    def deco(fn):
        RULES[rid] = RuleDef(rid, name, base, remediation, fn)
        return fn
    return deco


# ---------------------------------------------------------------- helpers
def lower_all(xs) -> list[str]:
    return [str(x).strip().lower() for x in xs]


def is_wild(a: str) -> bool:
    return "*" in a or "?" in a


def is_read_only(action: str) -> bool:
    a = action.strip().lower()
    if is_wild(a):
        return False
    tail = re.split(r"[:./]", a)[-1]
    return tail.startswith(READ_PREFIXES)


def matching(patterns, listed: list[str]) -> list[str]:
    """Entries of `listed` that any (possibly wildcard) pattern covers. A bare '*' is ignored (R01 covers it)."""
    out = set()
    for p in lower_all(patterns):
        if p == "*":
            continue
        for item in listed:
            if p == item or (is_wild(p) and fnmatch.fnmatchcase(item, p)):
                out.add(item)
    return sorted(out)


def has_bare_star(values) -> bool:
    return any(str(v).strip() == "*" for v in values)


def wide_resource(values) -> bool:
    for v in values:
        v = str(v).strip()
        if v == "*" or v.endswith(":*") or v.endswith("/*"):
            return True
    return False


def is_restricting(conditions, ctx: Context) -> bool:
    if not conditions:
        return False
    blob = json.dumps(conditions, default=str).lower()
    return any(tok in blob for tok in ctx.data.restricting_tokens)


def public_principals(stmt: Statement, ctx: Context) -> list[str]:
    return [p for p in stmt.principals if str(p).strip().lower() in ctx.data.public_principals]


def external_accounts(stmt: Statement, ctx: Context) -> list[str]:
    found = []
    for p in stmt.principals:
        m = ACCOUNT_RE.search(str(p))
        if m and m.group(1) not in ctx.trusted_accounts:
            found.append(m.group(1))
    return found


def scope_is_broad(scope, ctx: Context) -> bool:
    if not scope:
        return False
    s = str(scope).strip().lower()
    return any(re.search(p, s) for p in ctx.data.broad_scopes)


def _actions_apply(stmt: Statement) -> bool:
    """Action lists describe a grant only when they are positive (not a NotAction list)."""
    return stmt.is_allow and not stmt.not_actions and bool(stmt.actions)


# ---------------------------------------------------------------- rules
@rule("R01", "Wildcard action", "High",
      "Replace the global wildcard with the specific actions the principal needs.")
def r01(stmt, ctx):
    if _actions_apply(stmt) and "*" in [a.strip() for a in stmt.actions]:
        return "Allows every action (action \"*\")."


def _azure_sub_namespace(action: str) -> bool:
    """Azure actions look like Provider.Namespace/type/.../* and never contain ':'.

    A wildcard under a resource type (Microsoft.Compute/galleries/*) is narrower than a whole
    provider namespace (Microsoft.Compute/*), so R02 (whole-namespace wildcard) does not apply to it.
    AWS (service:*) and GCP (service.*) actions are not affected.
    """
    return "/" in action and ":" not in action and action.count("/") > 1


@rule("R02", "Namespace wildcard", "Medium",
      "List the individual actions instead of granting a whole service namespace.")
def r02(stmt, ctx):
    if not _actions_apply(stmt):
        return None
    hits = [a for a in stmt.actions if a.strip() != "*" and re.search(r"[:./]\*$", a.strip())
            and not _azure_sub_namespace(a.strip())]
    if hits:
        return f"Allows a whole namespace: {', '.join(hits)}."


@rule("R02b", "Resource-type wildcard", "Low",
      "List the individual actions instead of granting every action of a resource type.")
def r02b(stmt, ctx):
    # v1.1 candidate, informational: an Azure-style wildcard below the provider namespace
    # (Microsoft.Compute/virtualMachines/*). It is narrower than R02 and is not part of the 12 evaluated rules.
    if not _actions_apply(stmt):
        return None
    hits = [a.strip() for a in stmt.actions if a.strip() != "*" and re.search(r"[:./]\*$", a.strip())
            and _azure_sub_namespace(a.strip())]
    if hits:
        return f"Allows every action of a resource type: {', '.join(hits)}."


@rule("R03", "Wildcard resource", "Medium",
      "Restrict the statement to the specific resources it must act on.")
def r03(stmt, ctx):
    if not stmt.is_allow or stmt.not_resources or not (stmt.actions or stmt.not_actions):
        return None
    if stmt.kind == "role_definition":
        return None   # a role definition names no resources; where it applies is decided when it is assigned
    # A NotAction list allows everything except the listed actions, which always includes non-read actions.
    non_read = stmt.not_actions or any(not is_read_only(a) for a in stmt.actions)
    if has_bare_star(stmt.resources) and non_read:
        return "Allows non-read actions on every resource (resource \"*\")."


@rule("R04", "Full administrator", "Critical",
      "Remove full access; grant only the required actions on named resources.")
def r04(stmt, ctx):
    if _actions_apply(stmt) and "*" in [a.strip() for a in stmt.actions] and has_bare_star(stmt.resources) \
            and not stmt.not_resources:
        return "Allows all actions on all resources (full administrator)."


@rule("R05", "Public principal", "Critical",
      "Name specific principals, or add a condition that restricts who can use the grant.")
def r05(stmt, ctx):
    pub = public_principals(stmt, ctx)
    if stmt.is_allow and pub and not is_restricting(stmt.conditions, ctx):
        return f"Grants access to public principal(s) {', '.join(pub)} with no restricting condition."


@rule("R06", "Negated grant", "High",
      "Replace 'everything except' with an explicit list of allowed actions or resources.")
def r06(stmt, ctx):
    if stmt.is_allow and (stmt.not_actions or stmt.not_resources):
        what = " and ".join(x for x, f in (("actions", stmt.not_actions), ("resources", stmt.not_resources)) if f)
        return f"Allow expressed as 'everything except' for {what}."


@rule("R07", "Permission-management action", "High",
      "Limit permission-management actions to named resources, or move them to a tightly controlled admin role.")
def r07(stmt, ctx):
    if not _actions_apply(stmt):
        return None
    hits = matching(stmt.actions, ctx.data.escalation)
    if hits and wide_resource(stmt.resources):
        return f"Allows actions that can change permissions or act as another identity ({', '.join(hits[:4])}) on a wide resource scope."


GCP_BREADTH_MIN = int(os.environ.get("IAMRULES_GCP_BREADTH", "20"))


def _gcp_service_wide(actions):
    """(service, count) when one GCP service has at least GCP_BREADTH_MIN permissions and both .create and .delete."""
    gcp = [a.strip().lower() for a in actions if a.count(".") >= 2 and ":" not in a and "/" not in a]
    if len(gcp) < GCP_BREADTH_MIN:
        return None
    by = {}
    for a in gcp:
        by.setdefault(a.split(".")[0], []).append(a)
    name, acts = max(by.items(), key=lambda kv: len(kv[1]))
    if len(acts) >= GCP_BREADTH_MIN and any(a.endswith(".create") for a in acts) and any(a.endswith(".delete") for a in acts):
        return name, len(acts)
    return None


@rule("R08", "Unconditioned sensitive action", "Medium",
      "Add a condition (MFA, source network or similar) to sensitive actions.")
def r08(stmt, ctx):
    if not _actions_apply(stmt):
        return None
    hits = matching(stmt.actions, ctx.data.sensitive)
    if hits and not is_restricting(stmt.conditions, ctx):
        return f"Allows sensitive actions ({', '.join(hits[:4])}) with no restricting condition."
    # Experimental (branch gcp-breadth-exp): GCP roles list every permission, so a service-wide administrative
    # grant has no wildcard to see. Shape: many permissions in one service, including both create and delete.
    svc = _gcp_service_wide(stmt.actions)
    if svc and has_bare_star(stmt.resources) and not is_restricting(stmt.conditions, ctx):
        name, n = svc
        return f"Service-wide administrative grant: {n} permissions in '{name}', including create and delete."


@rule("R09", "Unsafe external trust", "High",
      "Add a condition that proves intent (external ID, organisation or source account) or remove the external trust.")
def r09(stmt, ctx):
    if stmt.kind != "trust" or not stmt.is_allow:
        return None
    accounts = external_accounts(stmt, ctx)
    if accounts and not is_restricting(stmt.conditions, ctx):
        return f"Trusts external account(s) {', '.join(sorted(set(accounts)))} with no condition proving intent."


_AZURE_SECRET_READ = re.compile(
    r"/(list[a-z]*(key|credential|secret|connectionstring|sas)[a-z]*|getsecret|[a-z]*apikey)/action$", re.I)


@rule("R10", "Data-read reach", "High",
      "Scope data-read actions to the specific buckets, tables, secrets or keys needed.")
def r10(stmt, ctx):
    if not _actions_apply(stmt):
        return None
    hits = matching(stmt.actions, ctx.data.dataread)
    # v1.1 candidate: Azure names credential and secret reads by a fixed convention (".../listKeys/action",
    # ".../listCredentials/action", ".../getSecret/action", ".../<x>ApiKey/action"), so they are matched by shape.
    hits += [a.strip() for a in stmt.actions
             if a.strip().lower() not in hits and _AZURE_SECRET_READ.search(a.strip())]
    if hits and has_bare_star(stmt.resources):
        return f"Allows reading stored data or secrets ({', '.join(hits[:4])}) on every resource."


@rule("R11", "Privileged role", "High",
      "Use a narrower role, or a custom role with only the needed permissions.")
def r11(stmt, ctx):
    if stmt.kind == "binding" and stmt.is_allow and stmt.role and stmt.role.strip().lower() in ctx.data.privileged_roles:
        return f"Assigns privileged role '{stmt.role}'."


@rule("R12", "Broad assignment scope", "Medium",
      "Assign the role at the narrowest scope (a project or resource group) instead of the root or top level.")
def r12(stmt, ctx):
    if stmt.kind == "binding" and stmt.is_allow and scope_is_broad(stmt.scope, ctx):
        return f"Role assigned at a broad scope ('{stmt.scope}')."
