"""Context-aware validation for AWS IAM privilege-escalation combination findings.

This is an additive research module. It does not change R01-R12 or the C01-C30
pattern catalogue. It deliberately reports evidence states rather than claiming
that a path is exploitable from action names alone.
"""
from __future__ import annotations

import fnmatch
from typing import Any

from .combos import find_combos, load_patterns
from .model import Statement
from .rules import wide_resource

# Service principals required for the known PassRole execution paths.
PATH_SERVICE = {
    "C14": "ec2.amazonaws.com",
    "C15": "lambda.amazonaws.com",
    "C16": "lambda.amazonaws.com",
    "C18": "glue.amazonaws.com",
    "C20": "cloudformation.amazonaws.com",
    "C22": "datapipeline.amazonaws.com",
    "C23": "sagemaker.amazonaws.com",
    "C24": "sagemaker.amazonaws.com",
    "C25": "sagemaker.amazonaws.com",
    "C27": "codebuild.amazonaws.com",
}


def _covers(grants: list[str], required: str) -> bool:
    target = required.lower()
    return any(
        str(grant).strip().lower() == target
        or ("*" in str(grant) or "?" in str(grant))
        and fnmatch.fnmatchcase(target, str(grant).strip().lower())
        for grant in grants
    )


def _role_match(resource: str, role_arn: str) -> bool:
    """Whether a PassRole resource pattern can refer to this role ARN."""
    pattern = resource.strip()
    return pattern == "*" or fnmatch.fnmatchcase(role_arn, pattern)


_SERVICE_OPS = {"stringequals", "stringlike", "forallvalues:stringequals", "forallvalues:stringlike",
                "foranyvalue:stringequals", "foranyvalue:stringlike"}


def _passrole_condition_verdict(statement: Statement, service: str) -> str:
    """'free' (no condition that matters), 'excluded' (iam:PassedToService names only other services) or 'unresolved'.

    Only iam:PassedToService with StringEquals/StringLike is evaluated; any other condition stays unresolved.
    """
    conditions = statement.conditions or {}
    if not conditions:
        return "free"
    excludes = False
    for operator, body in conditions.items():
        if not isinstance(body, dict):
            return "unresolved"
        for key, value in body.items():
            if str(key).lower() != "iam:passedtoservice" or str(operator).lower() not in _SERVICE_OPS:
                return "unresolved"
            allowed = [str(v).lower() for v in (value if isinstance(value, list) else [value])]
            if not any(fnmatch.fnmatchcase(service.lower(), a) for a in allowed):
                excludes = True
    return "excluded" if excludes else "free"


def _passrole_statements(statements: list[Statement]) -> list[Statement]:
    return [s for s in statements if s.is_allow and s.kind == "policy" and not s.not_actions
            and _covers([str(a) for a in s.actions], "iam:PassRole")]


def _role_privilege_evidence(role: dict[str, Any]) -> tuple[bool, list[str]]:
    """Conservative indicator: explicit high-impact actions in supplied role context."""
    actions = [str(a) for a in role.get("permissions", [])]
    high_impact = [
        "iam:AttachRolePolicy", "iam:PutRolePolicy", "iam:CreatePolicyVersion",
        "iam:SetDefaultPolicyVersion", "iam:AttachUserPolicy", "iam:AttachGroupPolicy",
        "iam:PutUserPolicy", "iam:PutGroupPolicy", "iam:UpdateAssumeRolePolicy", "iam:*", "*",
    ]  # PassRole and sts:AssumeRole alone are chain steps, not proof of high privilege
    hits = [a for a in high_impact if _covers(actions, a)]
    return bool(hits), hits


def validate_context(
    statements: list[Statement],
    context: dict[str, Any] | None = None,
    patterns: list[dict] | None = None,
) -> list[dict[str, Any]]:
    """Return combination findings enriched with supplied role/trust context.

    Context JSON schema (partial data is allowed):
      {"roles": [{"arn": "arn:aws:iam::...:role/X",
                   "permissions": ["iam:CreatePolicyVersion"],
                   "trust_principals": ["ec2.amazonaws.com"]}]}

    Missing data is UNKNOWN, not SAFE. Only iam:PassedToService (StringEquals/StringLike) is evaluated; any other PassRole condition is flagged for
    manual semantic review; this module does not evaluate other IAM condition logic,
    explicit denies, SCPs, session policies, boundaries, or resource policies.
    """
    context = context or {}
    roles = context.get("roles", [])
    if not isinstance(roles, list):
        raise ValueError("context 'roles' must be a list")

    patterns = patterns if patterns is not None else load_patterns()
    combos = find_combos(statements, patterns)
    # Context-aware mode can also evaluate narrowly scoped PassRole grants. The
    # baseline pattern engine intentionally gates these paths on wide resources;
    # here a named role is eligible only if its ARN is supplied and matches.
    known_combo_keys = {(c["pattern"], c["source"], c["policy"]) for c in combos}
    grouped: dict[tuple[str, str], list[Statement]] = {}
    for statement in statements:
        if statement.is_allow and statement.kind == "policy" and not statement.not_actions:
            policy_key = statement.id.split("#")[0] if "#" in str(statement.id) else "*"
            grouped.setdefault((statement.source, policy_key), []).append(statement)
    for pattern in patterns:
        if not pattern.get("passrole_wide"):
            continue
        for (source, policy_key), group in grouped.items():
            actions = [str(action) for statement in group for action in statement.actions]
            if not all(_covers(actions, required) for required in pattern["requires"]):
                continue
            key = (pattern["id"], source, policy_key)
            if key in known_combo_keys:
                continue
            passrole_stmts = [s for s in group if _covers([str(a) for a in s.actions], "iam:PassRole")]
            if not any(s.resources and all(str(r).strip() != "*" for r in s.resources)
                       for s in passrole_stmts):
                continue
            combos.append({"pattern": pattern["id"], "name": pattern["name"],
                           "source": source, "policy": policy_key,
                           "requires": pattern["requires"],
                           "matched_actions": [next(a for a in actions if _covers([a], req))
                                               for req in pattern["requires"]]})
    passroles = _passrole_statements(statements)
    enriched: list[dict[str, Any]] = []

    for combo in combos:
        result = dict(combo)
        path_id = combo["pattern"]
        expected_service = PATH_SERVICE.get(path_id)
        result.update({
            "validation": "potential_only",
            "context_status": "unknown",
            "expected_service_principal": expected_service,
            "role_evidence": [],
            "limitations": [],
        })

        if not expected_service:
            result["limitations"].append(
                "This pattern is not a PassRole execution path; action-pattern match only."
            )
            enriched.append(result)
            continue

        relevant_passroles = [
            s for s in passroles
            if s.source == combo["source"]
            and (s.id.split("#")[0] if "#" in str(s.id) else "*") == combo["policy"]
        ]
        candidate_resources = []
        verdicts = []
        for statement in relevant_passroles:
            candidate_resources.extend(str(r) for r in statement.resources)
            verdicts.append(_passrole_condition_verdict(statement, expected_service))
        # PassRole is allowed if any statement allows it: free beats unresolved beats excluded.
        overall = ("free" if not verdicts or "free" in verdicts else
                   "unresolved" if "unresolved" in verdicts else "excluded")
        conditions_present = overall == "unresolved"

        candidate_roles = [role for role in roles if isinstance(role, dict)
                           and role.get("arn") and any(
                               _role_match(resource, str(role["arn"]))
                               for resource in candidate_resources)]
        if not candidate_resources:
            result["limitations"].append("PassRole resource scope was not available for role matching.")
        if conditions_present:
            result["limitations"].append(
                "PassRole has conditions; condition semantics were not evaluated and require review."
            )

        if overall == "excluded":
            result["validation"] = "potential_only"
            result["context_status"] = "condition_excludes_service"
            result["limitations"].append(
                f"iam:PassedToService allows only other services than {expected_service}; this path is blocked by the condition."
            )
            enriched.append(result)
            continue

        if not candidate_roles:
            result["context_status"] = "unknown"
            result["limitations"].append(
                "No matching role definition was supplied; role privileges and trust cannot be verified."
            )
        else:
            for role in candidate_roles:
                privileged, permission_hits = _role_privilege_evidence(role)
                principals = [str(p).lower() for p in role.get("trust_principals", [])]
                trust_match = expected_service.lower() in principals or "*" in principals
                matched_resources = sorted({
                    str(resource) for statement in relevant_passroles
                    for resource in statement.resources
                    if _role_match(str(resource), str(role["arn"]))
                })
                result["role_evidence"].append({
                    "role_arn": role["arn"],
                    "matched_passrole_resources": matched_resources,
                    "privileged_permissions_found": privileged,
                    "privileged_permission_evidence": permission_hits,
                    "trusts_expected_service": trust_match,
                    "trust_principals": principals,
                    "context_completeness": {
                        "permissions_supplied": isinstance(role.get("permissions"), list),
                        "trust_principals_supplied": isinstance(role.get("trust_principals"), list),
                    },
                })

            supported = [e for e in result["role_evidence"]
                         if e["privileged_permissions_found"] and e["trusts_expected_service"]]
            if supported and not conditions_present:
                result["validation"] = "context_supported"
                result["context_status"] = "supporting_evidence_found"
                result["limitations"].append(
                    "Supporting role/trust evidence found; this is not proof of end-to-end exploitability."
                )
            elif conditions_present:
                result["validation"] = "manual_review_required"
                result["context_status"] = "conditions_unresolved"
                result["limitations"].append(
                    "Condition presence is treated as unresolved, not automatically as a blocking or safe condition."
                )
            else:
                result["validation"] = "potential_only"
                result["context_status"] = "required_precondition_not_confirmed"
                result["limitations"].append(
                    "Supplied role context did not confirm both privileged permissions and expected trust."
                )

        enriched.append(result)
    return enriched
