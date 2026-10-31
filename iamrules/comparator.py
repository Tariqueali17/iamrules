"""Experimental workload-requirement comparison (research prototype).

This module deliberately reports *potential* excess access, not a proof of effective
permissions. It compares declared action/resource patterns with allow statements and
marks constructs needing provider-semantic evaluation as review-required.
"""
from __future__ import annotations

import fnmatch
from dataclasses import asdict, dataclass
from typing import Any

from .model import Statement


@dataclass
class ComparisonFinding:
    source: str
    statement_id: str
    category: str
    item: str
    reason: str
    confidence: str = "review"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _as_strings(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(x) for x in value]
    return [str(value)]


def _pattern_covers(pattern: str, value: str) -> bool:
    """Whether a simple glob pattern matches a concrete required value."""
    return fnmatch.fnmatchcase(value.lower(), pattern.lower())


def compare_statements(statements: list[Statement], requirements: dict[str, Any]) -> dict[str, Any]:
    """Compare allow statements with a requirement JSON object.

    Expected requirements keys: workload_id, provider (optional), required_actions,
    required_resources. Pattern semantics are intentionally conservative: findings
    are potential excess access and must be reviewed against provider semantics.
    """
    req_actions = _as_strings(requirements.get("required_actions"))
    req_resources = _as_strings(requirements.get("required_resources"))
    provider = str(requirements.get("provider", "unspecified")).lower()
    findings: list[ComparisonFinding] = []
    covered_actions: set[str] = set()
    covered_resources: set[str] = set()
    review_items: list[dict[str, str]] = []
    allow_count = 0

    for st in statements:
        if not st.is_allow:
            continue
        if st.kind not in ("policy", "role_definition"):
            review_items.append({"source": st.source, "statement_id": st.id,
                                 "reason": f"Statement kind '{st.kind}' needs provider-specific effective-access resolution."})
            continue
        allow_count += 1
        if st.conditions:
            review_items.append({"source": st.source, "statement_id": st.id,
                                 "reason": "Statement has conditions; this prototype does not evaluate their semantics."})
        if st.not_actions or st.not_resources:
            review_items.append({"source": st.source, "statement_id": st.id,
                                 "reason": "NotAction/NotResource requires provider-specific semantic evaluation."})

        actions = st.actions
        resources = st.resources
        if not actions or not resources:
            review_items.append({"source": st.source, "statement_id": st.id,
                                 "reason": "Missing actions or resources; effective access cannot be fully compared."})

        for required in req_actions:
            if any(_pattern_covers(pattern, required) for pattern in actions):
                covered_actions.add(required)
        is_roledef = st.kind == "role_definition"
        if is_roledef:
            resources = []   # a role definition names no resources; '*' is a placeholder
        for required in req_resources:
            if any(_pattern_covers(pattern, required) for pattern in resources):
                covered_resources.add(required)

        for action in actions:
            matched_required = [r for r in req_actions if _pattern_covers(action, r)]
            is_broad = any(ch in action for ch in "*?[")
            if not matched_required:
                findings.append(ComparisonFinding(st.source, st.id, "action", action,
                    "Allowed action pattern does not match any declared required action; verify whether it is needed."))
            elif is_broad:
                findings.append(ComparisonFinding(st.source, st.id, "action_scope", action,
                    "Wildcard action pattern covers a required action and may also grant additional actions."))
            elif action not in req_actions:
                findings.append(ComparisonFinding(st.source, st.id, "action", action,
                    "Allowed action is not explicitly declared as required; verify semantic equivalence and necessity."))

        for resource in resources:
            matched_required = [r for r in req_resources if _pattern_covers(resource, r)]
            is_broad = resource == "*" or any(ch in resource for ch in "*?[")
            if not matched_required:
                findings.append(ComparisonFinding(st.source, st.id, "resource", resource,
                    "Allowed resource pattern does not match any declared required resource; verify whether it is needed."))
            elif is_broad and resource.lower() not in [r.lower() for r in req_resources]:
                findings.append(ComparisonFinding(st.source, st.id, "resource_scope", resource,
                    "Wildcard resource pattern covers a required resource and may include additional resources."))
            elif resource not in req_resources:
                findings.append(ComparisonFinding(st.source, st.id, "resource", resource,
                    "Allowed resource is not explicitly declared as required; verify resource mapping and necessity."))

    missing_actions = sorted(set(req_actions) - covered_actions)
    missing_resources = sorted(set(req_resources) - covered_resources)
    for item in missing_actions:
        review_items.append({"source": "", "statement_id": "", "reason": f"Required action is not matched by any parsed Allow statement: {item}"})
    for item in missing_resources:
        review_items.append({"source": "", "statement_id": "", "reason": f"Required resource is not matched by any parsed Allow statement: {item}"})

    # Stable de-duplication: the same pattern can be surfaced by multiple statements.
    unique = {}
    for f in findings:
        unique[(f.source, f.statement_id, f.category, f.item, f.reason)] = f
    findings = list(unique.values())
    findings.sort(key=lambda f: (f.source, f.statement_id, f.category, f.item))

    return {
        "model": "CRIA-requirement-comparator-prototype",
        "workload_id": requirements.get("workload_id", "unspecified"),
        "provider": provider,
        "summary": {
            "allow_statements_analyzed": allow_count,
            "potential_excess_findings": len(findings),
            "required_actions": len(req_actions),
            "required_actions_matched": len(covered_actions),
            "required_actions_unmatched": len(missing_actions),
            "required_resources": len(req_resources),
            "required_resources_matched": len(covered_resources),
            "required_resources_unmatched": len(missing_resources),
            "review_items": len(review_items),
        },
        "findings": [f.to_dict() for f in findings],
        "unmatched_requirements": {"actions": missing_actions, "resources": missing_resources},
        "review_required": review_items,
        "limitations": [
            "This is a research prototype, not a proof of effective permissions.",
            "Wildcard checks use simple glob matching; they do not calculate full pattern containment.",
            "Provider-specific role expansion, inheritance, explicit-deny precedence, conditions, and permission boundaries are not fully evaluated.",
            "Validate every finding against the cloud provider's policy semantics and the workload owner before treating it as excess access.",
        ],
    }
