"""Generate dataset D4: mutants of least-privilege seed policies, with known labels.

Usage:
  python experiments/mutate.py corpus/seeds corpus/mutants                          (AWS, labels -> corpus/mutants_labels.json)
  python experiments/mutate.py corpus/seeds_azure corpus/mutants_azure --cloud azure
  python experiments/mutate.py corpus/seeds_gcp corpus/mutants_gcp --cloud gcp

Each mutation injects one over-permission and records which rule should fire (recall-only labels).

IMPORTANT (state this in the paper): the mutations are designed from the rule list, so the labels are
circular. Mutants test that each rule fires on the case it was written for (regression/recall check).
They are NOT evidence of accuracy on real policies, and they say nothing about false positives; the clean
seeds (expected: no findings) are the only negative cases here. Use real policies and independent labels for results.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path


def _stmt(doc):
    stmts = doc["Statement"]
    if isinstance(stmts, dict):
        doc["Statement"] = stmts = [stmts]
    return next(s for s in stmts if s.get("Effect") == "Allow")


def _actions(s):
    a = s.get("Action", [])
    return [a] if isinstance(a, str) else list(a)


def m_wildcard_action(d):
    _stmt(d)["Action"] = "*"


def m_namespace_wildcard(d):
    s = _stmt(d)
    s["Action"] = _actions(s)[0].split(":")[0] + ":*"


def m_wildcard_resource(d):
    s = _stmt(d)
    s["Action"] = _actions(s) + ["s3:PutObject"]
    s["Resource"] = "*"


def m_full_admin(d):
    s = _stmt(d)
    s["Action"], s["Resource"] = "*", "*"


def m_public_principal(d):
    s = _stmt(d)
    s["Principal"] = "*"
    s.pop("Condition", None)


def m_negated_action(d):
    s = _stmt(d)
    s["NotAction"] = _actions(s)
    s.pop("Action", None)


def m_escalation(d):
    s = _stmt(d)
    s["Action"] = _actions(s) + ["iam:PassRole"]
    s["Resource"] = "*"


def m_sensitive_no_condition(d):
    s = _stmt(d)
    s["Action"] = _actions(s) + ["iam:CreateUser"]
    s.pop("Condition", None)


def m_data_read_star(d):
    s = _stmt(d)
    s["Action"] = _actions(s) + ["s3:GetObject"]
    s["Resource"] = "*"


AWS_MUTATIONS = {
    "wildcard_action": ("R01", m_wildcard_action),
    "namespace_wildcard": ("R02", m_namespace_wildcard),
    "wildcard_resource": ("R03", m_wildcard_resource),
    "full_admin": ("R04", m_full_admin),
    "public_principal": ("R05", m_public_principal),
    "negated_action": ("R06", m_negated_action),
    "escalation": ("R07", m_escalation),
    "sensitive_no_condition": ("R08", m_sensitive_no_condition),
    "data_read_star": ("R10", m_data_read_star),
}


# ----------------------------------------------------------------------------- Azure
AZ_SUB = "/subscriptions/00000000-0000-0000-0000-000000000000"


def _perm(d):
    return d["permissions"][0]


def az_wildcard_action(d):
    _perm(d)["actions"] = ["*"]


def az_namespace_wildcard(d):
    _perm(d)["actions"] = ["Microsoft.Compute/*"]


def az_wildcard_resource(d):
    # a role that can be assigned across the whole subscription and has a non-read action
    d["assignableScopes"] = [AZ_SUB]
    _perm(d)["actions"] = list(_perm(d)["actions"]) + ["Microsoft.Compute/virtualMachines/write"]


def az_full_admin(d):
    d["assignableScopes"] = ["/"]
    _perm(d)["actions"] = ["*"]


def az_escalation(d):
    d["assignableScopes"] = [AZ_SUB]
    _perm(d)["actions"] = list(_perm(d)["actions"]) + ["Microsoft.Authorization/roleAssignments/write"]


def az_elevate_access(d):
    d["assignableScopes"] = ["/"]
    _perm(d)["actions"] = list(_perm(d)["actions"]) + ["Microsoft.Authorization/elevateAccess/action"]


def az_data_read_star(d):
    d["assignableScopes"] = [AZ_SUB]
    _perm(d)["actions"] = list(_perm(d)["actions"]) + ["Microsoft.Storage/storageAccounts/listKeys/action"]


def az_sensitive_no_condition(d):
    _perm(d)["actions"] = list(_perm(d)["actions"]) + ["Microsoft.Authorization/roleAssignments/delete"]


def az_privileged_role(d):
    d["roleDefinitionName"] = "Owner"


def az_privileged_role_guid(d):
    d.pop("roleDefinitionName", None)
    d["roleDefinitionId"] = AZ_SUB + "/providers/Microsoft.Authorization/roleDefinitions/18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"


def az_broad_scope(d):
    d["scope"] = AZ_SUB


def az_owner_at_subscription(d):
    d["roleDefinitionName"] = "Owner"
    d["scope"] = AZ_SUB


AZURE_ROLE_MUTATIONS = {
    "wildcard_action": (["R01"], az_wildcard_action),
    "namespace_wildcard": (["R02"], az_namespace_wildcard),
    "wildcard_resource": (["R03"], az_wildcard_resource),
    "full_admin": (["R04"], az_full_admin),
    "escalation_role_assignment_write": (["R07"], az_escalation),
    "escalation_elevate_access": (["R07"], az_elevate_access),
    "data_read_list_keys": (["R10"], az_data_read_star),
    "sensitive_no_condition": (["R08"], az_sensitive_no_condition),
}
AZURE_ASSIGNMENT_MUTATIONS = {
    "privileged_role_owner": (["R11"], az_privileged_role),
    "privileged_role_by_guid": (["R11"], az_privileged_role_guid),
    "broad_scope_subscription": (["R12"], az_broad_scope),
    "owner_at_subscription": (["R11", "R12"], az_owner_at_subscription),
}


# ----------------------------------------------------------------------------- GCP
def g_bind(d):
    return d["bindings"][0]


def g_privileged_basic_role(d):
    g_bind(d)["role"] = "roles/owner"


def g_service_account_user(d):
    g_bind(d)["role"] = "roles/iam.serviceAccountUser"


def g_broad_scope(d):
    d["scope"] = "folders/123456789"


def g_owner_at_org(d):
    g_bind(d)["role"] = "roles/owner"
    d["scope"] = "organizations/987654321"


def g_all_users(d):
    g_bind(d)["members"] = ["allUsers"]


def g_all_authenticated(d):
    g_bind(d)["members"] = ["allAuthenticatedUsers"]


def g_role_escalation_actas(d):
    d["includedPermissions"] = list(d["includedPermissions"]) + ["iam.serviceAccounts.actAs"]


def g_role_escalation_signblob(d):
    d["includedPermissions"] = list(d["includedPermissions"]) + ["iam.serviceAccounts.signBlob"]


def g_role_data_read(d):
    d["includedPermissions"] = list(d["includedPermissions"]) + ["secretmanager.versions.access"]


def g_role_sensitive(d):
    d["includedPermissions"] = list(d["includedPermissions"]) + ["storage.buckets.delete"]


GCP_POLICY_MUTATIONS = {
    "privileged_basic_role": (["R11"], g_privileged_basic_role),
    "privileged_service_account_user": (["R11"], g_service_account_user),
    "broad_scope_folder": (["R12"], g_broad_scope),
    "owner_at_organization": (["R11", "R12"], g_owner_at_org),
    "public_all_users": (["R05"], g_all_users),
    "public_all_authenticated_users": (["R05"], g_all_authenticated),
}
GCP_ROLE_MUTATIONS = {
    "escalation_actas": (["R07"], g_role_escalation_actas),
    "escalation_signblob": (["R07"], g_role_escalation_signblob),
    "data_read_secret": (["R10"], g_role_data_read),
    "sensitive_no_condition": (["R08"], g_role_sensitive),
}


def _mutations_for(cloud: str, doc) -> dict:
    """Pick the mutation table that fits the seed's shape."""
    if cloud == "azure":
        return AZURE_ASSIGNMENT_MUTATIONS if "roleDefinitionName" in doc or "roleDefinitionId" in doc else AZURE_ROLE_MUTATIONS
    if cloud == "gcp":
        return GCP_ROLE_MUTATIONS if "includedPermissions" in doc else GCP_POLICY_MUTATIONS
    return {k: ([r], fn) for k, (r, fn) in AWS_MUTATIONS.items()}


def main(seed_dir: str, out_dir: str, cloud: str = "aws") -> None:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    labels = {}
    for seed in sorted(Path(seed_dir).glob("*.json")):
        base = json.loads(seed.read_text(encoding="utf-8"))
        for name, (rules, fn) in _mutations_for(cloud, base).items():
            doc = copy.deepcopy(base)
            fn(doc)
            fname = f"{seed.stem}__{name}.json"
            (out / fname).write_text(json.dumps(doc, indent=2), encoding="utf-8")
            labels[fname] = {"expected": list(rules), "mutation": name, "cloud": cloud}
    # Labels go next to the folder, not inside it, so scanning the folder never reads them as a policy.
    label_path = out.parent / f"{out.name}_labels.json"
    label_path.write_text(json.dumps(labels, indent=2), encoding="utf-8")
    print(f"wrote {len(labels)} mutants to {out} and labels to {label_path}")


if __name__ == "__main__":
    args = sys.argv[1:]
    cloud = "aws"
    if "--cloud" in args:
        i = args.index("--cloud")
        cloud = args[i + 1] if i + 1 < len(args) else ""
        args = args[:i] + args[i + 2:]
    if len(args) != 2 or cloud not in ("aws", "azure", "gcp"):
        sys.exit("usage: python experiments/mutate.py <seed_dir> <out_dir> [--cloud aws|azure|gcp]")
    main(args[0], args[1], cloud)
