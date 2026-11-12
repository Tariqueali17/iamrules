import json

import pytest

from iamrules.scanner import scan


def write(tmp_path, name, obj):
    p = tmp_path / name
    p.write_text(obj if isinstance(obj, str) else json.dumps(obj), encoding="utf-8")


def by_stmt(tmp_path):
    findings, notes, n = scan(tmp_path)
    out = {}
    for f in findings:
        out.setdefault(f.statement_id, set()).add(f.rule_id)
    return out, notes, n


# ---------------------------------------------------------------- Azure JSON
def test_azure_wildcard_role_definition(tmp_path):
    write(tmp_path, "role.json", {
        "roleName": "everything", "assignableScopes": ["/subscriptions/0000"],
        "permissions": [{"actions": ["*"], "notActions": [], "dataActions": []}]})
    found, notes, n = by_stmt(tmp_path)
    assert n == 1 and not notes
    assert {"R01", "R04"} <= found["everything"]


def test_azure_narrow_role_is_quiet(tmp_path):
    write(tmp_path, "role.json", {
        "roleName": "reader-ish", "assignableScopes": ["/subscriptions/0000/resourceGroups/rg1"],
        "permissions": [{"actions": ["Microsoft.Compute/virtualMachines/read"]}]})
    found, _, _ = by_stmt(tmp_path)
    assert found == {}


def test_azure_assignment_owner_at_subscription(tmp_path):
    write(tmp_path, "assign.json", [
        {"name": "a1", "principalId": "p1", "principalType": "User", "roleDefinitionName": "Owner",
         "scope": "/subscriptions/0000"},
        {"name": "a2", "principalId": "p2", "roleDefinitionName": "Reader",
         "scope": "/subscriptions/0000/resourceGroups/rg1"}])
    found, _, n = by_stmt(tmp_path)
    assert n == 2
    assert found["a1"] == {"R11", "R12"}
    assert "a2" not in found


def test_azure_assignment_by_role_guid(tmp_path):
    write(tmp_path, "assign.json", {
        "name": "a1", "principalId": "p1",
        "roleDefinitionId": "/subscriptions/0000/providers/Microsoft.Authorization/roleDefinitions/8E3AF657-A8FF-443C-A75C-2FE8C4BCB635",
        "scope": "/subscriptions/0000/resourceGroups/rg1"})
    found, _, _ = by_stmt(tmp_path)
    assert found["a1"] == {"R11"}


def test_azure_role_assignment_write_is_escalation(tmp_path):
    write(tmp_path, "role.json", {
        "roleName": "rbac-writer", "assignableScopes": ["/"],
        "permissions": [{"actions": ["Microsoft.Authorization/roleAssignments/write"]}]})
    found, _, _ = by_stmt(tmp_path)
    assert "R07" in found["rbac-writer"]


# ---------------------------------------------------------------- GCP JSON
def test_gcp_policy_bindings(tmp_path):
    write(tmp_path, "policy.json", {
        "scope": "organizations/123",
        "bindings": [
            {"role": "roles/owner", "members": ["user:a@example.com"]},
            {"role": "roles/storage.objectViewer", "members": ["allUsers"]},
            {"role": "roles/viewer", "members": ["group:dev@example.com"]}],
        "etag": "x", "version": 1})
    found, _, n = by_stmt(tmp_path)
    assert n == 3
    assert found["roles/owner#0"] == {"R11", "R12"}
    assert "R05" in found["roles/storage.objectViewer#1"]
    assert "roles/viewer#2" in found and found["roles/viewer#2"] == {"R12"}


def test_gcp_project_scope_not_broad(tmp_path):
    write(tmp_path, "policy.json", {
        "scope": "projects/p1", "bindings": [{"role": "roles/editor", "members": ["user:a@example.com"]}]})
    found, _, _ = by_stmt(tmp_path)
    assert found["roles/editor#0"] == {"R11"}


def test_gcp_custom_role_wildcard(tmp_path):
    write(tmp_path, "role.json", {"name": "projects/p/roles/x", "includedPermissions": ["iam.serviceAccounts.actAs"]})
    found, _, _ = by_stmt(tmp_path)
    assert "R07" in found["projects/p/roles/x"]


def test_unknown_json_still_skipped(tmp_path):
    write(tmp_path, "package.json", {"name": "x", "version": "1.0.0"})
    found, notes, n = by_stmt(tmp_path)
    assert n == 0 and found == {} and not notes


# ---------------------------------------------------------------- Terraform
hcl2 = pytest.importorskip("hcl2")


def test_terraform_azure(tmp_path):
    write(tmp_path, "main.tf", '''
resource "azurerm_role_definition" "everything" {
  name  = "everything"
  scope = data.azurerm_subscription.current.id
  permissions {
    actions     = ["*"]
    not_actions = []
  }
  assignable_scopes = [data.azurerm_subscription.current.id]
}

resource "azurerm_role_assignment" "owner" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Owner"
  principal_id         = azuread_service_principal.sp.object_id
}

resource "azurerm_role_assignment" "narrow" {
  scope                = azurerm_resource_group.rg.id
  role_definition_name = "Reader"
  principal_id         = azuread_service_principal.sp.object_id
}
''')
    found, notes, n = by_stmt(tmp_path)
    assert n == 3 and not notes
    assert {"R01", "R04"} <= found["azurerm_role_definition.everything"]
    assert found["azurerm_role_assignment.owner"] == {"R11", "R12"}
    assert "azurerm_role_assignment.narrow" not in found


def test_terraform_gcp(tmp_path):
    write(tmp_path, "main.tf", '''
resource "google_storage_bucket_iam_binding" "public" {
  bucket  = google_storage_bucket.b.name
  role    = "roles/storage.objectViewer"
  members = ["allUsers"]
}

resource "google_project_iam_member" "owner" {
  project = "my-project"
  role    = "roles/owner"
  member  = "user:a@example.com"
}

resource "google_folder_iam_member" "editor" {
  folder = "folders/123"
  role   = "roles/editor"
  member = "group:dev@example.com"
}
''')
    found, notes, n = by_stmt(tmp_path)
    assert n == 3 and not notes
    assert "R05" in found["google_storage_bucket_iam_binding.public"]
    assert found["google_project_iam_member.owner"] == {"R11"}
    assert found["google_folder_iam_member.editor"] == {"R11", "R12"}


def test_terraform_gcp_policy_data(tmp_path):
    write(tmp_path, "main.tf", '''
data "google_iam_policy" "admin" {
  binding {
    role    = "roles/owner"
    members = ["user:a@example.com"]
  }
}

resource "google_project_iam_policy" "p" {
  project     = "my-project"
  policy_data = data.google_iam_policy.admin.policy_data
}
''')
    found, notes, n = by_stmt(tmp_path)
    assert n == 1 and not notes
    assert found["google_project_iam_policy.p"] == {"R11"}


# ---------------------------------------------------------------- validated list entries (Week 2)
def test_gcp_validated_escalation_permissions(tmp_path):
    for i, perm in enumerate(["iam.serviceAccounts.signBlob", "iam.serviceAccounts.implicitDelegation",
                              "iam.serviceAccounts.setIamPolicy", "iam.roles.create",
                              "deploymentmanager.deployments.create"]):
        write(tmp_path, f"r{i}.json", {"name": f"projects/p/roles/r{i}", "includedPermissions": [perm]})
    found, _, _ = by_stmt(tmp_path)
    assert len(found) == 5 and all("R07" in v for v in found.values())


def test_gcp_chain_only_permissions_are_not_flagged(tmp_path):
    write(tmp_path, "r.json", {"name": "projects/p/roles/dev", "includedPermissions": [
        "cloudfunctions.functions.create", "compute.instances.create", "run.services.create"]})
    found, _, _ = by_stmt(tmp_path)
    assert found.get("projects/p/roles/dev", set()) == set()   # chain-only permissions: no escalation; R03 does not apply to role definitions


def test_azure_elevate_access_and_list_keys(tmp_path):
    write(tmp_path, "a.json", {"roleName": "elevate", "assignableScopes": ["/"],
                               "permissions": [{"actions": ["Microsoft.Authorization/elevateAccess/action"]}]})
    write(tmp_path, "b.json", {"roleName": "keys", "assignableScopes": ["/subscriptions/0000"],
                               "permissions": [{"actions": ["Microsoft.Storage/storageAccounts/listKeys/action"]}]})
    found, _, _ = by_stmt(tmp_path)
    assert "R07" in found["elevate"]
    assert "R10" in found["keys"]


def test_r03_not_applied_to_role_definitions(tmp_path):
    write(tmp_path, "az.json", {"roleName": "writer", "assignableScopes": ["/"],
                                "permissions": [{"actions": ["Microsoft.Compute/virtualMachines/write"]}]})
    write(tmp_path, "gcp.json", {"name": "projects/p/roles/w", "includedPermissions": ["compute.instances.create"]})
    found, _, _ = by_stmt(tmp_path)
    assert "R03" not in found.get("writer", set()) and "R03" not in found.get("projects/p/roles/w", set())


def test_aws_account_authorization_details_export(tmp_path):
    import json
    from iamrules.scanner import scan
    admin = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                                                     "Action": "sts:AssumeRole"}]}
    export = {"UserDetailList": [], "GroupDetailList": [],
              "RoleDetailList": [{"RoleName": "r1", "AssumeRolePolicyDocument": trust,
                                  "RolePolicyList": [{"PolicyName": "inline", "PolicyDocument": admin}]}],
              "Policies": [{"PolicyName": "p1", "PolicyVersionList": [{"Document": admin, "IsDefaultVersion": True},
                                                                       {"Document": trust, "IsDefaultVersion": False}]}]}
    f = tmp_path / "details.json"
    f.write_text(json.dumps(export))
    findings, _notes, n = scan(f)
    assert n == 3                                           # trust + inline + default version of the managed policy
    ids = {x.statement_id for x in findings}
    assert "role/r1/trust#0" in ids and "role/r1/inline:inline#0" in ids and "policy/p1#0" in ids
    assert any(x.rule_id == "R09" and x.statement_id == "role/r1/trust#0" for x in findings)
    assert any(x.rule_id == "R04" and x.statement_id == "policy/p1#0" for x in findings)
