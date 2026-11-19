import json
from pathlib import Path

import pytest

from iamrules.engine import analyze, default_context
from iamrules.model import Statement
from iamrules.scanner import scan

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "corpus" / "samples"


def run(**kw):
    kw.setdefault("id", "t")
    kw.setdefault("source", "test.json")
    ctx = default_context(trusted_accounts=kw.pop("trusted", None))
    return analyze([Statement(**kw)], ctx)


def ids(findings):
    return {f.rule_id for f in findings}


# ---- positive / negative pairs, one per rule
def test_r01():
    assert "R01" in ids(run(actions=["*"], resources=["arn:x"]))
    assert "R01" not in ids(run(actions=["s3:GetObject"], resources=["arn:x"]))


def test_r02():
    assert "R02" in ids(run(actions=["s3:*"], resources=["arn:x"]))
    assert "R02" not in ids(run(actions=["*"], resources=["arn:x"]))  # global wildcard is R01


def test_r03():
    assert "R03" in ids(run(actions=["ec2:RunInstances"], resources=["*"]))
    assert "R03" not in ids(run(actions=["s3:GetObject"], resources=["*"]))  # read-only
    assert "R03" not in ids(run(actions=["ec2:RunInstances"], resources=["arn:x"]))


def test_r04():
    assert "R04" in ids(run(actions=["*"], resources=["*"]))
    assert "R04" not in ids(run(actions=["*"], resources=["arn:x"]))


def test_r05():
    assert "R05" in ids(run(principals=["*"], actions=["s3:GetObject"], resources=["arn:x"]))
    assert "R05" in ids(run(principals=["allUsers"], role="roles/viewer", kind="binding", scope="projects/p"))
    cond = {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}
    assert "R05" not in ids(run(principals=["*"], actions=["s3:GetObject"], resources=["arn:x"], conditions=cond))


def test_r06():
    assert "R06" in ids(run(actions=["iam:*"], resources=["*"], not_actions=True))
    assert "R06" not in ids(run(actions=["s3:GetObject"], resources=["arn:x"]))


def test_r07():
    assert "R07" in ids(run(actions=["iam:PassRole"], resources=["*"]))
    assert "R07" in ids(run(actions=["iam:*"], resources=["*"]))
    assert "R07" not in ids(run(actions=["iam:PassRole"], resources=["arn:aws:iam::1:role/one"]))


def test_r08():
    assert "R08" in ids(run(actions=["kms:Decrypt"], resources=["arn:x"]))
    cond = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    assert "R08" not in ids(run(actions=["kms:Decrypt"], resources=["arn:x"], conditions=cond))


def test_r09():
    st = dict(kind="trust", actions=["sts:AssumeRole"], principals=["arn:aws:iam::123456789012:root"])
    assert "R09" in ids(run(**st))
    assert "R09" not in ids(run(trusted=["123456789012"], **st))
    cond = {"StringEquals": {"sts:ExternalId": "abc"}}
    assert "R09" not in ids(run(conditions=cond, **st))


def test_r10():
    assert "R10" in ids(run(actions=["s3:GetObject"], resources=["*"]))
    assert "R10" not in ids(run(actions=["s3:GetObject"], resources=["arn:aws:s3:::b/k"]))


def test_r11_r12():
    f = run(kind="binding", role="roles/owner", scope="organizations/1", principals=["user:a"])
    assert {"R11", "R12"} <= ids(f)
    f = run(kind="binding", role="roles/viewer", scope="projects/p", principals=["user:a"])
    assert not ids(f)


def test_azure_style_scope():
    f = run(kind="binding", role="Contributor", scope="/subscriptions/abc", principals=["u"])
    assert {"R11", "R12"} <= ids(f)
    f = run(kind="binding", role="Contributor", scope="/subscriptions/abc/resourceGroups/rg1", principals=["u"])
    assert "R12" not in ids(f)


def test_deny_never_fires():
    assert not run(effect="Deny", actions=["*"], resources=["*"])


# ---- scoring (paper Section 4.3 worked example)
def test_full_admin_scores_90_critical():
    f = [x for x in run(actions=["*"], resources=["*"]) if x.rule_id == "R04"][0]
    assert f.features == {"a": 3, "r": 3, "p": 0, "c": 3}
    assert f.score == 90.0 and f.severity == "Critical"


def test_base_severity_floor():
    f = [x for x in run(principals=["*"], actions=["s3:GetObject"], resources=["arn:aws:s3:::b/*"]) if x.rule_id == "R05"][0]
    assert f.score == 90.0 and f.severity == "Critical"


# ---- corpus and labels stay consistent
def test_sample_corpus_matches_labels():
    labels = json.loads((ROOT / "corpus" / "labels.json").read_text())
    findings, errors, _ = scan(SAMPLES)
    assert not errors
    by_file = {}
    for f in findings:
        by_file.setdefault(f.source, set()).add(f.rule_id)
    for name, lab in labels.items():
        assert by_file.get(name, set()) == set(lab["expected"]), name


def test_non_policy_yaml_and_json_are_skipped_silently(tmp_path):
    (tmp_path / "manifest.yml").write_text("- name: scenario\n- cost: 5\n- last-updated: today\n")   # a YAML list, not statements
    (tmp_path / "ci.yml").write_text("on: push\njobs: {}\n")
    (tmp_path / "package.json").write_text('{"name": "x", "version": "1"}')
    (tmp_path / "ok.yml").write_text("statements:\n  - id: a\n    effect: Allow\n    actions: ['*']\n    resources: ['*']\n")
    findings, notes, n = scan(tmp_path)
    assert n == 1 and not notes and {f.rule_id for f in findings} >= {"R04"}


def test_bad_file_reported_not_fatal(tmp_path):
    (tmp_path / "bad.json").write_text("{not json")
    (tmp_path / "ok.json").write_text(json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    findings, errors, _ = scan(tmp_path)
    assert len(errors) == 1 and errors[0]["file"] == "bad.json"
    assert "R04" in {f.rule_id for f in findings}


def test_r02_azure_namespace_level_only():
    from iamrules.model import Statement
    from iamrules.engine import analyze, default_context
    def hit(actions):
        st = Statement(id="s", source="azure-role.json", actions=actions, resources=["/"], kind="role_definition")
        return any(f.rule_id == "R02" for f in analyze([st], default_context()))
    assert hit(["Microsoft.Compute/*"])
    assert not hit(["Microsoft.Compute/galleries/*"])
    assert not hit(["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/*"])


def test_r02_aws_and_gcp_unchanged():
    from iamrules.model import Statement
    from iamrules.engine import analyze, default_context
    def hit(actions):
        st = Statement(id="s", source="x.json", actions=actions, resources=["*"])
        return any(f.rule_id == "R02" for f in analyze([st], default_context()))
    assert hit(["s3:*"])
    assert hit(["compute.instances.*"])
    assert not hit(["s3:GetObject"])


def test_r08_does_not_flag_generic_delete_actions():
    # Decision (v1.1 investigation): a generic "*/delete" or "*.delete" suffix is routine operational permission
    # (about 112 extra R08 findings on 506 built-in Azure roles, almost all single resource-type deletes) and Azure
    # role definitions cannot carry conditions, so R08 stays list-based as in v1.
    from iamrules.model import Statement
    from iamrules.engine import analyze, default_context
    def hit(actions):
        st = Statement(id="s", source="x.json", actions=actions, resources=["*"], conditions={})
        return any(f.rule_id == "R08" for f in analyze([st], default_context()))
    assert not hit(["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete"])
    assert not hit(["compute.instances.get"])


def test_r02_four_azure_cases():
    from iamrules.model import Statement
    from iamrules.engine import analyze, default_context
    def ids(action):
        st = Statement(id="s", source="x.json", actions=[action], resources=["*"], conditions={})
        return {f.rule_id for f in analyze([st], default_context())}
    # 1 and 4: provider-namespace wildcard -> R02 (other rules may add their own findings)
    assert "R02" in ids("Microsoft.Compute/*") and "R02b" not in ids("Microsoft.Compute/*")
    assert "R02" in ids("Microsoft.KeyVault/*") and "R02b" not in ids("Microsoft.KeyVault/*")
    # 2: resource-type wildcard -> R02b only, not R02
    r = ids("Microsoft.Compute/virtualMachines/*")
    assert "R02b" in r and "R02" not in r
    # 3: specific permission -> neither
    r = ids("Microsoft.Compute/virtualMachines/read")
    assert "R02" not in r and "R02b" not in r


def test_r02b_is_informational_low():
    from iamrules.model import Statement
    from iamrules.engine import analyze, default_context
    st = Statement(id="s", source="x.json", actions=["Microsoft.Compute/virtualMachines/*"], resources=["*"], conditions={})
    f = [x for x in analyze([st], default_context()) if x.rule_id == "R02b"]
    assert f and f[0].severity == "Low"


def test_r10_azure_credential_and_secret_reads_by_shape():
    # v1.1 candidate: Azure credential/secret reads are named by convention, so they are matched by their shape.
    from iamrules.model import Statement
    from iamrules.engine import analyze, default_context
    def hit(action):
        st = Statement(id="s", source="x.json", actions=[action], resources=["*"], conditions={})
        return any(f.rule_id == "R10" for f in analyze([st], default_context()))
    assert hit("Microsoft.ContainerService/fleets/listCredentials/action")
    assert hit("Microsoft.MachineLearningServices/workspaces/connections/listsecrets/action")
    assert hit("Microsoft.Elastic/getOrganizationApiKey/action")
    assert not hit("Microsoft.ContainerService/fleets/read")
    assert not hit("Microsoft.Compute/virtualMachines/start/action")


def test_r08_gcp_service_wide_administrative_grant():
    # Experimental (branch gcp-breadth-exp): a GCP role with many permissions of one service, including create and
    # delete, is reported as R08; narrow roles and read-only roles are not.
    from iamrules.model import Statement
    from iamrules.engine import analyze, default_context
    def hit(actions):
        st = Statement(id="s", source="x.json", actions=actions, resources=["*"], conditions={})
        return any(f.rule_id == "R08" for f in analyze([st], default_context()))
    admin = [f"compute.things{i}.{v}" for i in range(8) for v in ("get", "list", "update")] + [
        "compute.things0.create", "compute.things0.delete"]
    assert hit(admin)
    assert not hit([f"compute.things{i}.get" for i in range(30)])                       # read-only, large
    assert not hit(["compute.things0.create", "compute.things0.delete", "compute.things0.get"])  # small
    assert not hit([f"ec2:Describe{i}" for i in range(30)] + ["ec2:CreateTags", "ec2:DeleteTags"])   # AWS syntax
