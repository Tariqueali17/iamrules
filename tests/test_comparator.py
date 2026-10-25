import json
from pathlib import Path

from iamrules.adapters.aws import parse as parse_aws
from iamrules.comparator import compare_statements
from iamrules.cli import main


def test_requirement_comparator_flags_extra_action_and_broad_resource():
    policy = {
        "Statement": [{
            "Sid": "ReaderButTooBroad", "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:DeleteObject"],
            "Resource": "arn:aws:s3:::*/*"
        }]
    }
    statements = parse_aws(policy, "policy.json")
    result = compare_statements(statements, {
        "workload_id": "reader", "provider": "aws",
        "required_actions": ["s3:GetObject"],
        "required_resources": ["arn:aws:s3:::application-data/*"]
    })
    assert result["summary"]["required_actions_matched"] == 1
    assert result["summary"]["required_resources_matched"] == 1
    assert any(f["item"] == "s3:DeleteObject" for f in result["findings"])
    assert any(f["category"] == "resource_scope" for f in result["findings"])


def test_compare_cli_json(tmp_path, capsys):
    root = Path(__file__).resolve().parent.parent
    output = tmp_path / "compare.json"
    rc = main([
        "compare", str(root / "examples" / "requirement_comparison" / "aws_storage_policy.json"),
        "--requirements", str(root / "dataset" / "requirements" / "aws_storage_reader.json"),
        "--format", "json", "-o", str(output)
    ])
    assert rc == 0
    data = json.loads(output.read_text())
    assert data["model"] == "CRIA-requirement-comparator-prototype"
    assert data["summary"]["potential_excess_findings"] >= 1


def test_comparator_reports_unmatched_requirement():
    statements = parse_aws({"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::bucket/*"}]}, "p.json")
    result = compare_statements(statements, {
        "required_actions": ["s3:GetObject", "s3:ListBucket"],
        "required_resources": ["arn:aws:s3:::bucket/*"]
    })
    assert result["unmatched_requirements"]["actions"] == ["s3:ListBucket"]
