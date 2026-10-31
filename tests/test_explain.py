import json
from pathlib import Path

from iamrules.cli import main

ROOT = Path(__file__).resolve().parent.parent


def test_explain_json_has_all_fields(tmp_path, capsys):
    pol = tmp_path / "p.json"
    pol.write_text(json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    assert main(["explain", str(pol), "--format", "json"]) == 0
    items = json.loads(capsys.readouterr().out)
    assert items
    for key in ("required", "granted", "finding", "reason", "evidence", "recommendation"):
        assert key in items[0]
    assert items[0]["required"] == "not declared"


def test_explain_reports_requirement_excess_when_no_rule_fires(capsys):
    pol = ROOT / "examples" / "requirement_comparison" / "aws_storage_policy.json"
    req = ROOT / "dataset" / "requirements" / "aws_storage_reader.json"
    assert main(["explain", str(pol), "--requirements", str(req), "--format", "json"]) == 0
    items = json.loads(capsys.readouterr().out)
    assert any(x["rule"].startswith("REQ") for x in items)
    assert any("s3:DeleteObject".lower() in [e.lower() for e in x["beyond_requirement"]] for x in items if x["beyond_requirement"])
