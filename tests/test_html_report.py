from iamrules.html_report import render_html

def test_html_report_has_requested_sections_and_escapes_values():
    report = render_html({"statements": 2, "summary": {"total": 1, "critical": 0, "high": 1},
        "findings": [{"rule_id":"R07", "severity":"High", "source":"a&b.json", "statement_id":"S1", "remediation":"restrict"}]},
        [{"pattern":"C14", "name":"PassRole & EC2", "source":"x", "policy":"P", "requires":["iam:PassRole"],
          "matched_actions":["iam:PassRole"], "validation":"potential_only", "context_status":"unknown",
          "expected_service_principal":"ec2.amazonaws.com", "role_evidence":[], "limitations":["unknown"]}])
    for section in ("Executive Summary", "Critical Findings", "Attack Path Evidence", "Permission Scope",
                    "Confidence and Limitations", "Remediation", "Before / After Policy Comparison"):
        assert section in report
    assert "a&amp;b.json" in report and "PassRole &amp; EC2" in report


def test_critical_section_has_no_empty_cells_and_labels_paths_correctly():
    report = render_html({"statements": 1, "findings": [{"rule_id": "R04", "rule_name": "Full administrator", "severity": "Critical",
                                                         "source": "a.json", "statement_id": "S1", "message": "all actions", "remediation": "x"}]},
                         [{"pattern": "C14", "name": "PassRole+EC2", "source": "p.json", "policy": "*", "requires": ["iam:PassRole"],
                           "matched_actions": ["iam:PassRole"], "validation": "context_supported", "context_status": "supporting_evidence_found",
                           "expected_service_principal": "ec2.amazonaws.com", "limitations": ["note"],
                           "role_evidence": [{"role_arn": "arn:aws:iam::1:role/DeployRole", "privileged_permissions_found": True,
                                              "privileged_permission_evidence": ["iam:AttachRolePolicy"], "trusts_expected_service": True}]}])
    assert "<td></td>" not in report
    assert "Escalation path" in report and "Policy finding" in report
    assert "DeployRole: privileged (iam:AttachRolePolicy)" in report
    assert "{&#x27;" not in report


def test_before_after_counts_are_computed(tmp_path):
    import json
    from iamrules.html_report import write_report
    scan = tmp_path / "s.json"; scan.write_text(json.dumps({"statements": 1, "findings": []}))
    before = tmp_path / "b.json"; after = tmp_path / "a.json"
    before.write_text(json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    after.write_text(json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}]}))
    out = tmp_path / "r.html"
    write_report(str(scan), str(out), None, str(before), str(after))
    text = out.read_text(encoding="utf-8")
    assert "Result of the same rules on each policy" in text and "Combination paths" in text


def test_reads_powershell_utf16_json(tmp_path):
    from iamrules.html_report import read_json_file
    p = tmp_path / "x.json"
    p.write_bytes('{"a": 1}'.encode("utf-16"))
    assert read_json_file(p) == {"a": 1}
    q = tmp_path / "y.json"
    q.write_bytes(b"\xef\xbb\xbf" + b'{"b": 2}')
    assert read_json_file(q) == {"b": 2}
