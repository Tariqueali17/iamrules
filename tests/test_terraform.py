import json

import pytest

pytest.importorskip("hcl2")

from iamrules.scanner import scan  # noqa: E402


def write(tmp_path, name, text):
    (tmp_path / name).write_text(text, encoding="utf-8")


def rules_by_stmt(tmp_path):
    findings, notes, n = scan(tmp_path)
    out = {}
    for f in findings:
        out.setdefault(f.statement_id, set()).add(f.rule_id)
    return out, notes, n


def test_jsonencode_policy(tmp_path):
    write(tmp_path, "main.tf", '''
resource "aws_iam_policy" "p" {
  name   = "p"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Action = ["iam:PassRole"], Effect = "Allow", Resource = "*" }]
  })
}
''')
    found, notes, n = rules_by_stmt(tmp_path)
    assert n == 1 and not notes
    assert found == {"aws_iam_policy.p#0": {"R03", "R07"}}


def test_heredoc_and_trust(tmp_path):
    write(tmp_path, "main.tf", '''
resource "aws_iam_role" "r" {
  name = "r"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:root"}, "Action": "sts:AssumeRole"}]
}
EOF
}
''')
    found, notes, _ = rules_by_stmt(tmp_path)
    assert found == {"aws_iam_role.r.assume_role_policy#0": {"R09"}}


def test_file_function(tmp_path):
    (tmp_path / "policies").mkdir()
    write(tmp_path / "policies", "admin.json", json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    write(tmp_path, "main.tf", '''
resource "aws_iam_policy" "p" {
  name   = "p"
  policy = file("policies/admin.json")
}
''')
    found, _, _ = rules_by_stmt(tmp_path)
    assert {"R01", "R04"} <= found["aws_iam_policy.p#0"]


def test_policy_document_reference_counted_once(tmp_path):
    write(tmp_path, "main.tf", '''
data "aws_iam_policy_document" "doc" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["*"]
  }
}
resource "aws_iam_policy" "p" {
  name   = "p"
  policy = data.aws_iam_policy_document.doc.json
}
''')
    found, notes, n = rules_by_stmt(tmp_path)
    assert n == 1                      # the data block alone is not counted again
    assert found == {"aws_iam_policy.p#0": {"R10"}}


def test_variables_stay_opaque_and_do_not_crash(tmp_path):
    write(tmp_path, "main.tf", '''
resource "aws_iam_policy" "p" {
  name   = "p"
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Action = ["s3:GetObject"], Resource = [var.bucket_arn, "${var.bucket_arn}/*"] }]
  })
}
''')
    found, notes, n = rules_by_stmt(tmp_path)
    assert n == 1 and not notes and found == {}


def test_unreadable_policy_is_a_warning_not_a_crash(tmp_path):
    write(tmp_path, "main.tf", '''
resource "aws_iam_policy" "p" {
  name   = "p"
  policy = templatefile("x.tpl", { a = 1 })
}
resource "aws_iam_policy" "q" {
  name   = "q"
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
}
''')
    found, notes, n = rules_by_stmt(tmp_path)
    assert n == 1 and "aws_iam_policy.q#0" in found
    assert len(notes) == 1 and notes[0]["level"] == "warning" and "aws_iam_policy.p" in notes[0]["error"]


def test_non_iam_policy_attribute_is_ignored(tmp_path):
    write(tmp_path, "main.tf", '''
resource "aws_opensearchserverless_access_policy" "p" {
  name   = "p"
  policy = jsonencode([{ Rules = [{ ResourceType = "index" }] }])
}
''')
    _, notes, n = rules_by_stmt(tmp_path)
    assert n == 0 and not notes
