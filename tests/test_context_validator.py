from iamrules.context_validator import validate_context
from iamrules.model import Statement


def _policy(actions, resources=("*",), conditions=None, sid="aws_iam_policy.p#0"):
    return Statement(id=sid, source="policy.json", effect="Allow", actions=list(actions),
                     resources=list(resources), conditions=conditions or {}, kind="policy")


def _context(permissions=None, trust=("ec2.amazonaws.com",)):
    return {"roles": [{"arn": "arn:aws:iam::111122223333:role/DeployRole",
                       "permissions": list(permissions or ["iam:CreatePolicyVersion"]),
                       "trust_principals": list(trust)}]}


def test_context_supported_requires_privileged_role_and_expected_trust():
    statements = [_policy(["iam:PassRole"], ["*"]), _policy(["ec2:RunInstances"], ["*"], sid="aws_iam_policy.p#1")]
    result = validate_context(statements, _context())
    finding = next(x for x in result if x["pattern"] == "C14")
    assert finding["validation"] == "context_supported"
    assert finding["context_status"] == "supporting_evidence_found"


def test_missing_role_context_remains_unknown():
    statements = [_policy(["iam:PassRole", "ec2:RunInstances"])]
    finding = next(x for x in validate_context(statements, {}) if x["pattern"] == "C14")
    assert finding["validation"] == "potential_only"
    assert finding["context_status"] == "unknown"


def test_role_without_privilege_does_not_confirm_path():
    statements = [_policy(["iam:PassRole", "ec2:RunInstances"])]
    context = _context(["s3:GetObject"])
    finding = next(x for x in validate_context(statements, context) if x["pattern"] == "C14")
    assert finding["validation"] == "potential_only"
    assert finding["context_status"] == "required_precondition_not_confirmed"


def test_wrong_trust_service_does_not_confirm_path():
    statements = [_policy(["iam:PassRole", "ec2:RunInstances"])]
    finding = next(x for x in validate_context(statements, _context(trust=["lambda.amazonaws.com"])) if x["pattern"] == "C14")
    assert finding["validation"] == "potential_only"


def test_passrole_conditions_force_manual_review():
    statements = [_policy(["iam:PassRole", "ec2:RunInstances"], conditions={"StringEquals": {"aws:SourceAccount": "111122223333"}})]
    finding = next(x for x in validate_context(statements, _context()) if x["pattern"] == "C14")
    assert finding["validation"] == "manual_review_required"
    assert finding["context_status"] == "conditions_unresolved"


def test_named_role_resource_is_context_matched():
    arn = "arn:aws:iam::111122223333:role/DeployRole"
    statements = [_policy(["iam:PassRole"], [arn]), _policy(["ec2:RunInstances"], ["*"], sid="aws_iam_policy.p#1")]
    finding = next(x for x in validate_context(statements, _context()) if x["pattern"] == "C14")
    assert finding["validation"] == "context_supported"


def test_assumerole_alone_is_not_privileged():
    statements = [_policy(["iam:PassRole", "ec2:RunInstances"])]
    finding = next(x for x in validate_context(statements, _context(["s3:GetObject", "sts:AssumeRole"])) if x["pattern"] == "C14")
    assert finding["validation"] == "potential_only"


def test_passedtoservice_for_other_service_blocks_path():
    cond = {"StringEquals": {"iam:PassedToService": "s3.amazonaws.com"}}
    statements = [_policy(["iam:PassRole", "ec2:RunInstances"], conditions=cond)]
    finding = next(x for x in validate_context(statements, _context()) if x["pattern"] == "C14")
    assert finding["validation"] == "potential_only"
    assert finding["context_status"] == "condition_excludes_service"


def test_passedtoservice_for_expected_service_is_not_a_blocker():
    cond = {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}
    statements = [_policy(["iam:PassRole", "ec2:RunInstances"], conditions=cond)]
    finding = next(x for x in validate_context(statements, _context()) if x["pattern"] == "C14")
    assert finding["validation"] == "context_supported"
