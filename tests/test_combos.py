from iamrules.combos import find_combos
from iamrules.model import Statement


def _st(actions, resources=("*",), sid="aws_iam_policy.p#0"):
    return Statement(id=sid, source="t.tf", effect="Allow", actions=list(actions), resources=list(resources), kind="policy")


def test_passrole_plus_run_instances_is_a_path():
    res = find_combos([_st(["iam:PassRole", "ec2:RunInstances"])])
    assert any(r["pattern"] == "C14" for r in res)


def test_passrole_alone_is_not_a_path():
    assert find_combos([_st(["iam:PassRole"])]) == []


def test_passrole_on_one_named_role_does_not_count():
    res = find_combos([_st(["iam:PassRole", "ec2:RunInstances"], ["arn:aws:iam::1:role/one"])])
    assert not any(r["pattern"] == "C14" for r in res)


def test_actions_split_over_statements_of_one_policy_combine():
    res = find_combos([_st(["iam:PassRole"], sid="aws_iam_policy.p#0"), _st(["ec2:RunInstances"], sid="aws_iam_policy.p#1")])
    assert any(r["pattern"] == "C14" for r in res)
