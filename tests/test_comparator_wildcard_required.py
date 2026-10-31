from iamrules.comparator import compare_statements
from iamrules.model import Statement
import inspect


def _st(actions, resources, kind="policy"):
    sig = inspect.signature(Statement)
    kw = dict(id="s1", source="t.json", effect="Allow", actions=actions, resources=resources, kind=kind)
    return Statement(**{k: v for k, v in kw.items() if k in sig.parameters})


def test_required_resource_with_wildcard_is_not_excess():
    req = {"workload_id": "w", "required_actions": ["s3:GetObject"], "required_resources": ["arn:aws:s3:::b/*"]}
    r = compare_statements([_st(["s3:GetObject"], ["arn:aws:s3:::b/*"])], req)
    assert r["findings"] == []


def test_wider_resource_is_still_excess():
    req = {"workload_id": "w", "required_actions": ["s3:GetObject"], "required_resources": ["arn:aws:s3:::b/*"]}
    r = compare_statements([_st(["s3:GetObject"], ["*"])], req)
    assert any(f["category"] == "resource_scope" for f in r["findings"])
