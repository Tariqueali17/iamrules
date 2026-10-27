"""Regression checks for the Azure/GCP seeds and mutants.

The mutants are built from the rule list, so passing these tests shows only that each rule still fires on the
case it was written for. It is not evidence of accuracy on real policies.
"""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "experiments"))

import mutate  # noqa: E402
from iamrules.scanner import scan  # noqa: E402


def _found_by_file(directory):
    findings, _, _ = scan(directory)
    out = {}
    for f in findings:
        out.setdefault(Path(f.source).name, set()).add(f.rule_id)
    return out


@pytest.mark.parametrize("cloud,seeds", [("azure", "seeds_azure"), ("gcp", "seeds_gcp")])
def test_seeds_are_clean(cloud, seeds):
    findings, _, n = scan(ROOT / "corpus" / seeds)
    assert n > 0 and findings == []


@pytest.mark.parametrize("cloud,seeds,count", [("azure", "seeds_azure", 25), ("gcp", "seeds_gcp", 16)])
def test_expected_rules_fire_on_mutants(tmp_path, cloud, seeds, count):
    out = tmp_path / f"mutants_{cloud}"
    mutate.main(str(ROOT / "corpus" / seeds), str(out), cloud)
    labels = json.loads((tmp_path / f"mutants_{cloud}_labels.json").read_text(encoding="utf-8"))
    assert len(labels) == count
    found = _found_by_file(out)
    missing = {f: sorted(set(l["expected"]) - found.get(f, set())) for f, l in labels.items()
               if set(l["expected"]) - found.get(f, set())}
    assert not missing, missing


def test_aws_mutation_labels_unchanged(tmp_path):
    out = tmp_path / "mutants"
    mutate.main(str(ROOT / "corpus" / "seeds"), str(out), "aws")
    new = json.loads((tmp_path / "mutants_labels.json").read_text(encoding="utf-8"))
    old = json.loads((ROOT / "corpus" / "mutants_labels.json").read_text(encoding="utf-8"))
    assert {k: v["expected"] for k, v in new.items()} == {k: v["expected"] for k, v in old.items()}
