import json
import subprocess
import sys
from pathlib import Path

import pytest

from iamrules.evaluation import (cohen_kappa, compare, evaluate, export_rows, finalize, fmt_labels,
                                 parse_labels, read_csv, read_sheet, write_csv, SHEET_COLUMNS, MERGED_COLUMNS,
                                 findings_to_found)

ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------- labels and kappa
def test_parse_labels():
    assert parse_labels("") is None and parse_labels("  ") is None
    assert parse_labels("none") == set()
    assert parse_labels("r01, R03;other") == {"R01", "R03", "OTHER"}
    with pytest.raises(ValueError):
        parse_labels("R99")
    assert fmt_labels({"R03", "R01"}) == "R01,R03" and fmt_labels(set()) == "NONE"


def test_kappa_known_values():
    assert cohen_kappa([True, True, False, False], [True, False, False, False]) == pytest.approx(0.5)
    assert cohen_kappa([True, False, True, False], [True, False, True, False]) == pytest.approx(1.0)
    assert cohen_kappa([True, False, True, False], [False, True, False, True]) == pytest.approx(-1.0)
    assert cohen_kappa([False, False], [False, False]) is None   # no variation: undefined
    assert cohen_kappa([], []) is None


# ---------------------------------------------------------------- full flow on tiny hand-made policies
def make_policies(tmp_path):
    d = tmp_path / "pol"
    d.mkdir()
    (d / "admin.json").write_text(json.dumps({"Statement": [{"Sid": "A", "Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    (d / "mixed.json").write_text(json.dumps({"Statement": [
        {"Sid": "Read", "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/k"},
        {"Sid": "Pass", "Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"},
        {"Sid": "Block", "Effect": "Deny", "Action": "*", "Resource": "*"}]}))
    return d


def test_export_skips_deny_and_has_no_findings_column(tmp_path):
    d = make_policies(tmp_path)
    rows, notes, dupes = export_rows(d, prefix="ds/")
    assert [r["key"] for r in rows] == ["ds/admin.json::A", "ds/mixed.json::Pass", "ds/mixed.json::Read"]
    assert "findings" not in SHEET_COLUMNS and not dupes
    assert len(export_rows(d, include_deny=True)[0]) == 4
    assert len(export_rows(d, sample=2, seed=1)[0]) == 2
    assert export_rows(d, sample=2, seed=1)[0] == export_rows(d, sample=2, seed=1)[0]  # reproducible


def fill(rows, labels):
    for r in rows:
        r["labels"] = labels[r["key"]]
    return rows


def test_agreement_finalize_and_evaluate(tmp_path):
    d = make_policies(tmp_path)
    rows, _, _ = export_rows(d, prefix="ds/")
    a_path, b_path = tmp_path / "a.csv", tmp_path / "b.csv"
    la = {"ds/admin.json::A": "R01,R03,R04", "ds/mixed.json::Pass": "R03,R07", "ds/mixed.json::Read": "NONE"}
    lb = dict(la, **{"ds/mixed.json::Read": "R10"})  # reviewer B disagrees on one row
    write_csv(a_path, fill([dict(r) for r in rows], la), SHEET_COLUMNS)
    write_csv(b_path, fill([dict(r) for r in rows], lb), SHEET_COLUMNS)

    res = compare(read_sheet(a_path), read_sheet(b_path))
    assert res["items"] == 3 and res["exact_agreement"] == pytest.approx(2 / 3)
    disagree = [m for m in res["merged"] if m["agree"] == "no"]
    assert len(disagree) == 1 and disagree[0]["final"] == ""

    merged_path = tmp_path / "m.csv"
    write_csv(merged_path, res["merged"], MERGED_COLUMNS)
    with pytest.raises(ValueError):                       # unresolved disagreement must not slip through
        finalize(read_csv(merged_path))
    merged = read_csv(merged_path)
    for m in merged:
        if m["agree"] == "no":
            m["final"] = "NONE"
    labels, unresolved = finalize(merged)
    assert not unresolved and labels["ds/mixed.json::Read"]["expected"] == []

    # evaluate the tool against the final labels (statement level, same prefix)
    from iamrules.scanner import scan
    findings, _, _ = scan(d)
    found = findings_to_found(findings, True, "ds/")
    out = evaluate(labels, found, bootstrap=50)
    assert out["units"] == 3
    assert out["overall"]["fp"] == 0 and out["overall"]["fn"] == 0
    assert out["overall"]["precision"] == pytest.approx(1.0) and out["overall"]["recall"] == pytest.approx(1.0)


def test_evaluate_counts_fp_fn_and_other():
    labels = {"u1": {"expected": ["R01", "R03"]}, "u2": {"expected": []}, "u3": {"expected": ["OTHER"]}}
    found = {"u1": {"R01"}, "u2": {"R05"}}               # u1 missed R03; u2 false alarm; u3 nothing found
    out = evaluate(labels, found, bootstrap=0)
    assert out["overall"]["tp"] == 1 and out["overall"]["fp"] == 1 and out["overall"]["fn"] == 1
    assert out["overall"]["precision"] == pytest.approx(0.5) and out["overall"]["recall"] == pytest.approx(0.5)
    a = out["any_issue"]                                 # OTHER counts as a problem the tool missed
    assert (a["tp"], a["fp"], a["fn"], a["tn"]) == (1, 1, 1, 0)


def test_cli_scripts_end_to_end(tmp_path):
    d = make_policies(tmp_path)
    run = lambda *args: subprocess.run([sys.executable, *map(str, args)], cwd=ROOT, capture_output=True, text=True)
    sheet = tmp_path / "s.csv"
    r = run("experiments/export_for_labeling.py", d, "--out", sheet, "--prefix", "ds/")
    assert r.returncode == 0, r.stderr
    rows = read_csv(sheet)
    lab = {"ds/admin.json::A": "R01,R03,R04", "ds/mixed.json::Pass": "R03,R07", "ds/mixed.json::Read": "NONE"}
    for x in rows:
        x["labels"] = lab[x["key"]]
    write_csv(tmp_path / "a.csv", rows, SHEET_COLUMNS)
    write_csv(tmp_path / "b.csv", rows, SHEET_COLUMNS)
    r = run("experiments/agreement.py", tmp_path / "a.csv", tmp_path / "b.csv", "--out", tmp_path / "m.csv")
    assert r.returncode == 0 and "exact agreement" in r.stdout, r.stderr
    r = run("experiments/finalize_labels.py", tmp_path / "m.csv", "--out", tmp_path / "labels.json")
    assert r.returncode == 0, r.stderr
    r = run("experiments/evaluate.py", "--dir", d, "--prefix", "ds/", "--labels", tmp_path / "labels.json", "--bootstrap", "20")
    assert r.returncode == 0 and "3 labelled statements" in r.stdout, r.stdout + r.stderr
