import json
from pathlib import Path

from iamrules.cli import main

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = str(ROOT / "corpus" / "samples")


def test_scan_text_ok(capsys):
    assert main(["scan", SAMPLES]) == 0
    out = capsys.readouterr().out
    assert "R04 Full administrator" in out and "finding(s)" in out


def test_fail_on_high():
    assert main(["scan", SAMPLES, "--fail-on", "high"]) == 1
    assert main(["scan", str(Path(SAMPLES) / "readonly_ok.json"), "--fail-on", "low"]) == 0


def test_json_and_sarif(tmp_path):
    out = tmp_path / "r.json"
    assert main(["scan", SAMPLES, "--format", "json", "-o", str(out)]) == 0
    data = json.loads(out.read_text())
    assert data["summary"]["total"] == len(data["findings"]) > 0
    sar = tmp_path / "r.sarif"
    assert main(["scan", SAMPLES, "--format", "sarif", "-o", str(sar)]) == 0
    s = json.loads(sar.read_text())
    assert s["version"] == "2.1.0" and s["runs"][0]["results"]


def test_disable_and_suppress(tmp_path):
    out = tmp_path / "r.json"
    main(["scan", SAMPLES, "--format", "json", "--disable", "R04", "-o", str(out)])
    assert all(f["rule_id"] != "R04" for f in json.loads(out.read_text())["findings"])

    sup = tmp_path / "sup.yml"
    sup.write_text("- rule: R05\n  reason: intentional public site\n")
    main(["scan", SAMPLES, "--format", "json", "--suppressions", str(sup), "-o", str(out)])
    data = json.loads(out.read_text())
    assert all(f["rule_id"] != "R05" for f in data["findings"]) and data["suppressed"] == 1


def test_expired_suppression_ignored(tmp_path):
    out = tmp_path / "r.json"
    sup = tmp_path / "sup.yml"
    sup.write_text("- rule: R05\n  reason: old\n  expires: 2020-01-01\n")
    main(["scan", SAMPLES, "--format", "json", "--suppressions", str(sup), "-o", str(out)])
    data = json.loads(out.read_text())
    assert any(f["rule_id"] == "R05" for f in data["findings"]) and data["suppressed"] == 0


def test_missing_path_and_unknown_rule():
    assert main(["scan", str(ROOT / "does-not-exist")]) == 2
    assert main(["scan", SAMPLES, "--disable", "R99"]) == 2
