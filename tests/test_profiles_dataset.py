import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def profile(pid, label, vulns, statements):
    return {"profile_id": pid, "entity_name": "e", "entity_type": "role", "policy_name": "p", "created_at": "2026-01-01T00:00:00Z",
            "context": {"MFAEnabled": True}, "policy_document": {"Version": "2012-10-17", "Statement": statements},
            "label": label, "label_text": "misconfigured" if label else "compliant", "vulnerabilities": vulns}


def test_profiles_script_scores_a_tiny_dataset(tmp_path):
    data = [
        profile("a", 0, [], [{"Sid": "R", "Effect": "Allow", "Action": ["ec2:DescribeInstances"], "Resource": "arn:aws:ec2:::x"}]),
        profile("b", 1, ["full_admin"], [{"Sid": "A", "Effect": "Allow", "Action": "*", "Resource": "*"}]),
        profile("c", 1, ["missing_encryption"], [{"Sid": "P", "Effect": "Allow", "Action": "s3:PutObject", "Resource": "arn:aws:s3:::b/*"}]),
    ]
    f = tmp_path / "d.json"
    f.write_text(json.dumps(data))
    out = tmp_path / "summary.json"
    r = subprocess.run([sys.executable, "experiments/eval_profiles_dataset.py", str(f), "--json", str(out), "--bootstrap", "20"],
                       cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    s = json.loads(out.read_text())
    assert s["profile_level"]["tp"] == 1 and s["profile_level"]["fn"] == 1 and s["profile_level"]["fp"] == 0
    assert s["by_weakness"]["full_admin"]["detected"] == 1
    assert s["by_weakness"]["missing_encryption"]["detected"] == 0   # no rule by design: reported as a miss
