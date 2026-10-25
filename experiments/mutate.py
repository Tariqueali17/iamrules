"""Generate dataset D4: mutants of least-privilege seed policies, with known labels.

Usage:  python experiments/mutate.py corpus/seeds corpus/mutants      (labels -> corpus/mutants_labels.json)

Each mutation injects one over-permission and records which rule should fire (recall-only labels).
Seeds must be AWS-style JSON policies.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path


def _stmt(doc):
    stmts = doc["Statement"]
    if isinstance(stmts, dict):
        doc["Statement"] = stmts = [stmts]
    return next(s for s in stmts if s.get("Effect") == "Allow")


def _actions(s):
    a = s.get("Action", [])
    return [a] if isinstance(a, str) else list(a)


def m_wildcard_action(d):
    _stmt(d)["Action"] = "*"


def m_namespace_wildcard(d):
    s = _stmt(d)
    s["Action"] = _actions(s)[0].split(":")[0] + ":*"


def m_wildcard_resource(d):
    s = _stmt(d)
    s["Action"] = _actions(s) + ["s3:PutObject"]
    s["Resource"] = "*"


def m_full_admin(d):
    s = _stmt(d)
    s["Action"], s["Resource"] = "*", "*"


def m_public_principal(d):
    s = _stmt(d)
    s["Principal"] = "*"
    s.pop("Condition", None)


def m_negated_action(d):
    s = _stmt(d)
    s["NotAction"] = _actions(s)
    s.pop("Action", None)


def m_escalation(d):
    s = _stmt(d)
    s["Action"] = _actions(s) + ["iam:PassRole"]
    s["Resource"] = "*"


def m_sensitive_no_condition(d):
    s = _stmt(d)
    s["Action"] = _actions(s) + ["iam:CreateUser"]
    s.pop("Condition", None)


def m_data_read_star(d):
    s = _stmt(d)
    s["Action"] = _actions(s) + ["s3:GetObject"]
    s["Resource"] = "*"


MUTATIONS = {
    "wildcard_action": ("R01", m_wildcard_action),
    "namespace_wildcard": ("R02", m_namespace_wildcard),
    "wildcard_resource": ("R03", m_wildcard_resource),
    "full_admin": ("R04", m_full_admin),
    "public_principal": ("R05", m_public_principal),
    "negated_action": ("R06", m_negated_action),
    "escalation": ("R07", m_escalation),
    "sensitive_no_condition": ("R08", m_sensitive_no_condition),
    "data_read_star": ("R10", m_data_read_star),
}


def main(seed_dir: str, out_dir: str) -> None:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    labels = {}
    for seed in sorted(Path(seed_dir).glob("*.json")):
        base = json.loads(seed.read_text(encoding="utf-8"))
        for name, (rule, fn) in MUTATIONS.items():
            doc = copy.deepcopy(base)
            fn(doc)
            fname = f"{seed.stem}__{name}.json"
            (out / fname).write_text(json.dumps(doc, indent=2), encoding="utf-8")
            labels[fname] = {"expected": [rule], "mutation": name}
    # Labels go next to the folder, not inside it, so scanning the folder never reads them as a policy.
    label_path = out.parent / f"{out.name}_labels.json"
    label_path.write_text(json.dumps(labels, indent=2), encoding="utf-8")
    print(f"wrote {len(labels)} mutants to {out} and labels to {label_path}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: python experiments/mutate.py <seed_dir> <out_dir>")
    main(sys.argv[1], sys.argv[2])
