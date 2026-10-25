"""Evaluate iamrules on the Mendeley dataset "AWS IAM Policy Configuration Profiles Dataset for Cloud
Misconfiguration Detection" (Shubho, Mendeley Data v1, 2026, CC BY 4.0, DOI 10.17632/3pddspdv4v.1).

Usage (run from the project root):
  python experiments/eval_profiles_dataset.py path/to/iam_dataset.json [--csv per_profile.csv] [--json summary.json]

The dataset is SYNTHETIC: 1,000 AWS policy profiles, 700 labelled compliant and 300 misconfigured, each
misconfigured profile tagged with 1 to 5 of 11 weakness types. Labels are per profile, not per statement.

How the tool is scored here
  * A weakness type counts as DETECTED in a profile if at least one rule in its mapping fires on that profile.
  * The mapping below was written from the meaning of each weakness type, before looking at tool output.
  * 'direct'  = a rule exists for exactly this weakness.
  * 'approx'  = the rule only covers part of what the label means (see NOTES).
  * 'none'    = the tool has no rule for it by design; reported as a miss, not hidden.
  * The tool does not read the dataset's 'context' block (MFAEnabled, AccessKeyAgeDays, ...).
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from iamrules.adapters import aws  # noqa: E402
from iamrules.engine import analyze, default_context  # noqa: E402
from iamrules.evaluation import bootstrap_ci, prf  # noqa: E402

MAPPING = {
    "wildcard_action":           (("R01", "R02"), "direct"),
    "wildcard_resource":         (("R03", "R04", "R07", "R10"), "approx"),
    "full_admin":                (("R04",), "direct"),
    "public_principal":          (("R05",), "direct"),
    "notaction_allow":           (("R06",), "direct"),
    "passrole_wildcard":         (("R07",), "direct"),
    "privilege_escalation":      (("R07",), "direct"),
    "cross_account_no_externalid": (("R09",), "direct"),
    "no_condition_constraints":  (("R08",), "approx"),
    "no_mfa_on_privileged":      (("R08",), "approx"),
    "missing_encryption":        ((), "none"),
}
NOTES = {
    "wildcard_resource": "R03/R10 ignore Resource '*' on read-only actions (e.g. only Describe*); the dataset labels any '*'.",
    "no_condition_constraints": "R08 only flags actions on its sensitive-action list; the label also covers harmless policies.",
    "no_mfa_on_privileged": "R08 sensitive list has no s3:DeleteObject / dynamodb:DeleteItem, which this dataset uses.",
    "missing_encryption": "No rule for encryption enforcement (outside the 12 rules).",
}


def pct(a, b):
    return "n/a" if not b else f"{100 * a / b:.1f}%"


def fmt(x):
    return "n/a" if x is None else f"{x:.3f}"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dataset")
    ap.add_argument("--csv", help="write one row per profile (labels, tool rules) for manual review")
    ap.add_argument("--json", help="write the summary numbers as JSON")
    ap.add_argument("--bootstrap", type=int, default=1000)
    args = ap.parse_args()

    data = json.loads(Path(args.dataset).read_text(encoding="utf-8"))
    ctx = default_context()

    results = []
    t0 = time.perf_counter()
    for rec in data:
        sts = aws.parse(rec["policy_document"], rec["profile_id"])
        fs = analyze(sts, ctx)
        results.append((rec, {f.rule_id for f in fs}, fs))
    elapsed = time.perf_counter() - t0
    n_statements = sum(len(r["policy_document"]["Statement"]) for r in data)

    # ---- profile level: is the profile flagged at all?
    tp = fp = fn = tn = 0
    units = []
    for rec, rules, _ in results:
        mis, flagged = rec["label"] == 1, bool(rules)
        tp += mis and flagged
        fp += (not mis) and flagged
        fn += mis and not flagged
        tn += (not mis) and not flagged
        units.append((int(mis and flagged), int((not mis) and flagged), int(mis and not flagged)))
    p, r, f1 = prf(tp, fp, fn)
    spec = tn / (tn + fp) if tn + fp else None
    ci = bootstrap_ci(units, args.bootstrap)

    print(f"{len(data)} profiles, {n_statements} statements; tool time {elapsed * 1000:.0f} ms "
          f"({elapsed / len(data) * 1000:.2f} ms per profile)\n")
    print("== Profile level: flagged by at least one rule vs labelled misconfigured")
    print(f"TP={tp} FP={fp} FN={fn} TN={tn}")
    print(f"precision={fmt(p)} recall={fmt(r)} F1={fmt(f1)} specificity={fmt(spec)}")
    if ci:
        for name in ("precision", "recall", "f1"):
            if ci.get(name):
                print(f"  95% interval {name}: [{ci[name][0]:.3f}, {ci[name][1]:.3f}]")

    # ---- per weakness type
    print("\n== Recall by weakness type (detected = any mapped rule fires on the profile)")
    print(f"{'Weakness':<28}{'Map':<7}{'Rules':<14}{'All profiles':>16}{'Single-flaw only':>20}")
    summary_types = {}
    for w, (rules, quality) in MAPPING.items():
        allp = [(rec, got) for rec, got, _ in results if w in rec["vulnerabilities"]]
        single = [(rec, got) for rec, got in allp if len(rec["vulnerabilities"]) == 1]
        hit_all = sum(bool(set(rules) & got) for _, got in allp)
        hit_one = sum(bool(set(rules) & got) for _, got in single)
        print(f"{w:<28}{quality:<7}{','.join(rules) or '-':<14}"
              f"{f'{hit_all}/{len(allp)} ({pct(hit_all, len(allp))})':>16}{f'{hit_one}/{len(single)} ({pct(hit_one, len(single))})':>20}")
        summary_types[w] = {"quality": quality, "rules": list(rules), "profiles": len(allp), "detected": hit_all,
                            "single_profiles": len(single), "single_detected": hit_one}
    print("\nNotes on approximate / missing mappings:")
    for w, note in NOTES.items():
        print(f"  - {w}: {note}")

    # ---- what fires on the 'compliant' profiles
    comp = [(rec, got, fs) for rec, got, fs in results if rec["label"] == 0]
    fired = Counter(rule for _, got, _ in comp for rule in got)
    flagged_comp = [(rec, got, fs) for rec, got, fs in comp if got]
    print(f"\n== Compliant profiles flagged: {len(flagged_comp)}/{len(comp)}")
    print("Rules firing on compliant profiles (profiles per rule):", dict(sorted(fired.items())) or "none")
    reasons = Counter()
    for _, _, fs in flagged_comp:
        for f in fs:
            reasons[(f.rule_id, f.message[:90])] += 1
    for (rid, msg), n in reasons.most_common(6):
        print(f"  {n:4d}x {rid} {msg}")
    print("  (each flagged 'compliant' profile should be reviewed by hand before it is called a false positive)")

    # ---- what fires on misconfigured profiles that carries no mapped label (possible extra detections)
    extra = Counter()
    for rec, got, _ in results:
        if rec["label"] == 1:
            expected = set()
            for w in rec["vulnerabilities"]:
                expected |= set(MAPPING.get(w, ((), ""))[0])
            for rule in got - expected:
                extra[rule] += 1
    print(f"\nRules that fired on misconfigured profiles beyond their labelled weaknesses: {dict(sorted(extra.items())) or 'none'}")

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh)
            w.writerow(["profile_id", "label", "weaknesses", "tool_rules", "flagged"])
            for rec, got, _ in results:
                w.writerow([rec["profile_id"], rec["label_text"], ",".join(rec["vulnerabilities"]), ",".join(sorted(got)), int(bool(got))])
        print(f"\nwrote {args.csv}")
    if args.json:
        out = {"profiles": len(data), "statements": n_statements, "ms_per_profile": elapsed / len(data) * 1000,
               "profile_level": {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": p, "recall": r, "f1": f1, "specificity": spec},
               "by_weakness": summary_types}
        Path(args.json).write_text(json.dumps(out, indent=1), encoding="utf-8")
        print(f"wrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
