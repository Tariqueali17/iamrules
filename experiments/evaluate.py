"""Precision / recall / F1 of iamrules (or a baseline) against labelled policies (paper Section 6).

Statement level (use this for the real experiments; labels come from finalize_labels.py):
  python experiments/evaluate.py --dir datasets/cloudgoat --prefix cloudgoat/ --labels labeling/cloudgoat_labels.json

File level (the small sample corpus and the generated mutants):
  python experiments/evaluate.py --dir corpus/samples --labels corpus/labels.json
  python experiments/evaluate.py --dir corpus/mutants --labels corpus/mutants_labels.json --recall-only

Evaluate saved findings instead of running the tool (for a baseline mapped to the same rule labels):
  python experiments/evaluate.py --findings baseline_findings.json --labels labeling/cloudgoat_labels.json --statement-level
  (the file is a JSON list, or an object with a "findings" list, of {"source","statement_id","rule_id"};
   iamrules' own --format json reports work as they are)

Counting is per (unit, rule): TP = labelled and found, FP = found but not labelled, FN = labelled but missed.
Only labelled units are evaluated. The label OTHER is not a rule: it only counts in the 'any problem' numbers.
With --recall-only labels list only the injected rule, so precision is not reported.
Run from the project root (the folder that contains the iamrules package).
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from iamrules.engine import default_context  # noqa: E402
from iamrules.evaluation import evaluate, findings_to_found  # noqa: E402
from iamrules.scanner import scan  # noqa: E402


def fmt(x):
    return "n/a" if x is None else f"{x:.3f}"


def ci_text(ci, name):
    if not ci or not ci.get(name):
        return ""
    lo, hi = ci[name]
    return f" [{lo:.3f}, {hi:.3f}]"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--dir", help="folder of policies to scan with iamrules")
    src.add_argument("--findings", help="JSON file of findings to evaluate instead of running the tool")
    ap.add_argument("--labels", required=True, nargs="+", help="one or more labels JSON files")
    ap.add_argument("--prefix", default="", help="same --prefix you used when exporting the sheet")
    ap.add_argument("--statement-level", action="store_true", help="labels are per statement (keys 'file::statement'); automatic if keys contain '::'")
    ap.add_argument("--recall-only", action="store_true")
    ap.add_argument("--bootstrap", type=int, default=1000, help="bootstrap resamples for 95%% intervals (0 = off)")
    ap.add_argument("--csv", help="also write per-rule results to this CSV file")
    args = ap.parse_args()

    labels = {}
    for p in args.labels:
        part = json.loads(Path(p).read_text(encoding="utf-8"))
        dup = set(labels) & set(part)
        if dup:
            sys.exit(f"error: {len(dup)} label key(s) appear in more than one labels file")
        labels.update(part)
    statement_level = args.statement_level or all("::" in k for k in labels)

    if args.dir:
        findings, notes, _ = scan(args.dir, default_context())
        for n in notes:
            if n.get("level") != "warning":
                print(f"warning: {n['file']}: {n['error']}", file=sys.stderr)
    else:
        data = json.loads(Path(args.findings).read_text(encoding="utf-8"))
        findings = data["findings"] if isinstance(data, dict) else data
    found = findings_to_found(findings, statement_level, args.prefix)

    res = evaluate(labels, found, args.recall_only, args.bootstrap)
    unit = "statements" if statement_level else "files"
    print(f"{res['units']} labelled {unit}\n")
    print(f"{'Rule':<6}{'TP':>5}{'FP':>5}{'FN':>5}{'Precision':>11}{'Recall':>9}{'F1':>8}")
    rows = []
    for rule, v in res["per_rule"].items():
        p, r, f1 = v["precision_recall_f1"]
        p = None if args.recall_only else p
        f1 = None if args.recall_only else f1
        print(f"{rule:<6}{v['tp']:>5}{v['fp']:>5}{v['fn']:>5}{fmt(p):>11}{fmt(r):>9}{fmt(f1):>8}")
        rows.append([rule, v["tp"], v["fp"], v["fn"], fmt(p), fmt(r), fmt(f1)])
    o = res["overall"]
    print(f"{'ALL':<6}{o['tp']:>5}{o['fp']:>5}{o['fn']:>5}{fmt(o['precision']):>11}{fmt(o['recall']):>9}{fmt(o['f1']):>8}")
    rows.append(["ALL", o["tp"], o["fp"], o["fn"], fmt(o["precision"]), fmt(o["recall"]), fmt(o["f1"])])
    if res["ci"]:
        print(f"\n95% bootstrap intervals over {unit} ({args.bootstrap} resamples):")
        for name in ("precision", "recall", "f1"):
            if res["ci"].get(name):
                print(f"  {name:<10}{ci_text(res['ci'], name).strip()}")
    if not args.recall_only:
        a = res["any_issue"]
        print(f"\nAny problem in the {unit[:-1]} (flagged by at least one rule vs labelled with at least one problem):"
              f"\n  TP={a['tp']} FP={a['fp']} FN={a['fn']} TN={a['tn']}  P={fmt(a['precision'])} R={fmt(a['recall'])} F1={fmt(a['f1'])}")
    if res["by_mutation"]:
        print("\nRecall by mutation type:")
        for m, (hit, total) in res["by_mutation"].items():
            print(f"  {m:<24}{hit}/{total}")
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["rule", "tp", "fp", "fn", "precision", "recall", "f1"])
            w.writerows(rows)
        print(f"\nwrote {args.csv}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
