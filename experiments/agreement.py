"""Step 2 of labelling: compare two reviewers' sheets, report Cohen's kappa, write the merged sheet.

Usage:
  python experiments/agreement.py labeling/cloudgoat_tarique.csv labeling/cloudgoat_ziaullah.csv --out labeling/cloudgoat_merged.csv

Report the kappa you get HERE (before the reviewers discuss anything) in the paper.
Then open the merged sheet, discuss every row where 'agree' is 'no', and write the agreed label in the 'final' column.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from iamrules.evaluation import CATEGORIES, MERGED_COLUMNS, compare, read_sheet, write_csv  # noqa: E402


def f(x, pct=False):
    if x is None:
        return "n/a"
    return f"{x * 100:.1f}%" if pct else f"{x:.3f}"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sheet_a")
    ap.add_argument("sheet_b")
    ap.add_argument("--out", required=True, help="merged sheet to write")
    args = ap.parse_args()

    try:
        res = compare(read_sheet(args.sheet_a), read_sheet(args.sheet_b))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(f"statements labelled by both reviewers: {res['items']}")
    if res["unlabelled"] or res["only_in_a"] or res["only_in_b"]:
        print(f"  left out: {res['unlabelled']} not labelled by one of them, "
              f"{res['only_in_a']} only in sheet A, {res['only_in_b']} only in sheet B")
    print(f"exact agreement (same set of labels): {f(res['exact_agreement'], pct=True)}\n")
    print(f"{'Category':<10}{'Pos A':>7}{'Pos B':>7}{'Agree':>9}{'Kappa':>8}")
    for c in CATEGORIES:
        s = res["per_category"][c]
        print(f"{c:<10}{s['positives_a']:>7}{s['positives_b']:>7}{f(s['agreement'], True):>9}{f(s['kappa']):>8}")
    print(f"\npooled kappa over all (statement, category) decisions: {f(res['pooled_kappa'])}")
    print(f"kappa for 'is there any problem in this statement': {f(res['any_issue_kappa'])}")
    print("(n/a = kappa is undefined, e.g. both reviewers never used that label)")

    write_csv(args.out, res["merged"], MERGED_COLUMNS)
    disagreements = sum(m["agree"] == "no" for m in res["merged"])
    print(f"\nwrote {args.out}: {disagreements} row(s) to resolve in the 'final' column")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
