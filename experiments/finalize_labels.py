"""Step 3 of labelling: turn the resolved merged sheet into the final labels file.

Usage:
  python experiments/finalize_labels.py labeling/cloudgoat_merged.csv --out labeling/cloudgoat_labels.json

Several labels files (one per dataset) can be joined: pass them to evaluate.py one after another,
or combine with:  python experiments/finalize_labels.py a_merged.csv b_merged.csv --out all_labels.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from iamrules.evaluation import finalize, read_csv  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("merged", nargs="+")
    ap.add_argument("--out", required=True)
    ap.add_argument("--drop-unresolved", action="store_true", help="leave out rows with no final label instead of failing")
    args = ap.parse_args()

    labels, dropped = {}, 0
    for path in args.merged:
        try:
            part, unresolved = finalize(read_csv(path), args.drop_unresolved)
        except ValueError as exc:
            print(f"error: {path}: {exc}", file=sys.stderr)
            return 2
        dup = set(labels) & set(part)
        if dup:
            print(f"error: {len(dup)} key(s) appear in more than one sheet (use --prefix when exporting)", file=sys.stderr)
            return 2
        labels.update(part)
        dropped += len(unresolved)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(labels, indent=1), encoding="utf-8")
    n_issue = sum(bool(v["expected"]) for v in labels.values())
    print(f"wrote {len(labels)} labelled statements to {args.out} ({n_issue} with at least one problem, {len(labels) - n_issue} clean)")
    if dropped:
        print(f"{dropped} unresolved row(s) were left out")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
