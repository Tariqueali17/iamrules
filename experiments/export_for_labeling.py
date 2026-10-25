"""Step 1 of labelling: export policy statements to a CSV sheet for the reviewers.

Usage (run from the project root):
  python experiments/export_for_labeling.py datasets/cloudgoat --prefix cloudgoat/ --sample 150 --out labeling/cloudgoat_sheet.csv

The sheet does NOT contain the tool's findings, so reviewers are not influenced by it.
Give each reviewer their OWN copy of the sheet. They fill only the 'labels' (and optionally 'notes') columns.
Deny statements are skipped by default (they cannot widen access); use --include-deny to keep them.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from iamrules.evaluation import SHEET_COLUMNS, export_rows, write_csv  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", help="folder (or file) of policies")
    ap.add_argument("--out", required=True)
    ap.add_argument("--prefix", default="", help="text put before every source path, e.g. 'cloudgoat/' (keeps keys unique across datasets)")
    ap.add_argument("--adapter", default="auto")
    ap.add_argument("--sample", type=int, help="randomly keep only N statements")
    ap.add_argument("--seed", type=int, default=42, help="random seed for --sample (write it in the paper)")
    ap.add_argument("--include-deny", action="store_true")
    args = ap.parse_args()

    rows, notes, dupes = export_rows(args.path, args.adapter, args.prefix, args.sample, args.seed, args.include_deny)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    write_csv(args.out, rows, SHEET_COLUMNS)
    print(f"wrote {len(rows)} statements to {args.out}")
    if args.sample:
        print(f"(random sample, seed {args.seed})")
    if dupes:
        print(f"note: {dupes} statement(s) skipped because their id was a duplicate")
    warn = [n for n in notes if n.get("level") == "warning"]
    err = [n for n in notes if n.get("level") != "warning"]
    if warn or err:
        print(f"note: {len(err)} file error(s), {len(warn)} warning(s) while reading; run 'python -m iamrules scan {args.path}' to see them")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
