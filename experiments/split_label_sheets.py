"""Split one labelling sheet between two reviewers: a common part both label (for kappa) plus a part split in half.

  python experiments/split_label_sheets.py reviewer_A_sheet.csv --common 100 --seed 42 --out split

Writes split/A_sheet.csv, split/B_sheet.csv (+ .xlsx via labeling_xlsx.py) and split/common_keys.txt.
The common rows are sampled in proportion to each cloud (by key prefix); the rest alternate between A and B.
Cohen's kappa is reported on the common rows only, before any discussion.
"""
from __future__ import annotations

import argparse
import csv
import random
from collections import defaultdict
from pathlib import Path


def cloud(key: str) -> str:
    p = key.split("/")[0]
    return "azure" if p.startswith("azure") else "gcp" if p.startswith("gcp") else "aws"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("sheet")
    ap.add_argument("--common", type=int, default=100)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", default="split")
    a = ap.parse_args()
    rows = list(csv.DictReader(open(a.sheet, newline="", encoding="utf-8-sig")))
    by = defaultdict(list)
    for r in rows:
        by[cloud(r["key"])].append(r)
    rng = random.Random(a.seed)
    common, rest_a, rest_b = [], [], []
    for c in sorted(by):
        rs = sorted(by[c], key=lambda r: r["key"])
        rng.shuffle(rs)
        k = round(a.common * len(rs) / len(rows))
        common += rs[:k]
        for i, r in enumerate(rs[k:]):
            (rest_a if i % 2 == 0 else rest_b).append(r)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    cols = list(rows[0].keys())
    for name, part in (("A", rest_a), ("B", rest_b)):
        sheet = sorted(common + part, key=lambda r: r["key"])
        with open(out / f"{name}_sheet.csv", "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            w.writerows(sheet)
        print(f"{name}: {len(sheet)} rows ({len(common)} common + {len(part)} own)")
    (out / "common_keys.txt").write_text("\n".join(sorted(r["key"] for r in common)) + "\n", encoding="utf-8")
    cc = {c: sum(cloud(r['key']) == c for r in common) for c in by}
    print("common rows per cloud:", cc)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
