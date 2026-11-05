"""Build the labelling sheets: one pool per cloud, then one identical copy per reviewer.

Usage (project root), after cloning the public sources into one folder (see README of this step):
  python experiments/build_label_sheets.py --src <folder-with-clones> --out labeling [--aws 150 --azure 100 --gcp 100 --seed 42]

Expected <src> layout:  iam-vulnerable/  cloudgoat/  terragoat/  azure-builtin-roles/azure-roles/  gcp_roles_json/
(gcp_roles_json = the files of NAjustin/gcp-iam-role-permissions 'roles/' copied with a .json extension).

Statements are sampled at random with a fixed seed, NOT chosen by what the tool finds, so the sample is not
biased towards the tool's rules. The sheets do not contain tool output. Write the seed and counts in the paper.
"""
from __future__ import annotations

import argparse
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from iamrules.evaluation import SHEET_COLUMNS, export_rows, write_csv  # noqa: E402

SOURCES = {  # name -> (sub-path, key prefix, cloud)
    "iam-vulnerable": ("iam-vulnerable", "iam-vulnerable/", "aws"),
    "cloudgoat": ("cloudgoat", "cloudgoat/", "aws"),
    "terragoat": ("terragoat", "terragoat/", "aws"),
    "azure-builtin": ("azure-builtin-roles/azure-roles", "azure-builtin/", "azure"),
    "gcp-predefined": ("gcp_roles_json", "gcp-predefined/", "gcp"),
}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--src", required=True)
    ap.add_argument("--out", default="labeling")
    ap.add_argument("--aws", type=int, default=150)
    ap.add_argument("--azure", type=int, default=100)
    ap.add_argument("--gcp", type=int, default=100)
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()
    want = {"aws": a.aws, "azure": a.azure, "gcp": a.gcp}
    pools: dict[str, list] = {"aws": [], "azure": [], "gcp": []}
    for name, (sub, prefix, cloud) in SOURCES.items():
        rows, _notes, _dupes = export_rows(str(Path(a.src) / sub), "auto", prefix, None, a.seed, False)
        print(f"{name}: {len(rows)} statements available")
        pools[cloud] += rows
    rng = random.Random(a.seed)
    chosen = []
    for cloud, rows in pools.items():
        rows = sorted(rows, key=lambda r: r["key"])          # stable order before sampling
        k = min(want[cloud], len(rows))
        picked = sorted(rng.sample(rows, k), key=lambda r: r["key"])
        print(f"{cloud}: {len(picked)} of {len(rows)} sampled (seed {a.seed})")
        chosen += picked
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    for reviewer in ("reviewer_A", "reviewer_B"):
        write_csv(out / f"{reviewer}_sheet.csv", chosen, SHEET_COLUMNS)
    print(f"wrote {len(chosen)} statements to each of reviewer_A_sheet.csv and reviewer_B_sheet.csv in {out}/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
