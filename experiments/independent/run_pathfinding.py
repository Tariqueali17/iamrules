"""Test escalation detection against the independent pathfinding.cloud catalogue (DataDog/pathfinding.cloud).

Usage (from the repo root):
  git clone https://github.com/DataDog/pathfinding.cloud ../pathfinding.cloud     # we used commit ecc3d09
  python experiments/independent/run_pathfinding.py ../pathfinding.cloud

Positives: one synthetic policy per AWS path granting exactly the catalogue's required permissions on "*".
Negatives: the same sets with ONE companion permission removed, kept only if the remaining set still contains
no catalogued path. Signals: rule R07 (permission-management list) and combination patterns (iamrules/combos.py).
The combination patterns were written BEFORE the catalogue was opened.
"""
import glob
import json
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from iamrules.combos import find_combos  # noqa: E402
from iamrules.engine import analyze, default_context  # noqa: E402
from iamrules.model import Statement  # noqa: E402

root = Path(sys.argv[1])
paths = []
for f in sorted(glob.glob(str(root / "data/paths/aws/**/*.yaml"), recursive=True)):
    d = yaml.safe_load(open(f, encoding="utf-8"))
    paths.append({"id": d["id"], "required": [p["permission"] for p in (d.get("permissions") or {}).get("required", [])]})
sets = [frozenset(x.lower() for x in p["required"]) for p in paths]
neg, seen = [], set()
for p in paths:
    if len(p["required"]) < 2:
        continue
    for drop in p["required"]:
        if drop.lower() == "iam:passrole":
            continue
        rem = frozenset(x.lower() for x in p["required"] if x != drop)
        if any(s <= rem for s in sets) or rem in seen:
            continue
        seen.add(rem)
        neg.append({"id": p["id"] + "-minus-" + drop, "required": [x for x in p["required"] if x != drop]})


def signals(item):
    st = Statement(id=item["id"], source=item["id"] + ".json", effect="Allow", actions=item["required"], resources=["*"], kind="policy")
    return {"r07": any(f.rule_id == "R07" for f in analyze([st], default_context())), "combo": bool(find_combos([st]))}


for name, items in (("positives", paths), ("negatives", neg)):
    s = [signals(i) for i in items]
    n = len(items)
    r07, cb, either = sum(x["r07"] for x in s), sum(x["combo"] for x in s), sum(x["r07"] or x["combo"] for x in s)
    print(f"{name}: n={n}  R07={r07}  combos={cb}  R07 or combos={either}")
