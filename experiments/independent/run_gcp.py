"""GCP escalation detection against two independent sources.

Usage (from the repo root):
  git clone https://github.com/RhinoSecurityLabs/GCP-IAM-Privilege-Escalation ../gcp-privesc   # we used commit 75f38d7
  git clone https://github.com/DataDog/pathfinding.cloud ../pathfinding.cloud                  # we used commit ecc3d09
  python experiments/independent/run_gcp.py ../gcp-privesc ../pathfinding.cloud

Positives: one custom role per path granting exactly the permissions the source lists (Rhino PrivEscScanner: 23 methods;
pathfinding.cloud: 1 GCP path). Only positives are scored: Rhino's lists include helper permissions (disks, subnetworks),
so removing one does not prove the path is closed, and 'negatives' built that way would not be valid ground truth.
The GCP combination patterns (G01-G23 in iamrules/lists/combos.yml) were written BEFORE these sources were opened.
"""
import ast
import glob
import re
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from iamrules.combos import find_combos  # noqa: E402
from iamrules.engine import analyze, default_context  # noqa: E402
from iamrules.model import Statement  # noqa: E402

rhino_dir, pf_dir = Path(sys.argv[1]), Path(sys.argv[2])
src = (rhino_dir / "PrivEscScanner" / "check_for_privesc.py").read_text(encoding="utf-8")
table = ast.literal_eval(re.search(r"methods_and_permissions\s*=\s*(\{.*?\n\})\s*\n", src, re.S).group(1))
paths = [{"id": "rhino-" + k, "required": v["Permissions"]} for k, v in table.items()]
for f in glob.glob(str(pf_dir / "data/paths/gcp/**/*.yaml"), recursive=True):
    y = yaml.safe_load(open(f, encoding="utf-8"))
    paths.append({"id": y["id"], "required": [p["permission"] for p in y["permissions"]["required"]]})

ctx = default_context()
r07 = cb = either = 0
for p in paths:
    st = Statement(id=p["id"], source=p["id"] + ".json", effect="Allow", actions=p["required"], resources=["*"], kind="role_definition")
    a = any(f.rule_id == "R07" for f in analyze([st], ctx))
    b = bool(find_combos([st]))
    r07 += a
    cb += b
    either += a or b
print(f"GCP paths n={len(paths)}  R07={r07}  combos={cb}  R07 or combos={either}")
