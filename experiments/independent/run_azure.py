"""Azure combination patterns on the Microsoft Azure Threat Research Matrix (ATRM).
Usage: python run_azure.py <repo_src_dir> <path to Azure-Threat-Research-Matrix clone>
Each technique page with a list of 'Actions' under '!!! success "Actions"' is one path; its Microsoft.* permissions are
granted exactly in one custom role (resources '*'). Only positives are scored (see paper). Pilot: patterns were written
after an aggregate view of the permission strings in the matrix."""
import re, sys, glob, json
sys.path.insert(0, sys.argv[1])
from iamrules.combos import find_combos
from iamrules.engine import analyze, default_context
from iamrules.model import Statement
paths = []
for f in sorted(glob.glob(sys.argv[2] + "/docs/*/*/*.md")):
    t = open(f, encoding="utf-8").read()
    m = re.search(r'!!! success "Actions"\s*\n(.*?)(?:\n!!!|\n#|\Z)', t, re.S)
    if not m:
        continue
    perms = []
    for line in m.group(1).splitlines():
        line = line.strip().lstrip("*").strip()
        if re.match(r"^Microsoft\.[A-Za-z]+/\S+$", line) and not line.endswith("/"):
            perms.append(line)
    if perms:
        title = re.match(r"# (\S+) - (.*)", t)
        paths.append({"id": title.group(1) if title else f, "name": title.group(2).strip() if title else "", "tactic": f.split("/docs/")[1].split("/")[0], "required": perms})
ctx = default_context()
rows = []
for p in paths:
    st = Statement(id=p["id"], source=p["id"] + ".json", effect="Allow", actions=p["required"], resources=["*"], kind="role_definition")
    r07 = any(x.rule_id == "R07" for x in analyze([st], ctx))
    pats = [c["pattern"] for c in find_combos([st])]
    rows.append({**p, "R07": r07, "patterns": pats})
n = len(rows)
print(f"techniques with a permission list: {n}")
print("R07:", sum(r["R07"] for r in rows), "| patterns:", sum(bool(r["patterns"]) for r in rows), "| either:", sum(r["R07"] or bool(r["patterns"]) for r in rows))
for r in rows:
    print(f'  {r["id"]:10} {r["tactic"]:18} R07={int(r["R07"])} pat={r["patterns"]} {r["name"][:40]} | {len(r["required"])} perms')
json.dump(rows, open("azure_atrm_results.json", "w"), indent=1)
