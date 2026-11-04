"""E1-E4 ladder on the near-miss benchmark. Usage: python run_ladder.py <repo_dir> cases.json
Alert definitions (fixed before running):
  E1  R07 fires on any statement of the case (R01-R12 escalation signal)
  E2  E1 or a combination pattern (C/G/A) fires
  E3  as E2, but (a) iam:PassRole alone is not an R07 alert (R07 is computed with PassRole removed), and
      (b) a PassRole-pattern finding counts unless the context validator says the precondition is NOT met
          (status required_precondition_not_confirmed or condition_excludes_service). Missing context = unknown = alert.
  E4  is E3 scored on the full benchmark including the near-miss cases (all columns below).
Deny statements are Deny effect: the tool ignores them in every configuration (stated limitation)."""
import json, sys, collections
sys.path.insert(0, sys.argv[1])
from iamrules.model import Statement
from iamrules.engine import analyze, default_context
from iamrules.combos import find_combos
from iamrules.context_validator import validate_context, PATH_SERVICE

cases = json.load(open(sys.argv[2]))
ctx = default_context()

def to_stmts(c, drop_passrole=False):
    out = []
    for s in c["statements"]:
        acts = [a for a in s["actions"] if not (drop_passrole and a.lower() == "iam:passrole")]
        if not acts:
            continue
        out.append(Statement(id=s["id"], source=c["id"] + ".json", effect=s["effect"], actions=acts,
                             resources=s["resources"], conditions=s["conditions"], kind="policy"))
    return out

def r07(stmts):
    return any(f.rule_id == "R07" for f in analyze(stmts, ctx))

def alerts(c):
    st = to_stmts(c)
    e1 = r07(st)
    combos = find_combos([s for s in st if s.is_allow])
    e2 = e1 or bool(combos)
    # E3
    r07_np = r07(to_stmts(c, drop_passrole=True))
    allow = [s for s in st if s.is_allow]
    val = validate_context(allow, c["context"] or {})
    keep = False
    for f in val:
        if f["pattern"] in PATH_SERVICE and f.get("context_status") in ("required_precondition_not_confirmed", "condition_excludes_service"):
            continue
        keep = True
    e3 = r07_np or keep
    return e1, e2, e3

rows = collections.defaultdict(lambda: [0, 0, 0, 0])  # n, e1, e2, e3
bad = collections.defaultdict(list)
for c in cases:
    a = alerts(c)
    r = rows[c["kind"]]
    r[0] += 1
    for i in range(3):
        r[i + 1] += int(a[i])
    if c["label"] == "negative" and a[2] and c["kind"] != "NEG_deny" and c["kind"] != "NEG_loo":
        bad[c["kind"]].append(c["id"])
print(f"{'kind':16} {'n':>3} {'E1':>4} {'E2':>4} {'E3':>4}")
for k in ["POS_plain", "POS_wide_ctx", "POS_named_ctx", "POS_cond_ok", "NEG_loo", "NEG_deny", "NEG_lowpriv", "NEG_wrongtrust", "NEG_cond_other"]:
    r = rows[k]; print(f"{k:16} {r[0]:>3} {r[1]:>4} {r[2]:>4} {r[3]:>4}")
json.dump({k: v for k, v in rows.items()}, open("ladder_results.json", "w"), indent=1)
print("negatives still alerting under E3 (near-miss with context):", dict((k, len(v)) for k, v in bad.items()))
