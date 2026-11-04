"""Near-miss benchmark for the E1-E4 ladder (pre-registered: this file and the output were hashed BEFORE any tool was run on it).

Base: the 92 AWS paths of DataDog pathfinding.cloud (pf/aws_paths.json: id, required permissions).
PassRole paths (PR) = paths whose permission set makes a PassRole execution pattern (C14,C15,C16,C18,C20,C22-25,C27) match.
Service S = the service principal that pattern needs (PATH_SERVICE in iamrules/context_validator.py).

Cases (label = ground truth by construction, stated here before running):
  POS_wide_ctx      PassRole on '*'; context holds a privileged role (iam:AttachRolePolicy) that trusts S      -> positive
  POS_named_ctx     PassRole on that role's ARN; same context                                                  -> positive
  POS_cond_ok       PassRole on '*' with iam:PassedToService = S; same context                                 -> positive
  NEG_lowpriv       PassRole on a named role whose permissions are only s3:GetObject (trusts S)                -> negative
  NEG_wrongtrust    PassRole on a named privileged role that trusts only s3.amazonaws.com                      -> negative
  NEG_cond_other    PassRole on '*' with iam:PassedToService = s3.amazonaws.com; privileged role trusts S      -> negative
  NEG_deny          (all paths) the full permission set Allowed, plus an explicit Deny of one non-PassRole
                    required action on '*'                                                                      -> negative
  NEG_loo           (existing) leave-one-out sets that contain no catalogued path                              -> negative
"""
import json, sys
sys.path.insert(0, sys.argv[1])
from iamrules.combos import find_combos
from iamrules.model import Statement
from iamrules.context_validator import PATH_SERVICE

paths = json.load(open(sys.argv[2]))
ROLE = "arn:aws:iam::111122223333:role/DeployRole"
PRIV = ["iam:AttachRolePolicy", "iam:CreatePolicyVersion"]


def st(sid, actions, resources=("*",), cond=None, effect="Allow"):
    return {"id": sid, "effect": effect, "actions": list(actions), "resources": list(resources), "conditions": cond or {}}


def role(perms, trust):
    return {"roles": [{"arn": ROLE, "permissions": list(perms), "trust_principals": list(trust)}]}


def service_of(required):
    s = Statement(id="p#0", source="p.json", effect="Allow", actions=list(required), resources=["*"], kind="policy")
    for c in find_combos([s]):
        if c["pattern"] in PATH_SERVICE:
            return PATH_SERVICE[c["pattern"]]
    return None


cases = []
sets = [frozenset(x.lower() for x in p["required"]) for p in paths]
for p in paths:
    req = p["required"]
    rest = [a for a in req if a.lower() != "iam:passrole"]
    svc = service_of(req)
    if svc:
        def mk(kind, label, passres, cond, ctx):
            stm = [st("pol#0", ["iam:PassRole"], passres, cond)]
            if rest:
                stm.append(st("pol#1", rest))
            cases.append({"id": f"{p['id']}:{kind}", "path": p["id"], "kind": kind, "label": label, "service": svc,
                          "statements": stm, "context": ctx})
        mk("POS_wide_ctx", "positive", ["*"], None, role(PRIV, [svc]))
        mk("POS_named_ctx", "positive", [ROLE], None, role(PRIV, [svc]))
        mk("POS_cond_ok", "positive", ["*"], {"StringEquals": {"iam:PassedToService": svc}}, role(PRIV, [svc]))
        mk("NEG_lowpriv", "negative", [ROLE], None, role(["s3:GetObject"], [svc]))
        mk("NEG_wrongtrust", "negative", [ROLE], None, role(PRIV, ["s3.amazonaws.com"]))
        mk("NEG_cond_other", "negative", ["*"], {"StringEquals": {"iam:PassedToService": "s3.amazonaws.com"}}, role(PRIV, [svc]))
    drop = rest[0] if rest else None
    if len(req) >= 2 and drop:
        stm = [st("pol#0", [a for a in req])]
        stm.append(st("pol#1", [drop], effect="Deny"))
        cases.append({"id": f"{p['id']}:NEG_deny", "path": p["id"], "kind": "NEG_deny", "label": "negative",
                      "service": svc, "statements": stm, "context": {}})
# leave-one-out, same rule as experiments/independent/run_pathfinding.py
seen = set()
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
        cases.append({"id": f"{p['id']}:NEG_loo:{drop}", "path": p["id"], "kind": "NEG_loo", "label": "negative", "service": None,
                      "statements": [st("pol#0", [x for x in p["required"] if x != drop])], "context": {}})
# plain positives (no context supplied), one per path
for p in paths:
    cases.append({"id": f"{p['id']}:POS_plain", "path": p["id"], "kind": "POS_plain", "label": "positive", "service": service_of(p["required"]),
                  "statements": [st("pol#0", p["required"])], "context": {}})
json.dump(cases, open(sys.argv[3], "w"), indent=1)
import collections
print(collections.Counter(c["kind"] for c in cases))
