"""Measure the context validator on iam-vulnerable (real Terraform roles, trust and attachments).
Usage: python measure.py <repo_src_dir> <iam-vulnerable dir>
Context is extracted from the Terraform itself (not written by hand): role trust (service principals),
role->policy attachments, and policy actions. AWS managed AdministratorAccess counts as '*'."""
import sys, re, json, collections, glob
sys.path.insert(0, sys.argv[1])
import hcl2
from iamrules.scanner import parse_files
from iamrules.context_validator import validate_context
root = sys.argv[2]
base = root + "/modules/free-resources/privesc-paths"
stmts, _ = parse_files(base, "terraform")
by_policy = collections.defaultdict(list)
for s in stmts:
    if s.is_allow and s.kind == "policy":
        by_policy[s.id.split("#")[0]].extend(map(str, s.actions))
roles, attach = {}, collections.defaultdict(list)
for f in glob.glob(base + "/*.tf"):
    d = hcl2.load(open(f, encoding="utf-8"))
    for r in d.get("resource", []):
        for typ, items in ((k.strip(chr(34)), v) for k, v in r.items()):
            for name, body in ((k.strip(chr(34)), v) for k, v in items.items()):
                if typ == "aws_iam_role":
                    trust = sorted(set(re.findall(r"[a-z0-9-]+\.amazonaws\.com", str(body.get("assume_role_policy", "")))))
                    roles[name] = trust
                if typ == "aws_iam_role_policy_attachment":
                    m = re.search(r"aws_iam_role\.([^.]+)\.", str(body.get("role", "")))
                    p = str(body.get("policy_arn", ""))
                    pm = re.search(r"aws_iam_policy\.([^.]+)\.arn", p)
                    if m:
                        attach[m.group(1)].append(("aws_iam_policy." + pm.group(1)) if pm else ("ARN:" + p))
ctx_roles = []
for name, trust in roles.items():
    perms = []
    for a in attach.get(name, []):
        if a.startswith("ARN:"):
            if "AdministratorAccess" in a:
                perms.append("*")
        else:
            perms += by_policy.get(a, [])
    ctx_roles.append({"arn": f"arn:aws:iam::123456789012:role/{name}", "permissions": perms, "trust_principals": trust})
res = validate_context(stmts, {"roles": ctx_roles})
res_none = validate_context(stmts, {})
passes = [r for r in res if r["pattern"] in ("C14","C15","C16","C18","C20","C22","C23","C24","C25","C27")]
print("roles in context:", len(ctx_roles), "| roles with any permissions:", sum(1 for r in ctx_roles if r["permissions"]),
      "| with a service trust:", sum(1 for r in ctx_roles if r["trust_principals"]))
print("combination findings:", len(res), "| PassRole-path findings:", len(passes))
print("with context   :", dict(collections.Counter(r["validation"] for r in passes)))
print("without context:", dict(collections.Counter(r["validation"] for r in res_none if r["pattern"] in ("C14","C15","C16","C18","C20","C22","C23","C24","C25","C27"))))
for r in sorted(passes, key=lambda x: x["policy"]):
    print(f'  {r["pattern"]} {r["policy"][:55]:55} {r["validation"]:22} roles={[e["role_arn"].split("/")[-1][:30] for e in r["role_evidence"] if e["privileged_permissions_found"] and e["trusts_expected_service"]]}')
# counterfactual: remove the one privileged service role
cf = [r for r in ctx_roles if not (("*" in r["permissions"]) and r["trust_principals"])]
res_cf = validate_context(stmts, {"roles": cf})
print("counterfactual (privileged service role removed):", dict(collections.Counter(r["validation"] for r in res_cf if r["pattern"] in [p["pattern"] for p in passes])))
json.dump({"findings": passes}, open("ctx_results.json", "w"), indent=1)
