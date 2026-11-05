"""Severity score as a ranker on the labelled sample (exploratory, same labels as the rules).

Usage (project root):
  python experiments/severity_ranker.py corpus/Labels/merged_final.csv

Statements are rebuilt from the columns of the final label sheet (kind, principals, actions, resources,
conditions, flags, role, scope), scored with the tool, and ranked. A statement is positive when its final
label is not NONE. Statement score = highest finding score of the statement (0 when no rule fires).
Weight variants: equal, action-heavy, resource-heavy, no principal term, and 20 random +-50% perturbations (seed 7).
"""
import csv, json, random, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from iamrules import scoring
from iamrules.engine import analyze, default_context
from iamrules.model import Statement


def rows(path):
    with open(path, encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


def to_statement(r):
    split = lambda v: [x.strip() for x in v.split(" | ")] if v.strip() else []
    flags = (r.get("flags") or "").split(",")
    cond = json.loads(r["conditions"]) if r.get("conditions") else {}
    return Statement(id=r["statement_id"], source=r["source"], principals=split(r["principals"]), actions=split(r["actions"]),
                     resources=split(r["resources"]), conditions=cond, not_actions="NotAction" in flags,
                     not_resources="NotResource" in flags, scope=r.get("scope") or None, role=r.get("role") or None,
                     kind=r["kind"] or "policy")


def auc(pos, neg):
    w = sum((p > n) + 0.5 * (p == n) for p in pos for n in neg)
    return w / (len(pos) * len(neg))


def spearman(a, b):
    def rank(x):
        o = sorted(range(len(x)), key=lambda i: x[i]); r = [0.0] * len(x); i = 0
        while i < len(o):
            j = i
            while j + 1 < len(o) and x[o[j + 1]] == x[o[i]]:
                j += 1
            for k in range(i, j + 1):
                r[o[k]] = (i + j) / 2
            i = j + 1
        return r
    ra, rb = rank(a), rank(b); n = len(a); ma = sum(ra) / n; mb = sum(rb) / n
    num = sum((x - ma) * (y - mb) for x, y in zip(ra, rb))
    den = (sum((x - ma) ** 2 for x in ra) * sum((y - mb) ** 2 for y in rb)) ** 0.5
    return num / den


def run(rs, weights):
    old = dict(scoring.WEIGHTS); scoring.WEIGHTS.clear(); scoring.WEIGHTS.update(weights)
    try:
        ctx = default_context(); sts = [to_statement(r) for r in rs]
        best = {}
        for f in analyze(sts, ctx):
            k = (f.source, f.statement_id); best[k] = max(best.get(k, 0), f.score)
        return [best.get((s.source, s.id), 0.0) for s in sts]
    finally:
        scoring.WEIGHTS.clear(); scoring.WEIGHTS.update(old)


def main():
    rs = rows(sys.argv[1]); y = [r["final"].strip() != "NONE" for r in rs]
    base = dict(scoring.WEIGHTS); sc = run(rs, base)
    pos = [s for s, v in zip(sc, y) if v]; neg = [s for s, v in zip(sc, y) if not v]
    order = sorted(range(len(sc)), key=lambda i: (-sc[i], rs[i]["key"]))
    out = {"statements": len(rs), "positives": sum(y), "auc": round(auc(pos, neg), 3),
           "precision_at": {k: round(sum(y[i] for i in order[:k]) / k, 2) for k in (10, 25, 50, 100)}}
    variants = {"equal": dict.fromkeys(base, 0.25), "action_heavy": {**base, "a": 0.7, "r": 0.1, "p": 0.1, "c": 0.1},
                "resource_heavy": {**base, "a": 0.1, "r": 0.7, "p": 0.1, "c": 0.1}, "no_principal": {**base, "p": 0.0}}
    rnd = random.Random(7)
    for i in range(20):
        variants[f"random{i}"] = {k: v * rnd.uniform(0.5, 1.5) for k, v in base.items()}
    aucs, rhos = [], []
    for name, w in variants.items():
        s2 = run(rs, w); p2 = [s for s, v in zip(s2, y) if v]; n2 = [s for s, v in zip(s2, y) if not v]
        aucs.append(auc(p2, n2)); rhos.append(spearman(sc, s2))
    out["weight_variants"] = {"n": len(variants), "auc_min": round(min(aucs), 3), "auc_max": round(max(aucs), 3), "spearman_min": round(min(rhos), 3)}
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
