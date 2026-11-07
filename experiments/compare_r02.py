"""Compare the frozen R02 (rules-v1) with the namespace-level R02 (v1.1 candidate) on a labelled sheet.

Usage (project root):
  python experiments/compare_r02.py corpus/Labels/merged_final.csv            # the 350 statements (post hoc)
  python experiments/compare_r02.py <held-out labels csv> [label-column]      # held-out statements (the real test)

The sheet needs the columns of merged_final.csv (key, statement_id, source, kind, principals, actions, resources,
conditions, flags, role, scope) and a label column (default 'final').
Only R02 differs between the two runs; all other rules and lists are identical.
"""
import dataclasses, re, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import severity_ranker as sr
from iamrules import rules as R
from iamrules.engine import analyze, default_context

RIDS = {f"R{i:02d}" for i in range(1, 13)}


def r02_v1(stmt, ctx):
    """R02 exactly as frozen in rules-v1: any trailing wildcard."""
    if not R._actions_apply(stmt):
        return None
    hits = [a for a in stmt.actions if a.strip() != "*" and re.search(r"[:./]\*$", a.strip())]
    if hits:
        return f"Allows a whole namespace: {', '.join(hits)}."


def cloud(key):
    return "aws" if key.split("/")[0] in ("cloudgoat", "iam-vulnerable", "terragoat") else key.split("-")[0]


def evaluate(rows, sts, labcol):
    pred = {}
    for f in analyze(sts, default_context()):
        pred.setdefault((f.source, f.statement_id), set()).add(f.rule_id)
    out = {}
    for r, s in zip(rows, sts):
        p = pred.get((s.source, s.id), set()) & RIDS
        t = set(re.findall(r"R\d\d", r[labcol]))
        o = out.setdefault(cloud(r["key"]), [0, 0, 0])
        o[0] += len(p & t); o[1] += len(p - t); o[2] += len(t - p)
    out["all"] = [sum(v[i] for k, v in out.items() if k != "all") for i in range(3)]
    return out


def f1(v):
    return round(2 * v[0] / (2 * v[0] + v[1] + v[2]), 3) if v[0] else 0.0


def main():
    rows = sr.rows(sys.argv[1]); labcol = sys.argv[2] if len(sys.argv) > 2 else "final"
    sts = [sr.to_statement(r) for r in rows]
    new = R.RULES["R02"]
    R.RULES["R02"] = dataclasses.replace(new, fn=r02_v1); old = evaluate(rows, sts, labcol)
    R.RULES["R02"] = new; cur = evaluate(rows, sts, labcol)
    print(f"{'cloud':7s} {'rules-v1 TP/FP/FN  F1':26s} {'namespace-level R02 TP/FP/FN  F1'}")
    for k in ("aws", "azure", "gcp", "all"):
        if k in old:
            print(f"{k:7s} {str(old[k]):16s} {f1(old[k]):5.3f}      {str(cur[k]):16s} {f1(cur[k]):5.3f}")


if __name__ == "__main__":
    main()
