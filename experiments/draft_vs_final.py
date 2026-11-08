"""How far did the AI-drafted labels differ from the final labels? (reviewer-effort measure, NOT an independent test)

Usage (project root):
  python experiments/draft_vs_final.py corpus/Labels/ai_draft_labels.csv corpus/Labels/merged_final.csv

ai_draft_labels.csv holds the AI draft that both reviewer sheets were pre-filled with (350 rows, key + label set).
merged_final.csv holds labels_a, labels_b (the two reviewers' corrected labels) and final (after adjudication).
"""
import csv, json, random, re, sys

CATS = [f"R{i:02d}" for i in range(1, 13)] + ["OTHER"]


def sets(v):
    return frozenset(t.strip() for t in re.split(r"[,|;]", str(v or "")) if t.strip() and t.strip() != "NONE")


def cloud(k):
    return "aws" if k.split("/")[0] in ("cloudgoat", "iam-vulnerable", "terragoat") else k.split("-")[0]


def kappa(X, Y):
    n = len(X); po = sum(p == q for p, q in zip(X, Y)) / n; px = sum(X) / n; py = sum(Y) / n
    pe = px * py + (1 - px) * (1 - py)
    return (po - pe) / (1 - pe)


def main():
    draft = {r["key"]: sets(r["ai_draft_label"]) for r in csv.DictReader(open(sys.argv[1], encoding="utf-8-sig"))}
    rows = {r["key"]: r for r in csv.DictReader(open(sys.argv[2], encoding="utf-8-sig"))}
    keys = sorted(k for k in rows if k in draft)
    fin = {k: sets(rows[k]["final"]) for k in keys}
    A = {k: sets(rows[k]["labels_a"]) for k in keys}
    B = {k: sets(rows[k]["labels_b"]) for k in keys}
    out = {"statements": len(keys)}
    out["draft_equals_final"] = {c or "all": [sum(draft[k] == fin[k] for k in keys if c is None or cloud(k) == c),
                                             len([k for k in keys if c is None or cloud(k) == c])] for c in (None, "aws", "azure", "gcp")}
    out["rows_changed_from_draft"] = {"reviewer_A": sum(draft[k] != A[k] for k in keys), "reviewer_B": sum(draft[k] != B[k] for k in keys)}
    out["kappa_any_problem_draft_vs_final"] = round(kappa([bool(draft[k]) for k in keys], [bool(fin[k]) for k in keys]), 3)
    out["kappa_pooled_A_vs_B"] = round(kappa([c in A[k] for k in keys for c in CATS], [c in B[k] for k in keys for c in CATS]), 3)
    tp = sum(len(draft[k] & fin[k]) for k in keys); fp = sum(len(draft[k] - fin[k]) for k in keys); fn = sum(len(fin[k] - draft[k]) for k in keys)
    out["label_level_draft_vs_final"] = {"tp": tp, "fp": fp, "fn": fn, "precision": round(tp / (tp + fp), 3), "recall": round(tp / (tp + fn), 3)}
    dif = [k for k in keys if draft[k] != fin[k]]
    out["differing_rows"] = {"n": len(dif), "draft_lacked_a_final_label": sum(1 for k in dif if fin[k] - draft[k]),
                             "draft_had_an_extra_label": sum(1 for k in dif if draft[k] - fin[k]),
                             "both": sum(1 for k in dif if fin[k] - draft[k] and draft[k] - fin[k])}
    per = {}
    for c in CATS:
        t = sum(c in draft[k] and c in fin[k] for k in keys); f = sum(c in draft[k] and c not in fin[k] for k in keys); n = sum(c not in draft[k] and c in fin[k] for k in keys)
        if t + f + n:
            per[c] = {"kept": t, "removed": f, "added": n}
    out["per_label_draft_vs_final"] = per
    rnd = random.Random(1); vals = []
    for _ in range(2000):
        s = [rnd.choice(keys) for _ in keys]; vals.append(sum(draft[k] == fin[k] for k in s) / len(s))
    vals.sort(); out["bootstrap_95ci_exact_agreement"] = [round(vals[50], 3), round(vals[1949], 3)]
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
