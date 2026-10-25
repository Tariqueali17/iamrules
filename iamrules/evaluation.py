"""Labelling workflow and evaluation metrics (paper Section 6).

Flow:  export sheet -> two reviewers label independently -> agreement (Cohen's kappa) ->
       resolve disagreements -> final labels -> evaluate the tool (or a baseline) against them.

A *label* is a set of categories: rule ids R01..R12 describing what is over-permissive in a statement,
or OTHER (over-permissive in a way none of the 12 rules describes). An empty set is written NONE.
"""
from __future__ import annotations

import csv
import json
import random
import re
from collections import defaultdict
from pathlib import Path

from .rules import RULES
from .scanner import parse_files

RULE_IDS = list(RULES)
CATEGORIES = RULE_IDS + ["OTHER"]
SHEET_COLUMNS = ["key", "source", "statement_id", "kind", "principals", "actions", "resources",
                 "conditions", "flags", "role", "scope", "labels", "notes"]
MERGED_COLUMNS = ["key", "source", "statement_id", "labels_a", "labels_b", "agree", "final",
                  "notes_a", "notes_b", "kind", "principals", "actions", "resources", "conditions", "flags", "role", "scope"]


# ----------------------------------------------------------------------------- labels
def parse_labels(cell: str | None) -> set[str] | None:
    """'' -> None (not labelled yet); 'NONE' -> empty set; 'R01, R03' -> {'R01','R03'}."""
    s = (cell or "").strip().upper()
    if not s:
        return None
    if s == "NONE":
        return set()
    parts = {p for p in re.split(r"[,\s;]+", s) if p}
    bad = parts - set(CATEGORIES)
    if bad:
        raise ValueError(f"unknown label(s): {', '.join(sorted(bad))} (use {CATEGORIES[0]}..{CATEGORIES[-2]}, OTHER or NONE)")
    return parts


def fmt_labels(labels: set[str]) -> str:
    return ",".join(sorted(labels, key=CATEGORIES.index)) if labels else "NONE"


# ----------------------------------------------------------------------------- export
def make_key(source: str, statement_id: str, prefix: str = "") -> str:
    return f"{prefix}{source}::{statement_id}"


def _cells(st) -> dict:
    flags = [n for n, on in (("NotAction", st.not_actions), ("NotResource", st.not_resources)) if on]
    return {
        "kind": st.kind,
        "principals": " | ".join(map(str, st.principals)),
        "actions": " | ".join(map(str, st.actions)),
        "resources": " | ".join(map(str, st.resources)),
        "conditions": json.dumps(st.conditions, sort_keys=True, default=str) if st.conditions else "",
        "flags": ",".join(flags),
        "role": st.role or "",
        "scope": st.scope or "",
    }


def export_rows(path, adapter="auto", prefix="", sample=None, seed=42, include_deny=False):
    """Parse policies and return (rows, notes, skipped_duplicates). The tool's findings are NOT included."""
    statements, notes = parse_files(path, adapter)
    rows, seen, dupes = [], set(), 0
    for st in statements:
        if not st.is_allow and not include_deny:
            continue
        key = make_key(st.source, st.id, prefix)
        if key in seen:
            dupes += 1
            continue
        seen.add(key)
        rows.append({"key": key, "source": prefix + st.source, "statement_id": st.id, **_cells(st), "labels": "", "notes": ""})
    if sample is not None and sample < len(rows):
        rows = random.Random(seed).sample(rows, sample)
    rows.sort(key=lambda r: r["key"])
    return rows, notes, dupes


def write_csv(path, rows, columns):
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:  # BOM so Excel reads UTF-8
        w = csv.DictWriter(fh, fieldnames=columns, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def read_csv(path) -> list[dict]:
    with open(path, newline="", encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


def read_sheet(path) -> list[dict]:
    """Read a reviewer's sheet; adds '_labels' (set or None)."""
    rows = read_csv(path)
    if rows and "key" not in rows[0]:
        raise ValueError(f"{path}: not a labelling sheet (no 'key' column)")
    for r in rows:
        try:
            r["_labels"] = parse_labels(r.get("labels"))
        except ValueError as exc:
            raise ValueError(f"{path}: row {r.get('key')}: {exc}") from None
    return rows


# ----------------------------------------------------------------------------- agreement
def cohen_kappa(a: list[bool], b: list[bool]):
    """Cohen's kappa for two binary raters. None if undefined (no variation or no items)."""
    n = len(a)
    if n == 0:
        return None
    po = sum(x == y for x, y in zip(a, b)) / n
    pa, pb = sum(a) / n, sum(b) / n
    pe = pa * pb + (1 - pa) * (1 - pb)
    if pe == 1:
        return None
    return (po - pe) / (1 - pe)


def compare(rows_a: list[dict], rows_b: list[dict]) -> dict:
    A, B = {r["key"]: r for r in rows_a}, {r["key"]: r for r in rows_b}
    common = sorted(set(A) & set(B))
    both = [k for k in common if A[k]["_labels"] is not None and B[k]["_labels"] is not None]
    per_cat = {}
    pooled_a: list[bool] = []
    pooled_b: list[bool] = []
    for c in CATEGORIES:
        va = [c in A[k]["_labels"] for k in both]
        vb = [c in B[k]["_labels"] for k in both]
        per_cat[c] = {"positives_a": sum(va), "positives_b": sum(vb),
                      "agreement": (sum(x == y for x, y in zip(va, vb)) / len(both)) if both else None,
                      "kappa": cohen_kappa(va, vb)}
        pooled_a += va
        pooled_b += vb
    any_a = [bool(A[k]["_labels"]) for k in both]
    any_b = [bool(B[k]["_labels"]) for k in both]
    merged = []
    for k in both:
        la, lb = A[k]["_labels"], B[k]["_labels"]
        agree = la == lb
        merged.append({
            "key": k, "source": A[k].get("source", ""), "statement_id": A[k].get("statement_id", ""),
            "labels_a": fmt_labels(la), "labels_b": fmt_labels(lb), "agree": "yes" if agree else "no",
            "final": fmt_labels(la) if agree else "",
            "notes_a": A[k].get("notes", ""), "notes_b": B[k].get("notes", ""),
            **{c: A[k].get(c, "") for c in ("kind", "principals", "actions", "resources", "conditions", "flags", "role", "scope")},
        })
    return {
        "items": len(both), "only_in_a": len(set(A) - set(B)), "only_in_b": len(set(B) - set(A)),
        "unlabelled": len(common) - len(both),
        "exact_agreement": (sum(m["agree"] == "yes" for m in merged) / len(both)) if both else None,
        "per_category": per_cat,
        "pooled_kappa": cohen_kappa(pooled_a, pooled_b),
        "any_issue_kappa": cohen_kappa(any_a, any_b),
        "merged": merged,
    }


def finalize(merged_rows: list[dict], drop_unresolved=False):
    """Merged sheet -> {key: {"expected": [...], ...}}. Returns (labels, unresolved_keys)."""
    labels, unresolved = {}, []
    for r in merged_rows:
        try:
            final = parse_labels(r.get("final"))
        except ValueError as exc:
            raise ValueError(f"row {r.get('key')}: {exc}") from None
        if final is None:
            unresolved.append(r["key"])
            continue
        labels[r["key"]] = {"expected": sorted(final, key=CATEGORIES.index),
                            "source": r.get("source", ""), "statement_id": r.get("statement_id", "")}
    if unresolved and not drop_unresolved:
        raise ValueError(f"{len(unresolved)} row(s) have no 'final' label (agree resolved rows are pre-filled): "
                         + ", ".join(unresolved[:5]) + (" ..." if len(unresolved) > 5 else ""))
    return labels, unresolved


# ----------------------------------------------------------------------------- evaluation
def prf(tp: int, fp: int, fn: int):
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f = (2 * p * r / (p + r)) if (p and r) else (0.0 if p is not None and r is not None else None)
    return p, r, f


def bootstrap_ci(units: list[tuple[int, int, int]], reps=1000, seed=7, recall_only=False):
    """95% percentile intervals for micro precision/recall/F1, resampling labelled units."""
    n = len(units)
    if n == 0 or reps <= 0:
        return None
    rnd = random.Random(seed)
    out = {"precision": [], "recall": [], "f1": []}
    for _ in range(reps):
        tp = fp = fn = 0
        for _ in range(n):
            u = units[rnd.randrange(n)]
            tp += u[0]
            fp += u[1]
            fn += u[2]
        p, r, f = prf(tp, fp, fn)
        for name, v in (("precision", p), ("recall", r), ("f1", f)):
            if v is not None:
                out[name].append(v)
    ci = {}
    for name, vals in out.items():
        if recall_only and name != "recall":
            ci[name] = None
        elif len(vals) < max(10, reps // 10):
            ci[name] = None
        else:
            vals.sort()
            ci[name] = (vals[int(0.025 * (len(vals) - 1))], vals[int(round(0.975 * (len(vals) - 1)))])
    return ci


def evaluate(labels: dict, found: dict[str, set[str]], recall_only=False, bootstrap=1000, seed=7) -> dict:
    """labels: {unit: {"expected": [...], optional "mutation"}}; found: {unit: {rule ids}}.

    Counting is per (unit, rule). OTHER is not a rule: it only matters for the any-issue numbers.
    """
    per_rule = defaultdict(lambda: [0, 0, 0])
    per_mut = defaultdict(lambda: [0, 0])
    units: list[tuple[int, int, int]] = []
    conf = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    for key, lab in labels.items():
        exp = set(lab["expected"])
        got = set(found.get(key, set()))
        exp_rules = exp - {"OTHER"}
        tp_set = exp_rules & got
        fp_set = set() if recall_only else got - exp_rules
        fn_set = exp_rules - got
        for r in tp_set:
            per_rule[r][0] += 1
        for r in fp_set:
            per_rule[r][1] += 1
        for r in fn_set:
            per_rule[r][2] += 1
        units.append((len(tp_set), len(fp_set), len(fn_set)))
        if "mutation" in lab:
            per_mut[lab["mutation"]][1] += 1
            per_mut[lab["mutation"]][0] += int(exp_rules <= got)
        flagged, issue = bool(got), bool(exp)
        conf["tp" if flagged and issue else "fp" if flagged else "fn" if issue else "tn"] += 1
    tot = [sum(per_rule[r][i] for r in per_rule) for i in range(3)]
    p, r, f = prf(*tot)
    ap, ar, af = prf(conf["tp"], conf["fp"], conf["fn"])
    return {
        "units": len(labels),
        "per_rule": {k: {"tp": v[0], "fp": v[1], "fn": v[2], "precision_recall_f1": prf(*v)} for k, v in sorted(per_rule.items())},
        "overall": {"tp": tot[0], "fp": tot[1], "fn": tot[2], "precision": None if recall_only else p, "recall": r,
                    "f1": None if recall_only else f},
        "any_issue": {**conf, "precision": ap, "recall": ar, "f1": af},
        "by_mutation": {k: tuple(v) for k, v in sorted(per_mut.items())},
        "ci": bootstrap_ci(units, bootstrap, seed, recall_only) if bootstrap else None,
    }


def findings_to_found(findings, statement_level: bool, prefix="") -> dict[str, set[str]]:
    """findings: objects with .source/.statement_id/.rule_id or dicts with the same keys."""
    found: dict[str, set[str]] = defaultdict(set)
    for f in findings:
        g = (lambda k: f[k]) if isinstance(f, dict) else (lambda k: getattr(f, k))
        key = make_key(g("source"), g("statement_id"), prefix) if statement_level else f"{prefix}{g('source')}"
        found[key].add(g("rule_id"))
    return found
