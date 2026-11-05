"""Adjudication workbook: the rows where the two reviewers disagree, grouped by pattern, ready to resolve together.

  python experiments/adjudication_xlsx.py to-xlsx  merged.csv  Adjudication.xlsx
  python experiments/adjudication_xlsx.py to-csv   Adjudication.xlsx  merged.csv  merged_final.csv

to-csv copies the FINAL label of every disagreement into the 'final' column of the merged sheet (rows where the
reviewers agreed keep their label) and adds a 'reason' and 'adjudication_note' column. Then run finalize_labels.py.
The reviewers' own sheets are never changed, so the before-discussion kappa stays reproducible.
"""
from __future__ import annotations

import csv
import sys

from openpyxl import Workbook, load_workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.worksheet.datavalidation import DataValidation

NAVY, LIGHT, YELLOW = "17365D", "EAF0F6", "FFF2CC"
REASONS = ["Guide rule applies", "A misread", "B misread", "Both partly right", "Judgment call", "Guide unclear: update guide"]


def S(x):
    x = (x or "").strip().upper()
    return set() if x in ("", "NONE") else {t for t in x.replace(";", ",").replace(" ", "").split(",") if t}


def group(r):
    a, b = S(r["labels_a"]), S(r["labels_b"])
    d = a ^ b
    if "OTHER" in d:
        return "1 OTHER used by one reviewer"
    if "R07" in d and r["kind"] == "role_definition":
        return "2 R07 on a role definition"
    if "R03" in d and "R04" in (a & b):
        return "3 R03 together with R04"
    if "R08" in d:
        return "4 R08 sensitive-action boundary"
    return "5 Other differences"


def to_xlsx(src, dst):
    rows = list(csv.DictReader(open(src, newline="", encoding="utf-8-sig")))
    dis = sorted([r for r in rows if S(r["labels_a"]) != S(r["labels_b"])], key=lambda r: (group(r), r["key"]))
    wb = Workbook()
    st = wb.active
    st.title = "Decide first"
    st.sheet_view.showGridLines = False
    st.column_dimensions["A"].width = 4
    st.column_dimensions["B"].width = 62
    st.column_dimensions["C"].width = 70
    st["B2"] = "Agree these rules first, then resolve the rows"
    st["B2"].font = Font(bold=True, size=16, color=NAVY)
    st["B3"] = f"{len(dis)} rows disagree. One rule decided here settles many rows. Write the decision, then copy it into LABELING_GUIDE.md."
    qs = [("1. Role definitions and R07: does a role definition that lists permission-changing actions count as R07, although a definition has no resource?", "Decision:"),
          ("2. R03 and R04: when a statement is full admin (R04: every action on every resource), is R03 also labelled, or is R04 enough?", "Decision:"),
          ("3. R08: where is the line for a sensitive or destructive action (for example a delete on one named bucket or table)?", "Decision:"),
          ("4. OTHER: what exactly was over-permissive here that R01-R12 do not describe? Is it a new category or none?", "Decision:")]
    for i, (q, d) in enumerate(qs):
        r = 5 + i * 2
        st.cell(r, 2, q).alignment = Alignment(wrap_text=True, vertical="top")
        st.cell(r, 2).font = Font(bold=True)
        st.cell(r, 3, d).fill = PatternFill("solid", fgColor=YELLOW)
        st.cell(r, 3).alignment = Alignment(wrap_text=True, vertical="top")
        st.row_dimensions[r].height = 48
    st["B14"] = "How to discuss a row"
    st["B14"].font = Font(bold=True, size=13, color=NAVY)
    how = ["1. Read the row and the LABELING_GUIDE.md definition of each disputed label. The guide decides, not who is more sure.",
           "2. Each reviewer gives the reason for their label in one sentence. Do not ask an AI tool for the answer during discussion.",
           "3. Write the FINAL labels (same format: R01,R03 or NONE or OTHER).",
           "4. Pick a Reason from the list and write a short adjudication note (one line: what was decided and why).",
           "5. If the guide was unclear, choose 'Guide unclear: update guide' and write the new rule on this sheet first.",
           "Example note: 'A flagged R07 (iam.* actions); B did not, since a role definition has no resource. Decision 1: R07 dropped for role definitions.'"]
    for i, t in enumerate(how):
        c = st.cell(15 + i, 2, t)
        st.merge_cells(start_row=15 + i, start_column=2, end_row=15 + i, end_column=3)
        c.alignment = Alignment(wrap_text=True, vertical="top")
        st.row_dimensions[15 + i].height = 32
    ws = wb.create_sheet("Resolve")
    cols = ["#", "group", "key", "kind", "actions", "resources", "conditions", "A labels", "A notes", "B labels", "B notes", "FINAL labels", "reason", "adjudication note"]
    ws.append(cols)
    thin = Side(style="thin", color="C8D2DC")
    for i, r in enumerate(dis, 1):
        ws.append([i, group(r), r["key"], r["kind"], r["actions"].replace(" | ", "\n"), r["resources"].replace(" | ", "\n"),
                   r["conditions"], r["labels_a"], r["notes_a"], r["labels_b"], r["notes_b"], "", "", ""])
    widths = [5, 24, 30, 12, 44, 28, 24, 11, 40, 11, 40, 16, 22, 44]
    for i, w in enumerate(widths, 1):
        ws.column_dimensions[ws.cell(1, i).column_letter].width = w
        h = ws.cell(1, i)
        h.font = Font(bold=True, color="FFFFFF")
        h.fill = PatternFill("solid", fgColor=NAVY)
        h.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    for row in ws.iter_rows(min_row=2):
        for c in row:
            c.alignment = Alignment(wrap_text=True, vertical="top")
            c.border = Border(bottom=thin)
        for k in (11, 12, 13):
            row[k].fill = PatternFill("solid", fgColor=YELLOW)
        row[11].font = Font(bold=True)
        row[2].font = Font(size=8, color="666666")
    ws.freeze_panes = "D2"
    ws.auto_filter.ref = f"A1:N{len(dis)+1}"
    dv = DataValidation(type="list", formula1='"' + ",".join(REASONS) + '"', allow_blank=True)
    ws.add_data_validation(dv)
    dv.add(f"M2:M{len(dis)+1}")
    wb.active = 1
    wb.save(dst)
    print(f"{len(dis)} disagreements -> {dst}")


def to_csv(xlsx, merged, out):
    ws = load_workbook(xlsx)["Resolve"]
    head = [c.value for c in ws[1]]
    got = {}
    for r in ws.iter_rows(min_row=2, values_only=True):
        d = dict(zip(head, ["" if v is None else str(v).strip() for v in r]))
        got[d["key"]] = d
    rows = list(csv.DictReader(open(merged, newline="", encoding="utf-8-sig")))
    left = 0
    for r in rows:
        r.setdefault("reason", "")
        r.setdefault("adjudication_note", "")
        d = got.get(r["key"])
        if d:
            r["final"] = d["FINAL labels"]
            r["reason"] = d["reason"]
            r["adjudication_note"] = d["adjudication note"]
            left += 0 if d["FINAL labels"] else 1
    cols = list(rows[0].keys())
    with open(out, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    print(f"{len(got)} disagreements read, {left} still without a final label -> {out}")


if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "to-xlsx":
        to_xlsx(sys.argv[2], sys.argv[3])
    elif len(sys.argv) >= 5 and sys.argv[1] == "to-csv":
        to_csv(sys.argv[2], sys.argv[3], sys.argv[4])
    else:
        sys.exit(__doc__)
