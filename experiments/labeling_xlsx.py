"""Make labelling easier: CSV sheet -> Excel (readable, wrapped, with the category list) and back to CSV.

  python experiments/labeling_xlsx.py to-xlsx   labeling/reviewer_A_sheet.csv  Tariq_labeling.xlsx
  python experiments/labeling_xlsx.py to-csv    Tariq_labeling.xlsx            labeling/reviewer_A_done.csv

The reviewer only types in the 'labels' (and 'notes') columns. The tool's findings are NOT in the file.
Labels: one or more of R01..R12 separated by commas, NONE, or OTHER (add a note).
"""
from __future__ import annotations

import csv
import sys

from openpyxl import Workbook, load_workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.worksheet.datavalidation import DataValidation

CATS = [("R01", "allows every action (*)"),
        ("R02", "whole service/namespace of actions (s3:*, iam:*), not every action"),
        ("R03", "change-type actions on every resource (*)"),
        ("R04", "every action on every resource (full admin)"),
        ("R05", "public/anonymous/all-authenticated principal, no restricting condition"),
        ("R06", "'everything except' (NotAction/NotResource)"),
        ("R07", "can change permissions / create credentials / act as another identity, wide scope"),
        ("R08", "sensitive/destructive action with no restricting condition"),
        ("R09", "another account/tenant can assume a role, no condition proving who"),
        ("R10", "reads stored data or secrets on every resource"),
        ("R11", "gives a privileged role (Owner, Contributor, Admin, editor/owner)"),
        ("R12", "role attached at a very broad scope (org, folder, mgmt group, subscription, root)"),
        ("NONE", "no over-permissive access in the statement"),
        ("OTHER", "over-permissive in a way R01-R12 do not describe (write a note)")]
SHOW = ["key", "kind", "principals", "actions", "resources", "conditions", "role", "scope"]


def to_xlsx(src, dst):
    rows = list(csv.DictReader(open(src, newline="", encoding="utf-8-sig")))
    wb = Workbook()
    ws = wb.active
    ws.title = "Label here"
    cols = SHOW + ["labels", "notes"]
    ws.append(cols)
    for r in rows:
        ws.append([r.get(c, "") for c in cols])
    widths = {"key": 38, "kind": 12, "principals": 22, "actions": 60, "resources": 30, "conditions": 28,
              "role": 22, "scope": 24, "labels": 16, "notes": 30}
    for i, c in enumerate(cols, 1):
        ws.column_dimensions[ws.cell(1, i).column_letter].width = widths[c]
        ws.cell(1, i).font = Font(bold=True, color="FFFFFF")
        ws.cell(1, i).fill = PatternFill("solid", fgColor="17365D")
    for row in ws.iter_rows(min_row=2):
        for c in row:
            c.alignment = Alignment(wrap_text=True, vertical="top")
        row[-2].fill = PatternFill("solid", fgColor="FFF2CC")
    ws.freeze_panes = "B2"
    ws.auto_filter.ref = ws.dimensions
    dv = DataValidation(type="custom", formula1='=LEN(I2)>=0', allow_blank=True)  # free text; multi-labels allowed
    ws.add_data_validation(dv)
    guide = wb.create_sheet("Categories")
    guide.append(["Label", "Use it when"])
    for a, b in CATS:
        guide.append([a, b])
    guide.column_dimensions["A"].width = 10
    guide.column_dimensions["B"].width = 100
    wb.save(dst)
    print(f"{len(rows)} rows -> {dst}")


def to_csv(src, dst):
    ws = load_workbook(src)["Label here"]
    head = [c.value for c in ws[1]]
    full = list(csv.DictReader(open(sys.argv[4], newline="", encoding="utf-8-sig"))) if len(sys.argv) > 4 else None
    out = []
    for row in ws.iter_rows(min_row=2, values_only=True):
        d = dict(zip(head, ["" if v is None else str(v) for v in row]))
        out.append(d)
    if full:
        byk = {d["key"]: d for d in out}
        for r in full:
            r["labels"] = byk.get(r["key"], {}).get("labels", "")
            r["notes"] = byk.get(r["key"], {}).get("notes", "")
        out, head = full, list(full[0].keys())
    with open(dst, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=head)
        w.writeheader()
        w.writerows(out)
    done = sum(1 for d in out if d.get("labels", "").strip())
    print(f"{done}/{len(out)} rows labelled -> {dst}")


if __name__ == "__main__":
    if len(sys.argv) < 4 or sys.argv[1] not in ("to-xlsx", "to-csv"):
        sys.exit(__doc__)
    (to_xlsx if sys.argv[1] == "to-xlsx" else to_csv)(sys.argv[2], sys.argv[3])
