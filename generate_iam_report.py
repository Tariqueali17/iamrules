#!/usr/bin/env python3
"""
Create a severity-organized PDF and Excel report from `python -m iamrules scan` text output.

Usage:
    python generate_iam_report.py scan-report.txt

Optional:
    python generate_iam_report.py scan-report.txt --out-dir reports
"""
from __future__ import annotations

import argparse
import re
from collections import Counter
from datetime import datetime
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, KeepTogether
)

# Expected scanner line:
# [CRITICAL 90.0] R01 Wildcard action  admin.json :: statement AllowEverything
FINDING_RE = re.compile(
    r'^\[(?P<severity>[A-Z]+)\s+(?P<score>\d+(?:\.\d+)?)\]\s+'
    r'(?P<rule>R\d+)\s+(?P<title>.*?)\s{2,}(?P<file>.*?)\s+::\s+statement\s+(?P<statement>.*)$'
)
SUMMARY_RE = re.compile(
    r'(?P<count>\d+)\s+finding\(s\)\s+in\s+(?P<statements>\d+)\s+statement\(s\):\s*(?P<details>.*)',
    re.IGNORECASE
)
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
SEVERITY_SCORE = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

def parse_findings(text: str):
    lines = text.splitlines()
    findings = []
    current = None
    for line in lines:
        m = FINDING_RE.match(line.strip())
        if m:
            if current:
                findings.append(current)
            current = {
                "severity": m.group("severity").upper(),
                "score": float(m.group("score")),
                "rule_id": m.group("rule"),
                "rule_name": m.group("title").strip(),
                "file": m.group("file").strip(),
                "statement": m.group("statement").strip(),
                "risk": "",
                "fix": "",
            }
            continue
        if current and line.strip():
            s = line.strip()
            # The scanner summary is metadata, never part of a finding description.
            if SUMMARY_RE.search(s):
                continue
            if s.lower().startswith("fix:"):
                current["fix"] = s[4:].strip()
            elif not current["risk"]:
                current["risk"] = s
            else:
                current["risk"] += " " + s
    if current:
        findings.append(current)
    return findings, lines

def severity_from_name(s):
    return s if s in SEVERITY_ORDER else "LOW"

def build_xlsx(findings, output_path, source_path):
    wb = Workbook()
    summary = wb.active
    summary.title = "Executive Summary"
    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    counts = Counter(severity_from_name(f["severity"]) for f in findings)
    unique_policies = len({f["file"] for f in findings})
    unique_statements = len({(f["file"], f["statement"]) for f in findings})
    summary.append(["CLOUD IAM SECURITY SCAN REPORT"])
    summary.append(["Generated", generated])
    summary.append(["Source scan output", str(source_path)])
    summary.append(["Total findings", len(findings)])
    summary.append(["Affected policy files", unique_policies])
    summary.append(["Affected statements", unique_statements])
    summary.append([])
    summary.append(["Severity", "Findings", "Share of findings"])
    for sev in SEVERITY_ORDER:
        count = counts.get(sev, 0)
        summary.append([sev, count, (count / len(findings)) if findings else 0])
    summary.append(["TOTAL", len(findings), 1 if findings else 0])
    summary.append([])
    summary.append(["Interpretation", "Scanner findings are review candidates, not proof of exploitation. Validate policy context and business requirements before changing access."])
    summary.append(["Suggested workflow", "Review Critical/High first; assign an owner; remediate; rerun the scan; record verification status in Remediation Tracker."])
    summary.column_dimensions["A"].width = 28
    summary.column_dimensions["B"].width = 105
    summary.column_dimensions["C"].width = 22
    summary.freeze_panes = "A8"
    for cell in summary[1]:
        cell.fill = PatternFill("solid", fgColor="17365D")
        cell.font = Font(bold=True, color="FFFFFF", size=15)
    for cell in summary[8]:
        cell.fill = PatternFill("solid", fgColor="17365D")
        cell.font = Font(bold=True, color="FFFFFF")
    for row in summary.iter_rows():
        for cell in row:
            cell.alignment = Alignment(vertical="top", wrap_text=True)
    for r in range(9, 13):
        sev = str(summary.cell(r, 1).value).upper()
        fill = {"CRITICAL":"F4CCCC", "HIGH":"FCE4D6", "MEDIUM":"FFF2CC", "LOW":"D9EAD3"}.get(sev)
        if fill:
            for cell in summary[r]: cell.fill = PatternFill("solid", fgColor=fill)
        summary.cell(r, 3).number_format = "0.0%"
    summary["C13"].number_format = "0.0%"

    headers = ["Finding ID", "Severity", "Score", "Rule ID", "Rule Name", "Policy/File", "Statement", "Risk Explanation", "Recommended Fix"]
    def add_findings_sheet(title, rows):
        ws = wb.create_sheet(title)
        ws.append(headers)
        for i, f in enumerate(rows, 1):
            ws.append([f"IAM-{i:03d}", f["severity"], f["score"], f["rule_id"], f["rule_name"], f["file"], f["statement"], f["risk"], f["fix"]])
        style_sheet(ws)
    all_sorted = sorted(findings, key=lambda f: (-SEVERITY_SCORE.get(f["severity"], 0), -f["score"], f["file"], f["rule_id"]))
    add_findings_sheet("All Findings", all_sorted)
    for sev in SEVERITY_ORDER:
        add_findings_sheet(sev.title(), [f for f in all_sorted if f["severity"] == sev])
    tracker = wb.create_sheet("Remediation Tracker")
    tracker.append(["Finding ID", "Severity", "Rule ID", "Policy/File", "Statement", "Remediation Owner", "Target Date", "Status", "Verification Notes"])
    for i, f in enumerate(all_sorted, 1):
        tracker.append([f"IAM-{i:03d}", f["severity"], f["rule_id"], f["file"], f["statement"], "", "", "Not Reviewed", ""])
    style_sheet(tracker)
    for ws in wb.worksheets:
        ws.sheet_view.showGridLines = False
    wb.save(output_path)

def style_sheet(ws):
    ws.freeze_panes = "A2"
    if ws.max_row > 1 and ws.max_column > 0:
        ws.auto_filter.ref = ws.dimensions
    header_fill = PatternFill("solid", fgColor="17365D")
    for cell in ws[1]:
        if cell.value is not None:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = header_fill
            cell.alignment = Alignment(vertical="top", wrap_text=True)
    widths = {1:14, 2:14, 3:10, 4:12, 5:30, 6:28, 7:24, 8:65, 9:65}
    if ws.title == "Remediation Tracker":
        widths = {1:14, 2:14, 3:12, 4:28, 5:24, 6:24, 7:16, 8:20, 9:45}
    for idx in range(1, ws.max_column + 1):
        ws.column_dimensions[get_column_letter(idx)].width = widths.get(idx, 20)
    for row in ws.iter_rows():
        for cell in row:
            cell.alignment = Alignment(vertical="top", wrap_text=True)
    for row in range(2, ws.max_row + 1):
        sev_col = 2 if ws.title == "Remediation Tracker" else 2
        sev = str(ws.cell(row, sev_col).value or "").upper() if ws.max_column >= 2 else ""
        fill = {"CRITICAL": "F4CCCC", "HIGH": "FCE4D6", "MEDIUM": "FFF2CC", "LOW": "D9EAD3"}.get(sev)
        if fill:
            for cell in ws[row]:
                cell.fill = PatternFill("solid", fgColor=fill)

def build_pdf(findings, output_path, source_path, raw_text):
    doc = SimpleDocTemplate(
        str(output_path), pagesize=A4,
        rightMargin=16*mm, leftMargin=16*mm,
        topMargin=17*mm, bottomMargin=16*mm
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="CoverTitle", parent=styles["Title"], fontName="Helvetica-Bold",
                              fontSize=23, leading=28, alignment=TA_CENTER, textColor=colors.HexColor("#17365D"), spaceAfter=10))
    styles.add(ParagraphStyle(name="SubTitle", parent=styles["Normal"], fontSize=10, leading=14,
                              alignment=TA_CENTER, textColor=colors.HexColor("#555555")))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading1"], fontSize=16, leading=20,
                              textColor=colors.HexColor("#17365D"), spaceBefore=8, spaceAfter=9))
    styles.add(ParagraphStyle(name="FindingTitle", parent=styles["Heading3"], fontSize=10.5, leading=13,
                              textColor=colors.HexColor("#17365D"), spaceBefore=5, spaceAfter=4))
    styles.add(ParagraphStyle(name="BodySmall", parent=styles["BodyText"], fontSize=8.5, leading=11, spaceAfter=3))
    styles.add(ParagraphStyle(name="Cell", parent=styles["BodyText"], fontSize=7.7, leading=9.5))
    styles.add(ParagraphStyle(name="Executive", parent=styles["BodyText"], fontSize=9, leading=12, spaceAfter=5))
    story = []
    story += [Spacer(1, 12*mm), Paragraph("Cloud IAM Security Scan Report", styles["CoverTitle"]),
              Paragraph("Severity-organized findings and remediation guidance", styles["SubTitle"]),
              Spacer(1, 7*mm)]
    counts = Counter(severity_from_name(f["severity"]) for f in findings)
    summary_data = [
        [Paragraph("<b>Scan Summary</b>", styles["BodySmall"]), ""],
        ["Total findings", str(len(findings))],
        ["Critical", str(counts.get("CRITICAL", 0))],
        ["High", str(counts.get("HIGH", 0))],
        ["Medium", str(counts.get("MEDIUM", 0))],
        ["Low", str(counts.get("LOW", 0))],
        ["Source file", Paragraph(escape_xml(str(source_path)), styles["Cell"])],
        ["Generated", datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
    ]
    t = Table(summary_data, colWidths=[42*mm, 112*mm], hAlign="CENTER")
    t.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#17365D")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("SPAN", (0,0), (-1,0)),
        ("BACKGROUND", (0,1), (0,-1), colors.HexColor("#D9EAF7")),
        ("GRID", (0,0), (-1,-1), 0.4, colors.HexColor("#B7C9D6")),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("LEFTPADDING", (0,0), (-1,-1), 7),
        ("RIGHTPADDING", (0,0), (-1,-1), 7),
        ("TOPPADDING", (0,0), (-1,-1), 6),
        ("BOTTOMPADDING", (0,0), (-1,-1), 6),
    ]))
    # Compact severity bar visualization built from native PDF tables (no extra chart dependency).
    bar_rows = [[Paragraph("<b>Severity distribution</b>", styles["BodySmall"]), ""]]
    for sev in SEVERITY_ORDER:
        count = counts.get(sev, 0)
        color = {"CRITICAL":"#C00000", "HIGH":"#ED7D31", "MEDIUM":"#FFC000", "LOW":"#70AD47"}[sev]
        bar_rows.append([Paragraph(escape_xml(f"{sev.title()} ({count})"), styles["Cell"]),
                         Paragraph(escape_xml("■" * min(count, 25)) if count else "—", ParagraphStyle(name=f"bar_{sev}", parent=styles["Cell"], textColor=colors.HexColor(color), fontSize=10))])
    bt = Table(bar_rows, colWidths=[42*mm, 112*mm], hAlign="CENTER")
    bt.setStyle(TableStyle([("BACKGROUND", (0,0), (-1,0), colors.HexColor("#17365D")), ("TEXTCOLOR", (0,0), (-1,0), colors.white), ("GRID", (0,0), (-1,-1), .35, colors.HexColor("#D0D7DE")), ("VALIGN", (0,0), (-1,-1), "MIDDLE"), ("LEFTPADDING", (0,0), (-1,-1), 7), ("RIGHTPADDING", (0,0), (-1,-1), 7), ("TOPPADDING", (0,0), (-1,-1), 4), ("BOTTOMPADDING", (0,0), (-1,-1), 4)]))
    summary_text = (f"The scan identified {len(findings)} potential findings across "
                    f"{len({f['file'] for f in findings})} policy files and "
                    f"{len({(f['file'], f['statement']) for f in findings})} statements. "
                    f"Counts: {counts.get('CRITICAL', 0)} Critical, {counts.get('HIGH', 0)} High, "
                    f"{counts.get('MEDIUM', 0)} Medium and {counts.get('LOW', 0)} Low. "
                    "Prioritize review of Critical and High items, then validate each finding against the actual policy and business access requirements.")
    story += [t, Spacer(1, 5*mm), bt, Spacer(1, 5*mm),
              Paragraph("Executive summary", styles["Section"]),
              Paragraph(escape_xml(summary_text), styles["Executive"]),
              Paragraph("Important: findings are rule-based review candidates, not proof of exploitation. Confirm the policy context and intended access before changing permissions.", styles["BodySmall"]),
              PageBreak()]
    sorted_findings = sorted(findings, key=lambda f: (-SEVERITY_SCORE.get(f["severity"], 0), -f["score"], f["file"]))
    for sev in SEVERITY_ORDER:
        sev_rows = [f for f in sorted_findings if f["severity"] == sev]
        if not sev_rows:
            continue
        section_heading = Paragraph(f"{sev.title()} Findings ({len(sev_rows)})", styles["Section"])
        for idx, f in enumerate(sev_rows, 1):
            finding_id = f"IAM-{sorted_findings.index(f) + 1:03d}"
            title = f'{finding_id} · {escape_xml(f["rule_id"])} — {escape_xml(f["rule_name"])}'
            details = [
                ["Severity / Score", f'{f["severity"]} / {f["score"]:.1f}'],
                ["Policy / File", f["file"]],
                ["Statement", f["statement"]],
                ["Risk explanation", f["risk"] or "No explanation line was detected in the scan output."],
                ["Recommended fix", f["fix"] or "Review the policy and apply least-privilege permissions appropriate to the use case."],
            ]
            data = [[Paragraph(f"<b>{escape_xml(str(k))}</b>", styles["Cell"]),
                     Paragraph(escape_xml(str(v)), styles["Cell"])] for k,v in details]
            tb = Table(data, colWidths=[34*mm, 120*mm], hAlign="LEFT")
            sev_color = {"CRITICAL":"#F4CCCC","HIGH":"#FCE4D6","MEDIUM":"#FFF2CC","LOW":"#D9EAD3"}.get(sev, "#EEEEEE")
            tb.setStyle(TableStyle([
                ("BACKGROUND", (0,0), (0,-1), colors.HexColor("#EAF0F6")),
                ("BACKGROUND", (1,0), (1,0), colors.HexColor(sev_color)),
                ("GRID", (0,0), (-1,-1), 0.35, colors.HexColor("#C4CDD5")),
                ("VALIGN", (0,0), (-1,-1), "TOP"),
                ("LEFTPADDING", (0,0), (-1,-1), 6),
                ("RIGHTPADDING", (0,0), (-1,-1), 6),
                ("TOPPADDING", (0,0), (-1,-1), 5),
                ("BOTTOMPADDING", (0,0), (-1,-1), 5),
            ]))
            block = [Paragraph(title, styles["FindingTitle"]), tb, Spacer(1, 3*mm)]
            if idx == 1:
                block.insert(0, section_heading)
            story.append(KeepTogether(block))
        story.append(Spacer(1, 2*mm))
    if not findings:
        story.append(Paragraph("No findings could be parsed from the scan output.", styles["Section"]))
        story.append(Paragraph("Check that scan-report.txt contains the standard [SEVERITY SCORE] Rxx ... output lines.", styles["BodySmall"]))
    doc.build(story, onFirstPage=page_footer, onLaterPages=page_footer)

def escape_xml(value):
    return (str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))

def page_footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#666666"))
    canvas.drawString(16*mm, 9*mm, "Cloud IAM Security Scan Report")
    canvas.drawRightString(A4[0] - 16*mm, 9*mm, f"Page {doc.page}")
    canvas.restoreState()

def read_scan_text(path: Path) -> str:
    """Read PowerShell Tee-Object output as well as UTF-8 scanner logs.

    Windows PowerShell 5.1 commonly writes Tee-Object files as UTF-16LE,
    which looks readable in PowerShell but fails a UTF-8 regex parser.
    """
    raw = path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    # Detect UTF-16LE/BE files without a BOM (common in redirected PowerShell output).
    if len(raw) > 8 and raw.count(b"\x00") > len(raw) // 8:
        even_nulls = raw[0::2].count(0)
        odd_nulls = raw[1::2].count(0)
        encoding = "utf-16le" if odd_nulls > even_nulls else "utf-16be"
        return raw.decode(encoding, errors="replace")
    return raw.decode("utf-8-sig", errors="replace")


def main():
    parser = argparse.ArgumentParser(description="Generate professional PDF and Excel reports from IAM scanner output.")
    parser.add_argument("input", help="Path to raw scanner output, e.g. scan-report.txt")
    parser.add_argument("--out-dir", default=".", help="Directory for generated reports (default: current directory)")
    args = parser.parse_args()
    source = Path(args.input)
    if not source.exists():
        raise SystemExit(f"Input file not found: {source}")
    text = read_scan_text(source)
    findings, lines = parse_findings(text)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    pdf_path = out_dir / f"IAM_Scan_Report_{stamp}.pdf"
    xlsx_path = out_dir / f"IAM_Scan_Findings_{stamp}.xlsx"
    build_pdf(findings, pdf_path, source, text)
    build_xlsx(findings, xlsx_path, source)
    print(f"\nParsed findings: {len(findings)}")
    print(f"PDF report:   {pdf_path.resolve()}")
    print(f"Excel report: {xlsx_path.resolve()}")
    if not findings:
        print("WARNING: No findings matched the expected scanner format. Raw output is preserved; inspect the regex if your CLI format differs.")

if __name__ == "__main__":
    main()
