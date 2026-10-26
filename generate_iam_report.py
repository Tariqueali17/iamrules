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
    summary.title = "Summary"
    summary.append(["IAM Scan Report"])
    summary.append(["Source scan output", str(source_path)])
    summary.append(["Generated", datetime.now().strftime("%Y-%m-%d %H:%M:%S")])
    summary.append([])
    summary.append(["Severity", "Findings"])
    counts = Counter(severity_from_name(f["severity"]) for f in findings)
    for sev in SEVERITY_ORDER:
        summary.append([sev, counts.get(sev, 0)])
    summary.append(["TOTAL", len(findings)])
    summary.append([])
    summary.append(["Note", "Findings reflect scanner output; validate each item against the policy and intended access requirements."])

    headers = ["Severity", "Score", "Rule ID", "Rule Name", "Policy/File", "Statement", "Risk Explanation", "Recommended Fix"]
    def add_findings_sheet(title, rows):
        ws = wb.create_sheet(title)
        ws.append(headers)
        for f in rows:
            ws.append([f["severity"], f["score"], f["rule_id"], f["rule_name"], f["file"], f["statement"], f["risk"], f["fix"]])
        style_sheet(ws)
    all_sorted = sorted(findings, key=lambda f: (-SEVERITY_SCORE.get(f["severity"], 0), -f["score"], f["file"]))
    add_findings_sheet("All Findings", all_sorted)
    for sev in SEVERITY_ORDER:
        add_findings_sheet(sev.title(), [f for f in all_sorted if f["severity"] == sev])
    for ws in wb.worksheets:
        style_sheet(ws)
    summary.column_dimensions["A"].width = 25
    summary.column_dimensions["B"].width = 100
    wb.save(output_path)

def style_sheet(ws):
    ws.freeze_panes = "A2" if ws.title != "Summary" else "A5"
    if ws.max_row > 1 and ws.title != "Summary" and ws.max_column > 0:
        ws.auto_filter.ref = ws.dimensions
    header_fill = PatternFill("solid", fgColor="17365D")
    for cell in ws[1]:
        if cell.value is not None:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = header_fill
            cell.alignment = Alignment(vertical="top", wrap_text=True)
    widths = [14, 10, 12, 30, 28, 24, 65, 65]
    for idx, width in enumerate(widths, start=1):
        if idx <= ws.max_column:
            ws.column_dimensions[get_column_letter(idx)].width = width
    for row in ws.iter_rows():
        for cell in row:
            cell.alignment = Alignment(vertical="top", wrap_text=True)
    for row in range(2, ws.max_row + 1):
        sev = str(ws.cell(row, 1).value or "").upper()
        fill = {"CRITICAL": "F4CCCC", "HIGH": "FCE4D6", "MEDIUM": "FFF2CC", "LOW": "D9EAD3"}.get(sev)
        if fill and ws.title != "Summary":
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
    story = []
    story += [Spacer(1, 25*mm), Paragraph("Cloud IAM Security Scan Report", styles["CoverTitle"]),
              Paragraph("Severity-organized findings and remediation guidance", styles["SubTitle"]),
              Spacer(1, 12*mm)]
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
    story += [t, Spacer(1, 9*mm),
              Paragraph("How to read this report", styles["Section"]),
              Paragraph("Findings are grouped by the severity reported by the scanner. Each item includes the rule, policy/file, statement, risk explanation, and suggested remediation when available. Treat findings as review candidates; confirm the policy context and required business access before changing permissions.", styles["BodySmall"]),
              PageBreak()]
    sorted_findings = sorted(findings, key=lambda f: (-SEVERITY_SCORE.get(f["severity"], 0), -f["score"], f["file"]))
    for sev in SEVERITY_ORDER:
        sev_rows = [f for f in sorted_findings if f["severity"] == sev]
        if not sev_rows:
            continue
        story.append(Paragraph(f"{sev.title()} Findings ({len(sev_rows)})", styles["Section"]))
        for idx, f in enumerate(sev_rows, 1):
            title = f'{idx}. {escape_xml(f["rule_id"])} — {escape_xml(f["rule_name"])}'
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
            story.append(KeepTogether([Paragraph(title, styles["FindingTitle"]), tb, Spacer(1, 4*mm)]))
        story.append(Spacer(1, 3*mm))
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
