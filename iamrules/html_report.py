"""Standalone HTML security report (no external assets).

Sections: executive summary, critical findings, attack path evidence, permission scope, confidence and limitations,
remediation, before/after policy comparison. When both a before and an after policy are given, the report also
re-analyses them with the same rules and shows the change in findings and combination paths."""
from __future__ import annotations

import difflib
import html
import json
from collections import Counter
from pathlib import Path

SEVERITIES = ("Critical", "High", "Medium", "Low")


def read_json_file(path):
    """Read JSON saved by any shell: UTF-8, UTF-8 with BOM, or UTF-16 (PowerShell '>')."""
    raw = Path(path).read_bytes()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = raw.decode("utf-16")
    else:
        text = raw.decode("utf-8-sig")
    return json.loads(text)


def _read(path):
    return read_json_file(path) if path else {}


def _esc(v) -> str:
    return html.escape(str(v if v is not None else ""))


def _list(items) -> str:
    items = [i for i in (items or []) if i not in (None, "")]
    if not items:
        return ""
    return "<ul>" + "".join(f"<li>{_esc(i)}</li>" for i in items) + "</ul>"


def _table(rows, headers) -> str:
    """rows: list of lists of ready-to-insert HTML cells."""
    if not rows:
        return '<p class="empty">No items.</p>'
    head = "".join(f"<th>{_esc(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _roles(path_finding) -> str:
    out = []
    for ev in path_finding.get("role_evidence") or []:
        name = str(ev.get("role_arn", "")).rsplit("/", 1)[-1]
        priv = ("privileged (" + ", ".join(ev.get("privileged_permission_evidence") or []) + ")"
                if ev.get("privileged_permissions_found") else "no high-impact permission supplied")
        trust = "trusts the expected service" if ev.get("trusts_expected_service") else "does not trust the expected service"
        out.append(f"{name}: {priv}; {trust}")
    return _list(out) or '<span class="empty">no matching role context supplied</span>'


def _analyse(path, context=None):
    """(findings, path findings) of a policy file, with the same rules as the scanner. Imported lazily.

    With a role context the path findings carry the validator's states."""
    from .combos import find_combos
    from .context_validator import validate_context
    from .engine import analyze, default_context
    from .scanner import parse_files
    statements, _ = parse_files(path, "auto")
    paths = validate_context(statements, context) if context else find_combos(statements)
    return analyze(statements, default_context()), paths


def _counts(findings) -> Counter:
    return Counter(str(getattr(f, "severity", None) or f.get("severity", "")).title() for f in findings)


def render_html(scan_data, path_findings=None, before=None, after=None, title="IAM Rules Security Report",
                before_after=None):
    scan_data = scan_data or {}
    findings = scan_data.get("findings", [])
    path_findings = path_findings or []
    sev = _counts(findings)
    states = Counter(f.get("validation", "pattern_match") for f in path_findings)

    metrics = "".join(f'<div class="metric"><b>{n}</b><br>{label}</div>' for n, label in (
        (len(findings), "Policy findings"), (sev["Critical"], "Critical"), (sev["High"], "High"),
        (len(path_findings), "Combination paths"), (states.get("context_supported", 0), "Context supported")))

    # Critical findings: critical-severity rule findings, and paths whose role context supports them.
    crit_rows = [[_esc("Policy finding"), _esc(f.get("severity")), _esc(f"{f.get('rule_id', '')} {f.get('rule_name', '')}"),
                  _esc(f.get("source")), _esc(f.get("statement_id")), _esc(f.get("message"))]
                 for f in findings if str(f.get("severity", "")).lower() == "critical"]
    crit_rows += [[_esc("Escalation path"), _esc("context supported"), _esc(f"{f.get('pattern', '')} {f.get('name', '')}"),
                   _esc(f.get("source")), _esc(f.get("policy")), _esc(", ".join(f.get("matched_actions") or []))]
                  for f in path_findings if f.get("validation") == "context_supported"]

    path_rows = [[_esc(f.get("pattern")), _esc(f.get("name")), _esc(f.get("source")), _esc(f.get("policy")),
                  _esc(", ".join(f.get("requires") or [])), _esc(", ".join(f.get("matched_actions") or [])),
                  _esc(f.get("validation", "pattern_match"))] for f in path_findings]
    scope_rows = [[_esc(f.get("pattern")), _roles(f), _esc(f.get("expected_service_principal") or "n/a"),
                   _esc(f.get("context_status") or "n/a")] for f in path_findings]
    limit_rows = [[_esc(f.get("pattern")), _esc(f.get("validation", "pattern_match")), _list(f.get("limitations"))]
                  for f in path_findings]
    rem_rows = [[_esc(f.get("rule_id")), _esc(f.get("severity")), _esc(f.get("source")), _esc(f.get("statement_id")),
                 _esc(f.get("remediation"))] for f in findings]

    if before is None or after is None:
        compare = '<p class="empty">Before/after policies were not supplied.</p>'
    else:
        b, a = json.dumps(before, sort_keys=True, indent=2), json.dumps(after, sort_keys=True, indent=2)
        diff = list(difflib.unified_diff(b.splitlines(), a.splitlines(), fromfile="before-policy", tofile="after-policy", lineterm=""))
        compare = ""
        if before_after:
            rows = [[_esc(s), _esc(before_after["before"]["sev"].get(s, 0)), _esc(before_after["after"]["sev"].get(s, 0))]
                    for s in SEVERITIES]
            rows.append([_esc("Combination paths"), _esc(before_after["before"]["paths"]), _esc(before_after["after"]["paths"])])
            if before_after.get("states"):
                for state in ("context_supported", "manual_review_required", "potential_only"):
                    rows.append([_esc("Paths: " + state), _esc(before_after["before"]["states"].get(state, 0)),
                                 _esc(before_after["after"]["states"].get(state, 0))])
            compare += _table(rows, ["Result of the same rules on each policy", "Before", "After"])
        compare += "<pre>" + _esc("\n".join(diff) if diff else "No policy changes detected.") + "</pre>"

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>{_esc(title)}</title><style>
body{{font:15px/1.5 system-ui,Segoe UI,Arial;margin:0;background:#f4f6f9;color:#182230}}main{{max-width:1100px;margin:auto;padding:28px}}
header,.panel{{background:white;border:1px solid #dbe2ea;border-radius:12px;padding:20px;margin:16px 0}}
h1{{margin-top:0}}h2{{font-size:20px}}.metrics{{display:flex;gap:12px;flex-wrap:wrap}}.metric{{background:#eef3f8;padding:12px 18px;border-radius:8px;min-width:110px}}
table{{border-collapse:collapse;width:100%;font-size:13px}}th,td{{text-align:left;border:1px solid #dbe2ea;padding:9px;vertical-align:top;overflow-wrap:anywhere}}th{{background:#eef3f8}}
td ul{{margin:0;padding-left:18px}}pre{{white-space:pre-wrap;background:#101827;color:#e6edf5;padding:16px;border-radius:8px;overflow:auto}}.empty{{color:#667085}}.note{{color:#667085;font-size:13px}}
</style></head><body><main><header><h1>{_esc(title)}</h1><p>Generated by iamrules. Findings are analysis results and require environment-aware review.</p>
<div class="metrics">{metrics}</div></header>
<section class="panel"><h2>Executive Summary</h2><p>Analyzed {_esc(scan_data.get('statements', 'unknown'))} policy statements. Policy findings: {len(findings)} (Critical {sev['Critical']}, High {sev['High']}, Medium {sev['Medium']}, Low {sev['Low']}); combination paths: {len(path_findings)}, of which {states.get('context_supported', 0)} are supported by the supplied role context. Context states are evidence labels, not proof of exploitability.</p></section>
<section class="panel"><h2>Critical Findings</h2>{_table(crit_rows, ["Kind", "Severity", "Rule / pattern", "Source", "Statement / policy", "Detail"])}</section>
<section class="panel"><h2>Attack Path Evidence</h2>{_table(path_rows, ["Pattern", "Name", "Source", "Policy", "Required actions", "Matched actions", "Validation"])}</section>
<section class="panel"><h2>Permission Scope</h2>{_table(scope_rows, ["Pattern", "Roles considered", "Expected service", "Context status"])}</section>
<section class="panel"><h2>Confidence and Limitations</h2><p>Context-supported means that the supplied role permissions and trust agree with the path's expected service. Potential-only and manual-review outcomes reflect incomplete or unresolved evidence; missing context is unknown, not safe. Only the iam:PassedToService condition is evaluated. The report does not simulate AWS authorization: explicit Deny, SCPs, permission boundaries, session policies, resource policies and other condition logic may change real access.</p>{_table(limit_rows, ["Pattern", "Validation", "Limitations"])}</section>
<section class="panel"><h2>Remediation</h2><ul><li>Restrict PassRole resources to the exact role ARNs the workload needs, and add an iam:PassedToService condition.</li><li>Remove unused escalation-related actions and avoid wildcard permissions.</li><li>Review role trust policies and privileged attached policies.</li><li>Re-scan and independently validate policy changes before deployment.</li></ul>{_table(rem_rows, ["Rule", "Severity", "Source", "Statement", "Remediation"])}</section>
<section class="panel"><h2>Before / After Policy Comparison</h2>{compare}</section>
<footer class="note">Generated locally by iamrules. Treat the report as decision support; verify findings in the target cloud account.</footer></main></body></html>"""


def write_report(scan_json, output, paths_json=None, before_json=None, after_json=None, title=None, context_json=None):
    scan = _read(scan_json)
    paths = _read(paths_json) if paths_json else []
    if isinstance(paths, dict):
        paths = paths.get("findings", [])
    before = _read(before_json) if before_json else None
    after = _read(after_json) if after_json else None
    before_after = None
    if before_json and after_json:
        context = _read(context_json) if context_json else None
        bf, bp = _analyse(before_json, context)
        af, ap = _analyse(after_json, context)
        st = lambda ps: Counter(p.get("validation", "pattern_match") for p in ps)
        before_after = {"before": {"sev": _counts(bf), "paths": len(bp), "states": st(bp)},
                        "after": {"sev": _counts(af), "paths": len(ap), "states": st(ap)},
                        "states": bool(context)}
    Path(output).write_text(render_html(scan, paths, before, after, title or "IAM Rules Security Report", before_after),
                            encoding="utf-8")
    return output
