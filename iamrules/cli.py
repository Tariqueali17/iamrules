"""Command line: python -m iamrules scan <file-or-folder> [options]"""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .adapters import ADAPTERS
from .engine import default_context
from .report import FORMATS, ORDER
from .rules import RULES
from .scanner import parse_files
from .engine import analyze
from .suppress import apply_suppressions, load_suppressions
from .comparator import compare_statements
import json

RANK = {name: i for i, name in enumerate(reversed(ORDER))}  # Low=0 .. Critical=3


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="iamrules", description="Detect over-permissive access in IAM policies.")
    p.add_argument("--version", action="version", version=f"iamrules {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan a policy file or a folder of policy files")
    s.add_argument("path")
    s.add_argument("--format", choices=sorted(FORMATS), default="text")
    s.add_argument("--adapter", choices=["auto", *sorted(ADAPTERS)], default="auto")
    s.add_argument("--output", "-o", help="write the report to this file instead of the screen")
    s.add_argument("--trusted-accounts", default="", help="comma-separated account IDs treated as internal (rule R09)")
    s.add_argument("--disable", default="", help="comma-separated rule IDs to skip, e.g. R03,R08")
    s.add_argument("--suppressions", help="YAML file of accepted findings")
    s.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"], default="none",
                   help="exit with code 1 if any finding is at or above this level (for CI)")

    c = sub.add_parser("compare", help="compare IAM policies against declared workload requirements (research prototype)")
    c.add_argument("path", help="policy file or directory")
    c.add_argument("--requirements", required=True, help="JSON file with workload_id, provider, required_actions, required_resources")
    c.add_argument("--adapter", choices=["auto", *sorted(ADAPTERS)], default="auto")
    c.add_argument("--format", choices=["json", "text"], default="text")
    c.add_argument("--output", "-o", help="write report to this file")

    e = sub.add_parser("explain", help="explainable report: required / granted / finding / reason / evidence / recommendation")
    e.add_argument("path", help="policy file or directory")
    e.add_argument("--requirements", help="optional JSON file with required_actions and required_resources")
    e.add_argument("--adapter", choices=["auto", *sorted(ADAPTERS)], default="auto")
    e.add_argument("--format", choices=["json", "text"], default="text")
    e.add_argument("--output", "-o", help="write report to this file")

    pa = sub.add_parser("paths", help="combination escalation paths (research prototype)")
    pa.add_argument("path", help="policy file or directory")
    pa.add_argument("--adapter", choices=["auto", *sorted(ADAPTERS)], default="auto")
    pa.add_argument("--context", help="JSON file with role ARNs, permissions and trust principals (optional)")
    pa.add_argument("--format", choices=["json", "text"], default="text")

    hr = sub.add_parser("html-report", help="build a standalone HTML security report from JSON scan/path outputs")
    hr.add_argument("--scan-json", required=True, help="JSON output from `iamrules scan --format json`")
    hr.add_argument("--paths-json", help="JSON output from `iamrules paths --format json`")
    hr.add_argument("--before-json", help="before policy JSON for diff")
    hr.add_argument("--after-json", help="after policy JSON for diff")
    hr.add_argument("--context", help="role context JSON (as for `paths --context`) to compare path states before and after")
    hr.add_argument("--title", default="IAM Rules Security Report")
    hr.add_argument("--output", "-o", required=True, help="HTML output path")

    sub.add_parser("rules", help="list the rule catalogue")
    return p


def _csv(v: str) -> list[str]:
    return [x.strip() for x in v.split(",") if x.strip()]


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "html-report":
        try:
            from .html_report import write_report
            write_report(args.scan_json, args.output, args.paths_json, args.before_json, args.after_json, args.title, args.context)
            print(f"HTML report written to {args.output}")
            return 0
        except (FileNotFoundError, json.JSONDecodeError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    if args.command == "compare":
        try:
            with open(args.requirements, encoding="utf-8") as fh:
                requirements = json.load(fh)
            if not isinstance(requirements, dict):
                raise ValueError("requirements file must contain a JSON object")
            for key in ("required_actions", "required_resources"):
                if key not in requirements:
                    raise ValueError(f"requirements file is missing '{key}'")
            statements, notes = parse_files(args.path, args.adapter)
            result = compare_statements(statements, requirements)
            result["parse_notes"] = notes
            if args.format == "json":
                output = json.dumps(result, indent=2, ensure_ascii=False)
            else:
                summary = result["summary"]
                lines = ["CRIA workload-requirement comparison (prototype)",
                         f"Workload: {result['workload_id']} | Provider: {result['provider']}",
                         f"Allow statements analyzed: {summary['allow_statements_analyzed']}",
                         f"Potential excess findings: {summary['potential_excess_findings']}",
                         f"Required actions matched: {summary['required_actions_matched']}/{summary['required_actions']}",
                         f"Required resources matched: {summary['required_resources_matched']}/{summary['required_resources']}"]
                for finding in result["findings"]:
                    lines.append(f"[REVIEW] {finding['category']} {finding['item']} ({finding['source']}#{finding['statement_id']}): {finding['reason']}")
                if result["unmatched_requirements"]["actions"] or result["unmatched_requirements"]["resources"]:
                    lines.append("Unmatched requirements: " + json.dumps(result["unmatched_requirements"], ensure_ascii=False))
                if result["review_required"]:
                    lines.append(f"Review-required notes: {len(result['review_required'])}")
                lines.append("NOTE: Findings are potential excess access, not a proof of effective permissions.")
                output = "\n".join(lines)
            if args.output:
                with open(args.output, "w", encoding="utf-8") as fh:
                    fh.write(output + "\n")
                print(f"report written to {args.output}")
            else:
                print(output)
            return 0
        except (FileNotFoundError, json.JSONDecodeError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    if args.command == "explain":
        from .explain import explain, render_text
        try:
            requirements = None
            if args.requirements:
                with open(args.requirements, encoding="utf-8") as fh:
                    requirements = json.load(fh)
            statements, _notes = parse_files(args.path, args.adapter)
            items = explain(statements, requirements)
            output = json.dumps(items, indent=2, ensure_ascii=False) if args.format == "json" else render_text(items)
            if args.output:
                with open(args.output, "w", encoding="utf-8") as fh:
                    fh.write(output + "\n")
                print(f"report written to {args.output}")
            else:
                print(output)
            return 0
        except (FileNotFoundError, json.JSONDecodeError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    if args.command == "paths":
        from .combos import find_combos
        try:
            statements, _notes = parse_files(args.path, args.adapter)
            if args.context:
                from .context_validator import validate_context
                from .html_report import read_json_file
                res = validate_context(statements, read_json_file(args.context))
            else:
                res = find_combos(statements)
            if args.format == "json":
                print(json.dumps(res, indent=2))
            else:
                for r in res:
                    tag = f"[{r['validation']}] " if "validation" in r else ""
                    print(f"{tag}[{r['pattern']}] {r['name']}  {r['source']} :: {r['policy']}  needs {', '.join(r['requires'])}")
                    for note in r.get("limitations", []):
                        print("    note: " + note)
                if not res:
                    print("No escalation combinations found.")
            return 0
        except (FileNotFoundError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    if args.command == "rules":
        for r in RULES.values():
            print(f"{r.id}  {r.base:<8}  {r.name}")
        return 0

    disabled = {x.upper() for x in _csv(args.disable)}
    unknown = disabled - set(RULES)
    if unknown:
        print(f"unknown rule id(s): {', '.join(sorted(unknown))}", file=sys.stderr)
        return 2

    try:
        ctx = default_context(trusted_accounts=_csv(args.trusted_accounts), disabled=disabled)
        statements, errors = parse_files(args.path, args.adapter)
        findings = analyze(statements, ctx)
        suppressed = 0
        if args.suppressions:
            findings, sup = apply_suppressions(findings, load_suppressions(args.suppressions))
            suppressed = len(sup)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    report = FORMATS[args.format](findings, errors, suppressed, len(statements))
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report + "\n")
        print(f"report written to {args.output}")
    else:
        print(report)

    if args.fail_on != "none":
        limit = RANK[args.fail_on.capitalize()]
        if any(RANK[f.severity] >= limit for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
