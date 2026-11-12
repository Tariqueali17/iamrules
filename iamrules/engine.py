"""Rule engine: run every enabled rule over every statement, then score and sort."""
from __future__ import annotations

from dataclasses import asdict, dataclass

from .data import Context, load_data
from .model import Statement
from .rules import BASE, RULES
from .scoring import label, statement_score


@dataclass
class Finding:
    rule_id: str
    rule_name: str
    severity: str
    score: float
    source: str
    statement_id: str
    message: str
    remediation: str
    features: dict

    def to_dict(self) -> dict:
        return asdict(self)


def default_context(trusted_accounts=None, disabled=None) -> Context:
    return Context(data=load_data(), trusted_accounts=set(trusted_accounts or []), disabled=set(disabled or []))


def analyze(statements: list[Statement], ctx: Context | None = None) -> list[Finding]:
    ctx = ctx or default_context()
    findings: list[Finding] = []
    for st in statements:
        hits = []
        for rid, r in RULES.items():
            if rid in ctx.disabled:
                continue
            msg = r.fn(st, ctx)
            if msg:
                hits.append((r, msg))
        if not hits:
            continue
        s, feats = statement_score(st, ctx)
        for r, msg in hits:
            # A rule whose base severity is Low is informational: its score is not raised by the statement score.
            score = float(BASE[r.base]) if r.base == "Low" else round(max(float(BASE[r.base]), s), 1)
            findings.append(Finding(r.id, r.name, label(score), score, st.source, st.id, msg, r.remediation, feats))
    findings.sort(key=lambda f: (-f.score, f.source, f.statement_id, f.rule_id))
    return findings
