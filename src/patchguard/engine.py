from __future__ import annotations
from .config import Config
from .diff import parse_diff
from .models import ReviewResult, Severity
from .rules import run_rules

def review_diff(diff_text: str, config: Config | None = None, extra_findings=None) -> ReviewResult:
    config = config or Config()
    files = parse_diff(diff_text)
    findings = run_rules(files, config)
    if extra_findings:
        findings = sorted(findings + list(extra_findings),
                          key=lambda x: (-x.severity.rank, x.path, x.line or 0))
    risk = min(100, sum(f.severity.weight for f in findings))
    if any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in findings):
        verdict = "request_changes"
    elif findings:
        verdict = "comment"
    else:
        verdict = "approve"
    adds = sum(f.additions for f in files); dels = sum(f.deletions for f in files)
    summary = (f"{len(files)} file(s) changed (+{adds}/-{dels}). "
               f"{len(findings)} finding(s); risk {risk}/100; verdict: {verdict.replace('_',' ')}.")
    return ReviewResult(files=files, findings=findings, risk_score=risk, verdict=verdict, summary=summary)
