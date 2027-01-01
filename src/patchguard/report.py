from __future__ import annotations
import json
from .models import ReviewResult, Severity

_ICON = {Severity.CRITICAL:"🔴",Severity.HIGH:"🟠",Severity.MEDIUM:"🟡",Severity.LOW:"🔵",Severity.INFO:"⚪"}

def to_markdown(r: ReviewResult) -> str:
    out = ["## 🤖 PatchGuard review", "", f"**Verdict:** {r.verdict.replace('_',' ')} · "
           f"**Risk:** {r.risk_score}/100", "", r.summary, "", "### Walkthrough", ""]
    if r.files:
        out += ["| File | + | − |", "|---|---:|---:|"]
        out += [f"| `{f.path}` | {f.additions} | {f.deletions} |" for f in r.files]
    else:
        out.append("_No files in diff._")
    out += ["", "### Findings", ""]
    if not r.findings:
        out.append("No issues found by the deterministic rules. ✅")
    for f in r.findings:
        loc = f"`{f.path}:{f.line}`" if f.line else f"`{f.path}`"
        out += [f"{_ICON[f.severity]} **[{f.severity.value}] {f.title}** ({f.rule_id}) — {loc}",
                f"> {f.message}", f"> **Fix:** {f.suggestion}"] + ([f"> **Ref:** {f.cwe or f.reference}"] if (f.cwe or f.reference) else [])
        if f.snippet: out.append(f"> ```\n> {f.snippet}\n> ```")
        out.append("")
    out.append("_Deterministic offline review; an LLM pass can be layered on top (see README)._")
    return "\n".join(out) + "\n"

def to_json(r: ReviewResult) -> str:
    return json.dumps(r.to_dict(), indent=2) + "\n"

def to_sarif(r: ReviewResult) -> str:
    level = {Severity.CRITICAL:"error",Severity.HIGH:"error",Severity.MEDIUM:"warning",
             Severity.LOW:"note",Severity.INFO:"note"}
    doc = {"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json",
      "runs":[{"tool":{"driver":{"name":"PatchGuard","version":"0.2.0",
        "rules":sorted({f.rule_id for f in r.findings}) and
          [{"id":rid} for rid in sorted({f.rule_id for f in r.findings})] or []}},
        "results":[{"ruleId":f.rule_id,"level":level[f.severity],
          "message":{"text":f"{f.title}: {f.message} Fix: {f.suggestion}"},
          "locations":[{"physicalLocation":{"artifactLocation":{"uri":f.path},
            "region":{"startLine":f.line or 1}}}]} for f in r.findings]}]}
    return json.dumps(doc, indent=2) + "\n"
