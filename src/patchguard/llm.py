"""Optional LLM layer. Disabled by default; no network, no key, no paid call here.

PatchGuard's deterministic rules always run. If a caller wants a model pass,
they build the prompt, call their own provider, and feed the JSON back through
parse_llm_findings(), which validates strictly before anything is trusted.
"""
from __future__ import annotations
import json
from .models import Finding, Severity

SYSTEM = ("You are a senior code reviewer. Review ONLY the added lines. "
          "Return JSON: {\"findings\":[{\"rule_id\":\"LLM001\",\"title\":str,"
          "\"severity\":\"critical|high|medium|low|info\",\"category\":str,"
          "\"path\":str,\"line\":int|null,\"message\":str,\"suggestion\":str}]}. "
          "No prose outside JSON. Never invent files or lines not in the diff.")

def build_prompt(diff_text: str, max_chars: int = 60_000) -> dict:
    truncated = len(diff_text) > max_chars
    return {"system": SYSTEM, "user": diff_text[:max_chars], "truncated": truncated}

def parse_llm_findings(text: str, valid_paths: set[str]) -> list[Finding]:
    data = json.loads(text)
    raw = data.get("findings") if isinstance(data, dict) else None
    if not isinstance(raw, list): raise ValueError("expected {\"findings\": [...]}")
    out = []
    for item in raw:
        if not isinstance(item, dict): continue
        path = str(item.get("path", ""))
        if path not in valid_paths: continue  # hallucinated file: drop
        try: sev = Severity(str(item.get("severity", "info")).lower())
        except ValueError: sev = Severity.INFO
        line = item.get("line")
        out.append(Finding(rule_id=str(item.get("rule_id", "LLM001"))[:32],
            title=str(item.get("title", "LLM finding"))[:200], severity=sev,
            category=str(item.get("category", "llm"))[:64], path=path,
            line=int(line) if isinstance(line, int) and line > 0 else None,
            message=str(item.get("message", ""))[:2000],
            suggestion=str(item.get("suggestion", ""))[:2000],
            confidence=0.6, source="llm"))
    return out
