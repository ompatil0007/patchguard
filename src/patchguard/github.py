from __future__ import annotations
from .models import ReviewResult
from .report import to_markdown

def pr_review_payload(r: ReviewResult, commit_id: str | None = None) -> dict:
    """Build a GitHub 'Create a review' payload. Dry-run only: no network here.

    Inline comments need a line in the new file; file-level findings stay in the body.
    """
    event = {"approve":"APPROVE","comment":"COMMENT","request_changes":"REQUEST_CHANGES"}[r.verdict]
    comments = [{"path":f.path,"line":f.line,"side":"RIGHT",
                 "body":f"**[{f.severity.value}] {f.title}** ({f.rule_id})\n\n{f.message}\n\n**Fix:** {f.suggestion}"}
                for f in r.findings if f.line]
    payload: dict = {"event": event, "body": to_markdown(r), "comments": comments}
    if commit_id: payload["commit_id"] = commit_id
    return payload
