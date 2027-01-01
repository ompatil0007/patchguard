from __future__ import annotations
import re
from .models import FileDiff, DiffLine

_HUNK = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")

def _clean(p: str) -> str:
    p = p.strip().strip('"')
    for prefix in ("a/", "b/"):
        if p.startswith(prefix): return p[2:]
    return p

def parse_diff(text: str) -> list[FileDiff]:
    """Parse a unified git diff. Pure, offline, tolerant of malformed input."""
    files: list[FileDiff] = []
    cur: FileDiff | None = None
    new_no = old_no = 0
    in_hunk = False
    for raw in text.splitlines():
        if raw.startswith("diff --git "):
            parts = raw.split()
            path = _clean(parts[-1]) if len(parts) >= 4 else "unknown"
            cur = FileDiff(path=path, old_path=_clean(parts[-2]) if len(parts) >= 4 else None)
            files.append(cur); in_hunk = False; continue
        if cur is None:
            # Allow a bare unified diff starting with --- / +++
            if raw.startswith("--- "):
                cur = FileDiff(path="unknown"); files.append(cur)
            else:
                continue
        if raw.startswith("new file"): cur.is_new = True; continue
        if raw.startswith("deleted file"): cur.is_deleted = True; continue
        if raw.startswith("Binary files") or raw.startswith("GIT binary patch"):
            cur.is_binary = True; continue
        if raw.startswith("--- "):
            p = _clean(raw[4:])
            if p != "/dev/null": cur.old_path = p
            else: cur.is_new = True
            continue
        if raw.startswith("+++ "):
            p = _clean(raw[4:])
            if p != "/dev/null": cur.path = p
            else: cur.is_deleted = True
            continue
        m = _HUNK.match(raw)
        if m:
            old_no, new_no = int(m.group(1)), int(m.group(2)); in_hunk = True; continue
        if not in_hunk or raw.startswith("\\"):
            continue
        if raw.startswith("+"):
            cur.lines.append(DiffLine("add", raw[1:], new_lineno=new_no)); new_no += 1
        elif raw.startswith("-"):
            cur.lines.append(DiffLine("del", raw[1:], old_lineno=old_no)); old_no += 1
        else:
            content = raw[1:] if raw.startswith(" ") else raw
            cur.lines.append(DiffLine("context", content, new_lineno=new_no, old_lineno=old_no))
            new_no += 1; old_no += 1
    return files
