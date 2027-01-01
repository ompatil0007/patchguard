"""Detailed PDF report writer for PatchGuard results.

``write_pdf_report(result, out_path)`` renders a result ``dict`` as a
multi-section PDF report.  When ``pdflatex`` is available the report is
typeset with LaTeX (and the ``.tex`` source is written alongside the PDF);
otherwise a built-in, dependency-free minimal PDF writer is used.  Either
way a valid PDF is always produced, fully offline.

The input dict is read tolerantly: several key aliases are accepted for
each section so callers do not need one exact schema.  Recognised keys
include ``title``/``target``/``repo``, ``summary``, ``verdict``,
``risk_score``, ``sandbox``/``safety``/``approval_gate``,
``agents``/``models``, ``attack_trials``/``trials``/``attacks``,
``rounds``/``iterations``, ``fixes``/``applied_fixes``,
``remaining_findings``/``findings``, ``verification``, ``files``,
``diff``/``patch``/``diff_summary`` and ``next_steps``/``owner_approval``.
Missing sections are reported as "not specified" rather than invented.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import zlib
from collections.abc import Mapping
from datetime import date
from pathlib import Path

__all__ = ["write_pdf_report", "build_latex_report"]

# --------------------------------------------------------------------------
# Small tolerant-access helpers
# --------------------------------------------------------------------------

_MISSING = object()


def _get(mapping, *keys, default=None):
    """Return the first present, non-empty value among ``keys``."""
    if not isinstance(mapping, Mapping):
        return default
    for key in keys:
        if key in mapping:
            value = mapping[key]
            if value is not None and value != "" and value != [] and value != {}:
                return value
    return default


def _as_list(value) -> list:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _as_dict(value) -> dict:
    if isinstance(value, Mapping):
        return dict(value)
    if hasattr(value, "__dict__"):  # dataclass-like objects
        return dict(vars(value))
    return {}


def _text(value, *, limit: int = 4000) -> str:
    """Flatten any value to a readable single string."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, Mapping):
        parts = [f"{k}: {_text(v, limit=limit)}" for k, v in value.items()
                 if v is not None and v != ""]
        text = "; ".join(parts)
    elif isinstance(value, (list, tuple)):
        text = "; ".join(_text(v, limit=limit) for v in value if v not in (None, ""))
    else:
        text = str(value)
    text = text.strip()
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text


def _pretty_key(key) -> str:
    return str(key).replace("_", " ").replace("-", " ").strip().capitalize()


def _location(item: Mapping) -> str:
    path = _text(_get(item, "file", "path", "filename", "location", "target_file"))
    line = _get(item, "line", "lineno", "line_number", "start_line")
    if path and line not in (None, "") and ":" not in path.rsplit("/", 1)[-1]:
        return f"{path}:{line}"
    return path or (f"line {line}" if line not in (None, "") else "")


_SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}


def _severity(item: Mapping) -> str:
    return _text(_get(item, "severity", "level", "risk", default="")).lower()


# --------------------------------------------------------------------------
# Document model: one block list rendered by both LaTeX and fallback PDF.
# Block kinds: heading, para, bullet, table, mono.
# --------------------------------------------------------------------------


def _heading(text: str) -> dict:
    return {"kind": "heading", "text": text}


def _para(text: str) -> dict:
    return {"kind": "para", "text": text}


def _bullet(text: str) -> dict:
    return {"kind": "bullet", "text": text}


def _table(headers, rows, widths, mono_cols=(), empty_text="None recorded.") -> dict:
    rows = [[_text(cell) for cell in row] for row in rows]
    if not rows:
        rows = [[empty_text] + [""] * (len(headers) - 1)]
    return {"kind": "table", "headers": list(headers), "rows": rows,
            "widths": list(widths), "mono_cols": set(mono_cols)}


def _flatten_rows(mapping: Mapping, skip=()) -> list[list[str]]:
    rows = []
    for key, value in mapping.items():
        if key in skip or value is None or value == "" or value == [] or value == {}:
            continue
        rows.append([_pretty_key(key), _text(value)])
    return rows


def _approval_state(result: Mapping, sandbox: Mapping, verification: Mapping) -> str:
    """Return 'approved', 'pending' or 'unknown' from any approval field."""
    for source in (result, sandbox, verification):
        value = _get(source, "owner_approval", "approval", "approved",
                     "approval_status", "owner_approved")
        if value is None:
            continue
        if isinstance(value, bool):
            return "approved" if value else "pending"
        text = _text(value).lower()
        if any(w in text for w in ("approved", "granted", "accepted", "yes")) \
                and "not" not in text and "pending" not in text:
            return "approved"
        if any(w in text for w in ("pending", "required", "awaiting", "not", "no")):
            return "pending"
    if _get(result, "approval_required", "requires_approval") is True:
        return "pending"
    return "unknown"


def _build_document(result: Mapping):
    """Normalise ``result`` into (title, subtitle, meta_rows, blocks)."""
    if not isinstance(result, Mapping):
        raise TypeError("result must be a dict")

    review = _as_dict(_get(result, "review", "review_result", default={}))
    sandbox_raw = _get(result, "sandbox", "safety", "sandbox_safety",
                       "approval_gate", "gate", default={})
    sandbox = _as_dict(sandbox_raw)
    verification_raw = _get(result, "verification", "verify", "verification_result",
                            default={})
    verification = _as_dict(verification_raw)

    target = _text(_get(result, "target", "repo", "repository", "project",
                        "path", "name"))
    title = _text(_get(result, "title", "report_title")) or "PatchGuard Security Report"
    subtitle = target or "Attack, fix and verification report"
    generated = _text(_get(result, "generated_at", "date", "timestamp",
                           default=date.today().isoformat()))
    verdict = _text(_get(result, "verdict", default=_get(review, "verdict",
                    default=_get(verification, "verdict", default=""))))
    risk = _get(result, "risk_score", "risk", default=_get(review, "risk_score"))
    branch = _text(_get(result, "branch", "ref"))
    commit = _text(_get(result, "commit", "sha", "head_sha"))

    meta = [["Generated", generated]]
    if target:
        meta.append(["Target", target])
    if branch:
        meta.append(["Branch", branch])
    if commit:
        meta.append(["Commit", commit])
    if verdict:
        meta.append(["Verdict", verdict.replace("_", " ")])
    if risk is not None:
        meta.append(["Risk score", f"{risk}/100" if isinstance(risk, (int, float))
                     and risk <= 100 else _text(risk)])

    trials = [_as_dict(t) if not isinstance(t, str) else {"name": t}
              for t in _as_list(_get(result, "attack_trials", "trials",
                                     "attacks", "probes", "attack_results"))]
    rounds_raw = _get(result, "rounds", "iterations", "loop", "round_history")
    rounds = [_as_dict(r) if not isinstance(r, str) else {"notes": r}
              for r in _as_list(rounds_raw)] if not isinstance(rounds_raw, int) else []
    fixes = [_as_dict(f) if not isinstance(f, str) else {"description": f}
             for f in _as_list(_get(result, "fixes", "applied_fixes", "patches",
                                    "fix_list", "remediations"))]
    remaining_raw = _get(result, "remaining_findings", "open_findings",
                         "unresolved_findings")
    if remaining_raw is None:
        remaining_raw = _get(result, "findings",
                             default=_get(review, "findings", default=[]))
    remaining = [_as_dict(f) if not isinstance(f, str) else {"title": f}
                 for f in _as_list(remaining_raw)]
    remaining.sort(key=lambda f: -_SEVERITY_RANK.get(_severity(f), 0))
    approval = _approval_state(result, sandbox, verification)

    blocks: list[dict] = []

    # -- 1. Executive summary ---------------------------------------------
    blocks.append(_heading("Executive summary"))
    summary = _text(_get(result, "executive_summary", "summary", "overview",
                         default=_get(review, "summary", default="")))
    if summary:
        blocks.append(_para(summary))
    blocked = sum(1 for t in trials if any(
        w in _text(_get(t, "outcome", "result", "status")).lower()
        for w in ("block", "pass", "reject", "denied", "mitigat", "fixed")))
    succeeded = sum(1 for t in trials if any(
        w in _text(_get(t, "outcome", "result", "status")).lower()
        for w in ("success", "succeed", "exploit", "vulnerable", "fail", "bypass")))
    sev_counts = {s: sum(1 for f in remaining if _severity(f) == s)
                  for s in _SEVERITY_RANK}
    sev_text = ", ".join(f"{s} {n}" for s, n in sev_counts.items() if n) or "none"
    exec_rows = [
        ["Verdict", verdict.replace("_", " ") or "not specified"],
        ["Risk score", f"{risk}/100" if isinstance(risk, (int, float)) and risk <= 100
         else (_text(risk) or "not specified")],
        ["Attack trials run", str(len(trials)) if trials else "none recorded"],
        ["Trials blocked / passed", str(blocked) if trials else "—"],
        ["Trials that succeeded / failed", str(succeeded) if trials else "—"],
        ["Fix rounds", str(len(rounds)) if rounds else
         (str(rounds_raw) if isinstance(rounds_raw, int) else "none recorded")],
        ["Fixes applied or proposed", str(len(fixes)) if fixes else "none recorded"],
        ["Remaining findings", f"{len(remaining)} ({sev_text})"],
        ["Owner approval", {"approved": "recorded as approved",
                            "pending": "pending — required before applying or merging",
                            "unknown": "not recorded — treat as required"}[approval]],
    ]
    blocks.append(_table(["Metric", "Value"], exec_rows, [0.38, 0.62]))
    if remaining:
        worst = remaining[0]
        blocks.append(_para(
            "Highest-severity remaining finding: "
            f"[{_severity(worst) or 'unspecified'}] "
            f"{_text(_get(worst, 'title', 'name', 'message'))} "
            f"at {_location(worst) or 'unspecified location'} "
            f"({_text(_get(worst, 'rule_id', 'rule', 'id')) or 'no rule id'})."))
    else:
        blocks.append(_para("No remaining findings were recorded in the result."))

    # -- 2. Sandbox safety / approval gate ---------------------------------
    blocks.append(_heading("Sandbox safety and approval gate"))
    if isinstance(sandbox_raw, str) and sandbox_raw.strip():
        blocks.append(_para(sandbox_raw.strip()))
    blocks.append(_para(
        "Attack trials and patch verification must run only inside an isolated "
        "sandbox (no production credentials, no outbound network unless the "
        "trial explicitly requires it, disposable filesystem). This report "
        "generator itself executes nothing and applies no patch; it only "
        "documents the result it was given."))
    sandbox_rows = _flatten_rows(sandbox)
    known = {row[0].lower() for row in sandbox_rows}
    for label, value in (
            ("Execution environment", "not specified in result"),
            ("Network access", "not specified in result"),
            ("Credentials available", "not specified in result")):
        if label.lower() not in known:
            sandbox_rows.append([label, value])
    sandbox_rows.append(["Approval gate", {
        "approved": "Owner approval recorded; applying the patch may proceed "
                    "through the normal review/merge process.",
        "pending": "Owner approval is pending. Do not apply or merge the "
                   "patch until the owner approves.",
        "unknown": "No approval recorded. Do not apply or merge the patch "
                   "until the owner approves."}[approval]])
    sandbox_rows.append(["Patch applied by this report", "no — report only"])
    blocks.append(_table(["Control", "State"], sandbox_rows, [0.38, 0.62]))

    # -- 3. Agents / models --------------------------------------------------
    blocks.append(_heading("Agents and models"))
    agents = [_as_dict(a) if not isinstance(a, str) else {"name": a}
              for a in _as_list(_get(result, "agents", "agent_results", "actors"))]
    models = _as_list(_get(result, "models", "model", "llm", "llms"))
    agent_rows = [[
        _text(_get(a, "name", "agent", "id", default="agent")),
        _text(_get(a, "role", "task", "responsibility")),
        _text(_get(a, "model", "model_name")),
        _text(_get(a, "provider", "backend")),
        _text(_get(a, "status", "outcome", "result")),
        _text(_get(a, "notes", "summary", "detail")),
    ] for a in agents]
    for model in models:
        if isinstance(model, Mapping):
            agent_rows.append([
                _text(_get(model, "name", "model", "id", default="model")),
                _text(_get(model, "role", "task", default="model")),
                _text(_get(model, "model", "model_name", "version")),
                _text(_get(model, "provider", "backend")),
                _text(_get(model, "status")),
                _text(_get(model, "notes", "detail"))])
        else:
            agent_rows.append([_text(model), "model", _text(model), "", "", ""])
    blocks.append(_table(
        ["Agent / model", "Role", "Model", "Provider", "Status", "Notes"],
        agent_rows, [0.20, 0.18, 0.20, 0.14, 0.12, 0.16],
        empty_text="No agents or models recorded in result."))

    # -- 4. Attack trials ------------------------------------------------------
    blocks.append(_heading("Attack trials"))
    blocks.append(_para(
        "Each trial is one attempted attack or probe against the target. "
        "\"Blocked\" means the defence held; \"succeeded\" means the attack "
        "reached its goal and needs a fix."))
    trial_rows = []
    for i, t in enumerate(trials, 1):
        trial_rows.append([
            _text(_get(t, "id", default=i)),
            _text(_get(t, "name", "title", "attack", "trial")),
            _text(_get(t, "category", "type", "vector", "technique")),
            _location(t) or _text(_get(t, "target", "endpoint", "url")),
            _text(_get(t, "outcome", "result", "status",
                       default=("blocked" if t.get("blocked") is True else
                                "succeeded" if t.get("success") is True else ""))),
            _severity(t),
            _text(_get(t, "round", "iteration")),
            _text(_get(t, "evidence", "detail", "notes", "message"), limit=600),
        ])
    blocks.append(_table(
        ["#", "Trial", "Category", "Target", "Outcome", "Severity", "Round",
         "Evidence"],
        trial_rows, [0.05, 0.17, 0.13, 0.16, 0.11, 0.09, 0.07, 0.22],
        empty_text="No attack trials recorded in result."))

    # -- 5. Rounds loop ---------------------------------------------------------
    blocks.append(_heading("Rounds loop"))
    blocks.append(_para(
        "The loop repeats scan → attack → fix → verify: findings and "
        "successful trials from one round become fixes, the patched code is "
        "re-attacked and re-scanned in the next round, and the loop stops "
        "when verification passes or the round budget is exhausted."))
    round_rows = []
    for i, r in enumerate(rounds, 1):
        round_rows.append([
            _text(_get(r, "round", "iteration", "number", default=i)),
            _text(_get(r, "phase", "action", "step", "stage")),
            _text(_get(r, "findings_before", "before", "open_before")),
            _text(_get(r, "fixes_applied", "fixes", "patches")),
            _text(_get(r, "trials", "trials_run", "attacks")),
            _text(_get(r, "findings_after", "after", "open_after", "remaining")),
            _text(_get(r, "status", "verdict", "outcome", "result")),
            _text(_get(r, "notes", "summary", "detail"), limit=600),
        ])
    if isinstance(rounds_raw, int) and not round_rows:
        round_rows = [[str(i), "", "", "", "", "", "", ""]
                      for i in range(1, rounds_raw + 1)]
    blocks.append(_table(
        ["Round", "Phase", "Findings before", "Fixes", "Trials",
         "Findings after", "Status", "Notes"],
        round_rows, [0.08, 0.14, 0.12, 0.09, 0.09, 0.12, 0.13, 0.23],
        empty_text="No rounds recorded in result."))

    # -- 6. Every fix -------------------------------------------------------------
    blocks.append(_heading("Fixes applied or proposed"))
    blocks.append(_para(
        "Every recorded fix, with the exact location, the rule it addresses, "
        "the code before and after, and the round in which it was made."))
    fix_rows = [[
        _location(f) or _text(_get(f, "description", "title")),
        _text(_get(f, "rule_id", "rule", "id", "category")),
        _text(_get(f, "before", "original", "old", "before_code", "removed")),
        _text(_get(f, "after", "fixed", "new", "after_code", "replacement",
                   "added")),
        _text(_get(f, "round", "iteration")),
    ] for f in fixes]
    blocks.append(_table(
        ["File:line", "Rule", "Before", "After", "Round"], fix_rows,
        [0.20, 0.13, 0.29, 0.29, 0.09], mono_cols={0, 2, 3},
        empty_text="No fixes recorded in result."))
    for f in fixes:
        rationale = _text(_get(f, "rationale", "reason", "explanation", "notes"))
        if rationale:
            blocks.append(_bullet(
                f"{_location(f) or 'fix'} "
                f"({_text(_get(f, 'rule_id', 'rule', 'id')) or 'no rule'}): "
                f"{rationale}"))

    # -- 7. Remaining findings ------------------------------------------------------
    blocks.append(_heading("Remaining findings"))
    finding_rows = [[
        _severity(f),
        _text(_get(f, "rule_id", "rule", "id")),
        _location(f),
        _text(_get(f, "title", "name")),
        _text(_get(f, "message", "detail", "description"), limit=800),
        _text(_get(f, "suggestion", "fix", "recommendation", "remediation"),
              limit=800),
        _text(_get(f, "cwe", "reference", "ref")),
    ] for f in remaining]
    blocks.append(_table(
        ["Severity", "Rule", "Location", "Title", "Detail", "Suggested fix",
         "Ref"],
        finding_rows, [0.09, 0.10, 0.16, 0.16, 0.22, 0.19, 0.08],
        mono_cols={2}, empty_text="No remaining findings."))
    counts = _get(result, "counts", default=_get(review, "counts"))
    if isinstance(counts, Mapping) and counts:
        blocks.append(_para("Finding counts by severity: " +
                            ", ".join(f"{k} {v}" for k, v in counts.items()) + "."))

    # -- 8. Verification verdict -------------------------------------------------------
    blocks.append(_heading("Verification verdict"))
    if isinstance(verification_raw, str) and verification_raw.strip():
        blocks.append(_para(verification_raw.strip()))
    verify_rows = _flatten_rows(verification, skip=("checks", "tests", "results"))
    known = {row[0].lower() for row in verify_rows}
    if "verdict" not in known:
        verify_rows.insert(0, ["Verdict", verdict.replace("_", " ")
                               or "not specified"])
    if risk is not None and "risk score" not in known:
        verify_rows.append(["Risk score",
                            f"{risk}/100" if isinstance(risk, (int, float))
                            and risk <= 100 else _text(risk)])
    verify_rows.append(["Remaining findings", str(len(remaining))])
    verify_rows.append(["Successful attack trials", str(succeeded)])
    blocks.append(_table(["Check", "Result"], verify_rows, [0.38, 0.62]))
    checks = _as_list(_get(verification, "checks", "tests", "results",
                           default=_get(result, "checks", "tests")))
    for check in checks:
        if isinstance(check, Mapping):
            blocks.append(_bullet(
                f"{_text(_get(check, 'name', 'check', 'test', default='check'))}: "
                f"{_text(_get(check, 'status', 'result', 'outcome'))}"
                + (f" — {_text(_get(check, 'detail', 'notes'))}"
                   if _get(check, "detail", "notes") else "")))
        else:
            blocks.append(_bullet(_text(check)))
    if verdict:
        blocks.append(_para(
            f"Overall verification verdict: {verdict.replace('_', ' ')}."
            + (" Remaining findings or successful trials above must be "
               "resolved or explicitly accepted by the owner before merge."
               if remaining or succeeded else
               " No remaining findings or successful trials were recorded.")))

    # -- 9. Patch diff summary ------------------------------------------------------------
    blocks.append(_heading("Patch diff summary"))
    diff_text = _text(_get(result, "diff", "patch", "patch_diff", "unified_diff"),
                      limit=200_000)
    diff_summary = _get(result, "diff_summary", "patch_summary", "change_summary")
    files = [_as_dict(f) if not isinstance(f, str) else {"path": f}
             for f in _as_list(_get(result, "files", "changed_files",
                                    default=_get(review, "files", default=[])))]
    if isinstance(diff_summary, str) and diff_summary.strip():
        blocks.append(_para(diff_summary.strip()))
    elif isinstance(diff_summary, Mapping):
        blocks.append(_table(["Item", "Value"], _flatten_rows(diff_summary),
                             [0.38, 0.62]))
    if diff_text and not files:
        seen: dict[str, list[int]] = {}
        current = None
        for line in diff_text.splitlines():
            if line.startswith("+++ "):
                current = line[4:].strip().removeprefix("b/")
                seen.setdefault(current, [0, 0])
            elif current and line.startswith("+") and not line.startswith("+++"):
                seen[current][0] += 1
            elif current and line.startswith("-") and not line.startswith("---"):
                seen[current][1] += 1
        files = [{"path": p, "additions": a, "deletions": d}
                 for p, (a, d) in seen.items()]
    file_rows = [[
        _text(_get(f, "path", "file", "name")),
        _text(_get(f, "status", "change", default=(
            "new" if f.get("is_new") else "deleted" if f.get("is_deleted")
            else "binary" if f.get("is_binary") else "modified"))),
        _text(_get(f, "additions", "added", "insertions", default="")),
        _text(_get(f, "deletions", "deleted", "removals", default="")),
    ] for f in files]
    blocks.append(_table(["File", "Status", "+", "−"], file_rows,
                         [0.58, 0.18, 0.12, 0.12], mono_cols={0},
                         empty_text="No changed files recorded in result."))
    if file_rows and files:
        adds = sum(int(f["additions"]) for f in files
                   if str(f.get("additions", "")).isdigit())
        dels = sum(int(f["deletions"]) for f in files
                   if str(f.get("deletions", "")).isdigit())
        blocks.append(_para(f"Total: {len(files)} file(s), +{adds}/−{dels} lines."))
    if diff_text:
        lines = diff_text.splitlines()
        shown = lines[:160]
        blocks.append(_para("Patch diff" + (
            f" (first {len(shown)} of {len(lines)} lines; full diff is in "
            "the source result):" if len(lines) > len(shown) else ":")))
        blocks.append({"kind": "mono", "lines": shown})

    # -- 10. Next step: owner approval -------------------------------------------------------
    blocks.append(_heading("Next step: owner approval"))
    next_raw = _get(result, "next_steps", "next_step", "recommendations",
                    "follow_up", "actions")
    steps = []
    for step in _as_list(next_raw):
        if isinstance(step, Mapping):
            steps.append([
                _text(_get(step, "step", "action", "title", "description")),
                _text(_get(step, "owner", "assignee", default="owner")),
                _text(_get(step, "status", default="pending"))])
        elif _text(step):
            steps.append([_text(step), "owner", "pending"])
    if not steps:
        steps = [
            ["Review every fix above (file:line, before/after) and the "
             "remaining findings", "owner", "pending"],
            ["Approve or reject the patch explicitly; no apply/merge "
             "before approval", "owner",
             "approved" if approval == "approved" else "pending"],
            ["Apply the approved patch on a branch, never directly on the "
             "default branch", "owner / maintainer", "pending"],
            ["Run the project's test suite and re-run the attack trials "
             "against the patched code in the sandbox", "owner / CI", "pending"],
            ["Resolve or explicitly accept each remaining finding, then merge",
             "owner", "pending"],
        ]
    blocks.append(_table(["Step", "Owner", "Status"], steps, [0.62, 0.20, 0.18]))
    blocks.append(_para(
        "Owner approval is the gate for everything after this report: "
        + ("approval is recorded, so the approved patch may proceed through "
           "normal review and merge."
           if approval == "approved" else
           "until the owner approves, the patch stays unapplied and the "
           "findings above stay open.")))

    return title, subtitle, meta, blocks


# --------------------------------------------------------------------------
# LaTeX rendering
# --------------------------------------------------------------------------

_LATEX_ESCAPES = {
    "\\": r"\textbackslash{}", "&": r"\&", "%": r"\%", "$": r"\$",
    "#": r"\#", "_": r"\_", "{": r"\{", "}": r"\}",
    "~": r"\textasciitilde{}", "^": r"\textasciicircum{}",
}
_UNICODE_LATEX = {
    "—": "---", "–": "--", "‘": "`", "’": "'", "“": "``", "”": "''",
    "•": r"\textbullet{}", "✓": r"\checkmark{}", "✗": r"$\times$",
    "→": r"$\rightarrow$", "←": r"$\leftarrow$", "≤": r"$\leq$",
    "≥": r"$\geq$", "×": r"$\times$", "−": "-", "…": r"\dots{}",
    "₹": "Rs.", "⚠": "(!)", "🔴": "[critical]", "🟠": "[high]",
    "🟡": "[medium]", "🔵": "[low]", "⚪": "[info]", "✅": "[ok]",
}


def _latex_escape(text) -> str:
    out = []
    for ch in _text(text, limit=200_000):
        if ch in _LATEX_ESCAPES:
            out.append(_LATEX_ESCAPES[ch])
        elif ch in _UNICODE_LATEX:
            out.append(_UNICODE_LATEX[ch])
        elif ord(ch) < 128:
            out.append(ch)
        elif ch in "àáâäèéêëìíîïòóôöùúûüýÿñçßøåæœ":
            out.append(ch)  # T1/inputenc handles common Latin-1 letters
        else:
            out.append("?")
    return "".join(out)


def _latex_cell(text, mono: bool = False) -> str:
    escaped = _latex_escape(text).replace("\n", r"\newline ")
    if mono:
        # Allow line breaks inside long code tokens.
        escaped = re.sub(r"(\\[_%&#$]|[./(),;:=+\-])", r"\1\\allowbreak{}",
                         escaped)
        return r"\texttt{" + escaped + "}"
    return escaped


def build_latex_report(result: dict) -> str:
    """Return the LaTeX source for ``result`` (also used by the PDF path)."""
    title, subtitle, meta, blocks = _build_document(result)
    lines = [
        r"\documentclass[11pt,a4paper]{article}",
        r"\usepackage[utf8]{inputenc}",
        r"\usepackage[T1]{fontenc}",
        r"\usepackage{lmodern}",
        r"\usepackage[margin=2cm]{geometry}",
        r"\usepackage{array,longtable,booktabs}",
        r"\usepackage[table]{xcolor}",
        r"\usepackage{amssymb}",
        r"\definecolor{pgdark}{HTML}{123B4F}",
        r"\definecolor{pgaccent}{HTML}{0E7C7B}",
        r"\definecolor{pgrow}{HTML}{EEF3F6}",
        r"\setlength{\parskip}{0.5em}",
        r"\setlength{\parindent}{0pt}",
        r"\renewcommand{\arraystretch}{1.25}",
        r"\begin{document}",
        r"{\color{pgdark}\Huge\bfseries " + _latex_escape(title) + r"\par}",
        r"\vspace{0.3em}{\color{pgaccent}\large " + _latex_escape(subtitle)
        + r"\par}",
        r"\vspace{0.4em}{\color{pgaccent}\rule{\textwidth}{1.2pt}}",
        r"\vspace{0.6em}",
        r"\begin{tabular}{@{}>{\bfseries}p{0.28\textwidth}p{0.66\textwidth}@{}}",
    ]
    for key, value in meta:
        lines.append(_latex_escape(key) + " & " + _latex_escape(value) + r" \\")
    lines += [r"\end{tabular}", r"\vspace{0.6em}", r"\tableofcontents",
              r"\vspace{0.6em}"]

    for block in blocks:
        kind = block["kind"]
        if kind == "heading":
            lines.append(r"\section{" + _latex_escape(block["text"]) + "}")
        elif kind == "para":
            lines.append(_latex_escape(block["text"]))
            lines.append("")
        elif kind == "bullet":
            lines.append(r"\begin{itemize}\item " +
                         _latex_escape(block["text"]) + r"\end{itemize}")
        elif kind == "mono":
            lines.append(r"{\footnotesize\begin{verbatim}")
            lines.extend(line.replace("\t", "    ")[:220]
                         for line in block["lines"])
            lines.append(r"\end{verbatim}}")
        elif kind == "table":
            headers, rows = block["headers"], block["rows"]
            widths = block["widths"]
            total = sum(widths) or 1.0
            # Reserve room for column separation so the table fits the page.
            usable = 0.96 - 0.012 * len(headers)
            cols = "".join(
                r">{\raggedright\arraybackslash}p{"
                + f"{usable * w / total:.3f}" + r"\textwidth}"
                for w in widths)
            size = r"\scriptsize" if len(headers) >= 6 else r"\small"
            header = " & ".join(
                r"\textcolor{white}{\bfseries " + _latex_escape(h) + "}"
                for h in headers) + r" \\"
            lines += [
                "{" + size,
                r"\begin{longtable}{@{}" + cols + r"@{}}",
                r"\rowcolor{pgdark} " + header,
                r"\endfirsthead",
                r"\rowcolor{pgdark} " + header,
                r"\endhead",
                r"\bottomrule",
                r"\endfoot",
            ]
            for i, row in enumerate(rows):
                cells = " & ".join(
                    _latex_cell(cell, mono=j in block["mono_cols"])
                    for j, cell in enumerate(row))
                prefix = r"\rowcolor{pgrow} " if i % 2 else ""
                lines.append(prefix + cells + r" \\")
            lines += [r"\end{longtable}}", ""]
    lines.append(r"\end{document}")
    return "\n".join(lines) + "\n"


def _compile_latex(tex_source: str, out_path: Path) -> bool:
    """Write the .tex alongside and compile it; True on success."""
    tex_path = out_path.with_suffix(".tex") if out_path.suffix \
        else Path(str(out_path) + ".tex")
    tex_path.write_text(tex_source, encoding="utf-8")
    pdflatex = shutil.which("pdflatex")
    if not pdflatex:
        return False
    try:
        with tempfile.TemporaryDirectory(prefix="patchguard-pdf-") as tmp:
            tmpdir = Path(tmp)
            (tmpdir / "report.tex").write_text(tex_source, encoding="utf-8")
            for _ in range(2):  # second pass resolves the table of contents
                proc = subprocess.run(
                    [pdflatex, "-interaction=nonstopmode", "-halt-on-error",
                     "-output-directory", str(tmpdir), "report.tex"],
                    cwd=tmpdir, capture_output=True, text=True, timeout=180)
                if proc.returncode != 0:
                    return False
            produced = tmpdir / "report.pdf"
            if not produced.is_file() or \
                    not produced.read_bytes()[:5] == b"%PDF-":
                return False
            shutil.copyfile(produced, out_path)
            return True
    except (OSError, subprocess.SubprocessError):
        return False


# --------------------------------------------------------------------------
# Built-in minimal PDF writer (fallback; always works offline)
# --------------------------------------------------------------------------

_PAGE_W, _PAGE_H = 595.28, 841.89  # A4 in points
_MARGIN = 46.0
_CONTENT_W = _PAGE_W - 2 * _MARGIN
_DARK = (0.07, 0.23, 0.31)
_ACCENT = (0.05, 0.49, 0.48)
_TEXT = (0.12, 0.14, 0.16)
_MUTED = (0.38, 0.42, 0.46)
_ROW_ALT = (0.93, 0.95, 0.96)
_GRID = (0.78, 0.82, 0.85)
_WHITE = (1.0, 1.0, 1.0)

_UNICODE_ASCII = {
    "—": "-", "–": "-", "‘": "'", "’": "'", "“": '"', "”": '"',
    "•": "-", "✓": "yes", "✗": "x", "→": "->", "←": "<-",
    "≤": "<=", "≥": ">=", "×": "x", "−": "-", "…": "...",
    "₹": "Rs.", "⚠": "(!)", "🔴": "[critical]", "🟠": "[high]",
    "🟡": "[medium]", "🔵": "[low]", "⚪": "[info]", "✅": "[ok]",
    "\t": "    ",
}


def _pdf_text(text) -> str:
    out = []
    for ch in _text(text, limit=200_000):
        if ch in _UNICODE_ASCII:
            out.append(_UNICODE_ASCII[ch])
        elif ord(ch) < 128 or ch in "àáâäèéêëìíîïòóôöùúûüýÿñçßøåæœÀÁÂÄÈÉÊË":
            out.append(ch)
        else:
            out.append("?")
    return "".join(out)


def _char_width(font: str, size: float) -> float:
    factor = 0.60 if font == "Courier" else 0.55 if "Bold" in font else 0.52
    return factor * size


def _wrap(text: str, width: float, font: str, size: float) -> list[str]:
    max_chars = max(4, int(width / _char_width(font, size)))
    lines: list[str] = []
    for paragraph in _pdf_text(text).split("\n"):
        words = paragraph.split()
        if not words:
            lines.append("")
            continue
        current = ""
        for word in words:
            while len(word) > max_chars:  # break very long tokens
                if current:
                    lines.append(current)
                    current = ""
                lines.append(word[:max_chars])
                word = word[max_chars:]
            candidate = f"{current} {word}".strip()
            if len(candidate) <= max_chars:
                current = candidate
            else:
                lines.append(current)
                current = word
        if current:
            lines.append(current)
    return lines or [""]


class _Layout:
    """Collects draw operations page by page (y measured from page bottom)."""

    def __init__(self):
        self.pages: list[list[tuple]] = [[]]
        self.y = _PAGE_H - _MARGIN

    @property
    def ops(self) -> list[tuple]:
        return self.pages[-1]

    def new_page(self):
        self.pages.append([])
        self.y = _PAGE_H - _MARGIN

    def ensure(self, height: float):
        if self.y - height < _MARGIN + 14:
            self.new_page()

    def text(self, x, y, font, size, color, s):
        self.ops.append(("text", x, y, font, size, color, s))

    def rect(self, x, y, w, h, color, fill=True):
        self.ops.append(("rect", x, y, w, h, color, fill))

    def line(self, x1, y1, x2, y2, color, width=0.6):
        self.ops.append(("line", x1, y1, x2, y2, color, width))

    def paragraph(self, text, size=10.0, font="Helvetica", color=_TEXT,
                  indent=0.0, space_after=6.0):
        leading = size * 1.38
        for line in _wrap(text, _CONTENT_W - indent, font, size):
            self.ensure(leading)
            self.y -= leading
            self.text(_MARGIN + indent, self.y + size * 0.32, font, size,
                      color, line)
        self.y -= space_after

    def heading(self, text):
        self.ensure(46)
        self.y -= 16
        self.text(_MARGIN, self.y, "Helvetica-Bold", 14, _DARK,
                  _pdf_text(text))
        self.y -= 7
        self.line(_MARGIN, self.y, _MARGIN + _CONTENT_W, self.y, _ACCENT, 1.1)
        self.y -= 8

    def table(self, headers, rows, widths, mono_cols):
        total = sum(widths) or 1.0
        col_w = [_CONTENT_W * w / total for w in widths]
        col_x = [_MARGIN + sum(col_w[:i]) for i in range(len(col_w))]
        size = 7.4 if len(headers) >= 6 else 8.4
        leading = size * 1.32
        pad = 4.0

        def wrapped(row, header=False):
            cells = []
            for j, cell in enumerate(row):
                mono = j in mono_cols and not header
                font = "Courier" if mono else \
                    "Helvetica-Bold" if header else "Helvetica"
                cell_size = size - 0.6 if mono else size
                cells.append(_wrap(cell, col_w[j] - 2 * pad, font, cell_size))
            return cells

        def draw_row(cells, header=False, alt=False, start=0, count=None):
            count = count if count is not None else \
                max((len(c) for c in cells), default=1) - start
            height = count * leading + 2 * pad
            top = self.y
            if header:
                self.rect(_MARGIN, top - height, _CONTENT_W, height, _DARK)
            elif alt:
                self.rect(_MARGIN, top - height, _CONTENT_W, height, _ROW_ALT)
            for j, cell_lines in enumerate(cells):
                mono = j in mono_cols and not header
                font = "Courier" if mono else \
                    "Helvetica-Bold" if header else "Helvetica"
                cell_size = size - 0.6 if mono else size
                color = _WHITE if header else _TEXT
                for k in range(count):
                    idx = start + k
                    if idx < len(cell_lines):
                        baseline = top - pad - (k + 1) * leading + size * 0.34
                        self.text(col_x[j] + pad, baseline, font, cell_size,
                                  color, cell_lines[idx])
                self.line(col_x[j], top, col_x[j], top - height, _GRID, 0.4)
            self.line(col_x[-1] + col_w[-1], top, col_x[-1] + col_w[-1],
                      top - height, _GRID, 0.4)
            self.line(_MARGIN, top - height, _MARGIN + _CONTENT_W,
                      top - height, _GRID, 0.4)
            self.y -= height
            return height

        header_cells = wrapped(headers, header=True)
        header_lines = max((len(c) for c in header_cells), default=1)
        self.ensure(header_lines * leading + 2 * pad + leading + 2 * pad)
        draw_row(header_cells, header=True)
        for i, row in enumerate(rows):
            cells = wrapped(row)
            total_lines = max((len(c) for c in cells), default=1)
            start = 0
            while start < total_lines:
                available = self.y - (_MARGIN + 14)
                fit = int((available - 2 * pad) // leading)
                if fit < 1:  # page full: repeat header on the next page
                    self.new_page()
                    draw_row(header_cells, header=True)
                    continue
                take = min(fit, total_lines - start)
                draw_row(cells, alt=bool(i % 2), start=start, count=take)
                start += take
                if start < total_lines:
                    self.new_page()
                    draw_row(header_cells, header=True)
        self.y -= 8

    def mono_block(self, lines):
        size, leading = 7.4, 9.6
        max_chars = int(_CONTENT_W / _char_width("Courier", size))
        for raw in lines:
            text = _pdf_text(raw)
            chunks = [text[i:i + max_chars]
                      for i in range(0, max(len(text), 1), max_chars)] or [""]
            for chunk in chunks:
                self.ensure(leading)
                self.y -= leading
                self.text(_MARGIN, self.y + 2.4, "Courier", size, _TEXT, chunk)
        self.y -= 8


def _render_fallback_pdf(title, subtitle, meta, blocks) -> bytes:
    layout = _Layout()
    # Title band on the first page; font shrinks / band grows for long titles.
    title_size = 21.0 if len(title) <= 48 else 16.0 if len(title) <= 110 else 13.0
    title_lines = _wrap(title, _CONTENT_W, "Helvetica-Bold", title_size)[:3]
    subtitle_lines = _wrap(subtitle, _CONTENT_W, "Helvetica", 11.5)[:2]
    band_h = 44.0 + len(title_lines) * (title_size * 1.25) \
        + len(subtitle_lines) * 16.0
    layout.rect(0, _PAGE_H - band_h, _PAGE_W, band_h, _DARK)
    layout.rect(0, _PAGE_H - band_h - 4, _PAGE_W, 4, _ACCENT)
    y = _PAGE_H - 40
    for line in title_lines:
        layout.text(_MARGIN, y, "Helvetica-Bold", title_size, _WHITE, line)
        y -= title_size * 1.25
    for line in subtitle_lines:
        layout.text(_MARGIN, y + 4, "Helvetica", 11.5, (0.82, 0.90, 0.93), line)
        y -= 16
    layout.y = _PAGE_H - band_h - 26
    for key, value in meta:
        layout.ensure(15)
        layout.y -= 15
        layout.text(_MARGIN, layout.y, "Helvetica-Bold", 9.5, _DARK,
                    _pdf_text(key))
        value_lines = _wrap(value, _CONTENT_W - 130, "Helvetica", 9.5)
        layout.text(_MARGIN + 130, layout.y, "Helvetica", 9.5, _TEXT,
                    value_lines[0] if value_lines else "")
        for extra in value_lines[1:]:
            layout.ensure(13)
            layout.y -= 13
            layout.text(_MARGIN + 130, layout.y, "Helvetica", 9.5, _TEXT, extra)
    layout.y -= 6

    for block in blocks:
        kind = block["kind"]
        if kind == "heading":
            layout.heading(block["text"])
        elif kind == "para":
            layout.paragraph(block["text"])
        elif kind == "bullet":
            layout.ensure(14)
            layout.y -= 14
            layout.text(_MARGIN + 4, layout.y, "Helvetica-Bold", 10, _ACCENT, "-")
            layout.y += 14
            layout.paragraph(block["text"], indent=16, space_after=3)
        elif kind == "table":
            layout.table(block["headers"], block["rows"], block["widths"],
                         block["mono_cols"])
        elif kind == "mono":
            layout.mono_block(block["lines"])

    total_pages = len(layout.pages)
    for number, ops in enumerate(layout.pages, 1):
        ops.append(("line", _MARGIN, _MARGIN - 8, _MARGIN + _CONTENT_W,
                    _MARGIN - 8, _GRID, 0.5))
        ops.append(("text", _MARGIN, _MARGIN - 22, "Helvetica", 8, _MUTED,
                    "PatchGuard report - generated offline"))
        footer = f"Page {number} of {total_pages}"
        ops.append(("text", _MARGIN + _CONTENT_W - len(footer) * 4.2,
                    _MARGIN - 22, "Helvetica", 8, _MUTED, footer))
    return _assemble_pdf(layout.pages, title)


def _pdf_string(text: str) -> bytes:
    raw = _pdf_text(text).encode("cp1252", errors="replace")
    out = bytearray(b"(")
    for byte in raw:
        if byte in (0x28, 0x29, 0x5C):  # ( ) backslash
            out += b"\\" + bytes([byte])
        elif 32 <= byte <= 126:
            out.append(byte)
        else:
            out += ("\\%03o" % byte).encode("ascii")
    out += b")"
    return bytes(out)


def _content_stream(ops) -> bytes:
    font_ids = {"Helvetica": "F1", "Helvetica-Bold": "F2", "Courier": "F3"}
    parts: list[bytes] = []
    for op in ops:
        if op[0] == "text":
            _, x, y, font, size, color, s = op
            parts.append(
                f"BT /{font_ids[font]} {size:.2f} Tf "
                f"{color[0]:.3f} {color[1]:.3f} {color[2]:.3f} rg "
                f"{x:.2f} {y:.2f} Td ".encode("ascii")
                + _pdf_string(s) + b" Tj ET")
        elif op[0] == "rect":
            _, x, y, w, h, color, fill = op
            mode = "f" if fill else "S"
            op_color = "rg" if fill else "RG"
            parts.append(
                f"{color[0]:.3f} {color[1]:.3f} {color[2]:.3f} {op_color} "
                f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} re {mode}".encode("ascii"))
        elif op[0] == "line":
            _, x1, y1, x2, y2, color, width = op
            parts.append(
                f"{color[0]:.3f} {color[1]:.3f} {color[2]:.3f} RG "
                f"{width:.2f} w {x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S"
                .encode("ascii"))
    return zlib.compress(b"\n".join(parts))


def _assemble_pdf(pages, title: str) -> bytes:
    """Assemble pages of draw ops into a valid PDF 1.4 byte string."""
    objects: list[bytes] = []

    def add(body: bytes) -> int:
        objects.append(body)
        return len(objects)  # 1-based object number

    # Reserve: 1 catalog, 2 pages, 3-5 fonts; page/content objects follow.
    objects.extend([b"", b"", b"", b"", b""])
    page_numbers = []
    for ops in pages:
        stream = _content_stream(ops)
        content_no = add(b"<< /Length " + str(len(stream)).encode()
                         + b" /Filter /FlateDecode >>\nstream\n" + stream
                         + b"\nendstream")
        page_no = add(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {_PAGE_W:.2f} "
            f"{_PAGE_H:.2f}] /Resources << /Font << /F1 3 0 R /F2 4 0 R "
            f"/F3 5 0 R >> >> /Contents {content_no} 0 R >>".encode("ascii"))
        page_numbers.append(page_no)
    kids = " ".join(f"{n} 0 R" for n in page_numbers)
    objects[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
    objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_numbers)} >>" \
        .encode("ascii")
    for i, base in enumerate(("Helvetica", "Helvetica-Bold", "Courier")):
        objects[2 + i] = (f"<< /Type /Font /Subtype /Type1 /BaseFont /{base} "
                          "/Encoding /WinAnsiEncoding >>").encode("ascii")
    info_no = add(b"<< /Title " + _pdf_string(title)
                  + b" /Creator (PatchGuard) /Producer (PatchGuard pdfreport) >>")

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n".encode("ascii") + body + b"\nendobj\n"
    xref_at = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode("ascii")
    out += b"0000000000 65535 f \n"
    for offset in offsets:
        out += f"{offset:010d} 00000 n \n".encode("ascii")
    out += (f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R "
            f"/Info {info_no} 0 R >>\nstartxref\n{xref_at}\n%%EOF\n"
            ).encode("ascii")
    return bytes(out)


# --------------------------------------------------------------------------
# Public entry point
# --------------------------------------------------------------------------


def write_pdf_report(result: dict, out_path) -> Path:
    """Write a detailed PDF report for ``result`` to ``out_path``.

    Uses LaTeX when ``pdflatex`` is on PATH (writing the ``.tex`` source
    alongside the PDF); if LaTeX is missing or compilation fails, falls
    back to the built-in minimal PDF writer.  Always produces a valid PDF
    offline and returns the output path.
    """
    out = Path(out_path).expanduser()
    if out.parent and str(out.parent) not in ("", "."):
        out.parent.mkdir(parents=True, exist_ok=True)

    title, subtitle, meta, blocks = _build_document(result)

    if shutil.which("pdflatex"):
        tex_source = build_latex_report(result)
        if _compile_latex(tex_source, out) and out.is_file() \
                and out.read_bytes()[:5] == b"%PDF-":
            return out
        # Compilation failed: the .tex stays alongside for debugging and
        # the fallback writer below still guarantees a valid PDF.

    pdf_bytes = _render_fallback_pdf(title, subtitle, meta, blocks)
    assert pdf_bytes.startswith(b"%PDF-")  # internal invariant
    tmp = out.with_name(out.name + ".tmp")
    tmp.write_bytes(pdf_bytes)
    tmp.replace(out)
    return out
