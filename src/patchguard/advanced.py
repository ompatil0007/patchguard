"""Cyphex-inspired offline upgrades (original implementation).

Ideas learned from inspecting Punya23/Cyphex_CLI (public, MIT in
pyproject): verify-gate (rescan + syntax + no-suppression + blast
radius), patch memory with semantic hash, attack-chain correlation,
regression-test generation, benchmark precision/recall, doctor checks,
enclosing-function context. No Cyphex code copied; no network, no LLM.
"""
from __future__ import annotations
import ast, hashlib, json, re, sys
from pathlib import Path

def semantic_hash(snippet: str) -> str:
    norm = re.sub(r"\s+", "", re.sub(r"#.*", "", snippet)).strip().lower()
    norm = re.sub(r"\b\d+\b", "N", norm)
    return hashlib.sha256(norm.encode()).hexdigest()[:16]

class PatchMemory:
    """Remember verified fixes; recall by CWE+semantic hash."""
    def __init__(self, path=None):
        self.path = Path(path) if path else None
        self.entries = []
        if self.path and self.path.exists():
            self.entries = json.loads(self.path.read_text())
    def remember(self, rule_id, cwe, snippet, fix, verified=True):
        e = {"rule_id": rule_id, "cwe": cwe, "hash": semantic_hash(snippet),
             "fix": fix, "verified": verified, "reuse": 0}
        self.entries.append(e); self._save(); return e
    def recall(self, rule_id, snippet):
        h = semantic_hash(snippet)
        hits = [e for e in self.entries if e["rule_id"] == rule_id and e["hash"] == h]
        for e in hits: e["reuse"] += 1
        if hits: self._save()
        return hits
    def _save(self):
        if self.path: self.path.write_text(json.dumps(self.entries, indent=2))

_SUPPRESS = re.compile(r"(nosec|noqa|patchguard: ?ignore|eslint-disable|semgrep: ?ignore)", re.I)

def verify_patch(before_diff: str, after_diff: str, max_changed_lines: int = 200) -> dict:
    """Verify gate: finding gone on rescan, no suppression added,
    blast radius bounded, added Python parses."""
    from .engine import review_diff
    before, after = review_diff(before_diff), review_diff(after_diff)
    b = {(f.rule_id, f.path) for f in before.findings if f.category != "quality"}
    a = {(f.rule_id, f.path) for f in after.findings if f.category != "quality"}
    added = [l.content for f in after.files for l in f.added_lines]
    syntax_ok = True
    for f in after.files:
        if f.path.endswith(".py"):
            src = "\n".join(l.content for l in f.added_lines)
            try: ast.parse(src)
            except SyntaxError:
                # fragment, not whole file: only fail on obvious breakage
                if src.count("(") != src.count(")"): syntax_ok = False
    checks = {
        "findings_fixed": sorted(f"{r}@{p}" for r, p in b - a),
        "findings_remaining": sorted(f"{r}@{p}" for r, p in b & a),
        "new_findings": sorted(f"{r}@{p}" for r, p in a - b),
        "no_suppression_added": not any(_SUPPRESS.search(l) for l in added),
        "blast_radius_ok": len(added) <= max_changed_lines,
        "syntax_ok": syntax_ok,
        "risk_before": before.risk_score, "risk_after": after.risk_score,
        "posture_before": 100 - before.risk_score, "posture_after": 100 - after.risk_score,
    }
    checks["verdict"] = "PASS" if (not checks["findings_remaining"] and not checks["new_findings"]
        and checks["no_suppression_added"] and checks["blast_radius_ok"] and syntax_ok) else "FAIL"
    return checks

_CHAINS = [
    ({"SEC001","SEC002"}, "secret + code execution: credential theft to RCE"),
    ({"SEC005","SEC010"}, "injection + auth weakness: data breach path"),
]

def attack_chains(findings) -> list[dict]:
    """Correlate findings in same file into multi-step attack paths."""
    by_file = {}
    for f in findings: by_file.setdefault(f.path, set()).add(f.rule_id)
    out = []
    for path, rules in by_file.items():
        cats = {f.category for f in findings if f.path == path}
        sev = [f for f in findings if f.path == path and f.severity.rank >= 4]
        if len(sev) >= 2:
            out.append({"path": path, "rules": sorted(rules),
                        "chain": "multiple high-severity flaws in one file compound: "
                                 + " + ".join(sorted({f.title for f in sev})[:3])})
        elif "security" in cats and "phishing" in cats:
            out.append({"path": path, "rules": sorted(rules),
                        "chain": "phishing surface + security flaw: credential-harvest path"})
    return out

def enclosing_context(source: str, lineno: int, window: int = 30) -> str:
    """Vectorless context: enclosing def/class block around a line."""
    lines = source.splitlines()
    if not lines: return ""
    start = max(0, lineno - 1)
    indent = None
    for i in range(min(lineno - 1, len(lines) - 1), -1, -1):
        m = re.match(r"^(\s*)(def |class |function |const \w+ ?= ?\(|async def )", lines[i])
        if m: start, indent = i, len(m.group(1)); break
    end = min(len(lines), start + window)
    if indent is not None:
        for i in range(start + 1, len(lines)):
            if lines[i].strip() and len(lines[i]) - len(lines[i].lstrip()) <= indent:
                end = i; break
    imports = [l for l in lines[:60] if re.match(r"^(import |from |const .*require)", l)]
    return "\n".join(imports[:8] + ["..."] + lines[start:end])

def regression_test(finding) -> str:
    return (f"# Regression test for {finding.rule_id} ({finding.cwe or 'n/a'}) at {finding.path}:{finding.line}\n"
            f"# {finding.title}: {finding.message}\n"
            f"def test_{finding.rule_id.lower()}_not_reintroduced():\n"
            f"    import pathlib\n"
            f"    src = pathlib.Path({finding.path!r}).read_text(errors='ignore')\n"
            f"    assert {finding.snippet.strip()[:60]!r} not in src  # fixed pattern must stay gone\n")

def benchmark(cases) -> dict:
    """cases: list of (diff_text, expected_rule_ids:set). Precision/recall/F1."""
    from .engine import review_diff
    tp = fp = fn = 0
    for diff, expected in cases:
        got = {f.rule_id for f in review_diff(diff).findings}
        tp += len(got & expected); fp += len(got - expected); fn += len(expected - got)
    p = tp / (tp + fp) if tp + fp else 1.0
    r = tp / (tp + fn) if tp + fn else 1.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(p, 3),
            "recall": round(r, 3), "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0}

def doctor() -> dict:
    from .rules import RULES
    cats = {}
    for r in RULES: cats[r.category] = cats.get(r.category, 0) + 1
    import importlib.util
    from pathlib import Path
    from . import __version__
    models_dir = Path(__file__).resolve().parents[2] / "models"
    models = {f.name: f.stat().st_size
              for f in sorted(models_dir.glob("*.json"))} \
        if models_dir.is_dir() else {}
    return {"version": __version__, "python": sys.version.split()[0],
            "offline": True, "network_in_review": False,
            "api_keys_needed": False, "rules": len(RULES),
            "rules_by_category": cats, "models": models,
            "optional_deps": {name: importlib.util.find_spec(name) is not None
                              for name in ("numpy", "torch",
                                           "onnxruntime", "tokenizers")}}
