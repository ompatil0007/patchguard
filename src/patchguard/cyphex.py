"""Cyphex-inspired features, original PatchGuard implementation.

License note (checked 2027-01-01): Punya23/Cyphex_CLI README claims
"MIT — see LICENSE", but no LICENSE file exists in the repo root and the
linked LICENSE path returns 404. With no license text present, copying
their code is NOT authorised (public on GitHub != free to copy; default
copyright applies). So every feature here is written from scratch from
the *ideas* described publicly, in PatchGuard's own deterministic,
offline, zero-dependency style. No Cyphex code, text, or assets copied.

Safety scope: PatchGuard never attacks a live system, never sends
payloads anywhere, and never rewrites source silently. DeepAgents here
are static specialists + hypothesis/oracle reasoning over findings;
auto-fix is a dry-run diff a human applies; RASP is generated snippet
text; network analysis works on an inventory you supply, offline.
"""
from __future__ import annotations
import difflib, hashlib, json, math, os, re, statistics
from dataclasses import replace
from pathlib import Path

from .config import Config
from .models import DiffLine, FileDiff, Finding, ReviewResult, Severity
from .rules import redact, run_rules, _prose_lines

# ---------------------------------------------------------------- DeepAgents
# Ten static specialists (one per vuln class), Observe->Think->Act over
# findings instead of a live target: observe = matched findings,
# think = oracle decision, act = next defensive step (fix + regression test).
AGENTS = [
    ("sqli", "SQL injection", {"SEC005", "SEC025"}),
    ("xss", "Cross-site scripting", {"SEC007", "SEC058", "SEC059", "SEC073"}),
    ("cmdi", "Command injection", {"SEC002", "SEC002B", "SEC003", "SEC047", "SEC057"}),
    ("auth", "Auth bypass / privilege escalation",
     {"SEC030", "SEC031", "SEC032", "SEC033", "SEC034", "SEC039", "SEC040",
      "SEC043", "SEC044", "SEC052", "SEC061", "SEC080"}),
    ("idor", "Insecure direct object reference", {"SEC041", "SEC042"}),
    ("ssrf", "Server-side request forgery", {"SEC019", "SEC023"}),
    ("ssti", "Template injection", {"SEC024"}),
    ("path", "Path traversal / archive slip", {"SEC018", "SEC021", "SEC022"}),
    ("xxe", "XML external entity", {"SEC020"}),
    ("business_logic", "Business-logic / fraud flaws", set()),  # category-driven
]
_CLOUD_METADATA = re.compile(r"169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200")

def _agent_findings(name, rule_ids, findings):
    if name == "business_logic":
        return [f for f in findings if f.category in ("compliance", "phishing")]
    return [f for f in findings if f.rule_id in rule_ids]

def oracle_decide(finding, evidence: dict | None = None) -> dict:
    """Deterministic oracle: confirmed / adapt / abandoned + confidence.

    Mirrors the Observe->Think judgement step without an LLM: severity,
    rule confidence and optional evidence (e.g. reachable=True) decide.
    """
    ev = evidence or {}
    score = finding.confidence
    if ev.get("reachable") is True: score = min(1.0, score + 0.1)
    if ev.get("reachable") is False: score = max(0.0, score - 0.4)
    if ev.get("sanitised") is True: score = max(0.0, score - 0.5)
    decision = "confirmed" if score >= 0.7 else "adapt" if score >= 0.4 else "abandoned"
    return {"rule_id": finding.rule_id, "path": finding.path, "line": finding.line,
            "decision": decision, "confidence": round(score, 3),
            "next_step": {"confirmed": "apply fix, add regression test, verify gate",
                          "adapt": "gather context (enclosing function, data flow) and re-judge",
                          "abandoned": "record as accepted/false-positive with reason"}[decision]}

def plan_hypotheses(findings, limit: int = 8) -> list[dict]:
    """Prioritised attack hypotheses: highest impact / cheapest to test first."""
    ranked = sorted(findings, key=lambda f: (-f.severity.rank, -f.confidence, f.path))
    return [{"rank": i + 1, "hypothesis": f"{f.title} at {f.path}:{f.line} is exploitable",
             "rule_id": f.rule_id, "severity": f.severity.value,
             "test": "static: trace user input to this line; dynamic only in your own sandbox"}
            for i, f in enumerate(ranked[:limit])]

def mutate_payload(payload: str) -> list[str]:
    """Evasion variants for *defensive* detector testing (never sent anywhere)."""
    variants = {payload, payload.replace(" ", "/**/"), payload.replace("'", "''"),
                payload.upper(), payload.replace("<", "%3C").replace(">", "%3E")}
    return sorted(v for v in variants if v != payload)

def deep_agents_report(result: ReviewResult) -> dict:
    agents = []
    for name, title, rule_ids in AGENTS:
        hits = _agent_findings(name, rule_ids, result.findings)
        agents.append({"agent": name, "targets": title, "findings": len(hits),
                       "decisions": [oracle_decide(f) for f in hits]})
    return {"mode": "static-offline (no live target attacked)",
            "hypotheses": plan_hypotheses(result.findings),
            "agents": agents,
            "dead_route_guard": "agents with 0 findings report empty, never invent routes"}

# ------------------------------------------------------- Behavioural genome
def payload_features(text: str) -> list[float]:
    """15-dimension feature vector describing a payload/request string."""
    n = max(len(text), 1)
    entropy = 0.0
    for ch in set(text):
        p = text.count(ch) / n
        entropy -= p * math.log2(p)
    low = text.lower()
    return [
        len(text), entropy,
        sum(not c.isalnum() and not c.isspace() for c in text) / n,
        text.count("'") + text.count('"'), text.count("<") + text.count(">"),
        text.count("(") - text.count(")"), text.count("../"),
        sum(w in low for w in ("select", "union", "drop", "insert", " or 1=1", "--")),
        sum(w in low for w in ("script", "onerror", "alert(", "javascript:")),
        sum(w in low for w in (";", "&&", "||", "`", "$(")),
        sum(w in low for w in ("169.254", "localhost", "127.0.0.1", "file://")),
        text.count("%"), sum(c.isdigit() for c in text) / n,
        sum(c.isupper() for c in text) / n, text.count("="),
    ]

class Genome:
    """Learn 'normal' payloads; score anomalies 0..1 (pure stdlib).

    A z-score genome instead of Isolation Forest: same idea (learn normal,
    block anomalies), zero dependencies, fully deterministic.
    """
    def __init__(self):
        self.means: list[float] = []
        self.stds: list[float] = []
    def train(self, normal_samples) -> "Genome":
        rows = [payload_features(s) for s in normal_samples]
        if not rows: raise ValueError("need at least one normal sample")
        for i in range(len(rows[0])):
            col = [r[i] for r in rows]
            self.means.append(statistics.fmean(col))
            self.stds.append(statistics.pstdev(col) or 1.0)
        return self
    def score(self, text: str) -> float:
        if not self.means: raise ValueError("genome not trained")
        feats = payload_features(text)
        z = [abs(feats[i] - self.means[i]) / self.stds[i] for i in range(len(feats))]
        # Blend mean + worst dimension: one extreme attack signal should block
        # even when the other 14 dimensions look normal.
        return round(1 - math.exp(-(0.6 * statistics.fmean(z) + 0.4 * max(z)) / 2), 4)
    def decide(self, text: str, block_at: float = 0.7) -> dict:
        s = self.score(text)
        return {"score": s, "action": "BLOCK" if s >= block_at else "ALLOW"}

_NORMAL = ["GET /products?page=2", "POST /login user=om", "GET /orders/123",
           "search=shoes size=9", "GET /profile", "name=Om city=Pune"]
_ATTACKS = ["' OR 1=1 --", "<script>alert(1)</script>", "../../etc/passwd",
            "http://169.254.169.254/latest/meta-data/", "a; rm -rf /",
            "1 UNION SELECT password FROM users"]

def benchmark_genome(normal=None, attacks=None) -> dict:
    """Precision/recall/F1/FPR of the genome on labelled samples (CI gate)."""
    normal, attacks = normal or _NORMAL, attacks or _ATTACKS
    g = Genome().train(normal)
    tp = sum(g.score(a) >= 0.7 for a in attacks)
    fp = sum(g.score(s) >= 0.7 for s in normal)
    fn, tn = len(attacks) - tp, len(normal) - fp
    p = tp / (tp + fp) if tp + fp else 1.0
    r = tp / (tp + fn) if tp + fn else 1.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(p, 3),
            "recall": round(r, 3), "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0,
            "false_positive_rate": round(fp / max(len(normal), 1), 3)}

def coevolve(generations: int = 5) -> dict:
    """Red team mutates attacks; blue team retrains on what slipped through."""
    normal, attacks = list(_NORMAL), list(_ATTACKS)
    history = []
    for gen in range(generations):
        g = Genome().train(normal)
        blocked = [a for a in attacks if g.score(a) >= 0.7]
        history.append({"generation": gen + 1, "attacks": len(attacks),
                        "block_rate": round(len(blocked) / max(len(attacks), 1), 3)})
        # Blue: add missed-attack shapes to training as 'known-bad normaliser'
        # via threshold-free approach: widen normal variance is wrong, so
        # instead red mutates blocked ones and blue keeps genome; convergence
        # is measured, not faked.
        attacks = attacks + [v for a in blocked for v in mutate_payload(a)[:1]]
    return {"generations": history, "final_block_rate": history[-1]["block_rate"]}

# ------------------------------------------------------------------- Council
_REVIEWERS = [("security", {"security"}), ("correctness", {"correctness", "quality"}),
              ("compliance", {"compliance", "phishing", "accessibility"})]

def council_review(result: ReviewResult) -> dict:
    """Deterministic multi-reviewer council + fact-checker.

    Each reviewer votes only inside its category; the fact-checker drops
    findings anchored to files not in the diff (invented-finding guard).
    """
    valid_paths = {f.path for f in result.files}
    kept = [f for f in result.findings if f.path in valid_paths]
    dropped = len(result.findings) - len(kept)
    votes = {}
    for name, cats in _REVIEWERS:
        mine = [f for f in kept if f.category in cats]
        votes[name] = ("request_changes" if any(f.severity.rank >= 4 for f in mine)
                       else "comment" if mine else "approve")
    verdict = ("request_changes" if "request_changes" in votes.values()
               else "comment" if "comment" in votes.values() else "approve")
    return {"votes": votes, "verdict": verdict,
            "fact_check": {"kept": len(kept), "dropped_invented": dropped}}

def reasoning_tree(finding) -> dict:
    """Auditable per-finding reasoning tree (why flagged, how to fix/verify)."""
    return {"finding": f"{finding.rule_id} {finding.title}",
            "where": f"{finding.path}:{finding.line}",
            "children": [
                {"step": "evidence", "detail": redact(finding.snippet)[:160]},
                {"step": "risk", "detail": finding.message},
                {"step": "fix", "detail": finding.suggestion},
                {"step": "verify", "detail": "re-scan: finding gone, no suppression, tests pass"},
            ]}

# ------------------------------------------------------------- Template fixes
_FIXES = [
    (re.compile(r"\beval\s*\("), "ast.literal_eval(", "SEC002"),
    (re.compile(r"hashlib\.md5\s*\("), "hashlib.sha256(", "SEC006"),
    (re.compile(r"hashlib\.sha1\s*\("), "hashlib.sha256(", "SEC006"),
    (re.compile(r"verify\s*=\s*False"), "verify=True", "SEC008"),
    (re.compile(r"shell\s*=\s*True"), "shell=False", "SEC003"),
    (re.compile(r"\.innerHTML\s*="), ".textContent =", "SEC007"),
    (re.compile(r"==\s*None\b"), "is None", "BUG003"),
    (re.compile(r"!=\s*None\b"), "is not None", "BUG003"),
    (re.compile(r"yaml\.load\s*\(([^)]*)\)"), r"yaml.safe_load(\1)", "SEC004"),
    (re.compile(r"rejectUnauthorized\s*:\s*false"), "rejectUnauthorized: true", "SEC008"),
]

def autofix_text(path: str, text: str) -> dict:
    """Template auto-fix as a DRY-RUN unified diff. Never writes the file."""
    # Line-wise, skipping prose/docstrings: "never eval()" in a
    # docstring must not be rewritten (real-project false positive).
    from types import SimpleNamespace
    lines = text.splitlines()
    prose = _prose_lines(path, [SimpleNamespace(content=l) for l in lines])
    counts: dict[str, int] = {}
    out_lines = []
    for i, line in enumerate(lines):
        if i not in prose:
            for pat, repl, rid in _FIXES:
                line, n = pat.subn(repl, line)
                if n: counts[rid] = counts.get(rid, 0) + n
        out_lines.append(line)
    fixed = "\n".join(out_lines) + ("\n" if text.endswith("\n") else "")
    applied = [{"rule_id": rid, "replacements": n} for rid, n in counts.items()]
    diff = "".join(difflib.unified_diff(text.splitlines(keepends=True),
                                        fixed.splitlines(keepends=True),
                                        fromfile=f"a/{path}", tofile=f"b/{path}"))
    return {"path": path, "applied": applied, "dry_run_diff": diff,
            "note": "human applies after review; then run --verify-after gate"}

# ---------------------------------------------------------------- Whole scan
_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
_SCAN_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".html", ".java", ".go", ".rb",
             ".php", ".c", ".cpp", ".cs", ".rs", ".md", ".json", ".yml", ".yaml", ".sh"}

def scan_path(root: str, config: Config | None = None, max_files: int = 2000) -> ReviewResult:
    """SAST over a whole folder (not just a diff), read-only, offline."""
    config = replace(config or Config(), require_tests=False,
                     max_file_additions=10 ** 9)
    base = Path(root)
    files: list[FileDiff] = []
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if p.suffix.lower() not in _SCAN_EXT or len(files) >= max_files: continue
            try:
                if p.stat().st_size > 512_000: continue
                text = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rel = str(p.relative_to(base)) if base.is_dir() else name
            fd = FileDiff(path=rel, is_new=True)
            fd.lines = [DiffLine("add", line, new_lineno=i + 1)
                        for i, line in enumerate(text.splitlines())]
            files.append(fd)
    findings = run_rules(files, config)
    risk = min(100, sum(f.severity.weight for f in findings))
    verdict = ("request_changes" if any(f.severity.rank >= 4 for f in findings)
               else "comment" if findings else "approve")
    return ReviewResult(files=files, findings=findings, risk_score=risk,
                        verdict=verdict,
                        summary=f"Scanned {len(files)} file(s) under {root}: "
                                f"{len(findings)} finding(s); risk {risk}/100.")

def posture_score(result: ReviewResult) -> dict:
    """Security posture from findings only (100 = clean)."""
    by_cat: dict[str, int] = {}
    for f in result.findings: by_cat[f.category] = by_cat.get(f.category, 0) + 1
    return {"posture": 100 - result.risk_score, "risk": result.risk_score,
            "verdict": result.verdict, "findings_by_category": by_cat}

# ------------------------------------------------------- External tool ingest
def ingest_semgrep(data: dict) -> list[Finding]:
    out = []
    for r in data.get("results", []):
        sev = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM}.get(
            str(r.get("extra", {}).get("severity", "")).upper(), Severity.LOW)
        out.append(Finding("SEMGREP", str(r.get("check_id", "semgrep")), sev,
                           "security", str(r.get("path", "")), 
                           (r.get("start") or {}).get("line"),
                           str(r.get("extra", {}).get("message", ""))[:300],
                           "Fix per Semgrep guidance; verify with PatchGuard gate.",
                           source="semgrep"))
    return out

def ingest_nuclei(records) -> list[Finding]:
    out = []
    for r in records:
        sev = {"critical": Severity.CRITICAL, "high": Severity.HIGH,
               "medium": Severity.MEDIUM, "low": Severity.LOW}.get(
                   str((r.get("info") or {}).get("severity", "")).lower(), Severity.INFO)
        out.append(Finding("NUCLEI", str((r.get("info") or {}).get("name", "nuclei")),
                           sev, "security", str(r.get("matched-at", "")), None,
                           str(r.get("template-id", "")), "Patch the exposed service; re-scan.",
                           source="nuclei"))
    return out

# ------------------------------------------------------------ RASP + sandbox
def rasp_snippet(language: str = "js") -> str:
    """Original drop-in request shield text (generated, not a daemon)."""
    patterns = r"/(\.\.\/|union\s+select|or\s+1=1|<script|169\.254\.169\.254|;\s*rm\s)/i"
    if language == "py":
        return ("# PatchGuard RASP shield (original, zero-dependency)\n"
                "import re\n"
                f"_BAD = re.compile(r\"(\\.\\./|union\\s+select|or\\s+1=1|<script|169\\.254\\.169\\.254|;\\s*rm\\s)\", re.I)\n"
                "def patchguard_shield(payload: str) -> bool:\n"
                "    return _BAD.search(payload or '') is None  # False -> block with 403\n")
    return ("// PatchGuard RASP shield (original, zero-dependency)\n"
            f"const BAD = {patterns};\n"
            "module.exports = (req, res, next) => {\n"
            "  const blob = JSON.stringify({q: req.query, b: req.body, u: req.url});\n"
            "  if (BAD.test(blob)) return res.status(403).json({error: 'blocked'});\n"
            "  next();\n};\n")

def sandbox_plan(root: str) -> dict:
    """Detect framework + propose sandbox Dockerfile. Executes nothing."""
    base = Path(root)
    names = {p.name for p in base.iterdir()} if base.is_dir() else set()
    if "package.json" in names:
        fw, docker = "node", "FROM node:20-alpine\nWORKDIR /app\nCOPY . .\nRUN npm ci --ignore-scripts || npm install --ignore-scripts\nUSER node\nCMD [\"npm\",\"start\"]\n"
    elif names & {"requirements.txt", "pyproject.toml", "Pipfile"}:
        fw, docker = "python", "FROM python:3.12-slim\nWORKDIR /app\nCOPY . .\nRUN pip install --no-cache-dir -r requirements.txt 2>/dev/null || pip install --no-cache-dir .\nUSER nobody\nCMD [\"python\",\"-m\",\"http.server\",\"8000\"]\n"
    else:
        fw, docker = "unknown", "FROM alpine:3.20\nWORKDIR /app\nCOPY . .\nUSER nobody\nCMD [\"sh\"]\n"
    return {"framework": fw, "has_dockerfile": "Dockerfile" in names,
            "proposed_dockerfile": None if "Dockerfile" in names else docker,
            "note": "plan only — PatchGuard does not build/run containers"}

def network_inventory_analysis(inventory: list[dict]) -> dict:
    """Analyse a supplied host/port inventory offline (no network probing)."""
    risky = {22: "SSH", 23: "Telnet", 3306: "MySQL", 5432: "Postgres",
             6379: "Redis", 27017: "MongoDB", 3389: "RDP"}
    findings = []
    for host in inventory:
        addr = str(host.get("host", ""))
        if _CLOUD_METADATA.search(addr):
            findings.append({"host": addr, "issue": "cloud metadata address in inventory — SSRF target"})
        for port in host.get("open_ports", []):
            if int(port) in risky:
                findings.append({"host": addr, "port": int(port),
                                 "issue": f"{risky[int(port)]} exposed — restrict to private network/VPN"})
    return {"hosts": len(inventory), "findings": findings,
            "mode": "offline inventory analysis; no ports were probed"}

def watch_snapshot(root: str) -> dict:
    """File-state snapshot for a watch/auto-heal loop (hashes, read-only)."""
    base = Path(root)
    snap = {}
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for name in filenames:
            p = Path(dirpath) / name
            try:
                snap[str(p.relative_to(base))] = hashlib.sha256(p.read_bytes()).hexdigest()[:16]
            except OSError:
                continue
    return snap

def watch_diff(before: dict, after: dict) -> dict:
    return {"added": sorted(set(after) - set(before)),
            "removed": sorted(set(before) - set(after)),
            "changed": sorted(k for k in set(before) & set(after) if before[k] != after[k])}
