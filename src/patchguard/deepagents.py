"""PatchGuard deep agents — planner + 10 specialists + council + fact-check.

Pure stdlib, offline, deterministic.  This is a structured multi-agent
review pipeline (no LLM, no network):

  Planner        reads the diff, classifies files/risk areas, assigns tasks
  10 specialists each scan added lines with their own rule set
  Fact-checker   re-verifies every claimed finding against the actual diff
                 (evidence line exists, pattern re-matches, not a comment,
                 not a duplicate) and drops / downgrades anything unproven
  Council        every specialist votes on the verdict; per-finding quorum
                 counts corroborating specialists (+ optional ML vote when
                 trained weights already exist on disk — never trains here)
  Reasoning tree planner -> specialists -> fact-check -> council -> verdict,
                 plus a claim/evidence/counter-consideration tree per finding

Entry point: ``run_agents(diff_text) -> dict`` (JSON-serialisable).
"""
from __future__ import annotations

import re

from .diff import parse_diff

SEVERITY_WEIGHT = {"critical": 40, "high": 25, "medium": 10, "low": 3,
                   "info": 1}
_SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

_SECRET_RE = re.compile(
    r"((?:api[_-]?key|password|passwd|secret|token|private[_-]?key)"
    r"\s*=\s*)['\"][^'\"]*['\"]", re.I)
_LONG_TOKEN_RE = re.compile(r"\b[A-Za-z0-9_\-]{24,}\b")


def redact(snippet: str) -> str:
    """Never echo a secret value back in evidence snippets."""
    out = _SECRET_RE.sub(r"\1'<redacted>'", snippet.strip())
    return _LONG_TOKEN_RE.sub("<redacted>", out)[:160]


# ------------------------------------------------------------- specialists
# Each rule: (rule_id, title, severity, regex, message, suggestion, confidence)
# Patterns are deliberately safe-variant aware (shell=False, literal_eval,
# safe_load, verify=True, parameterised SQL, environ secrets do not match).
class Specialist:
    def __init__(self, name, focus, rules, file_hint=None):
        self.name, self.focus, self.rules = name, focus, rules
        self.file_hint = file_hint  # optional regex; None = all files
        self.compiled = [(r[0], r[1], r[2], re.compile(r[3], re.I),
                          r[4], r[5], r[6]) for r in rules]

    def applies_to(self, path: str) -> bool:
        return self.file_hint is None or bool(re.search(self.file_hint, path))

    def scan(self, files) -> list[dict]:
        findings = []
        for f in files:
            if f.is_binary or f.is_deleted or not self.applies_to(f.path):
                continue
            for line in f.added_lines:
                content = line.content
                stripped = content.strip()
                if not stripped or stripped.startswith(("#", "//", "*")):
                    continue
                for rule_id, title, sev, rx, msg, fix, conf in self.compiled:
                    if rx.search(content):
                        findings.append({
                            "agent": self.name, "rule_id": rule_id,
                            "title": title, "severity": sev,
                            "category": self.focus, "path": f.path,
                            "line": line.new_lineno, "message": msg,
                            "suggestion": fix, "confidence": conf,
                            "evidence": redact(content),
                            "_pattern": rx.pattern,
                        })
        return findings


def _specialists() -> list[Specialist]:
    return [
        Specialist("security", "security", [
            ("DA-SEC-01", "Code execution via eval/exec", "critical",
             r"(?<![\w.])eval\s*\(|(?<![\w.])exec\s*\(",
             "eval/exec runs arbitrary code from its input.",
             "Use ast.literal_eval or a strict parser.", 0.95),
            ("DA-SEC-02", "Shell command execution", "critical",
             r"os\.system\s*\(|os\.popen\s*\(|shell\s*=\s*True",
             "Shell execution enables command injection.",
             "Pass an argv list with shell=False.", 0.92),
            ("DA-SEC-03", "Unsafe deserialization", "high",
             r"pickle\.loads?\s*\(|marshal\.loads?\s*\(|yaml\.load\s*\((?![^)]*safe)",
             "Deserializing untrusted data can execute code.",
             "Use json or yaml.safe_load.", 0.9),
            ("DA-SEC-04", "TLS verification disabled", "high",
             r"verify\s*=\s*False|check_hostname\s*=\s*False",
             "Disabling TLS verification allows MITM attacks.",
             "Keep verify=True with a proper CA bundle.", 0.93),
        ]),
        Specialist("secrets", "secrets", [
            ("DA-SEC-10", "Hardcoded secret", "critical",
             r"\b(api[_-]?key|password|passwd|secret|private[_-]?key|token)"
             r"\s*=\s*['\"][^'\"]{3,}['\"]",
             "A credential is committed in source.",
             "Load it from the environment / a secret manager and rotate it.",
             0.9),
            ("DA-SEC-11", "Possible embedded private key", "critical",
             r"BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY",
             "Private key material in the diff.",
             "Remove, rotate, and store in a secret manager.", 0.98),
        ]),
        Specialist("injection", "injection", [
            ("DA-INJ-01", "SQL built by string formatting", "critical",
             r"\.(execute|query|raw)\s*\(\s*f['\"]|"
             r"\.(execute|query|raw)\s*\([^)]*['\"]\s*\+|"
             r"\.(execute|query|raw)\s*\([^)]*['\"]\s*%\s*[\w(]|"
             r"\.(execute|query|raw)\s*\([^)]*\.format\s*\(",
             "Interpolating values into SQL enables SQL injection.",
             "Use parameterised queries (%s / ? placeholders).", 0.9),
            ("DA-INJ-02", "DOM XSS sink", "high",
             r"innerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML",
             "Assigning untrusted HTML enables XSS.",
             "Use textContent or a sanitizer.", 0.85),
            ("DA-INJ-03", "Path traversal risk", "medium",
             r"open\s*\([^)]*(request\.|user|input|sys\.argv)|"
             r"os\.path\.join\([^)]*(request\.|user_input)",
             "User-controlled path without normalisation check.",
             "Resolve the path and confine it to a base directory.", 0.6),
        ]),
        Specialist("crypto", "cryptography", [
            ("DA-CRY-01", "Weak hash (MD5/SHA1)", "high",
             r"\b(md5|sha1)\s*\(",
             "MD5/SHA1 are broken for security use.",
             "Use SHA-256+; for passwords use bcrypt/argon2/PBKDF2.", 0.85),
            ("DA-CRY-02", "Insecure randomness for security value", "medium",
             r"\brandom\.(random|randint|choice|getrandbits)\s*\(",
             "random module is predictable.",
             "Use the secrets module for tokens/ids.", 0.7),
            ("DA-CRY-03", "Plain HTTP endpoint", "medium",
             r"['\"]http://(?!localhost|127\.0\.0\.1)",
             "Plain HTTP exposes traffic in transit.",
             "Use HTTPS.", 0.75),
        ]),
        Specialist("auth_access", "auth", [
            ("DA-AUTH-01", "Auth check bypassed / hardcoded admin", "critical",
             r"is[_-]?admin\s*=\s*True|skip[_-]?auth|auth\w*\s*=\s*False|"
             r"login_required\s*=\s*False|AllowAny",
             "Authorization appears disabled or hardcoded.",
             "Derive rights from the authenticated principal.", 0.8),
            ("DA-AUTH-02", "Debug mode enabled", "high",
             r"debug\s*=\s*True|DEBUG\s*=\s*True",
             "Debug mode can leak stack traces / consoles.",
             "Disable debug outside local development.", 0.85),
            ("DA-AUTH-03", "World-writable permissions", "high",
             r"chmod\s*\([^)]*0o777|0o777",
             "0o777 makes files world-writable.",
             "Use least-privilege modes (e.g. 0o600/0o755).", 0.9),
        ]),
        Specialist("dependencies", "supply_chain", [
            ("DA-DEP-01", "Unpinned dependency", "medium",
             r"^\s*[-+]?\s*[A-Za-z0-9_.\-]+\s*(>=|~=|>|$)(?![^#]*==)",
             "Unpinned versions make builds non-reproducible.",
             "Pin exact versions (==) with hashes where possible.", 0.45),
            ("DA-DEP-02", "Install from URL / git HEAD", "medium",
             r"pip install\s+.*(https?://|git\+)|npm install\s+https?://",
             "Installing directly from a URL bypasses registry checks.",
             "Use the package registry with pinned versions.", 0.7),
        ], file_hint=r"(requirements.*\.txt|pyproject\.toml|package\.json|"
                     r"Pipfile|Gemfile|\.ya?ml)$"),
        Specialist("performance", "performance", [
            ("DA-PERF-01", "Possible N+1 / query in loop marker", "medium",
             r"for\s+\w+\s+in\s+.*:\s*$",
             "Loop header — fact-checker/council weigh this only with a "
             "query call nearby.",
             "Batch queries outside loops.", 0.3),
            ("DA-PERF-02", "Blocking sleep / sync wait", "low",
             r"time\.sleep\s*\(\s*[1-9]|Thread\.sleep",
             "Blocking sleep stalls the worker.",
             "Use async waiting / backoff with a cap.", 0.6),
            ("DA-PERF-03", "Unbounded read into memory", "medium",
             r"\.read\s*\(\s*\)|readlines\s*\(\s*\)",
             "Reading a whole file/stream unbounded risks OOM.",
             "Stream in chunks or cap the size.", 0.55),
        ]),
        Specialist("reliability", "reliability", [
            ("DA-REL-01", "Bare except / swallowed error", "medium",
             r"except\s*:|except\s+Exception\s*:\s*pass|catch\s*\([^)]*\)\s*\{\s*\}",
             "Swallowed errors hide failures.",
             "Catch specific exceptions and log/handle them.", 0.8),
            ("DA-REL-02", "Network call without timeout", "medium",
             r"requests\.(get|post|put|delete)\s*\((?![^)]*timeout)",
             "No timeout: a hung peer hangs this process.",
             "Pass timeout=... to every network call.", 0.75),
            ("DA-REL-03", "Mutable default argument", "medium",
             r"def\s+\w+\([^)]*=\s*(\[\]|\{\})",
             "Mutable defaults are shared across calls.",
             "Default to None and create inside.", 0.9),
        ]),
        Specialist("quality", "quality", [
            ("DA-QUAL-01", "Debug print left in code", "low",
             r"(?<![\w.])print\s*\(|console\.log\s*\(",
             "Debug output in production code.",
             "Use structured logging.", 0.65),
            ("DA-QUAL-02", "TODO/FIXME marker", "info",
             r"\b(TODO|FIXME|XXX|HACK)\b",
             "Unfinished-work marker added.",
             "Resolve it or file a tracked issue.", 0.9),
            ("DA-QUAL-03", "Very long line", "low",
             r"^.{161,}$",
             "Line over 160 characters hurts readability.",
             "Wrap the line.", 0.95),
        ]),
        Specialist("testing_privacy", "testing_privacy", [
            ("DA-TEST-01", "Assertion-free / trivial test", "low",
             r"assert\s+True\b|assertTrue\(\s*True\s*\)",
             "A test that always passes proves nothing.",
             "Assert on real behaviour.", 0.85),
            ("DA-PRIV-01", "Logging possible personal data", "medium",
             r"(log|logger|print|console\.log)[^\n]*"
             r"(password|aadhaar|ssn|credit[_-]?card|otp\b)",
             "Sensitive data may be written to logs.",
             "Redact secrets/PII before logging.", 0.7),
            ("DA-PRIV-02", "Personal data in URL query", "medium",
             r"['\"][^'\"]*[?&](password|token|otp|aadhaar)=",
             "Secrets/PII in URLs leak via logs and history.",
             "Send in headers/body over HTTPS.", 0.8),
        ]),
    ]


SPECIALIST_NAMES = [s.name for s in _specialists()]


# ------------------------------------------------------------------ planner
def plan(diff_text: str) -> dict:
    """Classify the diff and assign review tasks to specialists."""
    files = parse_diff(diff_text)
    tasks, risk_areas = [], set()
    for f in files:
        added = "\n".join(l.content for l in f.added_lines)
        kinds = []
        if re.search(r"(^|/)tests?/|test_.*\.py$|.*_test\.(py|go|js|ts)$",
                     f.path):
            kinds.append("test")
        if re.search(r"\.(py|js|ts|tsx|jsx|java|go|rb|php)$", f.path):
            kinds.append("code")
        if re.search(r"(requirements.*\.txt|pyproject\.toml|package\.json|"
                     r"\.ya?ml|Dockerfile)$", f.path):
            kinds.append("config_or_deps")
        if re.search(r"\.(md|rst|txt)$", f.path):
            kinds.append("docs")
        if re.search(r"auth|login|session|password|token|permission", f.path,
                     re.I):
            risk_areas.add("auth")
        if re.search(r"eval|exec|shell|pickle|execute\(|innerHTML", added):
            risk_areas.add("injection_or_execution")
        if re.search(r"api[_-]?key|secret|password\s*=", added, re.I):
            risk_areas.add("secrets")
        if re.search(r"requests\.|fetch\(|http", added):
            risk_areas.add("network")
        tasks.append({"path": f.path, "kinds": kinds or ["other"],
                      "additions": f.additions, "deletions": f.deletions,
                      "is_new": f.is_new, "is_deleted": f.is_deleted,
                      "assigned": [s.name for s in _specialists()
                                   if s.applies_to(f.path)]})
    order = ["security", "secrets", "injection", "crypto", "auth_access",
             "dependencies", "reliability", "performance", "quality",
             "testing_privacy"]
    return {"files": tasks, "file_count": len(files),
            "additions": sum(f.additions for f in files),
            "deletions": sum(f.deletions for f in files),
            "risk_areas": sorted(risk_areas),
            "specialist_order": order,
            "strategy": ("deep review: " + ", ".join(sorted(risk_areas)))
            if risk_areas else "standard review: no high-risk markers"}


# -------------------------------------------------------------- fact-checker
def fact_check(findings: list[dict], files) -> tuple[list[dict], list[dict]]:
    """Verify claims against the diff. Returns (verified, rejected).

    A finding survives only if: its path+line is a real added line, its
    pattern re-matches that exact line, and it is not a duplicate claim
    (same rule+path+line from the same agent).  Cross-agent duplicates of
    the same issue are merged and recorded as corroboration.
    """
    added = {(f.path, l.new_lineno): l.content
             for f in files for l in f.added_lines}
    verified, rejected, seen = [], [], {}
    for finding in findings:
        f = dict(finding)
        pattern = f.pop("_pattern", None)
        key = (f["path"], f["line"])
        claim = (f["rule_id"], f["path"], f["line"])
        reasons = []
        if key not in added:
            reasons.append("evidence line not present as an added line")
        elif pattern and not re.search(pattern, added[key], re.I):
            reasons.append("pattern does not re-match the evidence line")
        if claim in seen:
            reasons.append("duplicate claim")
        if reasons:
            f["verified"] = False
            f["rejection_reasons"] = reasons
            rejected.append(f)
            continue
        seen[claim] = f
        # Merge cross-agent corroboration on the same line+title family.
        merge_key = (f["path"], f["line"], f["severity"])
        existing = next((v for v in verified
                         if (v["path"], v["line"], v["severity"]) == merge_key
                         and v["rule_id"] != f["rule_id"]
                         and v["category"] in ("security", "injection",
                                               "secrets", "auth")
                         and f["category"] in ("security", "injection",
                                               "secrets", "auth")), None)
        if existing is not None:
            existing.setdefault("corroborated_by", []).append(
                {"agent": f["agent"], "rule_id": f["rule_id"]})
            existing["confidence"] = round(
                min(0.99, existing["confidence"] + 0.03), 3)
            continue
        f["verified"] = True
        f["evidence"] = redact(added[key])
        f.setdefault("corroborated_by", [])
        verified.append(f)
    verified.sort(key=lambda x: (-_SEV_RANK[x["severity"]], x["path"],
                                 x["line"] or 0, x["rule_id"]))
    return verified, rejected


# ------------------------------------------------------------------- council
def _ml_vote(files) -> dict | None:
    """Optional ML signal — only if trained weights already exist on disk.

    Never trains inside a review (that would be slow and surprising).
    """
    try:
        from . import mlmodels
        if not (mlmodels.DEFAULT_MODEL_DIR / mlmodels.MODEL_FILE).exists():
            return None
        ensemble = mlmodels.load_models()
    except Exception:
        return None
    scored = []
    for f in files:
        for line in f.added_lines:
            if line.content.strip():
                p = ensemble.predict(line.content)
                scored.append({"path": f.path, "line": line.new_lineno,
                               "probability": p["probability"],
                               "label": p["label"]})
    flagged = [s for s in scored if s["probability"] >= 0.5]
    return {"agent": "ml_ensemble", "lines_scored": len(scored),
            "lines_flagged": len(flagged), "flagged": flagged[:20]}


def council_vote(specialists, raw_by_agent, verified, ml=None) -> dict:
    """Every specialist votes; verdict needs the tally, not one loud agent."""
    votes = []
    for spec in specialists:
        mine = [f for f in verified if f["agent"] == spec.name]
        worst = max((_SEV_RANK[f["severity"]] for f in mine), default=0)
        if worst >= _SEV_RANK["high"]:
            vote = "request_changes"
        elif mine:
            vote = "comment"
        else:
            vote = "approve"
        votes.append({"agent": spec.name, "focus": spec.focus, "vote": vote,
                      "verified_findings": len(mine),
                      "raw_claims": len(raw_by_agent.get(spec.name, []))})
    tally = {v: sum(1 for x in votes if x["vote"] == v)
             for v in ("approve", "comment", "request_changes")}
    # A single verified critical/high finding blocks regardless of tally;
    # otherwise the majority decides.
    blocking = [f for f in verified
                if f["severity"] in ("critical", "high")
                and f["confidence"] >= 0.7]
    if blocking or tally["request_changes"] >= 2:
        verdict = "request_changes"
    elif verified or tally["comment"]:
        verdict = "comment"
    else:
        verdict = "approve"
    return {"votes": votes, "tally": tally, "verdict": verdict,
            "blocking_findings": len(blocking),
            "quorum": f"{len(votes)}/{len(votes)} specialists voted",
            "ml_vote": ml}


# ------------------------------------------------------------- reasoning tree
def _finding_tree(f: dict) -> dict:
    return {
        "claim": f"{f['rule_id']} {f['title']} at {f['path']}:{f['line']}",
        "children": [
            {"evidence": f["evidence"]},
            {"proposed_by": f["agent"],
             "corroborated_by": [c["agent"] for c in f.get("corroborated_by",
                                                           [])]},
            {"counter_consideration":
             "safe-variant patterns (shell=False, literal_eval, safe_load, "
             "verify=True, parameterised SQL, environ secrets) do not match "
             "this rule"},
            {"fact_check": "verified: added line exists and pattern "
                           "re-matches" if f.get("verified") else "rejected"},
            {"conclusion": f"{f['severity']} (confidence {f['confidence']}) — "
                           f"{f['suggestion']}"},
        ],
    }


def reasoning_tree(plan_: dict, specialists, verified, rejected,
                   council: dict) -> dict:
    return {
        "root": "PatchGuard deep-agent review",
        "children": [
            {"planner": {"strategy": plan_["strategy"],
                         "risk_areas": plan_["risk_areas"],
                         "files": [t["path"] for t in plan_["files"]]}},
            {"specialists": [{"agent": s.name, "focus": s.focus}
                             for s in specialists]},
            {"fact_checker": {"verified": len(verified),
                              "rejected": len(rejected),
                              "rejected_claims": [
                                  {"rule_id": r["rule_id"], "agent": r["agent"],
                                   "reasons": r.get("rejection_reasons", [])}
                                  for r in rejected]}},
            {"council": {"tally": council["tally"],
                         "verdict": council["verdict"],
                         "blocking_findings": council["blocking_findings"]}},
            {"finding_trees": [_finding_tree(f) for f in verified]},
        ],
    }


def tree_to_text(tree: dict, indent: int = 0) -> str:
    lines = []
    if isinstance(tree, dict):
        for key, value in tree.items():
            if isinstance(value, (dict, list)):
                lines.append("  " * indent + str(key))
                lines.append(tree_to_text(value, indent + 1))
            else:
                lines.append("  " * indent + f"{key}: {value}")
    elif isinstance(tree, list):
        for item in tree:
            lines.append(tree_to_text(item, indent))
    else:
        lines.append("  " * indent + str(tree))
    return "\n".join(x for x in lines if x)


# ---------------------------------------------------------------- entry point
def run_agents(diff_text: str, use_ml: bool = True) -> dict:
    """Run planner -> 10 specialists -> fact-checker -> council.

    Returns a JSON-serialisable dict. Deterministic and offline.
    """
    files = parse_diff(diff_text or "")
    plan_ = plan(diff_text or "")
    specialists = _specialists()
    raw_by_agent: dict[str, list[dict]] = {}
    raw: list[dict] = []
    for spec in specialists:
        claims = spec.scan(files)
        raw_by_agent[spec.name] = claims
        raw.extend(claims)
    verified, rejected = fact_check(raw, files)
    # Performance loop-header heuristic alone is not a finding: keep it only
    # when a query/network call shares the file (else it is noise).
    verified = [f for f in verified if f["rule_id"] != "DA-PERF-01" or any(
        re.search(r"\.(execute|query|get|post)\s*\(", l.content)
        for file in files if file.path == f["path"]
        for l in file.added_lines)]
    ml = _ml_vote(files) if use_ml else None
    council = council_vote(specialists, raw_by_agent, verified, ml=ml)
    risk = min(100, sum(SEVERITY_WEIGHT[f["severity"]] for f in verified))
    counts = {sev: sum(1 for f in verified if f["severity"] == sev)
              for sev in SEVERITY_WEIGHT}
    summary = (f"{plan_['file_count']} file(s), +{plan_['additions']}/"
               f"-{plan_['deletions']}; {len(specialists)} specialists made "
               f"{len(raw)} claim(s), fact-checker verified {len(verified)} "
               f"and rejected {len(rejected)}; council verdict "
               f"{council['verdict']} (tally {council['tally']}); "
               f"risk {risk}/100.")
    return {
        "verdict": council["verdict"],
        "risk_score": risk,
        "summary": summary,
        "plan": plan_,
        "specialists": [{"name": s.name, "focus": s.focus,
                         "raw_claims": len(raw_by_agent[s.name]),
                         "verified_findings": sum(
                             1 for f in verified if f["agent"] == s.name)}
                        for s in specialists],
        "findings": verified,
        "rejected_findings": rejected,
        "counts": counts,
        "council": council,
        "reasoning_tree": reasoning_tree(plan_, specialists, verified,
                                         rejected, council),
    }


__all__ = ["run_agents", "plan", "fact_check", "council_vote",
           "reasoning_tree", "tree_to_text", "redact", "SPECIALIST_NAMES"]
