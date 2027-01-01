from __future__ import annotations
import re
from dataclasses import dataclass
from .models import FileDiff, Finding, Severity

@dataclass(frozen=True)
class Rule:
    rule_id: str; title: str; severity: Severity; category: str
    pattern: re.Pattern; message: str; suggestion: str
    extensions: tuple[str, ...] = ()  # empty = all
    confidence: float = 0.9

def _r(rid, title, sev, cat, pat, msg, sug, ext=(), conf=0.9):
    return Rule(rid, title, sev, cat, re.compile(pat), msg, sug, ext, conf)

PY = (".py",); JS = (".js",".jsx",".ts",".tsx",".mjs")
RULES: list[Rule] = [
 _r("SEC001","Hardcoded secret",Severity.CRITICAL,"security",
    r"""(?i)(api[_-]?key|secret|password|passwd|token)\s*=\s*['"][^'"]{8,}['"]""",
    "A credential-looking literal is committed in code.",
    "Move it to an environment variable / secret store and rotate the exposed value."),
 _r("SEC002","Dynamic code execution",Severity.CRITICAL,"security",
    r"\b(eval|exec)\s*\(", "eval/exec executes arbitrary code.",
    "Replace with a safe parser or explicit dispatch table.", PY),
 _r("SEC003","Shell injection risk",Severity.HIGH,"security",
    r"shell\s*=\s*True|os\.system\s*\(|child_process.*exec\s*\(",
    "Command runs through a shell; unsanitised input can inject commands.",
    "Pass an argument list without a shell and validate inputs."),
 _r("SEC004","Unsafe deserialization",Severity.HIGH,"security",
    r"pickle\.loads?\s*\(|yaml\.load\s*\((?!.*Loader\s*=\s*yaml\.SafeLoader)|marshal\.loads?\s*\(",
    "Deserializing untrusted data can execute code.",
    "Use JSON, or yaml.safe_load, and never unpickle untrusted bytes.", PY),
 _r("SEC005","SQL built by string formatting",Severity.HIGH,"security",
    r"""(?i)(execute|executemany|query)\s*\(\s*(f['"]|['"].*['"]\s*[%+]|.*\.format\s*\()""",
    "SQL appears to be built by string interpolation — injection risk.",
    "Use parameterised queries with placeholders."),
 _r("SEC006","Weak hash for security",Severity.MEDIUM,"security",
    r"hashlib\.(md5|sha1)\s*\(|createHash\(\s*['\"](md5|sha1)['\"]",
    "MD5/SHA-1 are broken for security purposes.",
    "Use SHA-256+ for integrity, and a password KDF (argon2/bcrypt) for passwords."),
 _r("SEC007","XSS sink",Severity.HIGH,"security",
    r"dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\(",
    "Raw HTML injection sink; unescaped data becomes XSS.",
    "Render text nodes, or sanitise with a vetted sanitizer before inserting HTML.", JS),
 _r("SEC008","TLS verification disabled",Severity.HIGH,"security",
    r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureRequestWarning",
    "TLS certificate verification is disabled — MITM risk.",
    "Keep verification on; fix the certificate chain instead."),
 _r("SEC009","Insecure randomness",Severity.MEDIUM,"security",
    r"random\.(random|randint|choice)\s*\(|Math\.random\s*\(",
    "Non-cryptographic RNG; unsafe for tokens/IDs/secrets.",
    "Use secrets (Python) / crypto.randomUUID or getRandomValues (JS) for security values.", (), 0.65),
 _r("BUG001","Bare except swallows errors",Severity.MEDIUM,"correctness",
    r"^\s*except\s*:\s*$|except\s+Exception\s*:\s*pass",
    "Bare/broad except hides real failures including KeyboardInterrupt.",
    "Catch the specific exception and log or re-raise.", PY),
 _r("BUG002","Mutable default argument",Severity.MEDIUM,"correctness",
    r"def\s+\w+\([^)]*=\s*(\[\]|\{\}|set\(\))",
    "Mutable default is shared across calls — classic state-leak bug.",
    "Default to None and create the container inside the function.", PY),
 _r("BUG003","Equality with None/True/False",Severity.LOW,"correctness",
    r"(==|!=)\s*(None|True|False)\b",
    "== against a singleton can be overridden by __eq__.",
    "Use `is` / `is not`.", PY),
 _r("BUG004","Async call not awaited (heuristic)",Severity.MEDIUM,"correctness",
    r"^\s*(?!await\b|return\b|yield\b)[\w.]+\.(fetch|save|send|commit|delete|update)\s*\(",
    "Looks like an async/IO call whose result is discarded.",
    "Await it, or handle the returned promise explicitly.", (), 0.5),
 _r("QUAL001","Debug output left in",Severity.LOW,"quality",
    r"^\s*(print|console\.log|debugger)\b",
    "Debug output in shipped code leaks data and noise.",
    "Use structured logging at the right level, or remove it.", (), 0.7),
 _r("QUAL002","Unresolved TODO/FIXME",Severity.INFO,"quality",
    r"\b(TODO|FIXME|XXX|HACK)\b",
    "New TODO/FIXME added without (visible) tracking.",
    "Link an issue ID so it does not rot.", (), 0.8),
 _r("QUAL003","Very long line",Severity.INFO,"quality",
    r"^.{161,}$", "Line exceeds 160 characters; hard to review.",
    "Wrap it or extract a named value.", (), 0.9),
]

TEST_HINTS = ("test_", "_test.", ".test.", ".spec.", "/tests/", "tests/")
CODE_EXT = (".py",".js",".jsx",".ts",".tsx",".java",".go",".rb",".php",".c",".cpp",".cs",".rs")

_SECRET_VALUE = re.compile(r"""(?i)((?:api[_-]?key|secret|password|passwd|token)\s*=\s*)['"][^'"]*['"]""")
def redact(content: str) -> str:
    """Never echo a credential value back into a PR comment/report."""
    return _SECRET_VALUE.sub(r'\1"<redacted>"', content)

def _is_comment(content: str) -> bool:
    s = content.strip()
    return s.startswith(("#", "//", "*", "/*"))

def run_rules(files: list[FileDiff], config) -> list[Finding]:
    findings: list[Finding] = []
    for f in files:
        if f.is_binary or f.is_deleted or config.ignored(f.path):
            continue
        for line in f.added_lines:
            for rule in RULES:
                if rule.rule_id in config.disabled_rules: continue
                if rule.extensions and not f.path.endswith(rule.extensions): continue
                if rule.rule_id != "QUAL002" and _is_comment(line.content): continue
                if rule.pattern.search(line.content):
                    findings.append(Finding(rule.rule_id, rule.title, rule.severity, rule.category,
                        f.path, line.new_lineno, rule.message, rule.suggestion,
                        snippet=redact(line.content.strip())[:200], confidence=rule.confidence))
        if f.additions > config.max_file_additions:
            findings.append(Finding("QUAL004","Very large file change",Severity.MEDIUM,"quality",
                f.path, None,
                f"{f.additions} lines added in one file (limit {config.max_file_additions}); review quality drops sharply at this size.",
                "Split into smaller, separately reviewable changes.", confidence=1.0))
    if config.require_tests and "QUAL005" not in config.disabled_rules:
        code = [f for f in files if f.path.endswith(CODE_EXT) and not f.is_deleted
                and not any(h in f.path for h in TEST_HINTS) and f.additions > 0]
        tests = [f for f in files if any(h in f.path for h in TEST_HINTS)]
        if code and not tests:
            findings.append(Finding("QUAL005","Code changed without tests",Severity.MEDIUM,"quality",
                code[0].path, None,
                f"{len(code)} code file(s) changed but no test file was touched.",
                "Add or update tests covering the new behaviour.", confidence=0.85))
    findings.sort(key=lambda x: (-x.severity.rank, x.path, x.line or 0))
    return findings
