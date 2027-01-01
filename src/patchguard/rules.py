from __future__ import annotations
import re
from dataclasses import dataclass
from .catalog import CATALOG
from .models import FileDiff, Finding, Severity

@dataclass(frozen=True)
class Rule:
    rule_id: str; title: str; severity: Severity; category: str
    pattern: re.Pattern; message: str; suggestion: str
    extensions: tuple[str, ...] = ()  # empty = all
    confidence: float = 0.9
    cwe: str = ''
    reference: str = ''

def _r(rid, title, sev, cat, pat, msg, sug, ext=(), conf=0.9):
    return Rule(rid, title, sev, cat, re.compile(pat), msg, sug, ext, conf)

PY = (".py",); JS = (".js",".jsx",".ts",".tsx",".mjs")
RULES: list[Rule] = [
 _r("SEC001","Hardcoded secret",Severity.CRITICAL,"security",
    r"""(?i)(api[_-]?key|secret|password|passwd|token)\s*=\s*['"][^'"]{8,}['"]""",
    "A credential-looking literal is committed in code.",
    "Move it to an environment variable / secret store and rotate the exposed value."),
 _r("SEC002","Dynamic code execution",Severity.CRITICAL,"security",
    r"(?<![\w.])(eval|exec)\s*\(", "eval/exec executes arbitrary code.",
    "Replace with a safe parser or explicit dispatch table.", PY),
 _r("SEC002B","Dynamic code execution (JS)",Severity.CRITICAL,"security",
    r"(?<![\w$.])eval\s*\(|new\s+Function\s*\(",
    "eval/Function executes arbitrary code (regex .exec() is not flagged).",
    "Replace with a safe parser or explicit dispatch table.", JS),
 _r("SEC003","Shell injection risk",Severity.HIGH,"security",
    r"shell\s*=\s*True|os\.system\s*\(|child_process.*exec\s*\(",
    "Command runs through a shell; unsanitised input can inject commands.",
    "Pass an argument list without a shell and validate inputs."),
 _r("SEC004","Unsafe deserialization",Severity.HIGH,"security",
    r"pickle\.loads?\s*\(|yaml\.load\s*\((?!.*Loader\s*=\s*yaml\.SafeLoader)|marshal\.loads?\s*\(",
    "Deserializing untrusted data can execute code.",
    "Use JSON, or yaml.safe_load, and never unpickle untrusted bytes.", PY),
 _r("SEC005","SQL built by string formatting",Severity.HIGH,"security",
    r"""(?i)(execute|executemany|query)\s*\(\s*(f['"]|['"].*['"]\s*[%+]|.*\.format\s*\()"""
    r"""|\b\w*(sql|query|stmt)\w*\s*=\s*(f['"]|['"][^'"]*['"]\s*[%+]|['"][^'"]*['"]\s*\.format\s*\()"""
    r"""|=\s*f['"]\s*(select|insert|update|delete|replace)\b"""
    r"""|=\s*['"]\s*(select|insert|update|delete|replace)\b[^'"]*['"]\s*([%+]|\.format\s*\()""",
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
    r"^\s*except\s*:|^\s*except\s+(Exception|BaseException)\s*:\s*pass\b",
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

_SEV={s.value:s for s in Severity}
RULES += [Rule(rid,title,_SEV[sev],cat,re.compile(pat),msg,fix,(),conf,cwe if cwe.startswith('CWE') else '', '' if cwe.startswith('CWE') else cwe)
          for rid,title,sev,cat,pat,msg,fix,cwe,conf in CATALOG]

TEST_HINTS = ("test_", "_test.", ".test.", ".spec.", "/tests/", "tests/")
CODE_EXT = (".py",".js",".jsx",".ts",".tsx",".java",".go",".rb",".php",".c",".cpp",".cs",".rs")

_SECRET_VALUE = re.compile(r"""(?i)((?:api[_-]?key|secret|password|passwd|token)\s*=\s*)['"][^'"]*['"]""")
_PAN=re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
_AADHAAR=re.compile(r"\b[2-9]\d{3}[ -]?\d{4}[ -]?(\d{4})\b")
_CARD=re.compile(r"\b(?:\d[ -]?){13,19}\b")
_TOKEN=re.compile(r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|sk_live_[A-Za-z0-9]{16,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})")
def redact(content: str) -> str:
    """Never echo credential/PII values back into a PR comment/report."""
    out=_SECRET_VALUE.sub(r'\1"<redacted>"', content)
    out=_TOKEN.sub("<redacted>",out); out=_PAN.sub("<redacted-pan>",out)
    out=_AADHAAR.sub(r"XXXX-XXXX-\1",out)
    return _CARD.sub("<redacted-card>",out)

def _is_comment(content: str) -> bool:
    s = content.strip()
    return s.startswith(("#", "//", "*", "/*"))

# Rules whose pattern describes executable code, not string content: match
# them against a "code view" (string literals blanked, trailing comment cut)
# so prose like "never eval()" in a docstring/string/comment cannot fire them.
# Content rules (secrets, URLs, phishing/gov copy, SQL f-strings, ...) still
# match the original line, because their evidence lives inside strings.
CODE_VIEW_RULES = {"SEC002","SEC002B","SEC003","SEC004","SEC006","SEC007",
    "SEC008","SEC009","SEC028","SEC030","SEC034","SEC040","SEC045","SEC053","SEC058",
    "BUG001","BUG002","BUG003","BUG004","QUAL001"}
# A real secret/PII leak is a leak even inside a comment or docstring.
ALWAYS_RULES = {"QUAL002","SEC001","SEC010","SEC011","SEC012","SEC013",
    "GOV007","GOV008","GOV009"}
_DOC_EXT = (".md",".markdown",".txt",".rst")
_STRING = re.compile(r"""'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`""")

def _code_view(content: str, path: str) -> str:
    view = _STRING.sub(lambda m: m.group(0)[0] + " " * max(0, len(m.group(0)) - 2) + m.group(0)[-1], content)
    marker = "#" if path.endswith(PY) else "//"
    idx = view.find(marker)
    return view[:idx] if idx >= 0 else view

def _prose_lines(path: str, lines) -> set[int]:
    """Indexes of added lines that are comments/docstrings/block comments.

    Tracks Python triple-quoted strings and /* */ blocks across consecutive
    added lines (whole-file additions and normal docstring edits alike).
    """
    prose: set[int] = set(); triple = None; block = False
    for i, line in enumerate(lines):
        s = line.content.strip()
        if triple:
            prose.add(i)
            if triple in s: triple = None
            continue
        if block:
            prose.add(i)
            if "*/" in s: block = False
            continue
        if _is_comment(line.content):
            prose.add(i)
            if s.startswith("/*") and "*/" not in s[2:]: block = True
            continue
        if path.endswith(PY):
            m = re.match(r"""^[rbfuRBFU]{0,2}('''|\"\"\")""", s)
            if m:
                prose.add(i)
                if s.count(m.group(1)) < 2: triple = m.group(1)
            else:
                # Triple-quoted string opened mid-line, e.g.
                # conn.executescript(""" ... """) -- the following lines
                # are string content, and the closing line must close
                # the string, not open a new one (real-project bug:
                # everything after such a block was treated as prose).
                for marker in ('"""', "'''"):
                    if s.count(marker) % 2 == 1:
                        triple = marker
                        break
    return prose

def _context_lines(path: str, lines) -> tuple[set[int], set[int]]:
    """(demo_lines, async_lines) indexes from function context.

    print() inside demo()/main()/__main__ is the program's intended
    output, not debug leftovers; a discarded .update()/.save() call is
    only an un-awaited-async suspect inside an async function (sync
    dict/file APIs share those names -- real-project false positive).
    """
    demo: set[int] = set(); asyncs: set[int] = set()
    stack: list = []  # [(name, indent, is_async)] -- nested defs included
    main_guard = None  # indent of `if __name__ == "__main__":`
    for i, line in enumerate(lines):
        content = line.content
        if not content.strip():
            if any(f[0] in ("demo", "main") for f in stack): demo.add(i)
            if stack and stack[-1][2]: asyncs.add(i)
            continue
        indent = len(content) - len(content.lstrip())
        if not content.lstrip().startswith("@"):
            while stack and indent <= stack[-1][1]:
                stack.pop()
        if main_guard is not None and indent <= main_guard:
            main_guard = None
        s = content.strip()
        m = re.match(r"(async\s+)?def\s+(\w+)\s*\(", s)
        if m:
            stack.append((m.group(2), indent, bool(m.group(1))))
        elif re.match(r"""if\s+__name__\s*==\s*['"]__main__['"]""", s):
            main_guard = indent
        elif path.endswith((".js", ".jsx", ".ts", ".tsx")):
            m = re.match(r"(async\s+)?function\s+(\w+)\s*\(", s)
            if m:
                stack.append((m.group(2), indent, bool(m.group(1))))
        if any(f[0] in ("demo", "main") for f in stack) \
                or main_guard is not None:
            demo.add(i)
        if stack and stack[-1][2]:
            asyncs.add(i)
    return demo, asyncs

def run_rules(files: list[FileDiff], config) -> list[Finding]:
    findings: list[Finding] = []
    for f in files:
        if f.is_binary or f.is_deleted or config.ignored(f.path):
            continue
        prose = _prose_lines(f.path, f.added_lines)
        demo_lines, async_lines = _context_lines(f.path, f.added_lines)
        js_async_file = (f.path.endswith((".js", ".jsx", ".ts", ".tsx"))
                         and any(re.search(r"\b(async|await|Promise)\b", l.content)
                                 for l in f.added_lines))
        for i, line in enumerate(f.added_lines):
            for rule in RULES:
                if rule.rule_id in config.disabled_rules: continue
                if rule.category in getattr(config,'disabled_categories',set()): continue
                if rule.extensions and not f.path.endswith(rule.extensions): continue
                if i in prose and rule.rule_id not in ALWAYS_RULES: continue
                # print() in demo()/main()/__main__ is intended output.
                if rule.rule_id == "QUAL001" and i in demo_lines: continue
                # Discarded-call heuristic only inside async context.
                if rule.rule_id == "BUG004" and i not in async_lines \
                        and not js_async_file: continue
                # Code-pattern rules do not fire on documentation prose.
                if rule.rule_id in CODE_VIEW_RULES and f.path.endswith(_DOC_EXT): continue
                if rule.rule_id == "QUAL003" and f.path.endswith(_DOC_EXT): continue
                target = _code_view(line.content, f.path) if rule.rule_id in CODE_VIEW_RULES else line.content
                if rule.pattern.search(target):
                    findings.append(Finding(rule.rule_id, rule.title, rule.severity, rule.category,
                        f.path, line.new_lineno, rule.message, rule.suggestion,
                        snippet=redact(line.content.strip())[:200], confidence=rule.confidence, cwe=rule.cwe, reference=rule.reference))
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
    findings += _file_level_checks(files, config)
    findings.sort(key=lambda x: (-x.severity.rank, x.path, x.line or 0))
    return findings


_COMMERCE=re.compile(r"(?i)(checkout|add to cart|buy now|place order|pay now|upi|razorpay|stripe|payment gateway)")
_OFFLINE=re.compile(r"(?i)(visit us|our store|our shop|opening hours|walk.?in|in-store|pickup from store)")
_FOOD=re.compile(r"(?i)(restaurant|cloud kitchen|food delivery|bakery|cafe|menu)")
def _file_level_checks(files, config):
    """Absence checks: commerce/offline pages must surface legally expected info.
    Only fires on added content in web/marketing files; prompts, not legal advice."""
    out=[]; disabled=config.disabled_rules
    web=[f for f in files if f.path.endswith((".html",".jsx",".tsx",".js",".ts",".md",".py")) and not f.is_deleted and not config.ignored(f.path)]
    for f in web:
        text="\n".join(l.content for l in f.added_lines)
        if not text: continue
        low=text.lower()
        def add(rid,title,sev,msg,fix,ref):
            if rid not in disabled and "compliance" not in getattr(config,"disabled_categories",set()):
                out.append(Finding(rid,title,sev,"compliance",f.path,None,msg,fix,confidence=0.6,reference=ref))
        if _COMMERCE.search(text):
            if "grievance" not in low: add("GOV031","No grievance officer/contact on commerce page",Severity.MEDIUM,"Selling online without grievance officer name/contact visible in added content.","Publish grievance officer name, email, phone; ack in 48h, resolve in 30 days (E-Commerce Rules).","Consumer E-Commerce Rules 2020")
            if "refund" not in low and "return" not in low: add("GOV032","No refund/return terms on commerce page",Severity.MEDIUM,"Checkout/payment added with no refund/return terms visible.","Publish refund, return, cancellation terms + timelines before payment.","Consumer E-Commerce Rules 2020")
            if "privacy" not in low: add("GOV051","No privacy notice linked on commerce page",Severity.MEDIUM,"Personal/payment data collected with no privacy notice visible.","Publish DPDP privacy notice: purpose, retention, rights, grievance.","DPDP Act 2023")
            if "terms" not in low: add("GOV033","No terms visible on commerce page",Severity.LOW,"Commerce flow without terms of sale visible.","Publish terms: price incl. taxes, delivery, liability, jurisdiction (fair).","Consumer Protection Act 2019")
        if _OFFLINE.search(text):
            if not re.search(r"(?i)(address|road|street|nagar|pin\s*code|\b\d{6}\b)",text): add("GOV038","Offline business page without address",Severity.MEDIUM,"Offline store page added without a findable physical address/PIN.","Show full address, PIN, phone, hours, map link.","Consumer/Shop Act norms")
            if not re.search(r"(?i)(licen[cs]e|gstin|fssai|shop act|trade licen)",text): add("GOV035","Offline business licence not displayed",Severity.LOW,"No Shop Act/trade/GST/FSSAI licence marker on offline business page.","Display applicable licence numbers at premises and website.","State Shop Act/GST/FSSAI")
        if _FOOD.search(text) and _COMMERCE.search(text) and "fssai" not in low:
            add("GOV036B","Food ordering without FSSAI licence display",Severity.HIGH,"Food ordering added with no FSSAI licence number visible.","Display 14-digit FSSAI licence on site/app and premises.","FSSAI Act")
    return out
