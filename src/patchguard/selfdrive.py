"""PatchGuard SelfDrive — autonomous scan / simulated-attack / fix loop.

Safety contract (the whole point of this module):

* The original source tree is only ever read.  All fixes are applied to a
  sandbox copy under ``<out_dir>/sandbox``.
* No network access, ever.  "Attack trials" are simulated payloads matched
  against code patterns in the sandbox copy; nothing is sent anywhere.
* Target code is never executed unless ``run_tests=True`` is passed
  explicitly, and then only ``python -m unittest`` inside the sandbox with
  a timeout and a stripped environment (no inherited secrets).
* The result always ends at ``awaiting_owner_approval`` with
  ``approval_gate.push_allowed == False``.  A human reviews ``patch_diff``
  and decides; SelfDrive never applies the patch to the original and
  never pushes anything.

Loop: scan (existing ``cyphex.scan_path`` SAST) -> simulated attack trials
per specialist -> deterministic template fixes in the sandbox -> re-scan /
re-attack, until a round applies no fix or ``max_rounds`` is reached.
"""
from __future__ import annotations

import ast as _ast
import difflib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from .rules import redact, _context_lines, _prose_lines

_IGNORE_DIRS = {".git", "node_modules", "__pycache__"}
_FIXABLE_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".html",
                ".java", ".go", ".rb", ".php", ".sh", ".yml", ".yaml", ".json"}
_PY = {".py"}
_JS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
_CORS_PLACEHOLDER = "https://REPLACE-WITH-YOUR-ORIGIN.example"
_SECRET_NAME = re.compile(r"(api[_-]?key|secret|password|passwd|token|private[_-]?key)", re.I)
_SECRET_NAME_EXCLUDE = re.compile(r"(url|path|file|name|type|header|endpoint|field|env)", re.I)
_SECRET_PLACEHOLDER = re.compile(
    r"(?i)^(changeme|change-me|example|placeholder|your[-_]|xxx+|test|dummy|sample|"
    r"redacted|none|null|todo|insert|replace)")

# ---------------------------------------------------------- attack specialists
# (name, title, [(simulated payload, sink regex), ...])
# Payloads are recorded and matched against code patterns only — they are
# never sent to any live target.
_SQL_SINK = (r"(?i)\.(execute|executemany|query|raw)\s*\(\s*(f['\"]|['\"][^'\"]*['\"]\s*[%+]|"
             r"[^)]*\.format\s*\()|\b\w*(sql|query|stmt)\w*\s*=\s*(f['\"]|['\"][^'\"]*['\"]\s*[%+])")
SPECIALISTS: list[tuple[str, str, list[tuple[str, str]]]] = [
    ("sqli", "SQL injection", [
        ("' OR 1=1 --", _SQL_SINK),
        ("1 UNION SELECT password FROM users--", _SQL_SINK),
    ]),
    ("xss", "Cross-site scripting", [
        ("<script>alert(1)</script>",
         r"\.innerHTML\s*\+?=|document\.write\s*\(|dangerouslySetInnerHTML"),
        ('"><svg onload=alert(1)>',
         r"\.innerHTML\s*\+?=|document\.write\s*\(|dangerouslySetInnerHTML"),
    ]),
    ("cmdi", "Command injection", [
        ("; rm -rf / #",
         r"os\.system\s*\(|os\.popen\s*\(|shell\s*=\s*True|child_process.*exec\s*\("),
        ("$(id)",
         r"os\.system\s*\(|os\.popen\s*\(|shell\s*=\s*True|subprocess\.\w+\([^)]*\+"),
    ]),
    ("ssrf", "Server-side request forgery", [
        ("http://169.254.169.254/latest/meta-data/",
         r"requests\.(get|post|put|delete|request)\s*\(\s*(?!['\"])|\burlopen\s*\(\s*(?!['\"])|"
         r"fetch\s*\(\s*(req\.|request\.|user)"),
        ("http://localhost:2375/version",
         r"requests\.(get|post|put|delete|request)\s*\([^)]*(request\.|user|input|url\s*\+)"),
    ]),
    ("ssti", "Server-side template injection", [
        ("{{7*7}}",
         r"render_template_string\s*\(|Template\s*\([^)]*(request\.|user|input|\+|\.format)|"
         r"from_string\s*\("),
        ("${7*7}",
         r"render_template_string\s*\(|jinja2?\.Template\s*\(|Template\s*\([^)]*\+"),
    ]),
    ("path", "Path traversal", [
        ("../../etc/passwd",
         r"open\s*\([^)]*(request\.|user|input|sys\.argv)|send_file\s*\([^)]*(request\.|user)|"
         r"os\.path\.join\([^)]*(request\.|user_input)"),
        ("..%2f..%2fetc%2fpasswd",
         r"open\s*\([^)]*(request\.|user|input|sys\.argv)|send_from_directory\s*\([^)]*request\."),
    ]),
    ("xxe", "XML external entity", [
        ('<!DOCTYPE x [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>',
         r"etree\.(parse|fromstring)\s*\(|minidom\.parse|xml\.sax|ElementTree\.(parse|fromstring)\s*\("),
        ('<!ENTITY xxe SYSTEM "http://169.254.169.254/">',
         r"lxml|etree\.XMLParser\s*\((?![^)]*resolve_entities\s*=\s*False)"),
    ]),
    ("auth", "Auth bypass / privilege escalation", [
        ('{"is_admin": true}',
         r"is[_-]?admin\s*=\s*True|skip[_-]?auth|login_required\s*=\s*False|AllowAny|"
         r"auth\w*\s*=\s*False"),
        ("Bearer forged-token",
         r"verify\s*=\s*False|debug\s*=\s*True|DEBUG\s*=\s*True"),
    ]),
    ("idor", "Insecure direct object reference", [
        ("/api/users/2 (another user's id)",
         r"\.get\(\s*id\s*=|filter_by\(\s*id\s*=|findById\(\s*req\.|get_object_or_404\([^)]*pk\s*="),
        ("id=1001 (incremented object id)",
         r"objects\.get\([^)]*(request\.|kwargs|pk)|findOne\(\s*\{\s*_id\s*:\s*req\."),
    ]),
    ("business_logic", "Business-logic / fraud flaws", [
        ("price=-100&quantity=999999",
         r"(?i)\b(price|amount|total|discount|quantity)\s*=\s*[^\n]*(request\.|req\.|input\s*\(|float\s*\()"),
        ("coupon applied 100x (replay)",
         r"(?i)\b(coupon|discount|promo)\w*\s*=\s*[^\n]*(request\.|req\.)"),
    ]),
]
AGENT_NAMES = [name for name, _title, _trials in SPECIALISTS]

_DEFAULT_MODEL_PRIORITY = ["logistic_regression", "random_forest_lite",
                           "mlp_neural_net", "naive_bayes", "decision_tree",
                           "isolation_anomaly"]


def _model_priority() -> tuple[list[str], dict]:
    """Order ML models by saved ensemble weight; never trains here."""
    try:
        from . import mlmodels
        path = mlmodels.DEFAULT_MODEL_DIR / mlmodels.MODEL_FILE
        weights = json.loads(path.read_text(encoding="utf-8")).get("weights", {})
        if weights:
            order = sorted(weights, key=lambda k: -float(weights[k]))
            return order, {"source": str(path),
                           "weights": {k: round(float(weights[k]), 4) for k in order}}
    except Exception:
        pass
    return list(_DEFAULT_MODEL_PRIORITY), {"source": "default order (no saved weights read)",
                                            "weights": {}}


# ------------------------------------------------------------------- sandbox
def _copy_to_sandbox(source: Path, sandbox: Path) -> tuple[list[str], list[str]]:
    """Copy source -> sandbox, ignoring VCS/deps/caches and symlinks.

    Returns (relative file paths copied, skipped symlink paths).
    The original is only read.
    """
    copied: list[str] = []
    skipped_links: list[str] = []
    if source.is_file():
        sandbox.mkdir(parents=True, exist_ok=True)
        if source.is_symlink():
            skipped_links.append(source.name)
        else:
            shutil.copy2(source, sandbox / source.name)
            copied.append(source.name)
        return copied, skipped_links
    for dirpath, dirnames, filenames in os.walk(source):
        dirnames[:] = sorted(d for d in dirnames if d not in _IGNORE_DIRS)
        base = Path(dirpath)
        # Do not descend into symlinked directories.
        for d in list(dirnames):
            if (base / d).is_symlink():
                skipped_links.append(str((base / d).relative_to(source)))
                dirnames.remove(d)
        rel_dir = base.relative_to(source)
        (sandbox / rel_dir).mkdir(parents=True, exist_ok=True)
        for name in sorted(filenames):
            src = base / name
            rel = str(rel_dir / name) if str(rel_dir) != "." else name
            if src.is_symlink():
                skipped_links.append(rel)
                continue
            shutil.copy2(src, sandbox / rel)
            copied.append(rel)
    return copied, skipped_links


def _read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > 1_000_000:
            return None
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


# ---------------------------------------------------------------------- scan
def _scan(sandbox: Path) -> list[dict]:
    """Scan the sandbox with the existing cyphex/engine rules (offline)."""
    try:
        from .cyphex import scan_path
        return [f.to_dict() for f in scan_path(str(sandbox)).findings]
    except Exception:
        pass
    # Fallback: rules directly over sandbox files.
    from .config import Config
    from .models import DiffLine, FileDiff
    from .rules import run_rules
    files = []
    for dirpath, dirnames, filenames in os.walk(sandbox):
        dirnames[:] = [d for d in dirnames if d not in _IGNORE_DIRS]
        for name in sorted(filenames):
            p = Path(dirpath) / name
            text = _read_text(p)
            if text is None:
                continue
            fd = FileDiff(path=str(p.relative_to(sandbox)), is_new=True)
            fd.lines = [DiffLine("add", line, new_lineno=i + 1)
                        for i, line in enumerate(text.splitlines())]
            files.append(fd)
    config = Config()
    config.require_tests = False
    config.max_file_additions = 10 ** 9
    return [f.to_dict() for f in run_rules(files, config)]


# ------------------------------------------------------------- attack trials
def _attack_trials(sandbox: Path, rel_files: list[str]) -> list[dict]:
    """Simulated payloads matched against code patterns. No live requests."""
    contents: list[tuple[str, list[str]]] = []
    for rel in rel_files:
        if Path(rel).suffix.lower() not in _FIXABLE_EXT:
            continue
        text = _read_text(sandbox / rel)
        if text is not None:
            contents.append((rel, text.splitlines()))
    trials: list[dict] = []
    for agent, title, payloads in SPECIALISTS:
        for payload, sink in payloads:
            rx = re.compile(sink)
            locations = []
            for rel, lines in contents:
                for i, line in enumerate(lines, 1):
                    stripped = line.strip()
                    if not stripped or stripped.startswith(("#", "//", "*")):
                        continue
                    if rx.search(line):
                        locations.append({"file": rel, "line": i})
                        if len(locations) >= 5:
                            break
                if len(locations) >= 5:
                    break
            trials.append({
                "agent": agent,
                "specialist": agent,
                "targets": title,
                "payload": payload,
                "simulated": True,
                "live_request": False,
                "matched": bool(locations),
                "outcome": ("vulnerable_pattern_present" if locations
                            else "no_vulnerable_pattern_found"),
                "locations": locations,
                "note": "simulated payload matched against code patterns only; "
                        "no live request was sent",
            })
    return trials


# --------------------------------------------------------------------- fixes
def _env_name(var: str) -> str:
    snake = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", var)
    return re.sub(r"[^A-Za-z0-9]+", "_", snake).strip("_").upper()


def _secret_replacement(ext: str, var: str) -> str:
    env = _env_name(var)
    if ext in _JS:
        return f"process.env.{env}"
    if ext == ".java":
        return f'System.getenv("{env}")'
    if ext == ".go":
        return f'os.Getenv("{env}")'
    if ext == ".rb":
        return f'ENV.fetch("{env}", "")'
    if ext == ".php":
        return f'getenv("{env}")'
    if ext == ".sh":
        return f'"${{{env}:-}}"'
    return f'os.environ.get("{env}", "")'


def _fix_line(rel: str, ext: str, line: str, warned: set,
              in_demo: bool = False) -> tuple[str, list, list, list, set]:
    """Apply deterministic fixes to one line.

    Returns (new_line, [(rule, rule_id, before, after)], insert_before,
    insert_after, imports_needed).  Pure text transform; nothing executes.
    """
    stripped = line.strip()
    if not stripped or stripped.startswith(("#", "//", "*", "/*")):
        return line, [], [], [], set()
    indent = line[:len(line) - len(line.lstrip())]
    cur = line
    applied: list[tuple[str, str, str, str]] = []
    insert_before: list[str] = []
    insert_after: list[str] = []
    imports: set[str] = set()

    def record(rule, rule_id, before, after):
        if before != after:
            applied.append((rule, rule_id, before, after))

    def sub(rule, rule_id, pattern, repl, flags=0):
        nonlocal cur
        new, n = re.subn(pattern, repl, cur, flags=flags)
        if n and new != cur:
            record(rule, rule_id, cur, new)
            cur = new
        return n

    # Debug print: whole-statement only, so syntax stays valid (pass / comment).
    # A trailing ';' is a terminator, not a compound statement.
    if ";" not in stripped.rstrip(";") and not in_demo:
        if ext in _PY and re.match(r"\s*print\s*\(", line):
            new = f"{indent}pass  # patchguard: debug print removed"
            record("debug-print-removal", "QUAL001", cur, new)
            return new, applied, [], [], set()
        if ext in _JS and re.match(r"\s*console\.log\s*\(", line):
            new = f"{indent}// patchguard: debug print removed"
            record("debug-print-removal", "QUAL001", cur, new)
            return new, applied, [], [], set()

    # CORS wildcard -> restrict placeholder (string replacement, stays valid).
    sub("cors-wildcard-restrict-placeholder", "SEC-CORS",
        r"(allow_origins\s*=\s*\[?\s*)(['\"])\*\2",
        lambda m: f'{m.group(1)}"{_CORS_PLACEHOLDER}"')
    sub("cors-wildcard-restrict-placeholder", "SEC-CORS",
        r"((?:origins?|Access-Control-Allow-Origin)['\"]?\s*[:=]\s*)(['\"])\*\2",
        lambda m: f'{m.group(1)}"{_CORS_PLACEHOLDER}"', flags=re.I)
    sub("cors-wildcard-restrict-placeholder", "SEC-CORS",
        r"(Access-Control-Allow-Origin\s*:\s*)\*(?=\s*(?:['\"]|$))",
        lambda m: f"{m.group(1)}{_CORS_PLACEHOLDER}", flags=re.I)

    # Hardcoded secret -> environment lookup (not in JSON/YAML/HTML).
    if ext in _PY | _JS | {".java", ".go", ".rb", ".php", ".sh"}:
        def _secret_sub(m):
            var, val = m.group("name"), m.group("val")
            if (not _SECRET_NAME.search(var) or _SECRET_NAME_EXCLUDE.search(var)
                    or _SECRET_PLACEHOLDER.search(val)):
                return m.group(0)
            if ext in _PY:
                imports.add("os")
            return f"{m.group('prefix')}{_secret_replacement(ext, var)}"
        sub("hardcoded-secret-to-env", "SEC001",
            r"(?P<prefix>(?P<name>[A-Za-z_][\w]*)\s*(?::[^=\n]+)?\s*=\s*)"
            r"(?P<q>['\"])(?P<val>[^\s'\"]{3,})(?P=q)", _secret_sub)
        if ext in _PY | _JS:
            def _secret_prop(m):
                var, val = m.group("name"), m.group("val")
                if _SECRET_PLACEHOLDER.search(val):
                    return m.group(0)
                if ext in _PY:
                    imports.add("os")
                return f"{m.group('prefix')}{_secret_replacement(ext, var)}"
            sub("hardcoded-secret-to-env", "SEC001",
                r"(?P<prefix>(?P<q>['\"]?)(?P<name>api[_-]?key|secret|password|passwd|token|"
                r"private[_-]?key)(?P=q)\s*:\s*)(?P<q2>['\"])(?P<val>[^\s'\"]{3,})(?P=q2)",
                _secret_prop, flags=re.I)

    if ext in _PY:
        if sub("eval-to-ast-literal-eval", "SEC002",
               r"(?<![\w.])eval\s*\(", "ast.literal_eval("):
            imports.add("ast")
        # shell=True removal (drop the argument; sole-arg case -> shell=False
        # would also work, but removal is the requested transform).
        sub("shell-true-removal", "SEC003", r",\s*shell\s*=\s*True\b", "")
        sub("shell-true-removal", "SEC003", r"shell\s*=\s*True\s*,\s*", "")
        sub("shell-true-removal", "SEC003", r"shell\s*=\s*True\b", "shell=False")
        sub("tls-verify-false-to-true", "SEC008", r"verify\s*=\s*False\b", "verify=True")
        sub("none-equality-to-is", "BUG003", r"==\s*None\b", "is None")
        sub("none-equality-to-is", "BUG003", r"!=\s*None\b", "is not None")
        sub("none-equality-to-is", "BUG003", r"\bNone\s*==(?!=)", "None is")
        sub("none-equality-to-is", "BUG003", r"\bNone\s*!=", "None is not")
        if sub("yaml-load-to-safe-load", "SEC004",
               r"yaml\.load\s*\((?![^)]*SafeLoader)", "yaml.safe_load("):
            sub("yaml-load-to-safe-load", "SEC004",
                r",\s*Loader\s*=\s*[^,)]+", "")
        # pickle.loads: no semantics-preserving auto-fix exists, so warn
        # once (tracked in `warned`) instead of silently changing format.
        if re.search(r"pickle\.loads?\s*\(", cur):
            key = (rel, stripped)
            if key not in warned:
                warned.add(key)
                warning = (f"{indent}# patchguard WARNING: pickle load on untrusted "
                           f"data executes code; migrate to json.loads")
                insert_before.append(warning)
                record("pickle-loads-warning", "SEC004", cur, f"{warning}\n{cur}")
        sub("debug-true-to-false", "SEC-DEBUG", r"\bdebug\s*=\s*True\b", "debug=False")
        sub("debug-true-to-false", "SEC-DEBUG", r"\bDEBUG\s*=\s*True\b", "DEBUG = False")
        # Bare except.
        m = re.match(r"^(\s*)except\s*:\s*pass\s*$", cur)
        if m:
            new = f"{m.group(1)}except Exception:"
            record("bare-except", "BUG001", cur, new)
            cur = new
            insert_after.append(
                f"{indent}    raise  # patchguard: was bare 'except: pass'; handle specifically")
        else:
            sub("bare-except", "BUG001", r"^(\s*)except\s*:", r"\1except Exception:")
            m = re.match(r"^(\s*)except\s+Exception\s*:\s*pass\s*$", cur)
            if m:
                new = f"{m.group(1)}except Exception:"
                record("bare-except", "BUG001", cur, new)
                cur = new
                insert_after.append(
                    f"{indent}    raise  # patchguard: was 'except Exception: pass'; handle specifically")
        # Mutable default argument (single-line def only, so we can insert
        # the initialiser as the first body statement).
        if re.match(r"\s*def\s+\w+\s*\(", cur) and cur.rstrip().endswith(":"):
            body_indent = indent + ("\t" if "\t" in indent else "    ")
            inits = []

            def _mutable(m):
                var, default = m.group(1), m.group(2)
                inits.append(f"{body_indent}{var} = {default} if {var} is None else {var}")
                return f"{var}=None"
            sub("mutable-default-argument", "BUG002",
                r"(\w+)\s*=\s*(\[\]|\{\}|set\(\)|list\(\)|dict\(\))", _mutable)
            insert_after.extend(inits)

    if ext in _JS | {".html"}:
        sub("innerhtml-to-textcontent", "SEC007", r"\.innerHTML(\s*\+?=)", r".textContent\1")
        sub("document-write-removal", "SEC007", r"document\.write\s*\(",
            "/*document.write removed*/ void(")
        sub("tls-verify-false-to-true", "SEC008",
            r"rejectUnauthorized\s*:\s*false\b", "rejectUnauthorized: true")
        sub("debug-true-to-false", "SEC-DEBUG", r"\bdebug\s*:\s*true\b", "debug: false")
        sub("shell-true-removal", "SEC003", r"\bshell\s*:\s*true\b", "shell: false")

    # Weak hash -> sha256.
    sub("weak-hash-to-sha256", "SEC006", r"hashlib\.(?:md5|sha1)\s*\(", "hashlib.sha256(")
    sub("weak-hash-to-sha256", "SEC006",
        r"(createHash\(\s*)(['\"])(?:md5|sha1)\2", r"\1\2sha256\2")
    sub("weak-hash-to-sha256", "SEC006",
        r"(hashlib\.new\(\s*)(['\"])(?:md5|sha1)\2", r"\1\2sha256\2")

    # chmod 777 -> 755.
    sub("chmod-777-to-755", "SEC-CHMOD", r"\b0o777\b", "0o755")
    sub("chmod-777-to-755", "SEC-CHMOD", r"(?<![\w.])0777\b", "0755")
    sub("chmod-777-to-755", "SEC-CHMOD", r"(chmod[^\n]*?)(['\"])777\2", r"\1\g<2>755\g<2>")
    sub("chmod-777-to-755", "SEC-CHMOD", r"\bchmod\s+777\b", "chmod 755")

    if ext in {".yml", ".yaml", ".json"}:
        sub("debug-true-to-false", "SEC-DEBUG", r"\bdebug(\s*[:=]\s*)true\b", r"debug\1false")

    return cur, applied, insert_before, insert_after, imports


def _import_insert_index(lines: list[str]) -> int:
    """Where to insert an import: after shebang/__future__/module docstring."""
    idx = 0
    if lines and lines[0].startswith("#!"):
        idx = 1
    try:
        tree = _ast.parse("\n".join(lines))
    except SyntaxError:
        return idx
    for node in tree.body:
        if isinstance(node, _ast.ImportFrom) and node.module == "__future__":
            idx = max(idx, node.end_lineno or idx)
        elif (isinstance(node, _ast.Expr) and isinstance(node.value, _ast.Constant)
              and isinstance(node.value.value, str)):
            idx = max(idx, node.end_lineno or idx)
        else:
            break
    return idx


def _fix_file(sandbox: Path, rel: str, round_no: int, warned: set) -> list[dict]:
    path = sandbox / rel
    ext = path.suffix.lower()
    if ext not in _FIXABLE_EXT:
        return []
    text = _read_text(path)
    if text is None:
        return []
    lines = text.splitlines()
    out: list[str] = []
    fixes: list[dict] = []
    imports_needed: set[str] = set()
    prev = ""
    # Never "fix" prose: a docstring saying "never eval()" is not a
    # vulnerability, and rewriting it corrupts documentation (found by
    # running SelfDrive on the real agent-orchestration-hitl project).
    from types import SimpleNamespace
    wrapped = [SimpleNamespace(content=l) for l in lines]
    prose = _prose_lines(rel, wrapped)
    demo_lines, _async = _context_lines(rel, wrapped)
    for i, line in enumerate(lines, 1):
        if (i - 1) in prose:
            out.append(line)
            prev = line
            continue
        new, applied, before_ins, after_ins, imports = _fix_line(
            rel, ext, line, warned, in_demo=(i - 1) in demo_lines)
        # Do not re-warn about pickle if a warning already sits above it.
        if before_ins and "patchguard WARNING: pickle" in prev:
            before_ins = []
            applied = [a for a in applied if a[0] != "pickle-loads-warning"]
        imports_needed |= imports
        out.extend(before_ins)
        out.append(new)
        out.extend(after_ins)
        for rule, rule_id, before, after in applied:
            fixes.append({"file": rel, "line": i, "rule": rule, "rule_id": rule_id,
                          "before": redact(before.strip())[:200],
                          "after": redact(after.strip())[:200],
                          "round": round_no})
        prev = line
    if ext in _PY:
        for module in sorted(imports_needed, reverse=True):  # same insert idx
            if not re.search(rf"^\s*(import\s+{module}\b|from\s+{module}\s+import)",
                             "\n".join(out), re.M):
                idx = _import_insert_index(out)
                out.insert(idx, f"import {module}")
                fixes.append({"file": rel, "line": idx + 1, "rule": "add-import",
                              "rule_id": "SD-IMPORT", "before": "",
                              "after": f"import {module}", "round": round_no})
    new_text = "\n".join(out) + ("\n" if text.endswith("\n") or out else "")
    if fixes and new_text != text:
        path.write_text(new_text, encoding="utf-8")
        return fixes
    return []


# ----------------------------------------------------------------- diff/tests
def _patch_diff(source: Path, sandbox: Path, rel_files: list[str],
                source_is_file: bool) -> str:
    chunks = []
    for rel in rel_files:
        original = (source if source_is_file else source / rel)
        before = _read_text(original)
        after = _read_text(sandbox / rel)
        if before is None or after is None or before == after:
            continue
        chunks.extend(difflib.unified_diff(
            before.splitlines(keepends=True), after.splitlines(keepends=True),
            fromfile=f"a/{rel}", tofile=f"b/{rel}"))
    return "".join(chunks)


def _syntax_check(sandbox: Path, rel_files: list[str]) -> dict:
    """Compile-check sandbox Python (compile only — never executes it)."""
    checked, errors = 0, []
    for rel in rel_files:
        if not rel.endswith(".py"):
            continue
        text = _read_text(sandbox / rel)
        if text is None:
            continue
        checked += 1
        try:
            compile(text, rel, "exec")
        except SyntaxError as exc:
            errors.append({"file": rel, "line": exc.lineno, "error": str(exc.msg)})
    return {"checked": checked, "errors": errors}


def _run_target_tests(sandbox: Path, timeout: int = 60) -> dict:
    """Explicit opt-in only: unittest inside the sandbox, stripped env."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1",
           "PYTHONNOUSERSITE": "1", "HOME": str(sandbox)}
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "unittest", "discover",
             "-s", str(sandbox), "-t", str(sandbox)],
            cwd=str(sandbox), env=env, capture_output=True, text=True,
            timeout=timeout)
        return {"ran": True, "returncode": proc.returncode, "timed_out": False,
                "timeout_seconds": timeout, "env_stripped": True,
                "output_tail": (proc.stdout + proc.stderr)[-4000:]}
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or b"") + (exc.stderr or b"")
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        return {"ran": True, "returncode": None, "timed_out": True,
                "timeout_seconds": timeout, "env_stripped": True,
                "output_tail": out[-4000:]}


# ---------------------------------------------------------------- entry point
def run_selfdrive(source, out_dir, max_rounds: int = 5,
                  run_tests: bool = False) -> dict:
    """Run the SelfDrive loop. Returns a JSON-serialisable dict.

    ``source`` is a file or directory (read-only); ``out_dir`` receives the
    ``sandbox/`` copy.  Fixes land only in the sandbox; the result always
    awaits owner approval and never allows a push.
    """
    src = Path(source).expanduser()
    out = Path(out_dir).expanduser()
    if not src.exists():
        raise FileNotFoundError(f"selfdrive source not found: {source}")
    src_resolved, out_resolved = src.resolve(), out.resolve()
    if (out_resolved == src_resolved
            or src_resolved in out_resolved.parents
            or out_resolved in src_resolved.parents):
        raise ValueError("out_dir must not be the source, inside it, or contain it")
    max_rounds = max(1, int(max_rounds))
    out.mkdir(parents=True, exist_ok=True)
    sandbox = out / "sandbox"
    if sandbox.exists():
        # Fresh sandbox each run; only ever delete <out>/sandbox itself.
        if sandbox.resolve().parent != out_resolved:
            raise ValueError(f"refusing to clear unexpected sandbox path: {sandbox}")
        shutil.rmtree(sandbox)
    sandbox.mkdir(parents=True)

    source_is_file = src.is_file()
    rel_files, skipped_links = _copy_to_sandbox(src, sandbox)

    warned: set = set()
    rounds: list[dict] = []
    all_fixes: list[dict] = []
    before_count = after_count = None
    remaining: list[dict] = []
    for round_no in range(1, max_rounds + 1):
        findings_before = _scan(sandbox)
        if before_count is None:
            before_count = len(findings_before)
        trials = _attack_trials(sandbox, rel_files)
        round_fixes: list[dict] = []
        for rel in rel_files:
            round_fixes.extend(_fix_file(sandbox, rel, round_no, warned))
        findings_after = _scan(sandbox)
        after_count = len(findings_after)
        remaining = findings_after
        all_fixes.extend(round_fixes)
        rounds.append({
            "round": round_no,
            "findings_before": len(findings_before),
            "findings_after": len(findings_after),
            "fixes": len(round_fixes),
            "fix_details": round_fixes,
            "attack_trials": trials,
        })
        if not round_fixes:
            break

    final_trials = rounds[-1]["attack_trials"] if rounds else []
    try:
        from .cyphex import AGENTS as _CYPHEX_AGENTS
        rule_map = {name: ids for name, _t, ids in _CYPHEX_AGENTS}
    except Exception:
        rule_map = {}
    agent_details = []
    for name, title, _payloads in SPECIALISTS:
        mine = [t for t in final_trials if t["agent"] == name]
        ids = rule_map.get(name, set())
        agent_details.append({
            "agent": name, "targets": title,
            "trials": len(mine),
            "trials_matched": sum(1 for t in mine if t["matched"]),
            "remaining_findings": sum(
                1 for f in remaining
                if f.get("rule_id") in ids
                or (name == "business_logic"
                    and f.get("category") in ("compliance", "phishing"))),
        })
    model_priority, model_priority_details = _model_priority()
    tests = (_run_target_tests(sandbox) if run_tests else
             {"ran": False,
              "reason": "target code not executed (pass run_tests=True / "
                        "--run-target-tests to opt in)"})

    return {
        "status": "awaiting_owner_approval",
        "source": str(src),
        "out_dir": str(out),
        "sandbox": str(sandbox),
        "rounds": rounds,
        "fixes": all_fixes,
        "before_count": before_count or 0,
        "after_count": after_count or 0,
        "patch_diff": _patch_diff(src, sandbox, rel_files, source_is_file),
        "approval_gate": {
            "push_allowed": False,
            "requires_owner_approval": True,
            "original_modified": False,
            "reason": "Owner approval required: SelfDrive fixes exist only in "
                      "the sandbox copy. Review patch_diff, then approve "
                      "before applying anything to the original or pushing.",
        },
        "agents": list(AGENT_NAMES),
        "agent_details": agent_details,
        "model_priority": model_priority,
        "model_priority_details": model_priority_details,
        "remaining_findings": remaining,
        "syntax_check": _syntax_check(sandbox, rel_files),
        "tests": tests,
        "files_copied": rel_files,
        "skipped_symlinks": skipped_links,
        "network_used": False,
        "summary": (f"SelfDrive: {before_count or 0} finding(s) before, "
                    f"{after_count or 0} after {len(rounds)} round(s); "
                    f"{len(all_fixes)} fix(es) in sandbox only; "
                    f"awaiting owner approval (push not allowed)."),
    }


__all__ = ["run_selfdrive", "SPECIALISTS", "AGENT_NAMES"]
