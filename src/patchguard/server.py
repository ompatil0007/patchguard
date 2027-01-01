"""PatchGuard HTTP backend — Python standard library only.

Serves the static console in ``web/`` and a small JSON API:

    GET  /api/health        liveness + which optional modules are present
    GET  /api/stats         rule/agent counts + in-memory run counters
    POST /api/review        {"diff": "<unified diff>"}  -> review result
    POST /api/scan          {"path": "<dir or file>"}   -> scan result
    POST /api/train         {} (body optional)           -> training result
    GET  /api/models        known models/components and their status
    POST /api/agents/run    {"diff": "<unified diff>"}  -> agent panel result

Design notes
------------
* Zero dependencies: ``http.server.ThreadingHTTPServer`` only. Reviewing
  reuses the existing deterministic engine (``engine.review_diff``),
  ``rules.RULES``/``rules.redact`` and the Cyphex-inspired static agents /
  behavioural genome in ``cyphex`` — no logic is duplicated here.
* ``patchguard.ml``/``patchguard.mlmodels`` and ``patchguard.deepagents``
  are OPTIONAL. They are
  imported lazily per request; if absent (or broken) the server still runs
  and falls back to the genome benchmark (train/models) and the static
  DeepAgent specialists + reviewer council (agents/run). If present, the
  first recognised entry point is used:

      ml:         train / train_all / train_models / fit
                  list_models / get_models / models / model_status / status
                  (or a MODELS / MODEL_REGISTRY attribute)
      deepagents: run_agents / run_deep_agents / analyze_diff /
                  review_diff_agents / orchestrate / run

  Their return values are sanitised (see ``_sanitize``) before they leave
  the process: secret-looking keys are dropped, credential/PII-looking
  strings are redacted via ``rules.redact``, filesystem paths are reduced
  to their final component, and oversized structures are truncated.
* Security posture for a local tool that can read a folder you point it at:
  binds 127.0.0.1 by default, validates the Host header (DNS-rebinding),
  rejects cross-site POSTs (Origin / Sec-Fetch-Site), requires
  ``application/json`` bodies, caps body size, sends no CORS headers,
  sends strict security headers, never echoes exception details, stack
  traces or absolute paths, and only scans inside allowed roots
  (cwd + project root by default; extend with ``--scan-root`` or the
  ``PATCHGUARD_SCAN_ROOTS`` env var, ``os.pathsep``-separated).
"""
from __future__ import annotations

import argparse
import importlib
import inspect
import json
import math
import mimetypes
import os
import sys
import threading
import time
from collections import Counter
from dataclasses import asdict, is_dataclass
from enum import Enum
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

from . import __version__
from .config import Config
from .cyphex import (
    AGENTS,
    benchmark_genome,
    coevolve,
    council_review,
    deep_agents_report,
    posture_score,
    scan_path,
)
from .engine import review_diff
from .models import DiffLine, FileDiff
from .report import to_markdown
from .rules import RULES, redact, run_rules

__all__ = ["make_server", "serve", "main", "DEFAULT_MAX_BODY_BYTES"]

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000
DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB — generous for a diff
_PROJECT_ROOT = Path(__file__).resolve().parents[2]  # src/patchguard/ -> repo root
_DEFAULT_WEB_ROOT = _PROJECT_ROOT / "web"

_ML_TRAIN_FUNCS = ("train", "train_all", "train_models", "fit")
_ML_MODEL_FUNCS = ("list_models", "get_models", "models", "model_status", "status")
_DEEPAGENT_FUNCS = (
    "run_agents", "run_deep_agents", "analyze_diff",
    "review_diff_agents", "orchestrate", "run",
)

# Path components that must never be scanned, even inside an allowed root.
_DENIED_COMPONENTS = {".ssh", ".aws", ".gnupg", ".azure", ".kube"}
_DENIED_NAMES = {"id_rsa", "id_ed25519", "id_ecdsa", ".netrc", "credentials"}
_DENIED_SUFFIXES = (".pem", ".key", ".p12", ".pfx")
_SENSITIVE_KEY_PARTS = (
    "secret", "token", "password", "passwd", "api_key", "apikey",
    "credential", "private_key", "authorization", "cookie",
)

_CSP = (
    "default-src 'self'; script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
    "connect-src 'self'; font-src 'self' data:; object-src 'none'; "
    "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)
_SECURITY_HEADERS = {
    "Content-Security-Policy": _CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}
_MIME_OVERRIDES = {
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".md": "text/markdown; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".woff2": "font/woff2",
    ".png": "image/png",
    ".ico": "image/x-icon",
}
_API_ROUTES = {
    ("GET", "/api/health"), ("GET", "/api/stats"), ("GET", "/api/models"),
    ("POST", "/api/review"), ("POST", "/api/scan"),
    ("POST", "/api/train"), ("POST", "/api/agents/run"),
}
_API_PATHS = {path for _, path in _API_ROUTES}


# --------------------------------------------------------------------- state
class _State:
    """Per-server mutable state (counters, last training run)."""

    def __init__(self, web_root: Path, scan_roots: list[Path],
                 max_body_bytes: int):
        self.web_root = web_root
        self.scan_roots = scan_roots
        self.max_body_bytes = max_body_bytes
        self.started_at = time.monotonic()
        self.lock = threading.Lock()
        self.train_lock = threading.Lock()
        self.counters: Counter = Counter()
        self.last_train: dict | None = None
        self.trained_at: float | None = None
        self.total_findings = 0
        self.last_verdict: str | None = None
        self.risk_total = 0
        self.risk_runs = 0

    def bump(self, name: str, result=None) -> None:
        with self.lock:
            self.counters[name] += 1
            if result is not None:
                self.total_findings += len(result.findings)
                self.last_verdict = result.verdict
                self.risk_total += result.risk_score
                self.risk_runs += 1
        if result is not None:
            try:  # persist to SQLite database (best-effort, never breaks API)
                from .database import init_db, record_scan, audit
                db_path = os.environ.get(
                    "PATCHGUARD_DB", str(_PROJECT_ROOT / "data" / "patchguard.db"))
                conn = init_db(db_path)
                try:
                    sid = record_scan(conn, result, source=name)
                    audit(conn, name, entity_type="scan", entity_id=sid)
                finally:
                    conn.close()
            except Exception:
                pass


# ------------------------------------------------------- optional modules
_module_cache: dict[str, object] = {}


def _optional_module(short_name: str):
    """Import patchguard.<short_name> if it exists; None otherwise.

    Successes are cached; failures are retried so a module added while the
    server is running (ml/deepagents landing mid-development) is picked up
    without a restart. A broken optional module never takes the server down.
    """
    if short_name in _module_cache:
        return _module_cache[short_name]
    try:
        module = importlib.import_module(f".{short_name}", __package__)
    except Exception:  # absent or broken — fallback path handles it
        return None
    _module_cache[short_name] = module
    return module


def _ml_module():
    """The ML module, under either name it may land with."""
    return _optional_module("ml") or _optional_module("mlmodels")


def _first_callable(module, names):
    for name in names:
        fn = getattr(module, name, None)
        if callable(fn):
            return fn
    return None


def _call_with_best_args(fn, *, diff=None, result=None, payload=None):
    """Call an optional-module function with whatever it seems to accept."""
    try:
        params = [p for p in inspect.signature(fn).parameters.values()
                  if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
    except (TypeError, ValueError):
        params = []
    if not params:
        return fn()
    name = params[0].name.lower()
    if name in ("diff", "diff_text", "text", "patch") and diff is not None:
        return fn(diff)
    if name in ("result", "review", "review_result") and result is not None:
        return fn(result)
    if name in ("payload", "config", "options", "data", "body") and payload is not None:
        return fn(payload)
    if params[0].default is not inspect.Parameter.empty:
        return fn()  # e.g. train_all(seed=42, ...) — defaults are right
    # Unknown required parameter: prefer diff, then result, then payload.
    for value in (diff, result, payload):
        if value is not None:
            return fn(value)
    return fn()


# ------------------------------------------------------------- sanitising
def _sanitize(value, _depth: int = 0):
    """Make an arbitrary value JSON-safe without leaking secrets/paths."""
    if _depth > 8:
        return "<truncated>"
    if value is None or isinstance(value, bool) or isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        text = redact(value)
        for prefix in (str(_PROJECT_ROOT), str(Path.home()), "/tmp"):
            text = text.replace(prefix + "/", "").replace(prefix, ".")
        return text[:4000]
    if isinstance(value, Enum):
        return _sanitize(value.value, _depth + 1)
    if isinstance(value, Path):
        return value.name  # never leak the filesystem layout
    if isinstance(value, dict):
        out = {}
        for key, item in list(value.items())[:200]:
            key = str(key)
            if any(part in key.lower() for part in _SENSITIVE_KEY_PARTS):
                continue
            out[key] = _sanitize(item, _depth + 1)
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_sanitize(item, _depth + 1) for item in list(value)[:500]]
    if is_dataclass(value):
        return _sanitize(asdict(value), _depth + 1)
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        try:
            return _sanitize(to_dict(), _depth + 1)
        except Exception:
            pass
    return redact(str(value))[:500]


# --------------------------------------------------------------- payloads
def _result_payload(result, started: float) -> dict:
    payload = result.to_dict()
    for finding in payload["findings"]:
        finding.setdefault("description", finding.get("message", ""))
        finding.setdefault("recommendation", finding.get("suggestion", ""))
        finding.setdefault("file", finding.get("path", ""))
    markdown = to_markdown(result)
    payload.update({
        "ok": True,
        "posture": posture_score(result),
        "markdown": markdown,
        "report_markdown": markdown,
        "duration_ms": round((time.monotonic() - started) * 1000, 1),
    })
    return payload


def _fallback_models(state: _State) -> list[dict]:
    last = state.last_train or {}
    return [
        {
            "name": "behavioural-genome",
            "type": "anomaly-detection",
            "kind": "anomaly-detection",
            "description": "15-dimension payload features, z-score genome "
                           "(learn normal, block anomalies); pure stdlib.",
            "status": "trained" if state.trained_at else "ready",
            "trained": state.trained_at is not None,
            "available": True,
            "metrics": last.get("genome_benchmark"),
            "f1": (last.get("genome_benchmark") or {}).get("f1"),
            "version": __version__,
        },
        {
            "name": "deterministic-rules",
            "type": "rules-engine",
            "kind": "rules-engine",
            "description": f"{len(RULES)} deterministic security/compliance "
                           "rules over added lines only.",
            "status": "ready",
            "trained": True,
            "available": True,
            "rules": len(RULES),
            "version": __version__,
        },
        {
            "name": "deepagents-static",
            "type": "agent-panel",
            "kind": "agent-panel",
            "description": f"{len(AGENTS)} static specialists + reviewer "
                           "council; no live target is ever attacked.",
            "status": "ready",
            "trained": True,
            "available": True,
            "agents": [name for name, _, _ in AGENTS],
            "version": __version__,
        },
    ]


def _ml_models(state: _State | None = None) -> tuple[bool, list]:
    module = _ml_module()
    if module is None:
        return False, []
    try:
        fn = _first_callable(module, _ML_MODEL_FUNCS)
        if fn is not None:
            raw = _call_with_best_args(fn)
            if isinstance(raw, dict):
                raw = [{"name": str(k),
                        **(v if isinstance(v, dict) else {"value": v})}
                       for k, v in raw.items()]
            cleaned = _sanitize(raw)
            return True, cleaned if isinstance(cleaned, list) else [cleaned]
        raw = getattr(module, "MODELS", None)
        if raw is None:
            raw = getattr(module, "MODEL_REGISTRY", None)
        if raw is not None:
            cleaned = _sanitize(raw)
            return True, cleaned if isinstance(cleaned, list) else [cleaned]
        # mlmodels shape: metrics from the last train in this process, else
        # from the saved weights file (metrics only — weights never leave).
        metrics = None
        if state is not None and state.last_train:
            metrics = (state.last_train.get("ml") or {}).get("metrics")
        model_dir = getattr(module, "DEFAULT_MODEL_DIR", None)
        model_file = getattr(module, "MODEL_FILE", None)
        saved = bool(model_dir and model_file
                     and (Path(model_dir) / model_file).is_file())
        if metrics is None and saved:
            path = Path(model_dir) / model_file
            if path.stat().st_size <= 5 * 1024 * 1024:
                metrics = json.loads(
                    path.read_text(encoding="utf-8")).get("metrics")
        if isinstance(metrics, dict) and metrics:
            return True, [{
                "name": name,
                "type": "ml-ensemble" if name == "ensemble" else "ml-model",
                "kind": "ml-ensemble" if name == "ensemble" else "ml-model",
                "description": "Trained on a synthetic labelled dataset "
                               "(held-out metrics; not real-world accuracy).",
                "status": "trained",
                "trained": True,
                "available": True,
                "metrics": _sanitize(metric),
                "f1": metric.get("f1") if isinstance(metric, dict) else None,
                "accuracy": (metric.get("accuracy")
                             if isinstance(metric, dict) else None),
                "version": __version__,
            } for name, metric in metrics.items()]
        return True, [{
            "name": "ml-ensemble", "type": "ml-ensemble", "kind": "ml-ensemble",
            "description": "Ensemble over synthetic vulnerable/safe code "
                           "lines; train to populate metrics.",
            "status": "trained" if saved else "untrained",
            "trained": saved, "available": True, "metrics": None,
            "version": __version__,
        }]
    except Exception:
        print("patchguard: ml model listing failed", file=sys.stderr)
        return True, []


def _enrich_agents(report: dict, result) -> list[dict]:
    """Give each static agent a verdict/confidence/evidence for the UI."""
    enriched = []
    by_rule = {f.rule_id: f for f in result.findings}
    for agent in report["agents"]:
        decisions = agent["decisions"]
        hits = [by_rule[d["rule_id"]] for d in decisions if d["rule_id"] in by_rule]
        if any(f.severity.rank >= 4 for f in hits):
            verdict = "request_changes"
        elif hits:
            verdict = "comment"
        else:
            verdict = "approve"
        confidence = (round(sum(d["confidence"] for d in decisions) / len(decisions), 3)
                      if decisions else 1.0)
        enriched.append({
            **agent,
            "findings": [f.to_dict() for f in hits],
            "findings_count": len(hits),
            "name": agent["agent"],
            "title": agent["targets"],
            "verdict": verdict,
            "confidence": confidence,
            "evidence": decisions,
        })
    return enriched


# ------------------------------------------------------------ scan safety
class _ScanRejected(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def _resolve_scan_target(raw_path: str, scan_roots: list[Path]) -> Path:
    """Resolve a user-supplied scan path inside an allowed root, or reject.

    Relative paths resolve against the server cwd first (the console's
    quick-path chips promise that), then the project root. Symlinks are
    resolved before the containment check, so a symlink cannot smuggle
    the scan outside an allowed root.
    """
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise _ScanRejected(400, "path must be a non-empty string")
    if "\x00" in raw_path:
        raise _ScanRejected(400, "path contains a NUL byte")
    candidate = Path(raw_path.strip()).expanduser()
    options = [candidate] if candidate.is_absolute() else [
        Path.cwd() / candidate, _PROJECT_ROOT / candidate]
    target = None
    for option in options:
        resolved = option.resolve()
        if resolved.exists():
            target = resolved
            break
    if target is None:
        # Distinguish "outside the fence" from "simply not there" using the
        # first (cwd-relative) resolution, without leaking absolute paths.
        probe = options[0].resolve()
        if not any(probe == root or root in probe.parents for root in scan_roots):
            raise _ScanRejected(403, "path is outside the allowed scan roots")
        raise _ScanRejected(404, "path does not exist")
    if not any(target == root or root in target.parents for root in scan_roots):
        raise _ScanRejected(403, "path is outside the allowed scan roots")
    parts = set(target.parts)
    if (parts & _DENIED_COMPONENTS or target.name in _DENIED_NAMES
            or target.name.startswith(".env")
            or target.suffix.lower() in _DENIED_SUFFIXES):
        raise _ScanRejected(403, "path points at credential material; refusing to scan")
    return target


def _scan_target(target: Path, max_files: int):
    if target.is_dir():
        return scan_path(str(target), max_files=max_files)
    # Single file: same rule engine, one FileDiff (scan_path walks folders).
    config = Config(require_tests=False, max_file_additions=10 ** 9)
    try:
        text = target.read_text(encoding="utf-8", errors="ignore")[:512_000]
    except OSError:
        raise _ScanRejected(400, "file could not be read") from None
    file_diff = FileDiff(path=target.name, is_new=True)
    file_diff.lines = [DiffLine("add", line, new_lineno=i + 1)
                       for i, line in enumerate(text.splitlines())]
    findings = run_rules([file_diff], config)
    from .models import ReviewResult  # local to keep top imports tidy
    risk = min(100, sum(f.severity.weight for f in findings))
    verdict = ("request_changes" if any(f.severity.rank >= 4 for f in findings)
               else "comment" if findings else "approve")
    return ReviewResult(
        files=[file_diff], findings=findings, risk_score=risk, verdict=verdict,
        summary=f"Scanned 1 file ({target.name}): {len(findings)} finding(s); "
                f"risk {risk}/100.")


def _default_scan_roots() -> list[Path]:
    roots = [Path.cwd().resolve(), _PROJECT_ROOT]
    env = os.environ.get("PATCHGUARD_SCAN_ROOTS", "")
    roots += [Path(p).expanduser().resolve() for p in env.split(os.pathsep) if p]
    seen, unique = set(), []
    for root in roots:
        if root not in seen:
            seen.add(root)
            unique.append(root)
    return unique


# ---------------------------------------------------------------- handler
class _Handler(BaseHTTPRequestHandler):
    server_version = "PatchGuard"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 30

    # -- plumbing ------------------------------------------------------
    @property
    def state(self) -> _State:
        return self.server.patchguard_state  # type: ignore[attr-defined]

    def log_message(self, fmt, *args):  # no query strings / bodies in logs
        path = urlsplit(self.path).path if self.path else ""
        sys.stderr.write(f"patchguard {getattr(self, 'command', '?')} {path}\n")

    def _send(self, status: int, body: bytes, content_type: str,
              extra: dict | None = None, head_only: bool = False) -> None:
        self.send_response(status)
        for key, value in _SECURITY_HEADERS.items():
            self.send_header(key, value)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if not head_only and body:
            self.wfile.write(body)

    def _send_json(self, status: int, payload: dict,
                   extra: dict | None = None) -> None:
        body = json.dumps(payload).encode("utf-8")
        headers = {"Cache-Control": "no-store", **(extra or {})}
        self._send(status, body, "application/json; charset=utf-8", headers)

    def _error(self, status: int, message: str, code: str = "error",
               extra: dict | None = None) -> None:
        self._send_json(status, {"ok": False, "error": message, "code": code},
                        extra)

    def _host_ok(self) -> bool:
        host = self.headers.get("Host", "")
        if not host:
            return True  # HTTP/1.0-style request; nothing to rebind
        hostname = host.rsplit(":", 1)[0].strip("[]").lower()
        bound = str(self.server.server_address[0]).lower()
        return hostname in {"localhost", "127.0.0.1", "::1", bound} or bound in (
            "0.0.0.0", "::")

    def _cross_site(self) -> bool:
        if self.headers.get("Sec-Fetch-Site", "").lower() == "cross-site":
            return True
        origin = self.headers.get("Origin")
        if origin:
            return urlsplit(origin).netloc.lower() != self.headers.get(
                "Host", "").lower()
        return False

    def _read_json_body(self, *, required: bool) -> dict | None:
        """Parse a JSON object body with size/type guards; None => error sent."""
        if self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            self._error(411, "chunked request bodies are not supported",
                        "length_required")
            return None
        length = self.headers.get("Content-Length")
        if length is None:
            if required:
                self._error(411, "Content-Length is required", "length_required")
                return None
            return {}
        try:
            size = int(length)
        except ValueError:
            self._error(400, "invalid Content-Length", "bad_request")
            return None
        if size < 0:
            self._error(400, "invalid Content-Length", "bad_request")
            return None
        if size > self.state.max_body_bytes:
            self.close_connection = True
            self._error(413, f"request body exceeds "
                             f"{self.state.max_body_bytes} bytes", "too_large")
            return None
        if size == 0:
            if required:
                self._error(400, "a JSON body is required", "bad_request")
                return None
            return {}
        content_type = self.headers.get("Content-Type", "").split(";")[0].strip()
        if content_type != "application/json":
            self.close_connection = True
            self._error(415, "Content-Type must be application/json",
                        "unsupported_media_type")
            return None
        raw = self.rfile.read(size)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._error(400, "body is not valid JSON", "bad_json")
            return None
        if not isinstance(data, dict):
            self._error(400, "body must be a JSON object", "bad_request")
            return None
        return data

    # -- routing -------------------------------------------------------
    def do_GET(self):
        self._dispatch("GET")

    def do_HEAD(self):
        self._dispatch("HEAD")

    def do_POST(self):
        self._dispatch("POST")

    def do_PUT(self):
        self._dispatch("PUT")

    def do_PATCH(self):
        self._dispatch("PATCH")

    def do_DELETE(self):
        self._dispatch("DELETE")

    def do_OPTIONS(self):
        self._dispatch("OPTIONS")

    def _dispatch(self, method: str) -> None:
        try:
            if not self._host_ok():
                self._error(403, "unrecognised Host header", "forbidden")
                return
            path = unquote(urlsplit(self.path).path)
            if len(path) > 1 and path.endswith("/"):
                path = path.rstrip("/")
            if path.startswith("/api/") or path == "/api":
                self._dispatch_api(method, path)
            elif method in ("GET", "HEAD"):
                self._serve_static(path, head_only=(method == "HEAD"))
            else:
                self._error(405, "method not allowed", "method_not_allowed",
                            {"Allow": "GET, HEAD"})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            print("patchguard: unhandled handler error", file=sys.stderr)
            try:
                self._error(500, "internal error", "internal")
            except Exception:
                pass

    def _dispatch_api(self, method: str, path: str) -> None:
        if path not in _API_PATHS:
            self._error(404, "unknown API endpoint", "not_found")
            return
        if (method, path) not in _API_ROUTES:
            allow = ", ".join(sorted(m for m, p in _API_ROUTES if p == path))
            self._error(405, "method not allowed", "method_not_allowed",
                        {"Allow": allow})
            return
        if method == "POST" and self._cross_site():
            self._error(403, "cross-site requests are not accepted", "forbidden")
            return
        handler = {
            ("GET", "/api/health"): self._health,
            ("GET", "/api/stats"): self._stats,
            ("GET", "/api/models"): self._models,
            ("POST", "/api/review"): self._review,
            ("POST", "/api/scan"): self._scan,
            ("POST", "/api/train"): self._train,
            ("POST", "/api/agents/run"): self._agents_run,
        }[(method, path)]
        handler()

    # -- API endpoints -------------------------------------------------
    def _health(self) -> None:
        self._send_json(200, {
            "ok": True,
            "status": "ok",
            "service": "patchguard",
            "version": __version__,
            "rules": len(RULES),
            "agents": len(AGENTS),
            "ml_available": _ml_module() is not None,
            "deepagents_available": _optional_module("deepagents") is not None,
            "web_available": (self.state.web_root / "index.html").is_file(),
            "offline": True,
        })

    def _stats(self) -> None:
        state = self.state
        with state.lock:
            counters = dict(state.counters)
        runs = {name: counters.get(name, 0)
                for name in ("review", "scan", "train", "agents")}
        ml_available, ml_models = _ml_models(state)
        self._send_json(200, {
            "ok": True,
            "service": "patchguard",
            "version": __version__,
            "rules": len(RULES),
            "rules_total": len(RULES),
            "rules_by_category": dict(Counter(r.category for r in RULES)),
            "rules_by_severity": dict(Counter(r.severity.value for r in RULES)),
            "agents": [name for name, _, _ in AGENTS],
            "agents_total": len(AGENTS),
            "models_total": len(_fallback_models(state)) + len(ml_models),
            "ml_available": ml_available,
            "deepagents_available": _optional_module("deepagents") is not None,
            "runs": runs,
            "reviews": runs["review"],
            "scans": runs["scan"],
            "total_runs": sum(runs.values()),
            "trained": state.trained_at is not None,
            "total_findings": state.total_findings,
            "last_verdict": state.last_verdict,
            "average_risk": (round(state.risk_total / state.risk_runs, 1)
                             if state.risk_runs else None),
            "uptime_seconds": round(time.monotonic() - state.started_at, 1),
            "endpoints": sorted(f"{m} {p}" for m, p in _API_ROUTES),
        })

    def _diff_from(self, data: dict) -> str | None:
        diff = data.get("diff", data.get("diff_text"))
        if not isinstance(diff, str) or not diff.strip():
            self._error(400, "diff must be a non-empty string", "bad_request")
            return None
        return diff

    def _config_from(self, data: dict) -> Config | None:
        raw = data.get("config")
        if raw is None:
            return Config()
        if not isinstance(raw, dict):
            self._error(400, "config must be an object", "bad_request")
            return None
        disabled = raw.get("disabled_rules", [])
        if not isinstance(disabled, list) or not all(
                isinstance(x, str) for x in disabled):
            self._error(400, "config.disabled_rules must be a list of strings",
                        "bad_request")
            return None
        max_add = raw.get("max_file_additions", 800)
        if not isinstance(max_add, int) or isinstance(max_add, bool) \
                or not 1 <= max_add <= 100_000:
            self._error(400, "config.max_file_additions must be an integer "
                             "between 1 and 100000", "bad_request")
            return None
        return Config(disabled_rules=set(disabled),
                      require_tests=bool(raw.get("require_tests", True)),
                      max_file_additions=max_add)

    def _review(self) -> None:
        data = self._read_json_body(required=True)
        if data is None:
            return
        diff = self._diff_from(data)
        config = self._config_from(data)
        if diff is None or config is None:
            return
        started = time.monotonic()
        result = review_diff(diff, config)
        self.state.bump("review", result)
        self._send_json(200, _result_payload(result, started))

    def _scan(self) -> None:
        data = self._read_json_body(required=True)
        if data is None:
            return
        max_files = data.get("max_files", 2000)
        if not isinstance(max_files, int) or isinstance(max_files, bool) \
                or not 1 <= max_files <= 2000:
            self._error(400, "max_files must be an integer between 1 and 2000",
                        "bad_request")
            return
        try:
            target = _resolve_scan_target(data.get("path"), self.state.scan_roots)
        except _ScanRejected as exc:
            self._error(exc.status, exc.message,
                        "forbidden" if exc.status == 403 else "bad_request")
            return
        started = time.monotonic()
        try:
            result = _scan_target(target, max_files)
        except _ScanRejected as exc:
            self._error(exc.status, exc.message, "bad_request")
            return
        # cyphex.scan_path embeds the scanned root in its summary; the
        # resolved absolute path must not leave the process.
        result.summary = result.summary.replace(str(target), target.name or ".")
        self.state.bump("scan", result)
        payload = _result_payload(result, started)
        # Echo only the final component — never the resolved absolute path.
        payload["path"] = target.name or "."
        payload["scanned_files"] = len(result.files)
        self._send_json(200, payload)

    def _train(self) -> None:
        data = self._read_json_body(required=False)
        if data is None:
            return
        if not self.state.train_lock.acquire(blocking=False):
            self._error(409, "training is already in progress", "conflict")
            return
        try:
            started = time.monotonic()
            payload: dict = {
                "ok": True,
                "trained": True,
                "mode": "genome-fallback",
                "genome_benchmark": benchmark_genome(),
                "coevolution": coevolve(generations=3),
            }
            module = _ml_module()
            if module is not None:
                fn = _first_callable(module, _ML_TRAIN_FUNCS)
                if fn is not None:
                    try:
                        payload["ml"] = _sanitize(
                            _call_with_best_args(fn, payload=data))
                        payload["mode"] = "ml+genome"
                    except Exception:
                        print("patchguard: ml training failed", file=sys.stderr)
                        payload["ml"] = {"status": "error",
                                         "detail": "ml training failed; "
                                                   "genome fallback trained"}
            ml_metrics = ((payload.get("ml") or {}).get("metrics") or {})
            headline = ml_metrics.get("ensemble") or payload["genome_benchmark"]
            payload["metrics"] = headline
            payload["f1"] = headline.get("f1")
            payload["message"] = (
                "Training finished (ML ensemble + genome, synthetic data)."
                if payload["mode"] == "ml+genome" else
                "Training finished (behavioural genome fallback).")
            payload["duration_ms"] = round(
                (time.monotonic() - started) * 1000, 1)
            with self.state.lock:
                self.state.last_train = payload
                self.state.trained_at = time.time()
            self.state.bump("train")
            payload["models"] = (_fallback_models(self.state)
                             + _ml_models(self.state)[1])
            self._send_json(200, payload)
        finally:
            self.state.train_lock.release()

    def _models(self) -> None:
        ml_available, ml_models = _ml_models(self.state)
        models = _fallback_models(self.state) + ml_models
        self._send_json(200, {
            "ok": True,
            "models": models,
            "count": len(models),
            "ml_available": ml_available,
            "trained": self.state.trained_at is not None,
        })

    def _agents_run(self) -> None:
        data = self._read_json_body(required=True)
        if data is None:
            return
        diff = self._diff_from(data)
        if diff is None:
            return
        started = time.monotonic()
        result = review_diff(diff)
        report = deep_agents_report(result)
        payload = _result_payload(result, started)
        payload.update({
            "mode": "static-offline (no live target attacked)",
            "agents": _enrich_agents(report, result),
            "hypotheses": report["hypotheses"],
            "deep_agents": report,
            "council": council_review(result),
        })
        module = _optional_module("deepagents")
        if module is not None:
            fn = _first_callable(module, _DEEPAGENT_FUNCS)
            if fn is not None:
                try:
                    module_result = _sanitize(
                        _call_with_best_args(fn, diff=diff, result=result,
                                             payload=data))
                    payload["deepagents_module"] = module_result
                    payload["mode"] = "deepagents+static-offline"
                    if isinstance(module_result, dict):
                        votes = {v.get("agent"): v for v in
                                 (module_result.get("council") or {})
                                 .get("votes", []) if isinstance(v, dict)}
                        specialists = module_result.get("specialists") or []
                        if specialists:
                            payload["agents"] = [{
                                **spec,
                                "title": spec.get("focus", spec.get("name")),
                                "targets": spec.get("focus", ""),
                                "verdict": votes.get(spec.get("name"), {})
                                                .get("vote", "approve"),
                                "confidence": 1.0,
                                "findings_count": spec.get(
                                    "verified_findings", 0),
                                "findings": [f for f in
                                             module_result.get("findings", [])
                                             if f.get("agent")
                                             == spec.get("name")],
                                "evidence": [f for f in
                                             module_result.get("findings", [])
                                             if f.get("agent")
                                             == spec.get("name")],
                            } for spec in specialists]
                        payload["specialists"] = specialists
                        payload["reasoning_tree"] = module_result.get(
                            "reasoning_tree")
                except Exception:
                    print("patchguard: deepagents run failed", file=sys.stderr)
                    payload["deepagents_module"] = {
                        "status": "error",
                        "detail": "deepagents module failed; static panel "
                                  "results above are complete"}
        self.state.bump("agents", result)
        payload["duration_ms"] = round((time.monotonic() - started) * 1000, 1)
        self._send_json(200, payload)

    # -- static files --------------------------------------------------
    def _serve_static(self, path: str, head_only: bool) -> None:
        web_root = self.state.web_root
        relative = path.lstrip("/") or "index.html"
        if any(part.startswith(".") for part in Path(relative).parts):
            self._error(404, "not found", "not_found")
            return
        target = (web_root / relative).resolve()
        if target != web_root and web_root not in target.parents:
            self._error(404, "not found", "not_found")
            return
        if target.is_dir():
            target = target / "index.html"
        if not target.is_file():
            # SPA-style fallback for extensionless navigation requests.
            index = web_root / "index.html"
            if "." not in Path(relative).name and index.is_file() \
                    and "text/html" in self.headers.get("Accept", ""):
                target = index
            else:
                self._error(404, "not found", "not_found")
                return
        try:
            body = target.read_bytes()
        except OSError:
            self._error(404, "not found", "not_found")
            return
        content_type = _MIME_OVERRIDES.get(
            target.suffix.lower(),
            mimetypes.guess_type(target.name)[0] or "application/octet-stream")
        cache = ("no-cache" if target.name == "index.html"
                 else "public, max-age=3600")
        self._send(200, body, content_type, {"Cache-Control": cache},
                   head_only=head_only)


# ------------------------------------------------------------------ entry
def make_server(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT, *,
                web_root: str | Path | None = None,
                scan_roots: list[str | Path] | None = None,
                max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
                ) -> ThreadingHTTPServer:
    """Build (but do not start) the PatchGuard server. Port 0 = ephemeral."""
    resolved_web = Path(web_root).expanduser().resolve() \
        if web_root is not None else _DEFAULT_WEB_ROOT
    roots = ([Path(r).expanduser().resolve() for r in scan_roots]
             if scan_roots is not None else _default_scan_roots())
    server = ThreadingHTTPServer((host, port), _Handler)
    server.daemon_threads = True
    server.patchguard_state = _State(resolved_web, roots, max_body_bytes)
    return server


def serve(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT, **kwargs) -> None:
    server = make_server(host, port, **kwargs)
    bound_host, bound_port = server.server_address[:2]
    print(f"PatchGuard console: http://{bound_host}:{bound_port}/  "
          f"(API under /api/, Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nPatchGuard stopped.")
    finally:
        server.server_close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="patchguard-server",
        description="PatchGuard local security console + JSON API "
                    "(stdlib only, offline).")
    parser.add_argument("--host", default=DEFAULT_HOST,
                        help=f"bind address (default {DEFAULT_HOST}; "
                             "keep it local unless you know why not)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT,
                        help=f"port (default {DEFAULT_PORT})")
    parser.add_argument("--web-root", default=None,
                        help="static console directory (default: web/ "
                             "next to the project root)")
    parser.add_argument("--scan-root", action="append", default=None,
                        metavar="DIR",
                        help="allow /api/scan under DIR (repeatable; "
                             "default: cwd + project root)")
    parser.add_argument("--max-body-mb", type=float,
                        default=DEFAULT_MAX_BODY_BYTES / (1024 * 1024),
                        help="request body cap in MiB (default 2)")
    args = parser.parse_args(argv)
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")
    if args.max_body_mb <= 0:
        parser.error("--max-body-mb must be positive")
    scan_roots = None
    if args.scan_root:
        scan_roots = [Path(r) for r in args.scan_root]
        # cwd/project root stay allowed so the console quick-paths work.
        scan_roots += _default_scan_roots()
    serve(args.host, args.port, web_root=args.web_root,
          scan_roots=scan_roots,
          max_body_bytes=int(args.max_body_mb * 1024 * 1024))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
