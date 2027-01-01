"""PatchGuard local database — pure stdlib ``sqlite3``, fully offline.

Design notes
------------
* No third-party dependencies and no network access. The database is a
  single SQLite file the caller chooses (``init_db(path)``).
* WAL journal mode, foreign keys on, ``busy_timeout`` set, so the web
  server and CLI can share one file safely.
* Every value is passed as a bound parameter (``?`` placeholders). SQL
  text in this module is static — never built from caller input — so
  scan titles, file paths, snippets, etc. cannot inject SQL.
* Schema is versioned with ``PRAGMA user_version`` and applied through
  the ordered ``_MIGRATIONS`` list, so an existing database is upgraded
  in place and re-running :func:`init_db` is a no-op.

API shape
---------
Every function takes ``db`` as its first argument, which may be either
an open :class:`sqlite3.Connection` (e.g. the one returned by
:func:`init_db`) or a filesystem path (``str`` / :class:`pathlib.Path`).
Path inputs are opened, initialised/migrated, and closed per call;
connection inputs are left open for the caller to manage.

Records may be passed as plain ``dict``\\ s, keyword arguments, or
objects with matching attributes (e.g. ``patchguard.models.Finding``
and ``ReviewResult``). Unknown keys are preserved where a
``metadata``/``details`` JSON column exists, otherwise ignored.

Example::

    from patchguard.database import init_db, record_scan, list_scans, stats

    conn = init_db("patchguard.db")
    scan_id = record_scan(conn, source="cli", repo="owner/repo",
                          verdict="request_changes", risk_score=72,
                          findings=[{"rule_id": "SEC002", "title": "eval()",
                                     "severity": "high", "category": "security",
                                     "path": "app.py", "line": 10,
                                     "message": "...", "suggestion": "..."}])
    recent = list_scans(conn, limit=20)
    summary = stats(conn)
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping, Optional, Union

__all__ = [
    "SCHEMA_VERSION",
    "TABLES",
    "init_db",
    "connect",
    "record_scan",
    "record_findings",
    "list_scans",
    "get_scan",
    "list_findings",
    "stats",
    "record_agent_run",
    "record_training",
    "register_model",
    "list_models",
    "audit",
    "list_audit",
    "remember_patch",
    "recall_patch",
]

#: Current schema version. Bump when appending a migration.
SCHEMA_VERSION = 1

#: All application tables, in creation order.
TABLES = (
    "scans",
    "findings",
    "agents_runs",
    "models",
    "training_runs",
    "audit_log",
    "patch_memory",
)

_SEVERITIES = ("critical", "high", "medium", "low", "info")
_VERDICTS = ("approve", "comment", "request_changes")

DbLike = Union[str, Path, sqlite3.Connection]


# ---------------------------------------------------------------------------
# Schema / migrations
# ---------------------------------------------------------------------------
# Each migration is (version, [static DDL statements]). Statements must be
# idempotent (IF NOT EXISTS) so a partially-applied upgrade can be retried.
_MIGRATIONS: list[tuple[int, list[str]]] = [
    (
        1,
        [
            """
            CREATE TABLE IF NOT EXISTS scans (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                source         TEXT NOT NULL DEFAULT 'cli',
                repo           TEXT NOT NULL DEFAULT '',
                ref            TEXT NOT NULL DEFAULT '',
                commit_sha     TEXT NOT NULL DEFAULT '',
                title          TEXT NOT NULL DEFAULT '',
                verdict        TEXT NOT NULL DEFAULT 'comment'
                               CHECK (verdict IN ('approve', 'comment', 'request_changes')),
                risk_score     INTEGER NOT NULL DEFAULT 0
                               CHECK (risk_score BETWEEN 0 AND 100),
                files_count    INTEGER NOT NULL DEFAULT 0 CHECK (files_count >= 0),
                additions      INTEGER NOT NULL DEFAULT 0 CHECK (additions >= 0),
                deletions      INTEGER NOT NULL DEFAULT 0 CHECK (deletions >= 0),
                findings_count INTEGER NOT NULL DEFAULT 0 CHECK (findings_count >= 0),
                summary        TEXT NOT NULL DEFAULT '',
                metadata_json  TEXT NOT NULL DEFAULT '{}',
                created_at     TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS findings (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                rule_id     TEXT NOT NULL DEFAULT '',
                title       TEXT NOT NULL DEFAULT '',
                severity    TEXT NOT NULL DEFAULT 'info'
                            CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
                category    TEXT NOT NULL DEFAULT '',
                path        TEXT NOT NULL DEFAULT '',
                line        INTEGER CHECK (line IS NULL OR line >= 0),
                message     TEXT NOT NULL DEFAULT '',
                suggestion  TEXT NOT NULL DEFAULT '',
                snippet     TEXT NOT NULL DEFAULT '',
                confidence  REAL NOT NULL DEFAULT 0.9
                            CHECK (confidence BETWEEN 0.0 AND 1.0),
                source      TEXT NOT NULL DEFAULT 'rule',
                cwe         TEXT NOT NULL DEFAULT '',
                reference   TEXT NOT NULL DEFAULT '',
                fingerprint TEXT NOT NULL DEFAULT '',
                status      TEXT NOT NULL DEFAULT 'open',
                created_at  TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS agents_runs (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id        INTEGER REFERENCES scans(id) ON DELETE SET NULL,
                agent_name     TEXT NOT NULL DEFAULT '',
                status         TEXT NOT NULL DEFAULT 'completed',
                input_summary  TEXT NOT NULL DEFAULT '',
                output_summary TEXT NOT NULL DEFAULT '',
                duration_ms    INTEGER CHECK (duration_ms IS NULL OR duration_ms >= 0),
                error          TEXT NOT NULL DEFAULT '',
                metadata_json  TEXT NOT NULL DEFAULT '{}',
                started_at     TEXT NOT NULL,
                finished_at    TEXT
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS models (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                name         TEXT NOT NULL,
                version      TEXT NOT NULL DEFAULT '1',
                kind         TEXT NOT NULL DEFAULT '',
                artifact_path TEXT NOT NULL DEFAULT '',
                metrics_json TEXT NOT NULL DEFAULT '{}',
                is_active    INTEGER NOT NULL DEFAULT 0 CHECK (is_active IN (0, 1)),
                created_at   TEXT NOT NULL,
                updated_at   TEXT NOT NULL,
                UNIQUE (name, version)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS training_runs (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                model_id      INTEGER REFERENCES models(id) ON DELETE SET NULL,
                model_name    TEXT NOT NULL DEFAULT '',
                model_version TEXT NOT NULL DEFAULT '',
                kind          TEXT NOT NULL DEFAULT '',
                status        TEXT NOT NULL DEFAULT 'completed',
                dataset       TEXT NOT NULL DEFAULT '',
                samples       INTEGER CHECK (samples IS NULL OR samples >= 0),
                params_json   TEXT NOT NULL DEFAULT '{}',
                metrics_json  TEXT NOT NULL DEFAULT '{}',
                artifact_path TEXT NOT NULL DEFAULT '',
                error         TEXT NOT NULL DEFAULT '',
                started_at    TEXT NOT NULL,
                finished_at   TEXT
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                actor        TEXT NOT NULL DEFAULT 'system',
                action       TEXT NOT NULL,
                entity_type  TEXT NOT NULL DEFAULT '',
                entity_id    TEXT NOT NULL DEFAULT '',
                details_json TEXT NOT NULL DEFAULT '{}',
                created_at   TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS patch_memory (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint  TEXT NOT NULL UNIQUE,
                rule_id      TEXT NOT NULL DEFAULT '',
                path         TEXT NOT NULL DEFAULT '',
                decision     TEXT NOT NULL DEFAULT 'seen'
                             CHECK (decision IN ('seen', 'accepted', 'dismissed',
                                                 'false_positive', 'fixed')),
                note         TEXT NOT NULL DEFAULT '',
                seen_count   INTEGER NOT NULL DEFAULT 1 CHECK (seen_count >= 1),
                first_seen_at TEXT NOT NULL,
                last_seen_at  TEXT NOT NULL
            )
            """,
            # Indexes for the queries this module (and the UI) actually run.
            "CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC)",
            "CREATE INDEX IF NOT EXISTS idx_scans_verdict ON scans(verdict)",
            "CREATE INDEX IF NOT EXISTS idx_scans_repo ON scans(repo)",
            "CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id)",
            "CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity)",
            "CREATE INDEX IF NOT EXISTS idx_findings_rule_id ON findings(rule_id)",
            "CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint)",
            "CREATE INDEX IF NOT EXISTS idx_agents_runs_scan_id ON agents_runs(scan_id)",
            "CREATE INDEX IF NOT EXISTS idx_agents_runs_agent ON agents_runs(agent_name, started_at DESC)",
            "CREATE INDEX IF NOT EXISTS idx_models_active ON models(is_active, name)",
            "CREATE INDEX IF NOT EXISTS idx_training_runs_model_id ON training_runs(model_id)",
            "CREATE INDEX IF NOT EXISTS idx_training_runs_started ON training_runs(started_at DESC)",
            "CREATE INDEX IF NOT EXISTS idx_audit_log_created ON audit_log(created_at DESC)",
            "CREATE INDEX IF NOT EXISTS idx_audit_log_entity ON audit_log(entity_type, entity_id)",
            "CREATE INDEX IF NOT EXISTS idx_patch_memory_rule ON patch_memory(rule_id)",
        ],
    ),
]


# ---------------------------------------------------------------------------
# Connection handling
# ---------------------------------------------------------------------------
def _now() -> str:
    """Current UTC time as an ISO-8601 string (sortable, unambiguous)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _configure(conn: sqlite3.Connection) -> None:
    conn.row_factory = sqlite3.Row
    # WAL: readers don't block the writer; survives crashes cleanly.
    # (For ":memory:" SQLite simply reports "memory" — harmless.)
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    conn.execute("PRAGMA synchronous = NORMAL")


def _migrate(conn: sqlite3.Connection) -> None:
    """Apply pending migrations in order; safe to call on every open."""
    current = int(conn.execute("PRAGMA user_version").fetchone()[0])
    for version, statements in _MIGRATIONS:
        if version <= current:
            continue
        # One transaction per migration: all-or-nothing upgrade.
        with conn:
            for statement in statements:
                conn.execute(statement)
            # PRAGMA cannot take a bound parameter; `version` is an int
            # from our own static _MIGRATIONS list, never caller input.
            conn.execute(f"PRAGMA user_version = {int(version)}")
        current = version


def init_db(path: Union[str, Path]) -> sqlite3.Connection:
    """Open (creating if needed) the database at *path* and migrate it.

    Parent directories are created. Returns an open connection the
    caller owns and should eventually ``close()``. Pass that connection
    (or just *path*) to every other function in this module.
    """
    if str(path) != ":memory:":
        Path(path).expanduser().parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False)
    try:
        _configure(conn)
        _migrate(conn)
    except BaseException:
        conn.close()
        raise
    return conn


#: Alias for :func:`init_db` — opening always initialises/migrates.
connect = init_db


@contextmanager
def _db(db: DbLike) -> Iterator[sqlite3.Connection]:
    """Yield a connection for *db*, closing it only if we opened it."""
    if isinstance(db, sqlite3.Connection):
        _configure(db)  # cheap; guarantees row_factory/FKs on foreign conns
        _migrate(db)
        yield db
    else:
        conn = init_db(db)  # type: ignore[arg-type]
        try:
            yield conn
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# Small normalisation helpers
# ---------------------------------------------------------------------------
def _as_dict(record: Any, kwargs: Mapping[str, Any]) -> dict[str, Any]:
    """Merge a dict / attribute-object / None record with keyword overrides."""
    data: dict[str, Any] = {}
    if record is None:
        pass
    elif isinstance(record, Mapping):
        data.update(record)
    elif hasattr(record, "to_dict") and callable(record.to_dict):
        data.update(record.to_dict())
    else:  # dataclass or plain object: read known attributes lazily below
        for name in (
            "source", "repo", "ref", "commit_sha", "title", "verdict",
            "risk_score", "files", "findings", "files_count", "additions",
            "deletions", "summary", "metadata", "rule_id", "severity",
            "category", "path", "line", "message", "suggestion", "snippet",
            "confidence", "cwe", "reference", "fingerprint", "status",
            "name", "version", "kind", "model_name", "model_version",
        ):
            if hasattr(record, name):
                data[name] = getattr(record, name)
    data.update({k: v for k, v in kwargs.items() if v is not None})
    return data


def _text(value: Any, default: str = "") -> str:
    if value is None:
        return default
    # Enum (e.g. Severity) -> its value; everything else -> str.
    return str(getattr(value, "value", value))


def _int(value: Any, default: Optional[int] = None) -> Optional[int]:
    if value is None or value == "":
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


def _json(value: Any) -> str:
    if value is None:
        return "{}"
    if isinstance(value, str):
        return value  # already serialised by the caller
    return json.dumps(value, default=str, sort_keys=True)


def _load_json(value: Any) -> Any:
    try:
        return json.loads(value) if value else {}
    except (TypeError, ValueError):
        return {}


def _row_dict(row: Optional[sqlite3.Row], json_fields: Iterable[str] = ()) -> Optional[dict[str, Any]]:
    if row is None:
        return None
    out = dict(row)
    for field in json_fields:
        if field in out:
            # Expose "metadata" instead of the raw "metadata_json" text.
            out[field.removesuffix("_json")] = _load_json(out.pop(field))
    return out


def _fingerprint(finding: Mapping[str, Any]) -> str:
    given = _text(finding.get("fingerprint"))
    if given:
        return given
    basis = "|".join(
        [
            _text(finding.get("rule_id")),
            _text(finding.get("path")),
            _text(finding.get("line")),
            _text(finding.get("message")) or _text(finding.get("title")),
        ]
    )
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()


def _limit(value: Any, default: int = 50, maximum: int = 1000) -> int:
    parsed = _int(value, default) or default
    return int(_clamp(parsed, 1, maximum))


# ---------------------------------------------------------------------------
# Scans & findings
# ---------------------------------------------------------------------------
def record_scan(db: DbLike, scan: Any = None, **kwargs: Any) -> int:
    """Insert one scan and return its id.

    Accepts a dict, keyword arguments, or a ``ReviewResult``-like object
    (``verdict`` / ``risk_score`` / ``summary`` / ``files`` / ``findings``
    are read from it). If findings are supplied — via ``findings=[...]``
    or on the object — they are inserted in the *same transaction*, so
    a scan never lands without its findings (or vice versa). Pass
    ``findings=[]`` explicitly to record a scan with none, then use
    :func:`record_findings` separately if you prefer.
    """
    data = _as_dict(scan, kwargs)
    findings = data.pop("findings", None)
    files = data.pop("files", None)

    verdict = _text(data.get("verdict"), "comment").lower()
    if verdict not in _VERDICTS:
        raise ValueError(f"invalid verdict {verdict!r}; expected one of {_VERDICTS}")
    risk = int(_clamp(_int(data.get("risk_score"), 0) or 0, 0, 100))

    files_count = _int(data.get("files_count"))
    additions = _int(data.get("additions"))
    deletions = _int(data.get("deletions"))
    if isinstance(files, (list, tuple)):
        if files_count is None:
            files_count = len(files)
        if additions is None or deletions is None:
            add = dele = 0
            for entry in files:
                item = _as_dict(entry, {})
                add += _int(item.get("additions"), 0) or 0
                dele += _int(item.get("deletions"), 0) or 0
            additions = add if additions is None else additions
            deletions = dele if deletions is None else deletions
    counts = data.get("counts")  # ReviewResult.to_dict() shape
    findings_list = list(findings) if findings is not None else None
    findings_count = _int(data.get("findings_count"))
    if findings_count is None:
        if findings_list is not None:
            findings_count = len(findings_list)
        elif isinstance(counts, Mapping):
            findings_count = sum(_int(v, 0) or 0 for v in counts.values())
        else:
            findings_count = 0

    known = {
        "source", "repo", "ref", "commit_sha", "commit", "title", "verdict",
        "risk_score", "files_count", "additions", "deletions",
        "findings_count", "summary", "metadata", "metadata_json", "counts",
        "created_at",
    }
    metadata = dict(data.get("metadata") or {})
    metadata.update({k: v for k, v in data.items() if k not in known})

    with _db(db) as conn:
        with conn:  # atomic: scan + findings together
            cursor = conn.execute(
                """
                INSERT INTO scans (source, repo, ref, commit_sha, title, verdict,
                                   risk_score, files_count, additions, deletions,
                                   findings_count, summary, metadata_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _text(data.get("source"), "cli") or "cli",
                    _text(data.get("repo")),
                    _text(data.get("ref")),
                    _text(data.get("commit_sha") or data.get("commit")),
                    _text(data.get("title")),
                    verdict,
                    risk,
                    files_count or 0,
                    additions or 0,
                    deletions or 0,
                    findings_count,
                    _text(data.get("summary")),
                    _json(data.get("metadata_json") or metadata),
                    _text(data.get("created_at")) or _now(),
                ),
            )
            scan_id = int(cursor.lastrowid)
            if findings_list:
                _insert_findings(conn, scan_id, findings_list)
    return scan_id


def _insert_findings(conn: sqlite3.Connection, scan_id: int, findings: Iterable[Any]) -> int:
    rows = []
    now = _now()
    for finding in findings:
        data = _as_dict(finding, {})
        severity = _text(data.get("severity"), "info").lower()
        if severity not in _SEVERITIES:
            raise ValueError(
                f"invalid severity {severity!r}; expected one of {_SEVERITIES}"
            )
        try:
            confidence = float(data.get("confidence", 0.9))
        except (TypeError, ValueError):
            confidence = 0.9
        rows.append(
            (
                scan_id,
                _text(data.get("rule_id")),
                _text(data.get("title")),
                severity,
                _text(data.get("category")),
                _text(data.get("path")),
                _int(data.get("line")),
                _text(data.get("message")),
                _text(data.get("suggestion")),
                _text(data.get("snippet")),
                _clamp(confidence, 0.0, 1.0),
                _text(data.get("source"), "rule") or "rule",
                _text(data.get("cwe")),
                _text(data.get("reference")),
                _fingerprint(data),
                _text(data.get("status"), "open") or "open",
                now,
            )
        )
    conn.executemany(
        """
        INSERT INTO findings (scan_id, rule_id, title, severity, category, path,
                              line, message, suggestion, snippet, confidence,
                              source, cwe, reference, fingerprint, status, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        rows,
    )
    if rows:
        # Keep the denormalised counter truthful even for separate inserts.
        conn.execute(
            "UPDATE scans SET findings_count = "
            "(SELECT COUNT(*) FROM findings WHERE scan_id = ?) WHERE id = ?",
            (scan_id, scan_id),
        )
    return len(rows)


def record_findings(db: DbLike, scan_id: int, findings: Iterable[Any]) -> int:
    """Insert *findings* (dicts or ``Finding`` objects) for *scan_id*.

    Returns how many were inserted. Raises ``ValueError`` for an unknown
    scan or an invalid severity; on error nothing is inserted.
    """
    findings = list(findings or [])
    with _db(db) as conn:
        exists = conn.execute(
            "SELECT 1 FROM scans WHERE id = ?", (int(scan_id),)
        ).fetchone()
        if exists is None:
            raise ValueError(f"scan {scan_id!r} does not exist")
        with conn:
            return _insert_findings(conn, int(scan_id), findings)


def list_scans(
    db: DbLike,
    limit: int = 50,
    offset: int = 0,
    verdict: Optional[str] = None,
    repo: Optional[str] = None,
) -> list[dict[str, Any]]:
    """Most recent scans first, each as a plain dict (metadata parsed)."""
    clauses: list[str] = []
    params: list[Any] = []
    if verdict is not None:
        if verdict not in _VERDICTS:
            raise ValueError(f"invalid verdict {verdict!r}; expected one of {_VERDICTS}")
        clauses.append("verdict = ?")
        params.append(verdict)
    if repo is not None:
        clauses.append("repo = ?")
        params.append(repo)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    params.extend([_limit(limit), max(0, _int(offset, 0) or 0)])
    with _db(db) as conn:
        rows = conn.execute(
            # `where` is assembled only from the static fragments above;
            # every caller value travels as a bound parameter.
            "SELECT * FROM scans" + where
            + " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
            params,
        ).fetchall()
    return [_row_dict(r, ("metadata_json",)) for r in rows]  # type: ignore[misc]


def get_scan(db: DbLike, scan_id: int) -> Optional[dict[str, Any]]:
    """One scan by id, or ``None``."""
    with _db(db) as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (int(scan_id),)).fetchone()
    return _row_dict(row, ("metadata_json",))


def list_findings(
    db: DbLike,
    scan_id: Optional[int] = None,
    severity: Optional[str] = None,
    limit: int = 500,
) -> list[dict[str, Any]]:
    """Findings, worst severity first; optionally filtered by scan/severity."""
    clauses: list[str] = []
    params: list[Any] = []
    if scan_id is not None:
        clauses.append("scan_id = ?")
        params.append(int(scan_id))
    if severity is not None:
        if severity not in _SEVERITIES:
            raise ValueError(f"invalid severity {severity!r}; expected one of {_SEVERITIES}")
        clauses.append("severity = ?")
        params.append(severity)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(_limit(limit, default=500, maximum=5000))
    with _db(db) as conn:
        rows = conn.execute(
            "SELECT * FROM findings" + where
            + " ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4"
              " WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC,"
              " path, line, id LIMIT ?",
            params,
        ).fetchall()
    return [dict(r) for r in rows]


def stats(db: DbLike) -> dict[str, Any]:
    """Aggregate counters for dashboards: totals + severity/verdict/category splits."""
    with _db(db) as conn:
        def scalar(sql: str) -> Any:
            return conn.execute(sql).fetchone()[0]

        def grouped(sql: str) -> dict[str, int]:
            return {str(r[0]): int(r[1]) for r in conn.execute(sql).fetchall()}

        by_severity = {s: 0 for s in _SEVERITIES}
        by_severity.update(grouped("SELECT severity, COUNT(*) FROM findings GROUP BY severity"))
        by_verdict = {v: 0 for v in _VERDICTS}
        by_verdict.update(grouped("SELECT verdict, COUNT(*) FROM scans GROUP BY verdict"))
        return {
            "scans": int(scalar("SELECT COUNT(*) FROM scans")),
            "findings": int(scalar("SELECT COUNT(*) FROM findings")),
            "agents_runs": int(scalar("SELECT COUNT(*) FROM agents_runs")),
            "models": int(scalar("SELECT COUNT(*) FROM models")),
            "training_runs": int(scalar("SELECT COUNT(*) FROM training_runs")),
            "audit_events": int(scalar("SELECT COUNT(*) FROM audit_log")),
            "patch_memory": int(scalar("SELECT COUNT(*) FROM patch_memory")),
            "by_severity": by_severity,
            "by_verdict": by_verdict,
            "by_category": grouped(
                "SELECT category, COUNT(*) FROM findings GROUP BY category"
            ),
            "by_rule": grouped(
                "SELECT rule_id, COUNT(*) FROM findings GROUP BY rule_id"
                " ORDER BY COUNT(*) DESC, rule_id LIMIT 20"
            ),
            "avg_risk_score": round(
                float(scalar("SELECT COALESCE(AVG(risk_score), 0) FROM scans")), 2
            ),
            "max_risk_score": int(scalar("SELECT COALESCE(MAX(risk_score), 0) FROM scans")),
            "last_scan_at": scalar("SELECT MAX(created_at) FROM scans"),
            "schema_version": int(conn.execute("PRAGMA user_version").fetchone()[0]),
        }


# ---------------------------------------------------------------------------
# Agent runs
# ---------------------------------------------------------------------------
def record_agent_run(db: DbLike, run: Any = None, **kwargs: Any) -> int:
    """Insert one agent execution (optionally linked to a scan); return its id."""
    data = _as_dict(run, kwargs)
    started = _text(data.get("started_at")) or _now()
    with _db(db) as conn:
        with conn:
            cursor = conn.execute(
                """
                INSERT INTO agents_runs (scan_id, agent_name, status, input_summary,
                                         output_summary, duration_ms, error,
                                         metadata_json, started_at, finished_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _int(data.get("scan_id")),
                    _text(data.get("agent_name") or data.get("agent") or data.get("name")),
                    _text(data.get("status"), "completed") or "completed",
                    _text(data.get("input_summary") or data.get("input")),
                    _text(data.get("output_summary") or data.get("output")),
                    _int(data.get("duration_ms")),
                    _text(data.get("error")),
                    _json(data.get("metadata_json") or data.get("metadata")),
                    started,
                    _text(data.get("finished_at")) or _now(),
                ),
            )
    return int(cursor.lastrowid)


# ---------------------------------------------------------------------------
# Models & training
# ---------------------------------------------------------------------------
def register_model(db: DbLike, model: Any = None, **kwargs: Any) -> int:
    """Upsert a model by ``(name, version)`` and return its id.

    Re-registering the same name+version refreshes kind/path/metrics
    instead of duplicating. ``is_active=True`` marks it active and
    deactivates other versions of the same name.
    """
    data = _as_dict(model, kwargs)
    name = _text(data.get("name") or data.get("model_name"))
    if not name:
        raise ValueError("model name is required")
    version = _text(data.get("version") or data.get("model_version"), "1") or "1"
    is_active = 1 if data.get("is_active") else 0
    now = _now()
    with _db(db) as conn:
        with conn:
            if is_active:
                conn.execute(
                    "UPDATE models SET is_active = 0 WHERE name = ?", (name,)
                )
            conn.execute(
                """
                INSERT INTO models (name, version, kind, artifact_path, metrics_json,
                                    is_active, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(name, version) DO UPDATE SET
                    kind = excluded.kind,
                    artifact_path = excluded.artifact_path,
                    metrics_json = excluded.metrics_json,
                    is_active = MAX(models.is_active, excluded.is_active),
                    updated_at = excluded.updated_at
                """,
                (
                    name,
                    version,
                    _text(data.get("kind")),
                    _text(data.get("artifact_path") or data.get("path")),
                    _json(data.get("metrics_json") or data.get("metrics")),
                    is_active,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT id FROM models WHERE name = ? AND version = ?",
                (name, version),
            ).fetchone()
    return int(row[0])


def record_training(db: DbLike, run: Any = None, **kwargs: Any) -> int:
    """Insert one training run and return its id.

    If ``model_name`` (or ``name``) is given, the model is upserted via
    :func:`register_model` semantics and linked, with the run's metrics
    copied onto it — so :func:`list_models` always shows the latest
    trained artifact. ``params``/``metrics`` dicts are stored as JSON.
    """
    data = _as_dict(run, kwargs)
    model_name = _text(data.get("model_name") or data.get("name"))
    model_version = _text(data.get("model_version") or data.get("version"), "1") or "1"
    model_id = _int(data.get("model_id"))
    started = _text(data.get("started_at")) or _now()
    with _db(db) as conn:
        with conn:
            if model_id is None and model_name:
                # Inline upsert (same transaction as the training row).
                now = _now()
                conn.execute(
                    """
                    INSERT INTO models (name, version, kind, artifact_path,
                                        metrics_json, is_active, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(name, version) DO UPDATE SET
                        kind = excluded.kind,
                        artifact_path = excluded.artifact_path,
                        metrics_json = excluded.metrics_json,
                        updated_at = excluded.updated_at
                    """,
                    (
                        model_name,
                        model_version,
                        _text(data.get("kind")),
                        _text(data.get("artifact_path")),
                        _json(data.get("metrics_json") or data.get("metrics")),
                        1 if data.get("is_active") else 0,
                        now,
                        now,
                    ),
                )
                model_id = int(
                    conn.execute(
                        "SELECT id FROM models WHERE name = ? AND version = ?",
                        (model_name, model_version),
                    ).fetchone()[0]
                )
            cursor = conn.execute(
                """
                INSERT INTO training_runs (model_id, model_name, model_version, kind,
                                           status, dataset, samples, params_json,
                                           metrics_json, artifact_path, error,
                                           started_at, finished_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    model_id,
                    model_name,
                    model_version if model_name else _text(data.get("model_version")),
                    _text(data.get("kind")),
                    _text(data.get("status"), "completed") or "completed",
                    _text(data.get("dataset")),
                    _int(data.get("samples")),
                    _json(data.get("params_json") or data.get("params")),
                    _json(data.get("metrics_json") or data.get("metrics")),
                    _text(data.get("artifact_path")),
                    _text(data.get("error")),
                    started,
                    _text(data.get("finished_at")) or _now(),
                ),
            )
    return int(cursor.lastrowid)


def list_models(db: DbLike, limit: int = 100, active_only: bool = False) -> list[dict[str, Any]]:
    """Registered models, active first then most recently updated."""
    where = " WHERE is_active = 1" if active_only else ""
    with _db(db) as conn:
        rows = conn.execute(
            "SELECT * FROM models" + where
            + " ORDER BY is_active DESC, updated_at DESC, id DESC LIMIT ?",
            (_limit(limit, default=100),),
        ).fetchall()
    models = []
    for row in rows:
        item = _row_dict(row, ("metrics_json",))
        assert item is not None
        item["is_active"] = bool(item["is_active"])
        models.append(item)
    return models


# ---------------------------------------------------------------------------
# Audit log
# ---------------------------------------------------------------------------
def audit(
    db: DbLike,
    action: str,
    actor: str = "system",
    entity_type: str = "",
    entity_id: Any = None,
    details: Any = None,
) -> int:
    """Append one audit event and return its id. Append-only by design."""
    if not _text(action):
        raise ValueError("audit action is required")
    with _db(db) as conn:
        with conn:
            cursor = conn.execute(
                """
                INSERT INTO audit_log (actor, action, entity_type, entity_id,
                                       details_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    _text(actor, "system") or "system",
                    _text(action),
                    _text(entity_type),
                    "" if entity_id is None else _text(entity_id),
                    _json(details),
                    _now(),
                ),
            )
    return int(cursor.lastrowid)


def list_audit(
    db: DbLike,
    limit: int = 100,
    action: Optional[str] = None,
    entity_type: Optional[str] = None,
) -> list[dict[str, Any]]:
    """Most recent audit events first, optionally filtered."""
    clauses: list[str] = []
    params: list[Any] = []
    if action is not None:
        clauses.append("action = ?")
        params.append(action)
    if entity_type is not None:
        clauses.append("entity_type = ?")
        params.append(entity_type)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(_limit(limit, default=100))
    with _db(db) as conn:
        rows = conn.execute(
            "SELECT * FROM audit_log" + where
            + " ORDER BY created_at DESC, id DESC LIMIT ?",
            params,
        ).fetchall()
    return [_row_dict(r, ("details_json",)) for r in rows]  # type: ignore[misc]


# ---------------------------------------------------------------------------
# Patch memory (remember decisions about recurring findings)
# ---------------------------------------------------------------------------
def remember_patch(db: DbLike, finding: Any = None, **kwargs: Any) -> int:
    """Remember a finding fingerprint + decision; return the memory row id.

    Seeing the same fingerprint again bumps ``seen_count`` and
    ``last_seen_at`` instead of duplicating the row. ``decision`` is one
    of ``seen`` (default), ``accepted``, ``dismissed``,
    ``false_positive``, ``fixed``.
    """
    data = _as_dict(finding, kwargs)
    decision = _text(data.get("decision"), "seen").lower() or "seen"
    if decision not in ("seen", "accepted", "dismissed", "false_positive", "fixed"):
        raise ValueError(f"invalid decision {decision!r}")
    fingerprint = _fingerprint(data)
    now = _now()
    with _db(db) as conn:
        with conn:
            conn.execute(
                """
                INSERT INTO patch_memory (fingerprint, rule_id, path, decision, note,
                                          seen_count, first_seen_at, last_seen_at)
                VALUES (?, ?, ?, ?, ?, 1, ?, ?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    decision = excluded.decision,
                    note = CASE WHEN excluded.note != '' THEN excluded.note
                                ELSE patch_memory.note END,
                    seen_count = patch_memory.seen_count + 1,
                    last_seen_at = excluded.last_seen_at
                """,
                (
                    fingerprint,
                    _text(data.get("rule_id")),
                    _text(data.get("path")),
                    decision,
                    _text(data.get("note")),
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT id FROM patch_memory WHERE fingerprint = ?", (fingerprint,)
            ).fetchone()
    return int(row[0])


def recall_patch(db: DbLike, fingerprint: str) -> Optional[dict[str, Any]]:
    """Look up a remembered patch decision by fingerprint, or ``None``."""
    with _db(db) as conn:
        row = conn.execute(
            "SELECT * FROM patch_memory WHERE fingerprint = ?", (_text(fingerprint),)
        ).fetchone()
    return _row_dict(row)
