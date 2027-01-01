import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from patchguard.database import (
    SCHEMA_VERSION,
    TABLES,
    audit,
    get_scan,
    init_db,
    list_audit,
    list_findings,
    list_models,
    list_scans,
    recall_patch,
    record_agent_run,
    record_findings,
    record_scan,
    record_training,
    register_model,
    remember_patch,
    stats,
)
from patchguard.models import Finding, Severity

FINDING = {
    "rule_id": "SEC002", "title": "eval() usage", "severity": "high",
    "category": "security", "path": "app.py", "line": 10,
    "message": "eval on user input", "suggestion": "use ast.literal_eval",
    "snippet": "eval(x)", "confidence": 0.95, "cwe": "CWE-95",
}


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "nested" / "patchguard.db"
        self.conn = init_db(self.path)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    # -- schema ---------------------------------------------------------
    def test_init_creates_all_tables_wal_indexes_and_version(self):
        tables = {r[0] for r in self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue(set(TABLES) <= tables)
        self.assertEqual(
            self.conn.execute("PRAGMA journal_mode").fetchone()[0], "wal")
        self.assertEqual(
            self.conn.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
        self.assertEqual(
            self.conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)
        indexes = {r[0] for r in self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index'")}
        for expected in ("idx_scans_created_at", "idx_findings_scan_id",
                         "idx_findings_severity", "idx_training_runs_started",
                         "idx_audit_log_created"):
            self.assertIn(expected, indexes)

    def test_init_is_idempotent_and_preserves_data(self):
        scan_id = record_scan(self.conn, verdict="approve", risk_score=0)
        again = init_db(self.path)  # re-open + re-migrate: no-op
        try:
            self.assertEqual(get_scan(again, scan_id)["verdict"], "approve")
            self.assertEqual(stats(again)["scans"], 1)
        finally:
            again.close()

    def test_path_and_connection_inputs_both_work(self):
        scan_id = record_scan(self.path, title="via path", verdict="comment")
        self.assertEqual(get_scan(self.conn, scan_id)["title"], "via path")
        self.assertEqual(len(list_scans(str(self.path))), 1)

    # -- scans & findings ----------------------------------------------
    def test_record_scan_with_findings_atomically(self):
        scan_id = record_scan(
            self.conn, source="cli", repo="owner/repo", title="PR #1",
            verdict="request_changes", risk_score=72, files_count=2,
            additions=30, deletions=4, summary="risky",
            metadata={"pr": 1}, findings=[FINDING, {**FINDING, "rule_id": "QUAL001",
                                                    "severity": "low", "line": 3}])
        scan = get_scan(self.conn, scan_id)
        self.assertEqual(scan["findings_count"], 2)
        self.assertEqual(scan["metadata"], {"pr": 1})
        self.assertEqual(scan["risk_score"], 72)
        findings = list_findings(self.conn, scan_id=scan_id)
        self.assertEqual([f["severity"] for f in findings], ["high", "low"])
        self.assertTrue(all(f["fingerprint"] for f in findings))

    def test_record_scan_accepts_finding_dataclasses(self):
        finding = Finding(rule_id="SEC001", title="secret", severity=Severity.CRITICAL,
                          category="security", path="a.py", line=1,
                          message="hardcoded key", suggestion="use env")
        scan_id = record_scan(self.conn, verdict="request_changes", risk_score=90,
                              findings=[finding])
        stored = list_findings(self.conn, scan_id=scan_id)
        self.assertEqual(stored[0]["severity"], "critical")
        self.assertEqual(stored[0]["rule_id"], "SEC001")

    def test_record_findings_separately_updates_counter(self):
        scan_id = record_scan(self.conn, verdict="comment", findings=[])
        self.assertEqual(record_findings(self.conn, scan_id, [FINDING]), 1)
        self.assertEqual(get_scan(self.conn, scan_id)["findings_count"], 1)

    def test_invalid_scan_rolls_back_findings_too(self):
        with self.assertRaises(ValueError):
            record_scan(self.conn, verdict="request_changes",
                        findings=[{**FINDING, "severity": "catastrophic"}])
        self.assertEqual(stats(self.conn)["scans"], 0)
        self.assertEqual(stats(self.conn)["findings"], 0)

    def test_invalid_verdict_and_unknown_scan_rejected(self):
        with self.assertRaises(ValueError):
            record_scan(self.conn, verdict="lgtm")
        with self.assertRaises(ValueError):
            record_findings(self.conn, 9999, [FINDING])

    def test_list_scans_order_filter_and_pagination(self):
        for i, verdict in enumerate(["approve", "comment", "approve"]):
            record_scan(self.conn, title=f"scan {i}", verdict=verdict,
                        created_at=f"2027-01-0{i + 1}T00:00:00+00:00")
        self.assertEqual([s["title"] for s in list_scans(self.conn)],
                         ["scan 2", "scan 1", "scan 0"])
        self.assertEqual(len(list_scans(self.conn, verdict="approve")), 2)
        self.assertEqual([s["title"] for s in list_scans(self.conn, limit=1, offset=1)],
                         ["scan 1"])

    def test_stats_aggregates(self):
        record_scan(self.conn, verdict="request_changes", risk_score=80,
                    findings=[FINDING, {**FINDING, "severity": "critical", "line": 2}])
        record_scan(self.conn, verdict="approve", risk_score=0, findings=[])
        result = stats(self.conn)
        self.assertEqual(result["scans"], 2)
        self.assertEqual(result["findings"], 2)
        self.assertEqual(result["by_severity"]["high"], 1)
        self.assertEqual(result["by_severity"]["critical"], 1)
        self.assertEqual(result["by_severity"]["low"], 0)
        self.assertEqual(result["by_verdict"]["approve"], 1)
        self.assertEqual(result["by_category"]["security"], 2)
        self.assertEqual(result["avg_risk_score"], 40.0)
        self.assertEqual(result["schema_version"], SCHEMA_VERSION)
        self.assertIsNotNone(result["last_scan_at"])

    def test_sql_injection_strings_are_stored_not_executed(self):
        evil = "x'); DROP TABLE scans; --"
        scan_id = record_scan(self.conn, title=evil, repo=evil,
                              verdict="comment",
                              findings=[{**FINDING, "path": evil, "message": evil}])
        self.assertEqual(get_scan(self.conn, scan_id)["title"], evil)
        self.assertEqual(list_findings(self.conn, scan_id=scan_id)[0]["message"], evil)
        self.assertEqual(stats(self.conn)["scans"], 1)  # table intact
        self.assertEqual(list_scans(self.conn, repo=evil)[0]["id"], scan_id)

    def test_deleting_scan_cascades_findings(self):
        scan_id = record_scan(self.conn, verdict="comment", findings=[FINDING])
        with self.conn:
            self.conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        self.assertEqual(list_findings(self.conn, scan_id=scan_id), [])

    # -- agents / models / training ------------------------------------
    def test_agent_run_recorded_and_linked(self):
        scan_id = record_scan(self.conn, verdict="comment")
        run_id = record_agent_run(self.conn, scan_id=scan_id, agent_name="security",
                                  status="completed", duration_ms=123,
                                  output_summary="1 issue")
        self.assertGreater(run_id, 0)
        self.assertEqual(stats(self.conn)["agents_runs"], 1)

    def test_record_training_upserts_and_links_model(self):
        run_id = record_training(
            self.conn, model_name="risk-clf", model_version="2", kind="logreg",
            dataset="findings-v1", samples=500, params={"lr": 0.1},
            metrics={"accuracy": 0.91}, artifact_path="models/risk.pkl")
        self.assertGreater(run_id, 0)
        models = list_models(self.conn)
        self.assertEqual(len(models), 1)
        self.assertEqual(models[0]["name"], "risk-clf")
        self.assertEqual(models[0]["metrics"], {"accuracy": 0.91})
        # Same name+version again: refresh, don't duplicate.
        record_training(self.conn, model_name="risk-clf", model_version="2",
                        metrics={"accuracy": 0.93})
        models = list_models(self.conn)
        self.assertEqual(len(models), 1)
        self.assertEqual(models[0]["metrics"]["accuracy"], 0.93)
        self.assertEqual(stats(self.conn)["training_runs"], 2)

    def test_register_model_active_version_switching(self):
        register_model(self.conn, name="m", version="1", is_active=True)
        register_model(self.conn, name="m", version="2", is_active=True)
        active = list_models(self.conn, active_only=True)
        self.assertEqual([m["version"] for m in active], ["2"])
        self.assertTrue(active[0]["is_active"])
        with self.assertRaises(ValueError):
            register_model(self.conn, version="3")  # name required

    # -- audit & patch memory ------------------------------------------
    def test_audit_log_append_and_filter(self):
        audit(self.conn, "scan.created", actor="cli", entity_type="scan",
              entity_id=7, details={"verdict": "approve"})
        audit(self.conn, "model.trained", entity_type="model", entity_id="m/1")
        events = list_audit(self.conn)
        self.assertEqual([e["action"] for e in events],
                         ["model.trained", "scan.created"])
        self.assertEqual(events[1]["details"], {"verdict": "approve"})
        self.assertEqual(events[1]["entity_id"], "7")
        self.assertEqual(len(list_audit(self.conn, action="scan.created")), 1)
        with self.assertRaises(ValueError):
            audit(self.conn, "")

    def test_patch_memory_dedupes_and_counts(self):
        first = remember_patch(self.conn, FINDING, decision="false_positive",
                               note="test fixture")
        second = remember_patch(self.conn, FINDING, decision="false_positive")
        self.assertEqual(first, second)
        row = self.conn.execute("SELECT * FROM patch_memory").fetchone()
        self.assertEqual(row["seen_count"], 2)
        self.assertEqual(row["note"], "test fixture")  # kept when not overwritten
        recalled = recall_patch(self.conn, row["fingerprint"])
        self.assertEqual(recalled["decision"], "false_positive")
        self.assertIsNone(recall_patch(self.conn, "no-such-fingerprint"))
        with self.assertRaises(ValueError):
            remember_patch(self.conn, FINDING, decision="ignore-forever")


if __name__ == "__main__":
    unittest.main()
