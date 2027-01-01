"""HTTP backend tests — real server on an ephemeral port, stdlib only.

The web root and scan root are temp dirs, so these tests do not depend on
web/, ml or deepagents being present; fallback shapes are asserted in a way
that also holds if those optional modules land later.
"""
import http.client
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from patchguard.server import make_server  # noqa: E402

SECRET = "sk-live-" + "x" * 24  # built dynamically; never a real credential
RISKY_DIFF = (
    "diff --git a/app/auth.py b/app/auth.py\n"
    "--- a/app/auth.py\n"
    "+++ b/app/auth.py\n"
    "@@ -1,1 +1,4 @@\n"
    " import os\n"
    f'+API_KEY = "{SECRET}"\n'
    "+def login(user):\n"
    "+    return eval(user)\n"
)
CLEAN_DIFF = (
    "diff --git a/tests/test_ok.py b/tests/test_ok.py\n"
    "--- a/tests/test_ok.py\n"
    "+++ b/tests/test_ok.py\n"
    "@@ -0,0 +1,2 @@\n"
    "+def test_ok():\n"
    "+    assert 1 == 1\n"
)


class ServerTestBase(unittest.TestCase):
    max_body = 64 * 1024

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        cls.web = root / "web"
        cls.web.mkdir()
        (cls.web / "index.html").write_text("<h1>PatchGuard</h1>")
        (cls.web / "app.js").write_text("console.log('pg')")
        (cls.web / ".hidden").write_text("nope")
        cls.scan_root = root / "project"
        (cls.scan_root / "pkg").mkdir(parents=True)
        (cls.scan_root / "pkg" / "bad.py").write_text(
            "import subprocess\nsubprocess.run(cmd, shell=True)\n")
        (cls.scan_root / "pkg" / "good.py").write_text("x = 1\n")
        (root / "outside.py").write_text("eval(x)\n")
        cls.server = make_server("127.0.0.1", 0, web_root=cls.web,
                                 scan_roots=[cls.scan_root],
                                 max_body_bytes=cls.max_body)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def request(self, method, path, body=None, headers=None, raw=None,
                timeout=10):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=timeout)
        payload = raw
        hdrs = dict(headers or {})
        if body is not None:
            payload = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, dict(resp.getheaders()), data

    def request_json(self, method, path, body=None, **kw):
        status, headers, data = self.request(method, path, body=body, **kw)
        return status, headers, json.loads(data.decode())


class HealthStatsTests(ServerTestBase):
    def test_health(self):
        status, headers, data = self.request_json("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["service"], "patchguard")
        self.assertGreater(data["rules"], 100)
        self.assertIn("ml_available", data)
        self.assertIn("deepagents_available", data)
        self.assertTrue(data["web_available"])

    def test_security_headers_and_no_cors(self):
        _, headers, _ = self.request("GET", "/api/health")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertIn("default-src 'self'", headers["Content-Security-Policy"])
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn("Access-Control-Allow-Origin", headers)
        self.assertNotIn("Python", headers.get("Server", ""))

    def test_stats_shape_and_counters(self):
        self.request_json("POST", "/api/review", {"diff": CLEAN_DIFF})
        status, _, data = self.request_json("GET", "/api/stats")
        self.assertEqual(status, 200)
        self.assertGreaterEqual(data["rules_total"], 100)
        self.assertIn("security", data["rules_by_category"])
        self.assertEqual(data["agents_total"], 10)
        self.assertGreaterEqual(data["reviews"], 1)
        self.assertGreaterEqual(data["total_runs"], 1)
        self.assertIn("POST /api/review", data["endpoints"])


class StaticTests(ServerTestBase):
    def test_index_and_asset(self):
        status, headers, data = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"PatchGuard", data)
        self.assertIn("text/html", headers["Content-Type"])
        status, headers, data = self.request("GET", "/app.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", headers["Content-Type"])

    def test_head_has_no_body(self):
        status, headers, data = self.request("HEAD", "/")
        self.assertEqual(status, 200)
        self.assertEqual(data, b"")
        self.assertGreater(int(headers["Content-Length"]), 0)

    def test_traversal_and_dotfiles_blocked(self):
        for path in ("/../outside.py", "/%2e%2e/outside.py", "/.hidden",
                     "/nope.js"):
            status, _, _ = self.request("GET", path)
            self.assertEqual(status, 404, path)


class ReviewTests(ServerTestBase):
    def test_review_risky_diff_redacts_secret(self):
        status, _, data = self.request_json("POST", "/api/review",
                                            {"diff": RISKY_DIFF})
        self.assertEqual(status, 200)
        self.assertEqual(data["verdict"], "request_changes")
        ids = {f["rule_id"] for f in data["findings"]}
        self.assertTrue({"SEC001", "SEC002"} <= ids)
        self.assertNotIn(SECRET, json.dumps(data))
        self.assertIn("markdown", data)
        self.assertIn("posture", data)
        self.assertIn("duration_ms", data)

    def test_review_clean_diff_approves(self):
        status, _, data = self.request_json("POST", "/api/review",
                                            {"diff": CLEAN_DIFF})
        self.assertEqual(status, 200)
        self.assertEqual(data["verdict"], "approve")
        self.assertEqual(data["risk_score"], 0)

    def test_review_validation(self):
        for body in ({}, {"diff": ""}, {"diff": 42}, {"diff": "  "}):
            status, _, data = self.request_json("POST", "/api/review", body)
            self.assertEqual(status, 400, body)
            self.assertFalse(data["ok"])

    def test_bad_json_and_wrong_content_type(self):
        status, _, _ = self.request(
            "POST", "/api/review", raw=b"{not json",
            headers={"Content-Type": "application/json"})
        self.assertEqual(status, 400)
        status, _, _ = self.request(
            "POST", "/api/review", raw=b"diff=whatever",
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 415)

    def test_cross_site_post_rejected(self):
        status, _, _ = self.request_json(
            "POST", "/api/review", {"diff": CLEAN_DIFF},
            headers={"Origin": "https://evil.example"})
        self.assertEqual(status, 403)
        status, _, _ = self.request_json(
            "POST", "/api/review", {"diff": CLEAN_DIFF},
            headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(status, 403)


class ScanTests(ServerTestBase):
    def test_scan_directory(self):
        status, _, data = self.request_json(
            "POST", "/api/scan", {"path": str(self.scan_root)})
        self.assertEqual(status, 200)
        self.assertEqual(data["scanned_files"], 2)
        ids = {f["rule_id"] for f in data["findings"]}
        self.assertIn("SEC003", ids)
        # Resolved absolute path must not leak back.
        self.assertNotIn(str(self.scan_root), json.dumps(data))

    def test_scan_single_file(self):
        status, _, data = self.request_json(
            "POST", "/api/scan",
            {"path": str(self.scan_root / "pkg" / "bad.py")})
        self.assertEqual(status, 200)
        self.assertEqual(data["scanned_files"], 1)
        self.assertIn("SEC003", {f["rule_id"] for f in data["findings"]})

    def test_scan_outside_root_rejected(self):
        outside = Path(self.tmp.name) / "outside.py"
        for path in (str(outside), "/etc", str(self.scan_root / ".." / "..")):
            status, _, data = self.request_json("POST", "/api/scan",
                                                {"path": path})
            self.assertEqual(status, 403, path)
            self.assertFalse(data["ok"])

    def test_scan_missing_and_invalid(self):
        status, _, _ = self.request_json(
            "POST", "/api/scan", {"path": str(self.scan_root / "nope")})
        self.assertEqual(status, 404)
        for body in ({}, {"path": ""}, {"path": 7}):
            status, _, _ = self.request_json("POST", "/api/scan", body)
            self.assertEqual(status, 400, body)

    def test_scan_credential_material_refused(self):
        ssh = self.scan_root / ".ssh"
        ssh.mkdir(exist_ok=True)
        (ssh / "config").write_text("Host x\n")
        status, _, _ = self.request_json("POST", "/api/scan",
                                         {"path": str(ssh)})
        self.assertEqual(status, 403)


class TrainModelsAgentsTests(ServerTestBase):
    def test_models_before_and_after_train(self):
        status, _, data = self.request_json("GET", "/api/models")
        self.assertEqual(status, 200)
        names = {m["name"] for m in data["models"]}
        self.assertTrue({"behavioural-genome", "deterministic-rules",
                         "deepagents-static"} <= names)
        if data["ml_available"]:
            self.assertIn("ensemble", names)  # mlmodels cards, synthetic

        # Empty body is accepted; real ML training takes ~13s, hence timeout.
        status, _, raw = self.request("POST", "/api/train", raw=b"",
                                      headers={"Content-Length": "0"},
                                      timeout=120)
        trained = json.loads(raw)
        self.assertEqual(status, 200)
        self.assertTrue(trained["trained"])
        self.assertIn("genome_benchmark", trained)
        self.assertIn("f1", trained["genome_benchmark"])

        _, _, data = self.request_json("GET", "/api/models")
        genome = next(m for m in data["models"]
                      if m["name"] == "behavioural-genome")
        self.assertTrue(genome["trained"])
        self.assertIsNotNone(genome["metrics"])

    def test_agents_run(self):
        status, _, data = self.request_json("POST", "/api/agents/run",
                                            {"diff": RISKY_DIFF})
        self.assertEqual(status, 200)
        self.assertEqual(len(data["agents"]), 10)
        for agent in data["agents"]:
            self.assertIn(agent["verdict"],
                          ("approve", "comment", "request_changes"))
            self.assertIn("confidence", agent)
            self.assertIn("evidence", agent)
        # eval + hardcoded secret: at least one specialist must block,
        # whether the panel is deepagents specialists or the cyphex fallback.
        self.assertTrue(any(a["verdict"] == "request_changes"
                            for a in data["agents"]))
        self.assertIn("hypotheses", data)
        self.assertIn("council", data)
        self.assertNotIn(SECRET, json.dumps(data))

    def test_agents_validation(self):
        status, _, _ = self.request_json("POST", "/api/agents/run", {})
        self.assertEqual(status, 400)


class RoutingAndLimitsTests(ServerTestBase):
    def test_unknown_api_and_method(self):
        status, _, data = self.request_json("GET", "/api/nope")
        self.assertEqual(status, 404)
        self.assertFalse(data["ok"])
        status, headers, _ = self.request("GET", "/api/review")
        self.assertEqual(status, 405)
        self.assertIn("POST", headers["Allow"])
        status, _, _ = self.request("DELETE", "/api/health")
        self.assertEqual(status, 405)

    def test_body_size_limit(self):
        big = {"diff": CLEAN_DIFF + ("+x = 1\n" * 20000)}
        self.assertGreater(len(json.dumps(big)), self.max_body)
        status, _, data = self.request_json("POST", "/api/review", big)
        self.assertEqual(status, 413)
        self.assertFalse(data["ok"])

    def test_bad_host_rejected(self):
        status, _, _ = self.request("GET", "/api/health",
                                    headers={"Host": "evil.example"})
        self.assertEqual(status, 403)


if __name__ == "__main__":
    unittest.main()
