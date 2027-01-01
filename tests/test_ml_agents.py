"""Tests for PatchGuard deep agents + trainable multi-model ML layer.

Pure stdlib / offline. Training happens once per test class into a temp
model dir (plus one check that the default workspace models/ path works).
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from patchguard import mlmodels
from patchguard.deepagents import (
    SPECIALIST_NAMES, fact_check, plan, run_agents, tree_to_text)
from patchguard.diff import parse_diff

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = (ROOT / "examples" / "sample.diff").read_text()


def diff_for(path, added, start=1):
    body = "\n".join("+" + a for a in added)
    return (f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
            f"@@ -1,1 +{start},{len(added)} @@\n{body}\n")


class DatasetTests(unittest.TestCase):
    def test_balanced_and_deterministic(self):
        lines1, labels1 = mlmodels.generate_dataset(seed=42)
        lines2, labels2 = mlmodels.generate_dataset(seed=42)
        self.assertEqual(lines1, lines2)
        self.assertEqual(labels1, labels2)
        self.assertEqual(sum(labels1), len(labels1) - sum(labels1))
        self.assertGreaterEqual(len(lines1), 1000)

    def test_feature_vector_shape_and_signal(self):
        vuln = mlmodels.extract_features("result = eval(user_input)")
        safe = mlmodels.extract_features("result = ast.literal_eval(user_input)")
        self.assertEqual(len(vuln), len(mlmodels.FEATURE_NAMES))
        idx = mlmodels.FEATURE_NAMES.index("has_eval_exec")
        self.assertEqual(vuln[idx], 1.0)
        self.assertEqual(safe[idx], 0.0)
        sidx = mlmodels.FEATURE_NAMES.index("has_safe_api")
        self.assertEqual(safe[sidx], 1.0)


class TrainAllTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.result = mlmodels.train_all(model_dir=cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_metrics_for_every_model_and_ensemble(self):
        metrics = self.result["metrics"]
        expected = {"logistic_regression", "naive_bayes", "decision_tree",
                    "random_forest_lite", "mlp_neural_net",
                    "isolation_anomaly", "ensemble"}
        self.assertEqual(set(metrics), expected)
        for name, m in metrics.items():
            with self.subTest(model=name):
                for key in ("precision", "recall", "f1", "accuracy"):
                    self.assertIn(key, m)
                    self.assertGreaterEqual(m[key], 0.0)
                    self.assertLessEqual(m[key], 1.0)
                self.assertEqual(m["tp"] + m["fp"] + m["fn"] + m["tn"],
                                 self.result["dataset"]["test"])

    def test_supervised_models_and_ensemble_are_strong(self):
        # Synthetic template dataset: supervised models should be near
        # perfect on the held-out split; anomaly detector is weaker by
        # design (trained on safe lines only) but must beat chance.
        for name in ("logistic_regression", "naive_bayes", "decision_tree",
                     "random_forest_lite", "mlp_neural_net", "ensemble"):
            with self.subTest(model=name):
                self.assertGreaterEqual(
                    self.result["metrics"][name]["f1"], 0.90)
        self.assertGreaterEqual(
            self.result["metrics"]["isolation_anomaly"]["f1"], 0.60)
        self.assertGreaterEqual(self.result["metrics"]["ensemble"]["f1"],
                                self.result["metrics"]["naive_bayes"]["f1"])

    def test_dataset_split_reported(self):
        d = self.result["dataset"]
        self.assertTrue(d["synthetic"])
        self.assertEqual(d["train"] + d["validation"] + d["test"], d["total"])
        self.assertEqual(d["vulnerable"], d["safe"])

    def test_weights_saved_as_json_and_load_roundtrip(self):
        saved = Path(self.result["saved_to"])
        self.assertTrue(saved.exists())
        payload = json.loads(saved.read_text())
        self.assertEqual(payload["feature_names"], mlmodels.FEATURE_NAMES)
        self.assertEqual(len(payload["models"]), 6)
        loaded = mlmodels.load_models(self.tmp.name)
        for line in ("result = eval(user_input)",
                     "result = ast.literal_eval(user_input)"):
            self.assertEqual(loaded.predict(line)["label"],
                             mlmodels.predict(line)["label"])
            self.assertAlmostEqual(loaded.predict(line)["probability"],
                                   mlmodels.predict(line)["probability"],
                                   places=4)

    def test_predict_vulnerable_vs_safe_lines(self):
        cases = [
            ("result = eval(user_input)", "vulnerable"),
            ("subprocess.run(cmd, shell=True)", "vulnerable"),
            ("cur.execute(f\"SELECT * FROM t WHERE id={i}\")", "vulnerable"),
            ("API_KEY = \"sk-live-9f2ka81mz\"", "vulnerable"),
            ("result = ast.literal_eval(user_input)", "safe"),
            ("subprocess.run(['ls', path], shell=False)", "safe"),
            ("cur.execute(\"SELECT * FROM t WHERE id=%s\", (i,))", "safe"),
            ("API_KEY = os.environ[\"API_KEY\"]", "safe"),
            ("h = hashlib.sha256(data.encode()).hexdigest()", "safe"),
        ]
        for line, label in cases:
            with self.subTest(line=line):
                out = mlmodels.predict(line)
                self.assertEqual(out["label"], label, out)
                self.assertEqual(len(out["votes"]), 6)
                self.assertTrue(0.0 <= out["probability"] <= 1.0)

    def test_training_is_deterministic(self):
        # Refit one cheap model twice on the same split: identical weights.
        lines, labels = mlmodels.generate_dataset(seed=42)
        X = [mlmodels.extract_features(l) for l in lines[:400]]
        a = mlmodels.LogisticRegression(epochs=50).fit(X, labels[:400])
        b = mlmodels.LogisticRegression(epochs=50).fit(X, labels[:400])
        self.assertEqual(a.w, b.w)
        self.assertEqual(a.b, b.b)


class DeepAgentTests(unittest.TestCase):
    def test_ten_specialists(self):
        self.assertEqual(len(SPECIALIST_NAMES), 10)
        self.assertEqual(len(set(SPECIALIST_NAMES)), 10)

    def test_planner_classifies_and_assigns(self):
        p = plan(SAMPLE)
        self.assertEqual(p["file_count"], 2)
        self.assertIn("secrets", p["risk_areas"])
        self.assertEqual(len(p["specialist_order"]), 10)
        self.assertTrue(all(t["assigned"] for t in p["files"]))

    def test_run_agents_on_sample(self):
        r = run_agents(SAMPLE)
        self.assertEqual(r["verdict"], "request_changes")
        self.assertEqual(len(r["specialists"]), 10)
        rule_ids = {f["rule_id"] for f in r["findings"]}
        self.assertIn("DA-SEC-01", rule_ids)   # eval
        self.assertIn("DA-SEC-10", rule_ids)   # hardcoded secret
        self.assertTrue(all(f["verified"] for f in r["findings"]))
        # Secret value must never be echoed in evidence.
        self.assertTrue(all("sk-live" not in f["evidence"]
                            and "<redacted>" in f["evidence"]
                            for f in r["findings"]
                            if f["rule_id"] == "DA-SEC-10"))
        json.dumps(r)  # fully JSON-serialisable

    def test_council_votes_and_tally(self):
        r = run_agents(SAMPLE)
        council = r["council"]
        self.assertEqual(len(council["votes"]), 10)
        self.assertEqual(sum(council["tally"].values()), 10)
        self.assertGreaterEqual(council["tally"]["request_changes"], 1)
        self.assertGreaterEqual(council["blocking_findings"], 1)

    def test_reasoning_tree_structure(self):
        r = run_agents(SAMPLE)
        tree = r["reasoning_tree"]
        self.assertIn("root", tree)
        text = tree_to_text(tree)
        self.assertIn("planner", text)
        self.assertIn("fact_checker", text)
        self.assertIn("council", text)
        self.assertIn("DA-SEC-01", text)

    def test_fact_checker_rejects_fabricated_finding(self):
        files = parse_diff(SAMPLE)
        fake = {"agent": "security", "rule_id": "DA-FAKE-01",
                "title": "Invented", "severity": "critical",
                "category": "security", "path": "app/auth.py", "line": 999,
                "message": "x", "suggestion": "y", "confidence": 0.99,
                "evidence": "eval(x)", "_pattern": r"eval\s*\("}
        verified, rejected = fact_check([fake], files)
        self.assertEqual(verified, [])
        self.assertEqual(len(rejected), 1)
        self.assertFalse(rejected[0]["verified"])
        self.assertTrue(rejected[0]["rejection_reasons"])

    def test_clean_diff_approves(self):
        d = diff_for("app.py", [
            "import ast, os",
            "x = ast.literal_eval(user_input)",
            "key = os.environ['API_KEY']",
            "cur.execute('SELECT * FROM t WHERE id=%s', (i,))",
            "subprocess.run(['ls', path], shell=False)",
            "r = requests.get(url, verify=True, timeout=10)",
        ])
        r = run_agents(d)
        self.assertEqual(r["verdict"], "approve", r["findings"])
        self.assertEqual(r["findings"], [])

    def test_empty_and_garbage_diff(self):
        for text in ("", "not a diff\nhello"):
            r = run_agents(text)
            self.assertEqual(r["verdict"], "approve")
            self.assertEqual(r["risk_score"], 0)
            self.assertEqual(sum(r["council"]["tally"].values()), 10)

    def test_only_added_lines_reviewed(self):
        d = diff_for("a.py", ["x = 1"]).replace("+x = 1", "-eval(x)\n+x = 1")
        r = run_agents(d)
        self.assertNotIn("DA-SEC-01", {f["rule_id"] for f in r["findings"]})

    def test_deterministic_output(self):
        self.assertEqual(run_agents(SAMPLE, use_ml=False),
                         run_agents(SAMPLE, use_ml=False))


if __name__ == "__main__":
    unittest.main()
