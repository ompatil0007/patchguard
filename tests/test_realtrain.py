"""Tests for real-data training pipeline (tiny local fixture, offline).

The fixture rows are hand-written C snippets in PrimeVul JSONL shape —
they test the pipeline mechanics only.  Real training runs on the
downloaded PrimeVul paired splits in data/real/ (gitignored) via
``patchguard --train-real``; see REAL_DATA_TRAINING.md.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from patchguard import realtrain

VULN = ("void f(char *src) { char buf[16]; strcpy(buf, src); "
        "char *p = malloc(64); p[0] = src[0]; free(p); }")
FIXED = ("void f(char *src) { char buf[16]; if (strlen(src) >= sizeof(buf)) "
         "return; strncpy(buf, src, sizeof(buf) - 1); "
         "char *p = malloc(64); if (p == NULL) return; p[0] = src[0]; "
         "free(p); }")


def _write_split(directory, filename, pairs):
    rows = []
    for i in range(pairs):
        rows.append({"idx": i * 2, "project": "demo", "target": 1,
                     "func": VULN, "cwe": ["CWE-120"]})
        rows.append({"idx": i * 2 + 1, "project": "demo", "target": 0,
                     "func": FIXED, "cwe": ["CWE-120"]})
    (directory / filename).write_text(
        "\n".join(json.dumps(r) for r in rows) + "\n")


class RealFeatureTests(unittest.TestCase):
    def test_feature_shape_and_signal(self):
        vuln = realtrain.extract_real_features(VULN)
        fixed = realtrain.extract_real_features(FIXED)
        self.assertEqual(len(vuln), len(realtrain.FEATURE_NAMES_REAL))
        self.assertEqual(len(vuln), 73)
        idx = realtrain.FEATURE_NAMES_REAL.index("has_strcpy")
        self.assertEqual(vuln[idx], 1.0)
        self.assertEqual(fixed[idx], 0.0)
        bidx = realtrain.FEATURE_NAMES_REAL.index("null_check_rate")
        self.assertGreater(fixed[bidx], vuln[bidx])


class TrainRealPipelineTests(unittest.TestCase):
    def test_train_save_load_predict(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "primevul"
            data.mkdir()
            _write_split(data, "primevul_train_paired.jsonl", 30)
            _write_split(data, "primevul_valid_paired.jsonl", 10)
            _write_split(data, "primevul_test_paired.jsonl", 10)
            result = realtrain.train_real(
                data_dir=data, model_dir=tmp,
                owasp_dir=Path(tmp) / "absent")
            self.assertFalse(result["dataset"]["synthetic"])
            self.assertEqual(
                result["dataset"]["splits"]["train"]["rows"], 60)
            for name in ("logistic_regression", "naive_bayes",
                         "decision_tree", "random_forest_lite",
                         "mlp_neural_net", "isolation_anomaly", "ensemble"):
                m = result["metrics"][name]["test"]
                self.assertEqual(m["tp"] + m["fp"] + m["fn"] + m["tn"], 20)
                self.assertTrue(0.0 <= m["auc"] <= 1.0)
            saved = Path(result["saved_to"])
            self.assertTrue(saved.exists())
            loaded = realtrain.load_real_models(tmp)
            out = loaded.predict(VULN)
            self.assertIn(out["label"], ("vulnerable", "safe"))
            self.assertEqual(len(out["votes"]), 6)
            self.assertTrue(0.0 <= out["probability"] <= 1.0)

    def test_missing_data_is_clear_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                realtrain.load_primevul(tmp)


if __name__ == "__main__":
    unittest.main()
