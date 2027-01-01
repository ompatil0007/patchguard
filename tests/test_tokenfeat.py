import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from patchguard.tokenfeat import token_features, TokenModel, BUCKETS

class T(unittest.TestCase):
    def test_features_deterministic_normalised(self):
        a = token_features("int f(char *s){ strcpy(buf, s); return 0; }")
        b = token_features("int f(char *s){ strcpy(buf, s); return 0; }")
        self.assertEqual(a, b)
        self.assertTrue(all(0 <= k < BUCKETS for k in a))
        self.assertAlmostEqual(sum(v * v for v in a.values()), 1.0, places=6)

    def test_shipped_model_loads_and_scores(self):
        m = TokenModel.load()
        vuln = m.predict("void f(char *s){ char buf[8]; strcpy(buf, s); }")
        safe = m.predict("void f(char *s){ char buf[8]; strncpy(buf, s, sizeof(buf)-1); }")
        self.assertEqual(vuln["model"], "patchguard-token")
        self.assertEqual(vuln["parameters"], BUCKETS + 1)
        self.assertGreater(vuln["logit"], safe["logit"])

    def test_metrics_recorded_honestly(self):
        import json
        p = json.loads((Path(__file__).resolve().parents[1]
                        / "models" / "patchguard_token.json").read_text())
        self.assertGreater(p["metrics_quantised"]["test"]["auc"], 0.53)
        self.assertIn("unpaired_valid_subsample", p["metrics_quantised"])
        self.assertIn("blend_neural3m", p)

if __name__ == "__main__":
    unittest.main()
