import json, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from patchguard.taintfeat import (taint_analysis, taint_features,
                                  predict_taint)

VULN = "void f(char *s){ char buf[8]; char *p = s; strcpy(buf, p); }"
SAFE = ("void f(char *s){ char buf[8]; if(!s) return; "
        "if(strlen(s) >= 8) return; strncpy(buf, s, sizeof(buf)-1); }")

class T(unittest.TestCase):
    def test_features_shape_deterministic(self):
        self.assertEqual(taint_features(VULN), taint_features(VULN))
        self.assertEqual(len(taint_features(VULN)), 84)

    def test_unsanitised_flow_through_alias(self):
        flows = taint_analysis(VULN)["events"]
        copy = [f for f in flows if f["sink"] == "strcpy"]
        self.assertTrue(copy)
        self.assertFalse(copy[0]["sanitised"])
        self.assertEqual(copy[0]["variable"], "p")   # alias propagated
        self.assertGreaterEqual(copy[0]["hops"], 1)

    def test_guard_and_safe_api_sanitise(self):
        flows = taint_analysis(SAFE)["events"]
        self.assertTrue(flows)
        self.assertTrue(all(f["sanitised"] for f in flows
                            if f["category"] == "copy"))
        self.assertNotEqual(taint_features(VULN), taint_features(SAFE))

    def test_clean_reassignment_kills_taint(self):
        code = ("void f(char *s){ char buf[8]; s = \"ok\"; "
                "strcpy(buf, s); }")
        flows = [f for f in taint_analysis(code)["events"]
                 if f["sink"] == "strcpy"]
        self.assertEqual(flows, [])

    def test_shipped_ensemble_scores_and_reports_flows(self):
        vuln, safe = predict_taint(VULN), predict_taint(SAFE)
        self.assertEqual(vuln["model"], "patchguard-ensemble-step4")
        self.assertGreater(vuln["probability_vulnerable"],
                           safe["probability_vulnerable"])
        self.assertGreaterEqual(vuln["unsanitised_flows"], 1)
        self.assertIn("abstain", vuln)

    def test_metrics_recorded_honestly(self):
        p = json.loads((Path(__file__).resolve().parents[1]
                        / "models" / "patchguard_taint.json").read_text())
        m = p["metrics"]
        for key in ("taint_test", "step3_test", "ensemble_test",
                    "selective_test",
                    "ensemble_unpaired_valid_subsample"):
            self.assertIn(key, m)
        self.assertEqual(p["parameters"], 85)
        w = p["ensemble"]
        self.assertAlmostEqual(
            w["w_token"] + w["w_struct"] + w["w_taint"], 1.0, places=6)

if __name__ == "__main__":
    unittest.main()
