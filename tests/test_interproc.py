import json, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from patchguard.interproc import (inter_analysis, inter_features,
                                  predict_inter)

MULTI = """
static void helper(char *s){ char buf[16]; strcpy(buf, s); }
static void guarded(char *s){ if (strlen(s) < 16) { char b[16]; strcpy(b, s); } }
int handler(char *user){ helper(user); guarded(user);
  validate_input(user); int r = check_len(user);
  if (!r) return -1; process(user); return 0; }
"""
CHAIN = """
static void sink_fn(char *s){ char buf[8]; strcpy(buf, s); }
static void mid(char *s){ sink_fn(s); }
int top(char *u){ mid(u); return 0; }
"""

class T(unittest.TestCase):
    def test_features_shape_deterministic(self):
        self.assertEqual(inter_features(MULTI), inter_features(MULTI))
        self.assertEqual(len(inter_features(MULTI)), 53)

    def test_summary_flow_unsanitised_vs_guarded(self):
        flows = inter_analysis(MULTI)["flows"]
        by_callee = {f["callee"]: f for f in flows}
        self.assertFalse(by_callee["helper"]["sanitised"])
        self.assertTrue(by_callee["guarded"]["sanitised"])
        self.assertEqual(by_callee["helper"]["variable"], "user")

    def test_summary_propagates_through_chain(self):
        a = inter_analysis(CHAIN)
        self.assertIn("s", a["summaries"]["mid"]["unsan_sink"])
        flows = [f for f in a["flows"] if f["callee"] == "mid"]
        self.assertTrue(flows)
        self.assertFalse(flows[0]["sanitised"])

    def test_unknown_callee_semantics_and_return_check(self):
        st = inter_analysis(MULTI)["stats"]
        self.assertGreaterEqual(st["tainted_arg_check"], 2)
        self.assertGreaterEqual(st["ret_checked"], 1)
        self.assertGreaterEqual(st["ret_ignored_check"], 1)
        self.assertGreaterEqual(st["unknown_calls"], 3)

    def test_shipped_ensemble_scores_and_reports_flows(self):
        r = predict_inter(MULTI)
        self.assertEqual(r["model"], "patchguard-ensemble-step5")
        self.assertGreaterEqual(r["unsanitised_flows"], 1)
        self.assertIn("abstain", r)
        self.assertIn("inter_logit", r)

    def test_metrics_recorded_honestly(self):
        p = json.loads((Path(__file__).resolve().parents[1]
                        / "models" / "patchguard_inter.json").read_text())
        m = p["metrics"]
        for key in ("inter_test", "step4_test", "ensemble_test",
                    "selective_test",
                    "ensemble_unpaired_valid_subsample"):
            self.assertIn(key, m)
        self.assertEqual(p["parameters"], 54)
        w = p["ensemble"]
        self.assertAlmostEqual(
            w["w_token"] + w["w_struct"] + w["w_taint"] + w["w_inter"],
            1.0, places=6)

if __name__ == "__main__":
    unittest.main()
