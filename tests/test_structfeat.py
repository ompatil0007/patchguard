import json, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from patchguard.structfeat import (structural_features, StructModel,
                                   predict_ensemble)

class T(unittest.TestCase):
    def test_features_shape_deterministic(self):
        code = "void f(char *s){ char b[8]; strcpy(b, s); }"
        a, b = structural_features(code), structural_features(code)
        self.assertEqual(a, b)
        self.assertEqual(len(a), 91)

    def test_guard_changes_features(self):
        raw = structural_features("void f(char*s){char b[8];strcpy(b,s);}")
        guarded = structural_features(
            "void f(char*s){char b[8];if(!s)return;if(strlen(s)>=8)return;"
            "strcpy(b,s);}")
        self.assertNotEqual(raw, guarded)

    def test_shipped_ensemble_scores_and_abstains(self):
        vuln = predict_ensemble(
            "void f(char *s){ char buf[8]; strcpy(buf, s); }")
        safe = predict_ensemble(
            "void f(char *s){ char buf[8]; if(!s) return; "
            "strncpy(buf, s, sizeof(buf)-1); }")
        self.assertEqual(vuln["model"], "patchguard-ensemble-step3")
        self.assertGreater(vuln["probability_vulnerable"],
                           safe["probability_vulnerable"])
        self.assertIn("abstain", vuln)

    def test_metrics_recorded_honestly(self):
        p = json.loads((Path(__file__).resolve().parents[1]
                        / "models" / "patchguard_struct.json").read_text())
        m = p["metrics"]
        # Ensemble pair accuracy beats token alone on test; AUC ~flat.
        self.assertGreater(m["ensemble_test"]["pair_accuracy"],
                           m["token_test"]["pair_accuracy"])
        # Selective prediction: kept accuracy above overall, with abstention.
        self.assertGreater(m["selective_test"]["accuracy_kept"],
                           m["selective_test"]["accuracy_all"])
        self.assertLess(m["selective_test"]["coverage"], 1.0)
        # Unpaired weakness recorded, not hidden.
        self.assertIn("ensemble_unpaired_valid_subsample", m)
        self.assertEqual(p["parameters"], 92)

if __name__ == "__main__":
    unittest.main()
