import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from patchguard.neural3m import (DIM, LIN, MAXLEN, VOCAB, Neural3M,
                                 featurize, param_count)

ROOT = Path(__file__).resolve().parents[1]


class TestNeural3M(unittest.TestCase):
    def test_parameter_count_is_three_million(self):
        self.assertGreaterEqual(param_count(), 2_950_000)
        self.assertLessEqual(param_count(), 3_050_000)

    def test_featurize_deterministic_and_bounded(self):
        code = "int f(char *d, char *s) { strcpy(d, s); return 0; }"
        seq1, idx1, val1 = featurize(code)
        seq2, idx2, val2 = featurize(code)
        self.assertEqual(seq1, seq2)
        self.assertTrue(all(2 <= i < VOCAB for i in seq1))
        self.assertTrue(all(0 <= i < LIN for i in idx1))
        self.assertAlmostEqual(float((val1 ** 2).sum()), 1.0, places=5)

    def test_saved_model_loads_and_scores(self):
        path = ROOT / "models" / "patchguard_neural3m.json"
        if not path.exists():
            self.skipTest("neural3m weights not trained yet")
        payload = json.loads(path.read_text())
        self.assertEqual(payload["parameters"], param_count())
        self.assertIn("metrics_quantised", payload)
        model = Neural3M(payload)
        risky = model.predict(
            "void f(char *dst, char *src) { strcpy(dst, src); }")
        safe = model.predict(
            "void f(char *dst, char *src, size_t n) {"
            " if (!dst || !src || n == 0) return;"
            " strncpy(dst, src, n - 1); dst[n - 1] = 0; }")
        for r in (risky, safe):
            self.assertGreaterEqual(r["probability_vulnerable"], 0.0)
            self.assertLessEqual(r["probability_vulnerable"], 1.0)
            self.assertEqual(r["parameters"], param_count())


if __name__ == "__main__":
    unittest.main()
