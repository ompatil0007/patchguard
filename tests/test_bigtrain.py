import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from patchguard.bigtrain import score_imbalanced, _pr_auc, _recall_at_fpr


class TestImbalancedScoring(unittest.TestCase):
    def test_perfect_ranking(self):
        y = [1, 1, 0, 0]
        p = [0.9, 0.8, 0.2, 0.1]
        m = score_imbalanced(y, p, 0.5)
        self.assertEqual(m["auc"], 1.0)
        self.assertEqual(m["pr_auc"], 1.0)
        self.assertEqual(m["recall_at_1pct_fpr"], 1.0)
        self.assertEqual(m["accuracy"], 1.0)

    def test_majority_accuracy_exposed(self):
        # 97% benign: all-safe scores 0.97 accuracy but 0 recall.
        y = [1] * 3 + [0] * 97
        p = [0.1] * 100
        m = score_imbalanced(y, p, 0.5)
        self.assertEqual(m["majority_accuracy"], 0.97)
        self.assertEqual(m["recall"], 0.0)
        self.assertEqual(m["pr_auc_chance"], 0.03)

    def test_recall_at_fpr_budget(self):
        y = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        p = [0.99, 0.9, 0.8, 0.7, 0.6, 0.5, 0.4, 0.3, 0.2, 0.1, 0.05]
        # 0% FPR budget: only the top-ranked vulnerable is caught.
        self.assertEqual(_recall_at_fpr(y, p, 0.0), 0.5)
        self.assertGreater(_pr_auc(y, p), 0.5)


if __name__ == "__main__":
    unittest.main()
