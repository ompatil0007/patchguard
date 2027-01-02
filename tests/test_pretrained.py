import json, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from patchguard.pretrained import (CODEBERT_FILES, MAX_LEN,
                                   PretrainedModel, codebert_dir,
                                   head_tail, predict_pretrained,
                                   select_relevant_lines)

ROOT = Path(__file__).resolve().parents[1]
MULTI = """
static void helper(char *s){ char buf[16]; strcpy(buf, s); }
int handler(char *user){ helper(user); return 0; }
"""


class T(unittest.TestCase):
    def test_head_tail_truncation(self):
        self.assertEqual(head_tail([1, 2, 3]), [1, 2, 3])
        ids = list(range(1000))
        out = head_tail(ids)
        self.assertEqual(len(out), MAX_LEN)
        self.assertEqual(out[:MAX_LEN // 2], ids[:MAX_LEN // 2])
        self.assertEqual(out[MAX_LEN // 2:], ids[-(MAX_LEN // 2):])

    def test_select_relevant_lines(self):
        body = "\n".join(f"  x{i} = {i};" for i in range(200))
        code = ("int f(char *s){\n" + body
                + "\n  char buf[8]; strcpy(buf, s);\n  return 0;\n}")
        out = select_relevant_lines(code)
        self.assertLessEqual(len(out.splitlines()), 20)
        self.assertIn("strcpy(buf, s)", out)
        self.assertIn("int f(char *s){", out)
        self.assertEqual(select_relevant_lines("int f(){}"), "int f(){}")

    def test_download_hashes_pinned(self):
        self.assertIn("model_quantized.onnx", CODEBERT_FILES)
        for digest in CODEBERT_FILES.values():
            self.assertEqual(len(digest), 64)
            int(digest, 16)  # hex

    def test_probe_logit_from_embedding(self):
        p = json.loads((ROOT / "models"
                        / "patchguard_pretrained.json").read_text())
        m = PretrainedModel(p)
        dim = 1536 if p["variant"] == "concat" else 768
        self.assertEqual(len(p["weights"]), dim)
        self.assertEqual(p["parameters"], dim + 1)
        zero = m.logit_from_embedding([0.0] * 1536)
        self.assertIsInstance(zero, float)
        # Deterministic: same embedding, same logit.
        self.assertEqual(zero, m.logit_from_embedding([0.0] * 1536))

    def test_metrics_recorded_honestly(self):
        p = json.loads((ROOT / "models"
                        / "patchguard_pretrained.json").read_text())
        m = p["metrics"]
        for key in ("pretrained_test", "step5_test", "ensemble_test",
                    "selective_test", "truncation",
                    "ensemble_unpaired_valid_subsample"):
            self.assertIn(key, m)
        # Frozen backbone, not fine-tuned, weights not in repo.
        self.assertFalse(p["backbone"]["weights_in_repo"])
        self.assertIn("frozen", p["backbone"]["form"])
        self.assertEqual(p["backbone"]["license"], "MIT")
        w = p["ensemble"]
        self.assertAlmostEqual(
            w["w_token"] + w["w_struct"] + w["w_taint"]
            + w["w_inter"] + w["w_pretrained"], 1.0, places=6)

    def test_predict_when_weights_present(self):
        if codebert_dir() is None:
            self.skipTest("CodeBERT weights not downloaded "
                          "(patchguard --download-codebert)")
        try:
            import onnxruntime  # noqa: F401
            import tokenizers  # noqa: F401
        except ImportError:
            self.skipTest("patchguard[pretrained] extra not installed")
        r = predict_pretrained(MULTI)
        self.assertEqual(r["model"], "patchguard-ensemble-step6")
        self.assertIn("pretrained_logit", r)
        self.assertIn("abstain", r)
        self.assertFalse(r["truncated"])
        self.assertGreaterEqual(r["unsanitised_flows"], 1)


if __name__ == "__main__":
    unittest.main()
