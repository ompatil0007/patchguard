"""Validation regressions (2027-01-02): fresh-clone test discovery,
friendly CLI errors (no tracebacks), doctor reporting models/deps."""
import io, sys, unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from patchguard.advanced import doctor
from patchguard.cli import main


class T(unittest.TestCase):
    def test_missing_file_friendly_error(self):
        for flag in ("--token", "--struct", "--neural3m", "--diff"):
            err = io.StringIO()
            with redirect_stderr(err), redirect_stdout(io.StringIO()):
                code = main([flag, "/definitely/not/here.c"])
            self.assertEqual(code, 2, flag)
            self.assertIn('"status": "error"', err.getvalue(), flag)
            self.assertNotIn("Traceback", err.getvalue(), flag)

    def test_doctor_reports_version_models_deps(self):
        d = doctor()
        self.assertEqual(d["rules"], 132)
        self.assertTrue(d["version"])
        for name in ("patchguard_ml_big.json", "patchguard_neural3m.json",
                     "patchguard_token.json", "patchguard_struct.json"):
            self.assertIn(name, d["models"])
            self.assertGreater(d["models"][name], 0)
        self.assertEqual(set(d["optional_deps"]),
                         {"numpy", "torch", "onnxruntime",
                          "tokenizers"})

    def test_bigtrain_test_module_importable_without_pythonpath(self):
        # Regression: test_bigtrain used to rely on PYTHONPATH=src, so a
        # fresh clone running plain unittest discovery errored (124 ran).
        text = (Path(__file__).parent / "test_bigtrain.py").read_text()
        self.assertIn("sys.path.insert", text)
