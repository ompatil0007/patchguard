"""Regressions found by running PatchGuard on Om's real six projects
(2027-01-02): docstring eval() rewritten, demo print() removed,
sync dict.update() flagged async, executescript triple-quote making
the rest of the file 'prose', long README line flagged."""
import sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from patchguard.cyphex import scan_path, autofix_text
from patchguard.selfdrive import run_selfdrive

class T(unittest.TestCase):
    def _scan(self, files):
        with tempfile.TemporaryDirectory() as d:
            for name, text in files.items():
                p = Path(d) / name; p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text)
            return [(f.rule_id, f.path, f.line) for f in scan_path(d).findings]

    def test_docstring_eval_not_flagged_or_fixed(self):
        code = 'def f(x):\n    """AST-whitelisted arithmetic — never eval()."""\n    return x\n'
        self.assertEqual(self._scan({"a.py": code}), [])
        self.assertEqual(autofix_text("a.py", code)["applied"], [])

    def test_demo_print_is_intended_output(self):
        code = ("def demo():\n    def fake(p):\n        return p\n"
                "    print(fake('hello'))\n    print('done')\n\n"
                "def work():\n    print('debug')\n\n"
                "if __name__ == '__main__':\n    print('main')\n")
        got = self._scan({"a.py": code})
        self.assertEqual(got, [("QUAL001", "a.py", 8)])

    def test_sync_update_not_async(self):
        code = "def f(df, t):\n    df.update(t.keys())\n"
        self.assertEqual(self._scan({"a.py": code}), [])
        code2 = "async def f(db):\n    db.commit()\n"
        self.assertIn(("BUG004", "a.py", 2), self._scan({"a.py": code2}))

    def test_executescript_triple_quote_closes(self):
        code = ('import sqlite3\ndef demo_db():\n    conn = sqlite3.connect(":memory:")\n'
                '    conn.executescript("""\n        CREATE TABLE t(id INTEGER);\n        """)\n'
                '    return conn\n\ndef work():\n    print(eval("1"))\n')
        got = self._scan({"a.py": code})
        self.assertIn(("SEC002", "a.py", 10), got)
        self.assertIn(("QUAL001", "a.py", 10), got)

    def test_long_readme_line_not_flagged(self):
        self.assertEqual(self._scan({"README.md": "# T\n\n" + "x" * 200 + "\n"}), [])

    def test_selfdrive_leaves_docstring_and_demo_alone(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "repo"; src.mkdir()
            (src / "a.py").write_text(
                'def f(x):\n    """never eval()"""\n    return x\n\n'
                'def demo():\n    print(f(1))\n')
            r = run_selfdrive(src, Path(d) / "out", max_rounds=3)
            self.assertEqual(r["fixes"], [])
            self.assertEqual(r["patch_diff"], "")
            self.assertFalse(r["approval_gate"]["push_allowed"])

if __name__ == "__main__":
    unittest.main()
