import json, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from patchguard import Config, parse_diff, review_diff
from patchguard.github import pr_review_payload
from patchguard.llm import build_prompt, parse_llm_findings
from patchguard.report import to_json, to_markdown, to_sarif

SAMPLE = (Path(__file__).resolve().parents[1] / "examples" / "sample.diff").read_text()

def diff_for(path, added, start=1):
    body = "\n".join("+" + a for a in added)
    return (f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
            f"@@ -1,1 +{start},{len(added)} @@\n{body}\n")

class DiffTests(unittest.TestCase):
    def test_parse_files_and_counts(self):
        files = parse_diff(SAMPLE)
        self.assertEqual([f.path for f in files], ["app/auth.py", "tests/test_auth.py"])
        self.assertTrue(files[1].is_new)
        self.assertEqual(files[0].additions, 6)
    def test_line_numbers(self):
        f = parse_diff(SAMPLE)[0]
        added = f.added_lines
        self.assertEqual(added[0].new_lineno, 2)
        self.assertIn("API_KEY", added[0].content)
    def test_empty_and_garbage(self):
        self.assertEqual(parse_diff(""), [])
        self.assertEqual(parse_diff("not a diff\nhello"), [])
    def test_deleted_and_binary(self):
        d = ("diff --git a/x.py b/x.py\ndeleted file mode 100644\n--- a/x.py\n+++ /dev/null\n"
             "@@ -1,1 +0,0 @@\n-print(1)\n"
             "diff --git a/i.png b/i.png\nBinary files a/i.png and b/i.png differ\n")
        files = parse_diff(d)
        self.assertTrue(files[0].is_deleted); self.assertTrue(files[1].is_binary)

class RuleTests(unittest.TestCase):
    def ids(self, d, cfg=None): return {f.rule_id for f in review_diff(d, cfg).findings}
    def test_sample_findings(self):
        ids = self.ids(SAMPLE)
        self.assertTrue({"SEC001","SEC002","BUG002","QUAL001"} <= ids)
        self.assertNotIn("QUAL005", ids)  # test file touched
    def test_secret_value_redacted_in_snippet(self):
        r = review_diff(SAMPLE)
        self.assertTrue(all("sk-live" not in f.snippet for f in r.findings))
    def test_verdict_request_changes_on_critical(self):
        self.assertEqual(review_diff(SAMPLE).verdict, "request_changes")
    def test_clean_diff_approves(self):
        d = diff_for("tests/test_x.py", ["def test_ok():", "    assert 1 == 1"])
        r = review_diff(d); self.assertEqual(r.verdict, "approve"); self.assertEqual(r.risk_score, 0)
    def test_only_added_lines_reviewed(self):
        d = diff_for("a.py", ["x = 1"]).replace("+x = 1", "-eval(x)\n+x = 1")
        self.assertNotIn("SEC002", self.ids(d))
    def test_comments_ignored_except_todo(self):
        ids = self.ids(diff_for("a.py", ["# eval(x) is bad", "# TODO fix later"]))
        self.assertNotIn("SEC002", ids); self.assertIn("QUAL002", ids)
    def test_security_rules(self):
        cases = {
            "SEC003": "subprocess.run(cmd, shell=True)",
            "SEC004": "data = pickle.loads(blob)",
            "SEC005": "cur.execute(f'SELECT * FROM t WHERE id={i}')",
            "SEC006": "h = hashlib.md5(data)",
            "SEC008": "requests.get(url, verify=False)",
        }
        for rid, line in cases.items():
            with self.subTest(rid=rid): self.assertIn(rid, self.ids(diff_for("a.py", [line])))
    def test_xss_js_only(self):
        self.assertIn("SEC007", self.ids(diff_for("a.tsx", ["el.innerHTML = userInput"])))
        self.assertNotIn("SEC007", self.ids(diff_for("a.py", ["el.innerHTML = userInput"])))
    def test_missing_tests_flagged(self):
        self.assertIn("QUAL005", self.ids(diff_for("app.py", ["x = 1"])))
    def test_disabled_rule_and_ignored_path(self):
        cfg = Config(disabled_rules={"SEC002"})
        self.assertNotIn("SEC002", self.ids(diff_for("a.py", ["eval(x)"]), cfg))
        self.assertEqual(review_diff(diff_for("package-lock.json", ['"x": 1'])).findings, [])
    def test_large_file(self):
        cfg = Config(max_file_additions=2, require_tests=False)
        self.assertIn("QUAL004", self.ids(diff_for("a.py", ["a=1","b=2","c=3"]), cfg))
    def test_risk_capped_and_sorted(self):
        r = review_diff(SAMPLE)
        self.assertLessEqual(r.risk_score, 100)
        ranks = [f.severity.rank for f in r.findings]
        self.assertEqual(ranks, sorted(ranks, reverse=True))

class ReportTests(unittest.TestCase):
    def setUp(self): self.r = review_diff(SAMPLE)
    def test_markdown(self):
        md = to_markdown(self.r)
        self.assertIn("PatchGuard review", md); self.assertIn("app/auth.py", md)
    def test_json_roundtrip(self):
        d = json.loads(to_json(self.r))
        self.assertEqual(d["verdict"], "request_changes"); self.assertGreater(d["counts"]["critical"], 0)
    def test_sarif(self):
        d = json.loads(to_sarif(self.r))
        self.assertEqual(d["version"], "2.1.0"); self.assertTrue(d["runs"][0]["results"])
    def test_github_payload(self):
        p = pr_review_payload(self.r, commit_id="abc")
        self.assertEqual(p["event"], "REQUEST_CHANGES"); self.assertEqual(p["commit_id"], "abc")
        self.assertTrue(all(c["side"] == "RIGHT" and c["line"] for c in p["comments"]))

class LlmTests(unittest.TestCase):
    def test_prompt_truncates(self):
        self.assertTrue(build_prompt("x" * 100, max_chars=10)["truncated"])
    def test_parse_valid_and_drop_hallucinated(self):
        text = json.dumps({"findings": [
            {"rule_id":"LLM001","title":"Race","severity":"high","category":"bug",
             "path":"a.py","line":3,"message":"m","suggestion":"s"},
            {"title":"Ghost","severity":"critical","path":"nope.py","message":"m","suggestion":"s"}]})
        out = parse_llm_findings(text, {"a.py"})
        self.assertEqual(len(out), 1); self.assertEqual(out[0].source, "llm")
    def test_parse_rejects_garbage(self):
        with self.assertRaises(Exception): parse_llm_findings("not json", {"a.py"})

class ConfigTests(unittest.TestCase):
    def test_unknown_key_rejected(self):
        p = Path(__file__).parent / "_cfg.json"; p.write_text('{"bogus": 1}')
        try:
            with self.assertRaises(ValueError): Config.load(p)
        finally: p.unlink()

if __name__ == "__main__":
    unittest.main()
