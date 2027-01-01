import json, tempfile, unittest
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"src"))
from patchguard.selfdrive import run_selfdrive
from patchguard.pdfreport import write_pdf_report
class T(unittest.TestCase):
 def test_loop_sandbox_approval_pdf(self):
  with tempfile.TemporaryDirectory() as d:
   src=Path(d)/"repo"; src.mkdir()
   (src/"app.py").write_text('API_KEY="sk-live-123456789"\nimport hashlib\ndef f(x,cache=[]):\n print(eval(x))\n return hashlib.md5(x.encode())\n')
   orig=(src/"app.py").read_text()
   out=Path(d)/"out"; r=run_selfdrive(src,out,max_rounds=5)
   self.assertEqual((src/"app.py").read_text(),orig)
   self.assertFalse(r["approval_gate"]["push_allowed"])
   self.assertEqual(r["status"],"awaiting_owner_approval")
   self.assertLess(r["after_count"],r["before_count"])
   self.assertTrue(r["fixes"]); self.assertTrue(r["rounds"][0]["attack_trials"])
   json.dumps(r)
   pdf=write_pdf_report(r,out/"report.pdf")
   self.assertTrue(Path(pdf).read_bytes().startswith(b"%PDF"))
if __name__=="__main__": unittest.main()
