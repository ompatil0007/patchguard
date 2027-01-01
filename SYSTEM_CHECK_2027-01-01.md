# PatchGuard system + vulnerability check — 2027-01-01

Method: whole-project scan by feeding every file as added lines in a unified
diff (PatchGuard is a diff reviewer); deliberately faulty code; each project's
own test suite re-run. Replica not touched.

## PatchGuard itself
- Own tests: 31/31 pass. compileall clean. Network code only in updates.py
  (explicit --check-updates); review path offline.
- Self-scan: 257 findings, risk 100 — almost all false positives from its own
  rule catalog strings, test fixtures with intentional vulns, docs naming
  attacks, and examples/sample.diff. Not real vulnerabilities in PatchGuard.
- Real defect found: SEC028 pattern `\b(DES|...)` has no trailing boundary, so
  "destructive"/"description" flag as broken cipher (24 hits self-scan).

## Deliberately faulty code (30 lines, ~28 planted issues)
- 27 findings, verdict request_changes, risk 100. Caught: hardcoded secrets,
  eval/exec, shell injection, pickle/yaml, SQL % formatting, MD5, verify=False,
  insecure random, mutable default, ==None, TODO, DES, JWT verify off,
  debug+0.0.0.0, path traversal, open redirect, chmod 777, XXE, CORS *.
- Missed: f-string SQL assigned to variable (only execute() form caught),
  bare `except: pass`, JS `eval()` (SEC002 is Python-scoped; JS innerHTML /
  document.write / localStorage token were caught).

## Real six AI projects (whole-project scan + own tests)
| Project | Verdict | Risk | Findings | Own tests |
|---|---|---|---|---|
| hybrid-rag-citations | comment | 13 | 2 (1 med, 1 low) | 5/5 |
| agent-orchestration-hitl | request_changes | 46 | 3 (1 critical FP: "never eval()" docstring) | 6/6 |
| llmops-semantic-cache | comment | 16 | 3 | 6/6 |
| evals-testset-generator | comment | 3 | 1 low | 5/5 |
| lora-finetune-pipeline | comment | 4 | 2 | 5/5 |
| guardrails-text-to-sql | request_changes | 87 | 7 (3 high FP: SEC028 on "destructive/description") | 6/6 |

No real critical/high vulnerability found in any of the six; both
request_changes verdicts are PatchGuard false positives, not project bugs.

## Fixes recommended before trusting verdicts blindly
1. SEC028: add trailing word boundary / require cipher context.
2. Skip matches inside comments/docstrings (eval FP).
3. Catch f-string/format SQL assignment, bare except, JS eval.
4. Self-scan noise: ignore catalog/test-fixture/doc paths by default profile.

## Fixes applied + retest (same day, v0.2.1)
1. SEC028: trailing word boundary (`\b(DES|3DES|DESede|RC4|Blowfish)\b`) —
   "destructive"/"description" no longer flag; real DES/ECB still does.
2. Comments/docstrings/block comments are prose: code-pattern rules match a
   "code view" (string literals blanked, trailing comment cut), so
   `"""never eval()"""`, `"never eval(x)"` and `# eval(y)` cannot fire them.
   Secret/PII rules still fire even in comments/docstrings (a leak is a leak).
   Code-pattern rules no longer fire on .md/.txt/.rst documentation prose.
3. Misses closed: f-string/format/% SQL assigned to a variable (SEC005),
   bare `except:` / `except: pass` (BUG001), JS `eval()`/`new Function`
   (new SEC002B; regex `.exec()` deliberately not flagged).
4. Self-scan noise: `*.diff`/`*.patch` ignored by default; shipped
   `.patchguard.json` self-config ignores rule-definition files
   (catalog.py/rules.py), test fixtures, examples and docs, and disables
   QUAL003. File-level absence checks now honour `ignore_paths` (bug fix).
   Defaults for other projects are unchanged (no test/doc paths ignored).

Retest — six real projects, whole-project scan, own tests re-run:
| Project | Verdict | Risk | Findings | Own tests |
|---|---|---|---|---|
| hybrid-rag-citations | comment | 13 | 2 | 5/5 |
| agent-orchestration-hitl | comment (was request_changes) | 6 (was 46) | 2 | 6/6 |
| llmops-semantic-cache | comment | 16 | 3 | 6/6 |
| evals-testset-generator | comment | 3 | 1 | 5/5 |
| lora-finetune-pipeline | comment | 4 | 2 | 5/5 |
| guardrails-text-to-sql | approve (was request_changes) | 0 (was 87) | 0 | 6/6 |

Remaining findings are intentional demo `print()` lines, one heuristic
unawaited-call note, and MD5 used for a cache key (not security) — no real
critical/high vulnerability in any of the six. Deliberately faulty code:
all three previously missed issues now caught (SEC005, BUG001, SEC002B).
PatchGuard own tests 37/37 (6 new regression tests). Raw self-scan
257 → 225 findings, SEC028 hits 24 → 0; with `.patchguard.json` self-config:
comment, risk 6, 2 findings (intentional CLI `print` output in cli.py).
