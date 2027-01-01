# PatchGuard SelfDrive on the six real AI projects (2027-01-02)

Run: `patchguard --selfdrive ~/workspace/ai-engineer-6/<project> --max-rounds 5`
Sandbox copy only; originals hash-verified unchanged before/after;
no network, no target code executed, push blocked
(`awaiting_owner_approval`, `push_allowed: false`) for every project.

## First run found real false positives (fixed, regression-tested)

1. agent-orchestration-hitl: docstring "never eval()" was rewritten
   to "never ast.literal_eval()" by the fixer -- prose must never be
   "fixed". Fixer + dry-run autofix now skip prose/docstring lines.
2. All six: demo() print() treated as debug output and removed.
   print in demo()/main()/__main__ is intended output; scanner and
   fixer now share function-context tracking (incl. nested defs).
3. hybrid-rag-citations: sync `df.update(...)` flagged as un-awaited
   async (BUG004). That heuristic now requires async context.
4. guardrails-text-to-sql: `conn.executescript("""...""")` made the
   rest of the file "prose", hiding every later finding. Triple-quote
   tracking now handles mid-line opens and their closing line.
5. lora-finetune-pipeline: very-long-line flagged in README.md.
   QUAL003 no longer fires on documentation.

Regression tests: `tests/test_real_projects_regression.py` (6 tests).

## Re-run after fixes

| Project | Findings before -> after | Sandbox fixes | Attack trials matched |
|---|---:|---|---:|
| hybrid-rag-citations | 0 -> 0 | none | 0 |
| agent-orchestration-hitl | 0 -> 0 | none | 0 |
| llmops-semantic-cache | 1 -> 0 | SEC006 cache.py:17 md5 -> sha256 | 0 |
| evals-testset-generator | 0 -> 0 | none | 0 |
| lora-finetune-pipeline | 0 -> 0 | none | 0 |
| guardrails-text-to-sql | 0 -> 0 | none | 0 |

The one remaining fix is honest-but-debatable: md5 there is a
non-security embedding-bucket hash; changing to sha256 is harmless
but not required. It stays in the sandbox behind owner approval --
nothing was applied to any original project or pushed anywhere.
Full suite after fixes: 122/122 tests pass.
