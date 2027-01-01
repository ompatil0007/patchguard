# Cyphex_CLI vs PatchGuard — inspection 2027-01-01

Source inspected: https://github.com/Punya23/Cyphex_CLI branch `updates_p1`
(commit 427c5d0, 301 files, ~37k Python LOC). Read-only text inspection;
their code was not executed. Ideas learned, no code copied (original
implementation in `src/patchguard/advanced.py`).

## What Cyphex is
Autonomous offline AI cyber-defence: SAST (Semgrep + built-in 20-language
scanner) → Docker sandbox deploy → DAST (Nuclei/ZAP + 10 Oracle-guided
DeepAgents: SQLi/XSS/CMDi/Auth/IDOR/SSRF/SSTI/Path/XXE/BusinessLogic,
Observe→Think→Act with local Ollama models plan/decide/mutate) →
behavioural immune system (Isolation Forest genome, adversarial
co-evolution, benchmark precision/recall/F1) → multi-model council debate
→ auto-patch (template → vectorless RAG context → LLM → council) →
**verify gate** (rescan gone, syntax, no suppression, blast radius,
rollback) → posture score from verified fixes only. Plus RASP JS shield +
auto-heal daemon, network discovery/genome, GitHub webhook PR flow,
patch memory (semantic hash), reasoning trees, regression-test generation,
doctor/setup, frontend, IoT, fine-tuning. Requires Ollama + models,
Docker/Node recommended. Alpha (0.1.0), hackathon-scale breadth.

## Honest comparison
| | Cyphex | PatchGuard |
|---|---|---|
| Scope | Full SAST+DAST+patch platform | Diff/PR reviewer |
| Runtime | Ollama models, Docker, Node, Semgrep/Nuclei | Python stdlib only |
| Offline | Yes, local models | Yes, zero models/keys/network |
| Rules | Built-in scanner + Semgrep + agents | 132 deterministic rules incl. phishing + Indian gov norms (Cyphex has neither) |
| Auto-fix | Yes, LLM + templates, verify gate | Fix suggestions; now verify gate |
| Runtime attack | Yes, sandbox DAST swarm | No (by design, read-only) |
| Speed/determinism | Minutes, model-dependent | Milliseconds, exact repeat |
| Maturity risk | Huge surface, alpha | Small, 40 tests, narrow |

## Borrowed into PatchGuard v0.3 (advanced.py)
Verify gate (`--verify-after`: rescan, no-suppression, blast radius,
syntax, posture before/after), patch memory + semantic hash, attack-chain
correlation (`--chains`), enclosing-function vectorless context,
regression-test generation, benchmark precision/recall/F1, `--doctor`.
Also fixed: `ast.literal_eval` no longer false-positives as `eval`.

## v0.4 update (2027-01-01, Om's order)
License rechecked: README claims MIT but LICENSE file is absent (404),
so no code was copied — alphabet/code is copyrighted like any writing.
Implemented as original PatchGuard code (`cyphex.py`, 46 tests): whole-
folder SAST `--scan`, 10 static DeepAgents + oracle + hypotheses,
behavioural genome + benchmark + co-evolution, council + fact-checker,
reasoning trees, posture score, template auto-fix dry-run diffs,
Semgrep/Nuclei ingestion, RASP snippet generator, sandbox plan,
offline network-inventory analysis, watch snapshots.

## Still not borrowed (deliberate)
DAST attack swarm, sandbox deploy, RASP daemon, auto-patching source,
local-LLM council — PatchGuard stays read-only, deterministic, zero-dep.
Those belong in a separate opt-in product, never silently in a reviewer.
Next if Om approves: template auto-fix dry-run diffs, Semgrep/Nuclei
result ingestion, historical-PR benchmark corpus.
