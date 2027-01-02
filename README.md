# 🤖 PatchGuard — CodeRabbit-style review agent

An **offline, deterministic** code-review agent: feed it a git diff, get a
walkthrough, inline findings with fixes, a risk score and a verdict —
**approve / comment / request changes** — like an AI PR reviewer, but with
zero API keys, zero network calls and zero cost.

> Built as a standalone project. It is **not** merged into Replica (or any
> other project) — integration happens only after explicit approval.

## Why deterministic first?

AI-written code fails in predictable ways: hardcoded secrets, `eval`,
shell injection, SQL string-building, XSS sinks, swallowed errors, mutable
defaults, debug prints, code shipped without tests. PatchGuard catches those
exactly, every time, in milliseconds — and an optional LLM layer can be
layered on top for the judgement calls rules can't make.

## Quick start

```bash
# Review a diff file (Markdown PR-comment style report)
PYTHONPATH=src python3 -m patchguard --diff examples/sample.diff

# Review uncommitted changes in any repo (read-only git diff)
PYTHONPATH=src python3 -m patchguard --repo /path/to/repo --rev HEAD

# Machine-readable outputs
PYTHONPATH=src python3 -m patchguard --diff change.diff --format json
PYTHONPATH=src python3 -m patchguard --diff change.diff --format sarif   # GitHub code scanning
PYTHONPATH=src python3 -m patchguard --diff change.diff --format github  # PR review payload (dry-run)

# CI gate: exit 1 if anything high-or-worse is found (default)
PYTHONPATH=src python3 -m patchguard --repo . --fail-on high
```

Or install it: `pip install .` then just `patchguard --diff change.diff`.

## What it checks

| Area | Rules |
|---|---|
| 🔐 Security (100+ rules) | Secrets/keys/tokens (redacted), injection (SQL/NoSQL/LDAP/SSTI/XXE/SSRF/path/zip-slip), XSS, auth/session/JWT/cookie/CSRF, CORS/CSP/HSTS/clickjacking, crypto, uploads, IDOR/mass-assignment, supply chain (`curl\|sh`, unpinned deps), debug/stack-trace exposure, C buffer/format-string |
| 🎣 Phishing/fraud | Punycode/typosquat/shortener/IP-host/@-confusion URLs, urgency credential copy, OTP/PIN/CVV asks, external password forms, hidden frames, clipboard-swap, APK downloads, fake virus alerts, weak DMARC |
| 🇮🇳 Gov norms — online + offline business | DPDP consent/retention/sale, Aadhaar/PAN/card handling, RBI card-storage ban, consumer e-commerce (grievance officer, refunds, total price incl. GST, MRP/discount, dark patterns, fake reviews/scarcity), SEBI/RBI guaranteed-return & loan norms, FSSAI, GST/no-bill, Shop Act/trade licence, Legal Metrology, RERA, TRAI/WhatsApp spam, accessibility (WCAG). Absence checks: commerce page without grievance/refund/privacy; offline store page without address/licence; food ordering without FSSAI |
| 🐛 Correctness | Bare `except`, mutable default arguments, `== None`, possibly-unawaited calls |
| ✨ Quality | Debug output, unresolved TODO/FIXME, very long lines, oversized file changes, **code changed without tests** |

Only **added lines** are reviewed (like a real PR reviewer), comments are
ignored, lockfiles/minified files are skipped, and every finding carries
severity, category, exact `file:line`, why it matters and a concrete fix.

## Configuration

```json
{"disabled_rules": ["QUAL003"], "ignore_paths": ["*.lock", "vendor/*"],
 "max_file_additions": 800, "require_tests": true}
```

Pass with `--config config.json`. See `.reviewagent.example.json`.

## Offline core, online updates (explicit only)

Reviewing is 100% offline: no network, no keys, deterministic. Threats and
government norms change, so when you *are* online you can explicitly check
for a newer signed rule pack — nothing runs automatically:

```bash
patchguard --check-updates https://example.com/patchguard/manifest.json
patchguard --check-updates https://example.com/patchguard/manifest.json --download-pack rules-pack.json
```

HTTPS only; the pack's SHA-256 must match the manifest or it is rejected;
downloaded content is never executed — applying it is a human step.

> Compliance rules are engineering prompts, **not legal advice**. They flag
> missing/risky copy or code for verification against current law by a
> CA/lawyer. See `SECURITY_COVERAGE.md`.

## Optional LLM layer (off by default)

`patchguard.llm.build_prompt(diff)` builds a strict review prompt;
`parse_llm_findings(text, valid_paths)` validates a model's JSON reply and
**drops findings for files not in the diff** (hallucination guard) before
merging them into the report via `review_diff(..., extra_findings=...)`.
PatchGuard itself makes no network calls and needs no key — bring your own
provider only if you choose to.

## GitHub integration (dry-run)

`--format github` emits a ready-to-post *Create a review* payload: verdict
event, walkthrough body, and inline comments anchored to the exact added
lines. Posting it is deliberately left to the caller — nothing is sent
anywhere by this tool.

## Architecture

```
diff text ─▶ parse_diff ─▶ rules engine ─▶ risk + verdict ─▶ Markdown / JSON / SARIF / GitHub payload
                              ▲
                    config (disable rules, ignore paths, limits)
                    optional validated LLM findings
```

Core review/scan and token/struct/taint/inter inference: pure Python 3.10+
standard library, no dependencies. Optional extras: `pip install
'patchguard[ml]'` (numpy, for neural3m inference / struct training),
`'patchguard[train]'` (numpy + PyTorch, for retraining) and
`'patchguard[pretrained]'` (onnxruntime + tokenizers, Step 6).

## Tests

```bash
python3 -m unittest discover -s tests -v   # 147 tests
```

Covers diff parsing (new/deleted/binary files, line numbers), every rule
family, added-lines-only behaviour, secret redaction, config handling,
all four report formats, the GitHub payload and the LLM validation guard.

## Honest limits

- Regex/AST-light rules: fast and predictable, but they can false-positive
  (each finding carries a confidence) and they don't understand cross-file
  data flow — that's what the optional LLM layer is for.
- Diff review only flags added lines by design; use `--scan` for a
  whole folder and `--selfdrive` for the sandbox attack/fix loop.
- ML models are prioritisation signals, not judges: paired AUCs are
  0.53-0.56, so the deterministic rule engine makes every verdict.

## License

MIT © 2026 Om K. Patil

## v0.3 — Cyphex-inspired (see CYPHEX_COMPARISON.md)
Verify gate `--verify-after`, attack chains `--chains`, `--doctor`, patch memory, benchmark, regression-test generation. 132 rules, 40 tests, still offline zero-dep.

## v0.4 — Cyphex-inspired features (original implementation)

License check first: Cyphex_CLI's README claims MIT, but no LICENSE file
exists in that repo (linked path 404s), so copying its code was **not**
authorised — public code is still copyrighted. Everything below was
written from scratch from the publicly described ideas, offline and
zero-dependency, in `src/patchguard/cyphex.py`:

```bash
patchguard --scan /path/to/project --agents --council   # whole-folder SAST
patchguard --diff change.diff --format json --agents --council
patchguard --autofix app.py          # template fixes as DRY-RUN diff (never writes)
patchguard --genome-benchmark        # behavioural genome P/R/F1
patchguard --coevolve                # red/blue co-evolution (offline)
patchguard --rasp js                 # original RASP shield snippet
patchguard --sandbox-plan /path/to/project   # framework + proposed Dockerfile
```

10 static DeepAgent specialists (SQLi/XSS/CMDi/Auth/IDOR/SSRF/SSTI/Path/
XXE/BusinessLogic) with hypothesis planning + deterministic oracle,
behavioural genome (15-dim payload features, learn-normal/block-anomaly),
reviewer council with fact-checker, reasoning trees, posture score,
Semgrep/Nuclei result ingestion, offline network-inventory analysis and
watch snapshots. Deliberately still NOT done: attacking live systems,
sending payloads, auto-rewriting source, or running containers — those
stay human-approved, sandbox-only steps. 46 tests.

## v1.0 — Full system: UI + Backend + Database + Deep Agents + Trainable Multi-Model

Fresh, offline, zero-dependency (Python stdlib only), no process skipped:

```bash
PYTHONPATH=src python3 -m patchguard.server --host 127.0.0.1 --port 8000
# open http://127.0.0.1:8000  (web/ console)
```

- **UI/UX** `web/` — premium security console, dark/light, charts, findings triage, agents & models views, accessible, responsive, no CDN.
- **Backend** `src/patchguard/server.py` — stdlib HTTP API: `/api/health /api/stats /api/review /api/scan /api/train /api/models /api/agents/run`, security headers, scan-root fence, secret redaction.
- **Database** `src/patchguard/database.py` — SQLite (WAL, migrations, indexes): scans, findings, agents_runs, models, training_runs, audit_log, patch_memory. Server persists every review/scan.
- **Deep Agents** `src/patchguard/deepagents.py` — planner → 10 specialists → fact-checker → council voting → reasoning trees.
- **Trainable Multi-Model** `src/patchguard/mlmodels.py` — 6 models from scratch (logistic regression, naive Bayes, decision tree, random-forest-lite, MLP neural net, isolation anomaly) + ensemble, trained offline, weights in `models/patchguard_ml.json`. Metrics are on synthetic labelled data — labelled as such, not real-world accuracy.
- **Real-data training** `src/patchguard/realtrain.py` — same 6 architectures + stacking ensemble trained on real PrimeVul paired CVE functions (7,578 train / 960 validation / 870 test, MIT upstream, raw data gitignored, never redistributed), weights in `models/patchguard_ml_real.json`. Honest test result: ensemble accuracy 0.539, AUC 0.539 (chance = 0.500) — paired vulnerable-vs-fixed is hard for hand-crafted features. Full report: `REAL_DATA_TRAINING.md`. Retrain offline with `patchguard --train-real` after the one-time dataset download described there. **Step 1 bigger data:** full PrimeVul unpaired (175,797 train, 2.77% vulnerable), same 73 features, class-weighted logistic/GNB/MLP + stacking, weights `models/patchguard_ml_big.json`, retrain `patchguard --train-big`. Honest test: AUC 0.837, PR-AUC 0.115 (chance 0.022), precision 0.144/recall 0.301 — but paired vulnerable-vs-fixed AUC 0.487 (worse than paired-trained 0.539); unpaired ranking is an easier task, not proof of reliability. See Step 1 section in `REAL_DATA_TRAINING.md`. **Step 2a neural3m:** 3,000,130-parameter hybrid (token embedding + conv + hand-feature MLP + hashed n-gram linear channel) trained with anti-confusion mixed paired/matched-ranking batches; quantised weights `models/patchguard_neural3m.json`, score with `patchguard --neural3m FILE`, retrain `patchguard --train-neural3m` (PyTorch CPU). Honest quantised test: paired AUC 0.531, pair accuracy 0.664 (0.630 length-controlled), unpaired ranking AUC 0.697 -- above chance on both tasks, still a prioritisation signal, not a judge. See Step 2 section in `REAL_DATA_TRAINING.md` (2a = neural3m, 2b = token features below).
- **Architecture** — see `ARCHITECTURE.md` (detailed workflow, diagrams, API, DB schema) and `FINAL_REPORT.md` (procedure, all processes).

Tests: `python3 -m unittest discover -s tests` — 147 tests.

## Self-driven sandbox mode (v1.1)

Detailed plan: `SELFDRIVE_PLAN.md`. Given a local clone of any repo, PatchGuard copies it to a sandbox (original/live repo untouched), runs simulated attack trials (10 specialists, no live requests, no untrusted code execution by default), auto-fixes in the sandbox, re-attacks/re-tests in a loop until clean or max rounds, and produces a detailed PDF report of every fix and where. Push to the target repo is blocked behind owner approval.

```bash
PYTHONPATH=src python3 -m patchguard --selfdrive /path/to/repo --out /tmp/patchguard-out --max-rounds 5
# result.json + sandbox/ + patch diff in /tmp/patchguard-out; status awaiting_owner_approval
```

## Step 2b token features + SelfDrive on real projects (2027-01-02)

Token n-gram model (`src/patchguard/tokenfeat.py`, 786,433 params):
hashed raw+normalised unigrams/bigrams, pairwise ranking + BCE on
paired PrimeVul, 5-seed averaged, stdlib inference via
`patchguard --token FILE`, retrain `patchguard --train-token`.
Honest quantised test: paired AUC 0.557, pair accuracy 0.724
(blend with neural3m: 0.557 / 0.740) vs neural3m alone 0.531 / 0.664.
Trade-off: unpaired ranking AUC 0.357 -- use it for paired
comparison, not arbitrary ranking. See `REAL_DATA_TRAINING.md`.

SelfDrive was run on all six real AI-engineer projects: originals
hash-unchanged, approval gate held, and five real false positives
found and fixed (docstring eval rewrite, demo print removal, sync
update() async flag, executescript triple-quote prose bug, README
long-line). Re-run: five projects clean, one sandbox-only md5 fix.
Report: `SELFDRIVE_SIX_2027-01-02.md`.

## Step 3 structural channel + calibrated ensemble (2027-01-02)

Structural/data-flow model (`src/patchguard/structfeat.py`, 91
features / 92 params: guard-before-sink, unchecked alloc, alloc/free
balance, sink vs safe-API; no length feature), pairwise+BCE on paired
PrimeVul, numpy training, stdlib inference. Blended 0.8 token + 0.2
structural (validation-selected), Platt-calibrated, with an
abstention band: uncertain scores abstain to the rule engine/human.
Score: `patchguard --struct FILE`; retrain: `patchguard
--train-struct`. Honest test: ensemble paired AUC 0.556 (flat vs
token 0.557), pair accuracy 0.738 (token 0.724), length-controlled
0.678 (token 0.659); selective accuracy 0.568 at 62.3% coverage vs
0.538 overall, ECE 0.009. Structural alone is weak (AUC 0.525) and
char n-grams gave no blend gain -- both recorded in
`REAL_DATA_TRAINING.md`. Still a prioritisation signal, not a judge.

## Validation (2027-01-02)

Steps 1-3 re-validated end to end; see `VALIDATION_2027-01-02.md`.
Local tree matched the live repo file-for-file (blob hashes) before
fixes. Gaps found and fixed: fresh-clone test discovery error
(`test_bigtrain` relied on PYTHONPATH), CLI tracebacks on missing
files, stale test counts/limits in this README, undeclared optional
ML dependencies, and `--doctor` not reporting models/deps.

## Step 4 data-flow / taint channel (2027-01-02)

Intra-procedural taint analysis (`src/patchguard/taintfeat.py`, 84
features / 85 params): sources (parameters, argv, input calls) ->
propagation (alias/arith/cast/deref/call, kill on clean
reassignment) -> guards/sanitisers on the tainted variable itself ->
sinks by category, each flow recorded sanitised or not.
`patchguard --taint FILE` prints the Step 4 ensemble score
(0.90 token + 0.04 structural + 0.06 taint, validation-selected,
Platt-calibrated, may abstain) plus the explainable source->sink
flow list; retrain `patchguard --train-taint` (numpy, offline data).
Honest test: ensemble paired AUC 0.558 (Step 3: 0.556), pair
accuracy 0.738 (flat), length-controlled 0.675 (Step 3: 0.678);
taint alone AUC 0.529, weak because ~half of pairs have identical
taint features (fix invisible intra-procedurally). Marginal gain,
recorded as such in `REAL_DATA_TRAINING.md`; the flow report is the
durable value. Still a prioritisation signal, not a judge.

## Step 5 inter-procedural channel (2027-01-02)

Inter-procedural analysis (`src/patchguard/interproc.py`, 53
features / 54 params): call graph + per-function summaries
(parameter -> sink/guard/free/tainted-return) propagated through
call chains, unknown-callee name semantics (check/copy/alloc/free/
exec/format/input/lock), tainted argument positions, return value
checked vs ignored, callback/function-pointer/recursion and
double-free risk. `patchguard --inter FILE` prints the Step 5
ensemble score (0.70 token + 0.20 structural + 0.00 taint + 0.10
inter, validation-selected, Platt-calibrated, may abstain) plus the
explainable inter-procedural flow list; retrain
`patchguard --train-inter` (numpy, offline data). Honest test:
ensemble paired AUC 0.558 (Step 4: 0.558), pair accuracy 0.743
(Step 4: 0.738), length-controlled 0.686 (Step 4: 0.675); inter
alone AUC 0.529. Small consistent gain, recorded in
`REAL_DATA_TRAINING.md`. Still a prioritisation signal, not a judge.

## Step 6 pretrained code-model channel (2027-01-02)

Frozen `microsoft/codebert-base` (125M params, MIT) in INT8 ONNX
form (126 MB, MIT derivative `sekarkrishna/codebert-int8`), linear
probe only -- **no fine-tuning is claimed**. Weights are not in this
repo: fetch them once with the explicit, SHA-256-pinned
`patchguard --download-codebert`, after which inference is offline
(`pip install 'patchguard[pretrained]'`). Input is reduced by
deterministic sink/guard-relevant line selection (top 20 lines)
plus head+tail truncation to 192 BPE tokens, because PrimeVul
functions run to a median ~1,000 tokens and this CPU budget cannot
embed them whole. Score: `patchguard --pretrained FILE`; retrain:
`patchguard --train-pretrained` (embeddings cached under `data/`).

Honest results: a first plain head+tail-128 experiment was noise
(66% of pairs had identical embeddings -- the fix sat in the unseen
middle; validation blend weight 0.0). With line selection the
mean-pool probe reaches paired validation AUC 0.521 / tie-aware
pair accuracy 0.546 and test AUC 0.512 / 0.520 (39.5% of test pairs
still tie). Blended at the validation-selected weight 0.02 into
the Step 5 ensemble: test AUC flat 0.558, pair accuracy
0.743 -> 0.752, length-controlled 0.686 -> 0.706. Small, real,
and far from a judge -- frozen embeddings at 192 tokens cannot
match fine-tuning, which needs heavier compute than this
environment. Full record in `REAL_DATA_TRAINING.md`.
